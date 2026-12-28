#if DEBUG
import Foundation
import CryptoKit
import React
import SQLCipher
import UIKit

private typealias Object = [String: Any]
private enum Problem: Error { case invalid }

private func key(_ id: UUID) -> String { id.uuidString.lowercased() }
private func text(_ obj: Object, _ name: String) throws -> String {
    guard let value = obj[name] as? String,
          !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw Problem.invalid }
    return value
}
private func decodeObject(_ data: Data) throws -> Object {
    guard let obj = try JSONSerialization.jsonObject(with: data) as? Object else { throw Problem.invalid }
    return obj
}
private func json(_ object: Any) throws -> String {
    String(decoding: try JSONSerialization.data(withJSONObject: object, options: .fragmentsAllowed), as: UTF8.self)
}

private func kind(_ obj: Object) throws -> String {
    guard let fields = obj["fields"] as? Object, obj["archived"] as? Bool == false,
          (obj["attachment_refs"] as? [Any])?.isEmpty == true else { throw Problem.invalid }
    let type = try text(obj, "record_type")
    let title = try text(obj, "title")
    let expected: String
    switch type {
    case "document":
        guard try text(fields, "category") == "Note" else { throw Problem.invalid }
        _ = try text(fields, "notes")
        expected = title
    case "credential":
        guard fields.count == 3 else { throw Problem.invalid }
        _ = try text(fields, "username")
        _ = try text(fields, "password")
        expected = try text(fields, "service")
    case "identity":
        expected = try text(fields, "document_type")
        _ = try text(fields, "holder")
        _ = try text(fields, "issuer")
    case "payment_reference":
        guard fields["network"] == nil && fields["cardholder_name"] == nil else { throw Problem.invalid }
        _ = try text(fields, "issuer")
        expected = try text(fields, fields["nickname"] == nil ? "issuer" : "nickname")
    default: throw Problem.invalid
    }
    guard expected == title else { throw Problem.invalid }
    return type
}

private final class Database {
    private var db: OpaquePointer?
    private let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    init(vault: UUID, create: Bool) throws {
        let fs = FileManager.default
        var directory = try fs.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                   appropriateFor: nil, create: true).appendingPathComponent("LocalVault")
        try fs.createDirectory(at: directory, withIntermediateDirectories: true,
                               attributes: [.protectionKey: FileProtectionType.complete])
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try directory.setResourceValues(values)
        let path = directory.appendingPathComponent(key(vault) + ".db").path
        if create { try DeviceDatabaseKey.create(for: vault) }
        let flags = SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0)
        guard sqlite3_open_v2(path, &db, flags, nil) == SQLITE_OK else { throw Problem.invalid }
        try DeviceDatabaseKey.withKey(for: vault) { bytes in
            let result = bytes.withUnsafeBytes { sqlite3_key(db, $0.baseAddress, Int32($0.count)) }
            guard result == SQLITE_OK else { throw Problem.invalid }
        }
        guard try query("PRAGMA cipher_version").count == 1 else { throw Problem.invalid }
        if create {
            _ = try query("CREATE TABLE records(id TEXT PRIMARY KEY,rev TEXT NOT NULL,wire BLOB NOT NULL)")
        }
    }
    deinit { sqlite3_close(db) }

    func query(_ sql: String, _ params: [Any] = []) throws -> [Data] {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw Problem.invalid }
        defer { sqlite3_finalize(stmt) }
        for (offset, param) in params.enumerated() {
            let index = Int32(offset + 1)
            let status: Int32
            if let bytes = param as? Data {
                status = bytes.withUnsafeBytes {
                    sqlite3_bind_blob(stmt, index, $0.baseAddress, Int32($0.count), transient)
                }
            } else if let string = param as? String {
                status = sqlite3_bind_text(stmt, index, string, -1, transient)
            } else { throw Problem.invalid }
            guard status == SQLITE_OK else { throw Problem.invalid }
        }
        var rows: [Data] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { return rows }
            guard rc == SQLITE_ROW, let bytes = sqlite3_column_blob(stmt, 0) else { throw Problem.invalid }
            rows.append(Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, 0))))
        }
    }

    func write(_ sql: String, _ params: [Any]) throws {
        _ = try query(sql, params)
        guard sqlite3_changes(db) == 1 else { throw Problem.invalid }
    }
}

private final class Session {
    let db: Database
    let vault: UUID
    let root: SymmetricKey
    let wrapper: Wlt1.PasswordWrapper
    let token = key(UUID())

    init(_ id: UUID, _ password: Data, _ create: Bool) throws {
        vault = id
        db = try Database(vault: id, create: create)
        if create {
            guard String(decoding: password, as: UTF8.self).unicodeScalars.count >= 15 else { throw Problem.invalid }
            root = Wlt1.PasswordWrapper.newRoot()
            wrapper = try Wlt1.PasswordWrapper.wrap(root, password: password, vault: id, epoch: 1)
            try db.write("INSERT INTO records VALUES('header',?,?)",
                         [key(wrapper.wrapper), try PasswordWrapperCodec.encode(wrapper)])
        } else {
            guard let wire = try db.query("SELECT wire FROM records WHERE id='header'").first,
                  let wrapperID = UUID(uuidString: try text(decodeObject(wire), "wrapper_id"))
            else { throw Problem.invalid }
            wrapper = try PasswordWrapperCodec.decode(wire, wrapper: wrapperID, vault: id, epoch: 1)
            root = try wrapper.unwrap(password)
        }
    }

    func open(_ wire: Data, _ id: UUID, _ rev: UUID) throws -> Object {
        var bytes = try RecordCodec.open(wire, root: root, vault: vault, epoch: 1, object: id, revision: rev)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        return try decodeObject(bytes)
    }

    func execute(_ op: String, _ req: Object, _ password: Data,
                 commit: (() throws -> Void) throws -> Void) throws -> String {
        guard req["token"] as? String == token else { throw Problem.invalid }
        if op == "list" {
            var rows: [[String: String]] = []
            for wire in try db.query("SELECT wire FROM records WHERE id <> 'header'") {
                let env = try decodeObject(wire)
                guard let id = UUID(uuidString: try text(env, "object_id")),
                      let rev = UUID(uuidString: try text(env, "revision_id")) else { throw Problem.invalid }
                let data = try open(wire, id, rev)
                rows.append(["id":key(id), "revision":key(rev), "type":try kind(data), "title":try text(data,"title")])
            }
            return try json(rows)
        }
        var id = UUID()
        var parents: [UUID] = []
        var old: String?
        if req["id"] != nil {
            guard let object = UUID(uuidString: try text(req,"id")),
                  let rev = UUID(uuidString: try text(req,"revision")),
                  try wrapper.unwrap(password) == root,
                  let wire = try db.query("SELECT wire FROM records WHERE id=? AND rev=?", [key(object),key(rev)]).first
            else { throw Problem.invalid }
            id = object
            let current = try open(wire, id, rev)
            old = try kind(current)
            if op == "read" { return try json(current) }
            if op == "delete" {
                try commit { try db.write("DELETE FROM records WHERE id=? AND rev=?", [key(id),key(rev)]) }
                return "null"
            }
            parents = [rev]
        } else if req["revision"] != nil { throw Problem.invalid }
        guard op == "save", let payload = req["payload"] as? String, payload.utf16.count <= 65536
        else { throw Problem.invalid }
        var bytes = Data(payload.utf8)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        let record = try Wlt1.RecordEnvelope.seal(bytes, root: root, vault: vault, epoch: 1, object: id, parents: parents)
        let type = try kind(decodeObject(bytes))
        guard old == nil || old == type else { throw Problem.invalid }
        let wire = try RecordCodec.encode(record)
        try commit {
            if let rev = parents.first {
                try db.write("UPDATE records SET rev=?,wire=? WHERE id=? AND rev=?",
                             [key(record.revision),wire,key(id),key(rev)])
            } else {
                try db.write("INSERT INTO records VALUES(?,?,?)", [key(id),key(record.revision),wire])
            }
        }
        return "null"
    }
}

@objc(LocalVault) final class LocalVault: NSObject {
    private let queue = DispatchQueue(label: "com.elviocard.local-vault")
    private let gate = NSLock()
    private var generation = 0
    private var session: Session?
    private var paused = false

    @objc static func requiresMainQueueSetup() -> Bool { true }
    override init() {
        super.init()
        NotificationCenter.default.addObserver(self, selector: #selector(pause),
            name: UIApplication.willResignActiveNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(resume),
            name: UIApplication.didBecomeActiveNotification, object: nil)
    }
    @objc private func pause() { gate.lock(); paused = true; gate.unlock(); lock() }
    @objc private func resume() { gate.lock(); paused = false; gate.unlock() }
    @objc func lock() {
        gate.lock()
        generation += 1
        queue.async { self.session = nil }
        gate.unlock()
    }
    private func checked(_ id: Int, _ work: () throws -> Void) throws {
        gate.lock()
        defer { gate.unlock() }
        guard id == generation && !paused else { throw Problem.invalid }
        try work()
    }
    @objc(request:resolve:reject:)
    func request(_ input: String, resolve: @escaping RCTPromiseResolveBlock, reject: @escaping RCTPromiseRejectBlock) {
        gate.lock()
        let expected = generation
        gate.unlock()
        queue.async {
            do {
                try self.checked(expected) {}
                let req = try decodeObject(Data(input.utf8))
                let op = try text(req,"op")
                var password = Data(((req["password"] as? String) ?? "").precomposedStringWithCanonicalMapping.utf8)
                defer { password.resetBytes(in: 0..<password.count) }
                let result: String
                if op == "create" || op == "unlock" {
                    self.session = nil
                    let create = op == "create"
                    let saved = UserDefaults.standard.string(forKey: "local-v1")
                    guard create == (saved == nil), let id = UUID(uuidString: saved ?? UUID().uuidString)
                    else { throw Problem.invalid }
                    let next = try Session(id,password,create)
                    try self.checked(expected) {
                        if create { UserDefaults.standard.set(key(id),forKey:"local-v1") }
                        self.session = next
                    }
                    result = try json(next.token)
                } else {
                    guard let current = self.session else { throw Problem.invalid }
                    result = try current.execute(op,req,password) { work in try self.checked(expected, work) }
                }
                try self.checked(expected) { resolve(result) }
            } catch { reject("VAULT","Vault operation failed",nil) }
        }
    }
}
#endif