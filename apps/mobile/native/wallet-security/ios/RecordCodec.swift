import Foundation
import CoreFoundation
import CryptoKit

// Local V1 records. Remote revisions also require signature and device authorization.
enum RecordCodec {
    typealias Object = [String: Any]
    enum Failure: Error { case invalid, unsupportedPayload }

    fileprivate static func binary(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    static func encode(_ record: Wlt1.RecordEnvelope) throws -> Data {
        let obj: Object = [
            "chunk_count": NSNull(), "chunk_index": NSNull(),
            "ciphertext": binary(record.ciphertext), "epoch": record.epoch,
            "kind": "record", "nonce": binary(record.nonce),
            "object_id": record.object.uuidString.lowercased(),
            "parent_ids": record.parents.map { $0.uuidString.lowercased() },
            "revision_id": record.revision.uuidString.lowercased(),
            "suite": "WLT1-A256GCM-HKDF-SHA256", "tag": binary(record.tag),
            "v": 1, "vault_id": record.vault.uuidString.lowercased()
        ]
        return Data(try canonical(obj).utf8)
    }

    static func open(_ wire: Data, root: SymmetricKey, vault: UUID, epoch: Int64,
                     object: UUID, revision: UUID) throws -> Data {
        guard wire.count <= 1400000, let obj = try JSONSerialization.jsonObject(with: wire) as? Object,
              let ids = obj["parent_ids"] as? [String], ids.count <= 2 else { throw Failure.invalid }
        func bytes(_ name: String, _ limit: Int) throws -> Data {
            guard let text = obj[name] as? String, text.utf8.count <= limit else { throw Failure.invalid }
            var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            while s.utf8.count % 4 != 0 { s.append("=") }
            guard let data = Data(base64Encoded: s) else { throw Failure.invalid }
            return data
        }
        let parents = ids.compactMap { UUID(uuidString: $0) }
        let record = try Wlt1.RecordEnvelope(vault: vault, epoch: epoch, object: object,
            revision: revision, parents: parents, nonce: bytes("nonce", 16),
            ciphertext: bytes("ciphertext", 1398102), tag: bytes("tag", 22))
        guard try encode(record) == wire else { throw Failure.invalid }
        return try record.open(root)
    }

    // Only the ASCII field names and integer values in the bundled V1 schemas are permitted.
    fileprivate static func canonical(_ value: Any) throws -> String {
        if let obj = value as? Object {
            let fields = try obj.keys.sorted().map { key in
                "\"" + key + "\":" + (try canonical(obj[key]!))
            }
            return "{" + fields.joined(separator: ",") + "}"
        }
        if let items = value as? [Any] {
            return "[" + (try items.map(canonical)).joined(separator: ",") + "]"
        }
        if let s = value as? String {
            let data = try JSONSerialization.data(withJSONObject: s,
                options: [.fragmentsAllowed, .withoutEscapingSlashes])
            return String(decoding: data, as: UTF8.self)
        }
        if value is NSNull { return "null" }
        guard let n = value as? NSNumber else { throw Failure.invalid }
        if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
        guard n.doubleValue == Double(n.int64Value) else { throw Failure.invalid }
        return String(n.int64Value)
    }

    static func validate(_ bytes: Data, forWrite: Bool = false) throws {
        guard let obj = try JSONSerialization.jsonObject(with: bytes) as? Object,
              let version = obj["payload_schema"] as? NSNumber,
              CFGetTypeID(version) != CFBooleanGetTypeID() else { throw Failure.invalid }
        if (2...9007199254740991).contains(version.int64Value) &&
            version.doubleValue == Double(version.int64Value) { throw Failure.unsupportedPayload }
        guard let type = obj["record_type"] as? String,
              ["credential", "payment_reference", "identity", "ticket", "document"].contains(type),
              let url = Bundle.main.url(forResource: type.replacingOccurrences(of: "_", with: "-"),
                  withExtension: "schema.json", subdirectory: "schemas"),
              let schema = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? Object
        else { throw Failure.invalid }
        try check(obj, schema)
        guard Data(try canonical(obj).utf8) == bytes else { throw Failure.invalid }
        if forWrite && type != "ticket" { try checkWrite(type, obj) }
    }

    private static func checkWrite(_ type: String, _ obj: Object) throws {
        guard let fields = obj["fields"] as? Object, let title = obj["title"] as? String else {
            throw Failure.invalid
        }
        let payment = type == "payment_reference", identity = type == "identity"
        if (payment || identity) && (obj["attachment_refs"] as? [Any])?.isEmpty != true {
            throw Failure.invalid
        }
        if identity, let issued = fields["issued_on"] as? String,
           let expires = fields["expires_on"] as? String, issued > expires { throw Failure.invalid }
        try checkText(title, payment: payment, identity: identity)
        for (name, value) in fields {
            if (payment && name == "last4") || (identity && name == "identifier_last4") {
                guard let digits = value as? String, digits.utf8.count == 4,
                      digits.utf8.allSatisfy({ (48...57).contains($0) }) else { throw Failure.invalid }
            } else if let values = value as? [String] {
                for item in values { try checkText(item) }
            } else if let text = value as? String {
                let date = name == "issued_on" || name == "expires_on"
                try checkText(text, payment: payment, identity: identity && !date)
            }
        }
    }

    private static let label = #"\b(?:cvv2?|cvc2?|cid|pin|otp|security\s*code|one[-\s]*time\s*(?:password|code)|card\s*(?:number|no)|pan)\s*(?:is\s*)?[:=#.-]?\s*\p{Nd}"#

    private static func checkText(_ text: String, payment: Bool = false, identity: Bool = false) throws {
        guard text.range(of: label, options: [.regularExpression, .caseInsensitive]) == nil else {
            throw Failure.invalid
        }
        var digits = [Int](), total = 0
        func checkDigits() throws {
            if digits.count >= 13 {
                var sum = 0
                for (index, digit) in digits.reversed().enumerated() {
                    let n = index % 2 == 1 ? digit * 2 : digit
                    sum += n > 9 ? n - 9 : n
                }
                if sum % 10 == 0 { throw Failure.invalid }
            }
            digits.removeAll(keepingCapacity: true)
        }
        for scalar in text.unicodeScalars {
            let kind = scalar.properties.generalCategory
            if (payment || identity) && kind == .control { throw Failure.invalid }
            if payment && (kind == .letterNumber || kind == .otherNumber) { throw Failure.invalid }
            if kind == .decimalNumber {
                total += 1
                guard !payment, !identity || total <= 4, digits.count < 19,
                      let value = scalar.properties.numericValue else { throw Failure.invalid }
                digits.append(Int(value))
            } else if scalar != "." && !scalar.properties.isWhitespace &&
                        kind != .dashPunctuation && kind != .format {
                try checkDigits()
            }
        }
        try checkDigits()
    }

    private static func check(_ value: Any, _ rule: Object) throws {
        if let constant = rule["const"] {
            guard try canonical(value) == canonical(constant) else { throw Failure.invalid }
            return
        }
        if let choices = rule["enum"] as? [String] {
            guard let s = value as? String, choices.contains(s) else { throw Failure.invalid }
            return
        }
        func bounds(_ number: Int, _ min: String, _ max: String) throws {
            guard let low = rule[min] as? Int, let high = rule[max] as? Int,
                  number >= low, number <= high else { throw Failure.invalid }
        }
        switch rule["type"] as? String {
        case "object":
            guard let obj = value as? Object, let props = rule["properties"] as? Object,
                  let required = rule["required"] as? [String],
                  required.allSatisfy({ obj[$0] != nil }) else { throw Failure.invalid }
            for (key, item) in obj {
                guard let child = props[key] as? Object else { throw Failure.invalid }
                try check(item, child)
            }
        case "array":
            guard let items = value as? [Any], let child = rule["items"] as? Object else { throw Failure.invalid }
            try bounds(items.count, "minItems", "maxItems")
            var seen = Set<Data>()
            for item in items {
                try check(item, child)
                guard seen.insert(Data(try canonical(item).utf8)).inserted else { throw Failure.invalid }
            }
        case "boolean":
            guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { throw Failure.invalid }
        case "integer":
            guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
                  n.doubleValue == Double(n.intValue) else { throw Failure.invalid }
            try bounds(n.intValue, "minimum", "maximum")
        case "string":
            guard let s = value as? String else { throw Failure.invalid }
            try bounds(s.unicodeScalars.count, "minLength", "maxLength")
            if let pattern = rule["pattern"] as? String,
               s.range(of: pattern, options: .regularExpression) == nil { throw Failure.invalid }
            if let format = rule["format"] as? String { try checkFormat(s, format) }
        default: throw Failure.invalid
        }
    }

    private static func checkFormat(_ s: String, _ format: String) throws {
        if format == "uri" {
            guard URLComponents(string: s)?.scheme != nil,
                  s.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else { throw Failure.invalid }
            return
        }
        let time = format == "date-time"
            ? #"[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])"# : ""
        let pattern = #"^[0-9]{4}-[0-9]{2}-[0-9]{2}"# + time + #"\z"#
        let date = DateFormatter()
        date.locale = Locale(identifier: "en_US_POSIX")
        date.timeZone = TimeZone(secondsFromGMT: 0)
        date.dateFormat = "yyyy-MM-dd"
        date.isLenient = false
        guard s.range(of: pattern, options: .regularExpression) != nil,
              date.date(from: String(s.prefix(10))) != nil else { throw Failure.invalid }
    }
}

enum PasswordWrapperCodec {
    typealias Failure = RecordCodec.Failure

    static func encode(_ w: Wlt1.PasswordWrapper) throws -> Data {
        guard [w.vault, w.wrapper].allSatisfy({ ($0.uuid.6 >> 4) == 4 && ($0.uuid.8 >> 6) == 2 }),
              (1...9007199254740991).contains(w.epoch), w.salt.count == 16,
              w.nonce.count == 12, w.ciphertext.count == 32, w.tag.count == 16
        else { throw Failure.invalid }
        let profile: RecordCodec.Object = [
            "algorithm": "argon2id", "iterations": 3, "lanes": 4, "length": 32,
            "memory_kib": 65536, "salt": RecordCodec.binary(w.salt), "version": 19
        ]
        let obj: RecordCodec.Object = [
            "ciphertext": RecordCodec.binary(w.ciphertext), "epoch": w.epoch, "kdf": profile,
            "nonce": RecordCodec.binary(w.nonce), "suite": "WLT1-A256GCM-HKDF-SHA256",
            "tag": RecordCodec.binary(w.tag), "v": 1, "vault_id": w.vault.uuidString.lowercased(),
            "wrapper_id": w.wrapper.uuidString.lowercased(), "wrapper_type": "password"
        ]
        return Data(try RecordCodec.canonical(obj).utf8)
    }

    static func decode(_ wire: Data, wrapper: UUID, vault: UUID, epoch: Int64) throws -> Wlt1.PasswordWrapper {
        guard (1...1024).contains(wire.count),
              let obj = try JSONSerialization.jsonObject(with: wire) as? RecordCodec.Object,
              let profile = obj["kdf"] as? RecordCodec.Object else { throw Failure.invalid }
        func bytes(_ field: Any?) throws -> Data {
            guard let text = field as? String else { throw Failure.invalid }
            var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            while s.utf8.count % 4 != 0 { s.append("=") }
            guard let data = Data(base64Encoded: s) else { throw Failure.invalid }
            return data
        }
        let value = try Wlt1.PasswordWrapper(vault: vault, epoch: epoch, wrapper: wrapper,
            salt: bytes(profile["salt"]), nonce: bytes(obj["nonce"]),
            ciphertext: bytes(obj["ciphertext"]), tag: bytes(obj["tag"]))
        guard try encode(value) == wire else { throw Failure.invalid }
        return value
    }

    // The IDs and record digest must come from a trusted checkpoint.
    static func recover(_ wire: Data, password: Data, wrapper: UUID, vault: UUID, epoch: Int64,
                        object: UUID, revision: UUID, digest: Data, record: Data) throws -> SymmetricKey {
        let value = try decode(wire, wrapper: wrapper, vault: vault, epoch: epoch)
        guard (1...1400000).contains(record.count), digest == Data(SHA256.hash(data: record)) else {
            throw Failure.invalid
        }
        let root = try value.unwrap(password)
        var plain = try RecordCodec.open(record, root: root, vault: vault, epoch: epoch,
                                         object: object, revision: revision)
        plain.resetBytes(in: 0..<plain.count)
        return root
    }
}
