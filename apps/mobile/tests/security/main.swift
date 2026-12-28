import CryptoKit
import Foundation

func decode(_ field: Substring) -> Data {
    var s = String(field).replacingOccurrences(of: "-", with: "+")
                         .replacingOccurrences(of: "_", with: "/")
    while s.count % 4 != 0 { s += "=" }
    return Data(base64Encoded: s)!
}

func checkPassword(_ fields: [Substring]) throws {
    let phrase = decode(fields[0])
    let text = String(decoding: phrase, as: UTF8.self)
    let profile = try Wlt1.Profile(algorithm: String(fields[6]), version: Int(fields[7])!,
        memoryKiB: Int(fields[8])!, iterations: Int(fields[9])!, lanes: Int(fields[10])!,
        length: Int(fields[11])!, salt: decode(fields[1]))
    let vault = UUID(uuidString: String(fields[2]))!
    let wrapper = UUID(uuidString: String(fields[4]))!
    let epoch = Int64(fields[3])!
    let expected = SymmetricKey(data: decode(fields[5]))
    func derive(_ value: Data, _ generation: Int64) throws -> SymmetricKey {
        try Wlt1.passwordKey(value, profile: profile, vault: vault, epoch: generation, wrapper: wrapper)
    }
    let original = try derive(phrase, epoch)
    let normalized = try derive(Data(text.precomposedStringWithCanonicalMapping.utf8), epoch)
    let trimmed = try derive(Data(text.trimmingCharacters(in: .whitespaces).utf8), epoch)
    let next = try derive(phrase, epoch + 1)
    precondition(original == expected && normalized == expected && trimmed != expected && next != expected)
    for invalid in [Data(), Data([0xff]), Data(String(repeating: "é", count: 513).utf8)] {
        do {
            _ = try derive(invalid, epoch)
            fatalError("Accepted invalid password")
        } catch Wlt1.Failure.invalidInput {}
    }
    do {
        _ = try Wlt1.Profile(algorithm: "argon2id", version: 19, memoryKiB: 1,
                             iterations: 3, lanes: 4, length: 32, salt: Wlt1.newSalt())
        fatalError("Accepted unsupported profile")
    } catch Wlt1.Failure.invalidInput {}
    print("PASS: Swift password derivation and rejection checks")
    typealias Wrapper = Wlt1.PasswordWrapper
    let fixture = Wrapper(vault: vault, epoch: epoch, wrapper: wrapper, salt: profile.salt,
                          nonce: decode(fields[12]), ciphertext: decode(fields[13]), tag: decode(fields[14]))
    let recovered = try fixture.unwrap(phrase)
    precondition(recovered == SymmetricKey(data: decode(fields[15])))
    let root = Wrapper.newRoot()
    let a = try Wrapper.wrap(root, password: phrase, vault: vault, epoch: epoch)
    let b = try Wrapper.wrap(root, password: phrase, vault: vault, epoch: epoch)
    let first = try a.unwrap(phrase)
    let second = try b.unwrap(phrase)
    precondition(first == root && second == root && root != Wrapper.newRoot())
    precondition(a.salt != b.salt && a.nonce != b.nonce && a.wrapper != b.wrapper)
    func reject(_ value: Wrapper, _ password: Data) throws {
        do {
            _ = try value.unwrap(password)
            fatalError("Unauthenticated root accepted")
        } catch CryptoKitError.authenticationFailure {}
    }
    try reject(a, phrase + Data([120]))
    try reject(Wrapper(vault: vault, epoch: epoch + 1, wrapper: a.wrapper, salt: a.salt,
                       nonce: a.nonce, ciphertext: a.ciphertext, tag: a.tag), phrase)
    try reject(Wrapper(vault: vault, epoch: epoch, wrapper: a.wrapper, salt: a.salt,
                       nonce: b.nonce, ciphertext: a.ciphertext, tag: a.tag), phrase)
    var changed = a
    changed.ciphertext[0] ^= 1
    try reject(changed, phrase)
    changed = a
    changed.tag[0] ^= 1
    try reject(changed, phrase)
    print("PASS: Swift root wrapping, freshness and authentication")
}

func checkRecord(_ fields: [Substring], _ v: [Data]) throws {
    typealias Record = Wlt1.RecordEnvelope
    let root = SymmetricKey(data: v[0])
    let fixture = Record(vault: UUID(uuidString: String(fields[16]))!, epoch: Int64(fields[17])!,
        object: UUID(uuidString: String(fields[18]))!, revision: UUID(uuidString: String(fields[19]))!,
        parents: [], nonce: v[4], ciphertext: v[6], tag: v[7])
    let plain = try fixture.open(root)
    precondition(plain == v[8])
    let cases = fields.dropFirst(23)
    precondition(!cases.isEmpty)
    for test in cases {
        let parts = test.split(separator: ":", maxSplits: 1)
        let payload = decode(parts[1])
        if parts[0] != "invalid" { try RecordCodec.validate(payload) }
        let sealed: Record
        do {
            sealed = try Record.seal(payload, root: root, vault: fixture.vault, epoch: 1,
                object: UUID(), parents: [])
        } catch RecordCodec.Failure.invalid {
            precondition(parts[0] != "allow")
            continue
        }
        let reopened = try sealed.open(root)
        precondition(parts[0] == "allow" && reopened == payload)
    }
    print("PASS: \(cases.count) Swift record write policy checks")
    let wire = try RecordCodec.encode(fixture)
    precondition(Data(SHA256.hash(data: wire)) == decode(fields[20]))
    func read(_ data: Data, _ id: UUID) throws -> Data {
        try RecordCodec.open(data, root: root, vault: fixture.vault, epoch: fixture.epoch,
                             object: fixture.object, revision: id)
    }
    let decoded = try read(wire, fixture.revision)
    precondition(decoded == plain)
    do {
        _ = try read(wire, UUID())
        fatalError("Accepted substituted record")
    } catch RecordCodec.Failure.invalid {}
    let json = String(decoding: wire, as: UTF8.self)
    for invalid in [json + " ", "{\"v\":1," + String(json.dropFirst()),
                    json.replacingOccurrences(of: "record", with: "manifest"),
                    json.replacingOccurrences(of: "null", with: "0"),
                    json.replacingOccurrences(of: "\"v\":1", with: "\"v\":2")] {
        do {
            _ = try read(Data(invalid.utf8), fixture.revision)
            fatalError("Invalid wire accepted")
        } catch RecordCodec.Failure.invalid {}
    }
    let text = String(decoding: plain, as: UTF8.self)
    for invalid in [text + "\n", text.replacingOccurrences(of: "notes", with: "pin"),
                    text.replacingOccurrences(of: "café", with: "caf\\u00e9"),
                    text.replacingOccurrences(of: "false", with: "0"),
                    "{\"archived\":false," + String(text.dropFirst())] {
        do {
            try RecordCodec.validate(Data(invalid.utf8))
            fatalError("Invalid payload accepted")
        } catch RecordCodec.Failure.invalid {}
    }
    print("PASS: Swift canonical codec, identity and payload rejection")
    let phrase = decode(fields[0])
    let wrapper = UUID(uuidString: String(fields[4]))!
    let wrapped = try PasswordWrapperCodec.encode(Wlt1.PasswordWrapper(vault: fixture.vault,
        epoch: fixture.epoch, wrapper: wrapper, salt: decode(fields[1]), nonce: decode(fields[12]),
        ciphertext: decode(fields[13]), tag: decode(fields[14])))
    precondition(Data(SHA256.hash(data: wrapped)) == decode(fields[21]))
    func recover(_ candidate: Data, _ id: UUID, _ digest: Data) throws -> SymmetricKey {
        try PasswordWrapperCodec.recover(candidate, password: phrase, wrapper: id,
            vault: fixture.vault, epoch: fixture.epoch, object: fixture.object,
            revision: fixture.revision, digest: digest, record: wire)
    }
    let digest = decode(fields[20])
    let verified = try recover(wrapped, wrapper, digest)
    precondition(verified == root)
    let w = String(decoding: wrapped, as: UTF8.self)
    for invalid in [w + " ", "{\"v\":1," + String(w.dropFirst()),
                    w.replacingOccurrences(of: "65536", with: "65537"),
                    w.replacingOccurrences(of: "password", with: "recovery"),
                    w.replacingOccurrences(of: "argon2id", with: "argon2i")] {
        do {
            _ = try recover(Data(invalid.utf8), wrapper, digest)
            fatalError("Invalid wrapper accepted")
        } catch RecordCodec.Failure.invalid {}
    }
    do {
        _ = try recover(wrapped, wrapper, Data(count: 32))
        fatalError("Untrusted checkpoint accepted")
    } catch RecordCodec.Failure.invalid {}
    let unrelated = try Wlt1.PasswordWrapper.wrap(SymmetricKey(size: .bits256),
        password: phrase, vault: fixture.vault, epoch: fixture.epoch)
    do {
        _ = try recover(PasswordWrapperCodec.encode(unrelated), unrelated.wrapper, digest)
        fatalError("Unrelated root accepted")
    } catch CryptoKitError.authenticationFailure {}
    print("PASS: Swift canonical password wrapper and trusted record verification")
    func edit() throws -> Record {
        try Record.seal(plain, root: root, vault: fixture.vault, epoch: fixture.epoch,
                        object: fixture.object, parents: [fixture.revision])
    }
    let a = try edit()
    let b = try edit()
    let opened = try a.open(root)
    precondition(opened == plain && a.revision != b.revision && a.nonce != b.nonce)
    func reject(_ value: Record, _ key: SymmetricKey) throws {
        do {
            _ = try value.open(key)
            fatalError("Unauthenticated record accepted")
        } catch CryptoKitError.authenticationFailure {}
    }
    try reject(a, SymmetricKey(size: .bits256))
    var changed = a
    changed.parents = []
    try reject(changed, root)
    changed = a
    changed.object = UUID()
    try reject(changed, root)
    changed = a
    changed.ciphertext[0] ^= 1
    try reject(changed, root)
    changed = a
    changed.tag[0] ^= 1
    try reject(changed, root)
    changed = a
    changed.parents = [fixture.revision, fixture.revision]
    do {
        _ = try changed.open(root)
        fatalError("Duplicate parents accepted")
    } catch Wlt1.Failure.invalidInput {}
    print("PASS: Swift record fixture, edits and authentication")
}

func checkRecovery(_ fields: [Substring], _ v: [Data]) throws {
    let vault = UUID(uuidString: String(fields[2]))!
    let sample = Wlt1.RecoveryWrapper(vault: vault, epoch: 1,
        wrapper: UUID(uuidString: String(fields[22]))!, nonce: v[4], ciphertext: v[6], tag: v[7])
    let known = SymmetricKey(data: v[0])
    let root = try sample.unwrap(known, expectedVault: vault, expectedEpoch: 1)
    precondition(root == SymmetricKey(data: v[8]))
    let secret = Wlt1.RecoveryWrapper.newSecret()
    let a = try Wlt1.RecoveryWrapper.wrap(root, secret: secret, vault: vault, epoch: 1)
    let b = try Wlt1.RecoveryWrapper.wrap(root, secret: secret, vault: vault, epoch: 1)
    let opened = try a.unwrap(secret, expectedVault: vault, expectedEpoch: 1)
    precondition(a.wrapper != b.wrapper && a.nonce != b.nonce && opened == root)
    do {
        _ = try a.unwrap(known, expectedVault: vault, expectedEpoch: 1)
        fatalError("Wrong recovery secret accepted")
    } catch CryptoKitError.authenticationFailure {}
    print("PASS: Swift recovery fixture, fresh wraps and wrong secret rejection")
}

let fields = readLine()!.split(separator: " ")
try checkPassword(fields)
var count = 0
while let line = readLine() {
    var v = line.split(separator: " ").map(decode)
    if count == 0 { try checkRecord(fields, v) }
    if count == 2 { try checkRecovery(fields, v) }
    let key = try Wlt1.derive(v[0], vaultId: v[1], info: v[2])
    precondition(key == SymmetricKey(data: v[3]))
    let plain = try Wlt1.open(key, nonce: v[4], aad: v[5], ciphertext: v[6], tag: v[7])
    precondition(plain == v[8])
    v[7][0] ^= 1
    do {
        _ = try Wlt1.open(key, nonce: v[4], aad: v[5], ciphertext: v[6], tag: v[7])
        fatalError("Accepted modified tag")
    } catch CryptoKitError.authenticationFailure {
        count += 1
    }
}
precondition(count >= 3)
print("PASS: \(count) Swift envelope and rejection checks")
