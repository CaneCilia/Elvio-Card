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
}

try checkPassword(readLine()!.split(separator: " "))
var count = 0
while let line = readLine() {
    var v = line.split(separator: " ").map(decode)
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
precondition(count > 0)
print("PASS: \(count) Swift envelope and rejection checks")
