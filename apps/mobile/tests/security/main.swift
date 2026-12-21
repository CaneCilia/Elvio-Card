import CryptoKit
import Foundation

func decode(_ field: Substring) -> Data {
    var s = String(field).replacingOccurrences(of: "-", with: "+")
                         .replacingOccurrences(of: "_", with: "/")
    while s.count % 4 != 0 { s += "=" }
    return Data(base64Encoded: s)!
}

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
