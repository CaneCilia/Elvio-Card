import CryptoKit
import Foundation
import WalletArgon2

enum Wlt1 {
    enum Failure: Error { case invalidInput }

    struct Profile {
        let salt: Data

        init(algorithm: String, version: Int, memoryKiB: Int, iterations: Int,
             lanes: Int, length: Int, salt: Data) throws {
            guard algorithm == "argon2id", version == 19, memoryKiB == 65536,
                  iterations == 3, lanes == 4, length == 32, salt.count == 16 else {
                throw Failure.invalidInput
            }
            self.salt = salt
        }
    }

    static func newSalt() -> Data {
        SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
    }

    struct PasswordWrapper {
        let vault: UUID
        let epoch: Int64
        let wrapper: UUID
        let salt: Data
        let nonce: Data
        var ciphertext: Data
        var tag: Data

        static func newRoot() -> SymmetricKey { SymmetricKey(size: .bits256) }

        private func prepare(_ password: Data) throws -> (SymmetricKey, Data) {
            guard nonce.count == 12, ciphertext.count == 32, tag.count == 16 else {
                throw Failure.invalidInput
            }
            let profile = try Profile(algorithm: "argon2id", version: 19, memoryKiB: 65536,
                                      iterations: 3, lanes: 4, length: 32, salt: salt)
            let key = try Wlt1.passwordKey(password, profile: profile, vault: vault,
                                           epoch: epoch, wrapper: wrapper)
            func encode(_ data: Data) -> String {
                data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                    .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            }
            // Canonical order for the fixed ASCII password header.
            let header = "{\"epoch\":\(epoch),\"kdf\":{\"algorithm\":\"argon2id\",\"iterations\":3," +
                "\"lanes\":4,\"length\":32,\"memory_kib\":65536,\"salt\":\"\(encode(salt))\"," +
                "\"version\":19},\"nonce\":\"\(encode(nonce))\",\"suite\":\"WLT1-A256GCM-HKDF-SHA256\"," +
                "\"v\":1,\"vault_id\":\"\(vault.uuidString.lowercased())\"," +
                "\"wrapper_id\":\"\(wrapper.uuidString.lowercased())\",\"wrapper_type\":\"password\"}"
            return (key, Data(header.utf8))
        }

        static func wrap(_ root: SymmetricKey, password: Data, vault: UUID,
                         epoch: Int64) throws -> PasswordWrapper {
            guard root.bitCount == 256 else { throw Failure.invalidInput }
            let nonce = AES.GCM.Nonce()
            var result = PasswordWrapper(vault: vault, epoch: epoch, wrapper: UUID(),
                salt: Wlt1.newSalt(), nonce: nonce.withUnsafeBytes { Data($0) },
                ciphertext: Data(count: 32), tag: Data(count: 16))
            let (key, aad) = try result.prepare(password)
            var bytes = root.withUnsafeBytes { Data($0) }
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            let box = try AES.GCM.seal(bytes, using: key, nonce: nonce, authenticating: aad)
            result.ciphertext = box.ciphertext
            result.tag = box.tag
            return result
        }

        func unwrap(_ password: Data) throws -> SymmetricKey {
            let (key, aad) = try prepare(password)
            var bytes = try Wlt1.open(key, nonce: nonce, aad: aad, ciphertext: ciphertext, tag: tag)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            return SymmetricKey(data: bytes)
        }
    }

    // Accept strict UTF-8 from native code. Run this work off the main thread.
    static func passwordKey(_ password: Data, profile: Profile, vault: UUID,
                            epoch: Int64, wrapper: UUID) throws -> SymmetricKey {
        let zero = "00000000-0000-0000-0000-000000000000"
        guard (1...9007199254740991).contains(epoch), vault.uuidString != zero,
              wrapper.uuidString != zero, let text = String(data: password, encoding: .utf8)
        else { throw Failure.invalidInput }
        var bytes = Data(text.precomposedStringWithCanonicalMapping.utf8)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        guard (1...1024).contains(bytes.count) else { throw Failure.invalidInput }
        var input = Data(count: 32)
        defer { input.resetBytes(in: 0..<input.count) }
        let status = bytes.withUnsafeBytes { (message: UnsafeRawBufferPointer) in
            profile.salt.withUnsafeBytes { (salt: UnsafeRawBufferPointer) in
                input.withUnsafeMutableBytes { (output: UnsafeMutableRawBufferPointer) in
                    argon2id_hash_raw(3, 65536, 4, message.baseAddress, message.count,
                                      salt.baseAddress, salt.count, output.baseAddress, output.count)
                }
            }
        }
        guard status == 0 else { throw Failure.invalidInput }
        let id = withUnsafeBytes(of: vault.uuid) { Data($0) }
        let info = "[\"Wallet/WLT1/wrap/password\",\(epoch),\"\(wrapper.uuidString.lowercased())\"]"
        return try derive(input, vaultId: id, info: Data(info.utf8))
    }

    static func derive(_ input: Data, vaultId: Data, info: Data) throws -> SymmetricKey {
        guard input.count == 32, vaultId.count == 16, !info.isEmpty else {
            throw Failure.invalidInput
        }
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: input),
                                      salt: vaultId, info: info, outputByteCount: 32)
    }

    static func open(_ key: SymmetricKey, nonce: Data, aad: Data,
                     ciphertext: Data, tag: Data) throws -> Data {
        guard key.bitCount == 256, nonce.count == 12, !aad.isEmpty, tag.count == 16 else {
            throw Failure.invalidInput
        }
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                        ciphertext: ciphertext, tag: tag)
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }
}
