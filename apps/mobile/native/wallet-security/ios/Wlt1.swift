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
