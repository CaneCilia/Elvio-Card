import CryptoKit
import Foundation

enum Wlt1 {
    enum Failure: Error { case invalidInput }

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
