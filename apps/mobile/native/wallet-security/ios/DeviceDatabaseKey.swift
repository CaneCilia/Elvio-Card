import Foundation
import Security

// This key protects local database pages only. Master-password verification remains separate.
enum DeviceDatabaseKey {
    enum Failure: Error { case invalidKey, keychain(OSStatus) }

    private static func query(_ vault: UUID) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.elviocard.local.database.v1",
            kSecAttrAccount as String: vault.uuidString.lowercased(),
            kSecAttrSynchronizable as String: false
        ]
    }

    // Add only. A duplicate vault must never replace the key to an existing database.
    static func create(for vault: UUID) throws {
        var bytes = Data(count: 32)
        defer { bytes.resetBytes(in: 0..<32) }
        let status = bytes.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
            SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        var attributes = query(vault)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        attributes[kSecValueData as String] = bytes
        let added = SecItemAdd(attributes as CFDictionary, nil)
        guard added == errSecSuccess else { throw Failure.keychain(added) }
    }

    static func withKey<T>(for vault: UUID, _ use: (Data) throws -> T) throws -> T {
        var attributes = query(vault)
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &item)
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        guard var bytes = item as? Data, bytes.count == 32 else { throw Failure.invalidKey }
        item = nil
        defer { bytes.resetBytes(in: 0..<32) }
        return try use(bytes)
    }
}
