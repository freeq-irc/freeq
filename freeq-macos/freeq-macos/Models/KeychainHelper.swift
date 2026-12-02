import Foundation
import LocalAuthentication
import Security

/// Simple Keychain wrapper for storing sensitive strings.
///
/// Storage strategy: prefer the modern data-protection keychain (no repeated
/// ACL prompts for rebuilt dev-signed apps). Under App Sandbox with an
/// ad-hoc signature, that keychain is unavailable — SecItem* returns
/// errSecMissingEntitlement (-34018) because there is no application
/// identifier — so every operation falls back to the legacy file-based
/// keychain, which works sandboxed without a team identity. Properly signed
/// builds (Developer ID / MAS) never hit the fallback.
enum KeychainHelper {
    static let service = "at.freeq.macos"

    static func baseQuery(key: String, dataProtection: Bool = true) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
        if dataProtection {
            // Use the modern data-protection keychain instead of the
            // legacy macOS keychain ACL path. The legacy path prompts
            // repeatedly for rebuilt/dev-signed apps.
            query[kSecUseDataProtectionKeychain as String] = true
        }
        return query
    }

    /// Legacy fallback query, without the data-protection flag.
    static func legacyQuery(key: String) -> [String: Any] {
        baseQuery(key: key, dataProtection: false)
    }

    static func noninteractiveContext() -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    static func loadQuery(key: String, dataProtection: Bool = true) -> [String: Any] {
        var query = baseQuery(key: key, dataProtection: dataProtection)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        if dataProtection {
            query[kSecUseAuthenticationContext as String] = noninteractiveContext()
        }
        return query
    }

    /// Persist `value` for `key`. Returns true on success. Callers
    /// MUST check the return — silent failure leaves the user with an
    /// unauthed restart loop (e.g. locked keychain, quota, sandbox
    /// permission denial), which the prior implementation hid.
    @discardableResult
    static func save(key: String, value: String) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        if save(key: key, data: data, dataProtection: true) {
            deleteContainerFallback(key: key)  // keychain is authoritative now
            return true
        }
        Log.auth.warning("KeychainHelper: data-protection save failed (status=\(lastStatus, privacy: .public)) — trying legacy keychain for key=\(key, privacy: .public)")
        if save(key: key, data: data, dataProtection: false) {
            deleteContainerFallback(key: key)
            return true
        }
        // Both keychains unavailable. Under App Sandbox this happens on
        // ad-hoc-signed DEV builds: the data-protection keychain is keyed to
        // the code-signing identity, which changes on every rebuild, so a
        // token stored by one build can't be read by the next — the user
        // "can't reconnect after a rebuild" bug. Fall back to a file in the
        // app's OWN container (sandbox-safe, stable across rebuilds) so dev
        // sessions persist. Properly-signed (Developer ID / MAS) builds keep
        // the token in the keychain and never touch this path.
        Log.auth.warning("KeychainHelper: both keychains unavailable — using container-file fallback for key=\(key, privacy: .public)")
        return saveContainerFallback(key: key, value: value)
    }

    // MARK: - Container-file fallback (sandbox dev builds only)

    private static func fallbackURL(key: String) -> URL? {
        guard let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            return nil
        }
        let base = dir.appendingPathComponent("at.freeq.macos", isDirectory: true)
        try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        return base.appendingPathComponent("kc.\(key)")
    }

    @discardableResult
    private static func saveContainerFallback(key: String, value: String) -> Bool {
        guard let url = fallbackURL(key: key), let data = value.data(using: .utf8) else { return false }
        do {
            try data.write(to: url, options: [.atomic, .completeFileProtection])
            return true
        } catch {
            Log.auth.error("KeychainHelper: container fallback save failed key=\(key, privacy: .public) error=\(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    private static func loadContainerFallback(key: String) -> String? {
        guard let url = fallbackURL(key: key),
              let data = try? Data(contentsOf: url) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func deleteContainerFallback(key: String) {
        if let url = fallbackURL(key: key) {
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Status of the most recent low-level operation (for fallback routing).
    private nonisolated(unsafe) static var lastStatus: OSStatus = errSecSuccess

    private static let legacyLock = NSLock()

    /// LAContext's non-interactive option only covers Data Protection items.
    /// Keep legacy ACL prompts out of automatic session reads and writes.
    private static func perform(dataProtection: Bool, _ operation: () -> OSStatus) -> OSStatus {
        if dataProtection { return operation() }
        return legacyLock.withLock {
            var previous = DarwinBoolean(true)
            guard SecKeychainGetUserInteractionAllowed(&previous) == errSecSuccess,
                  SecKeychainSetUserInteractionAllowed(false) == errSecSuccess else {
                return errSecInteractionNotAllowed
            }
            defer { _ = SecKeychainSetUserInteractionAllowed(previous.boolValue) }
            return operation()
        }
    }

    private static func save(key: String, data: Data, dataProtection: Bool) -> Bool {
        let query = baseQuery(key: key, dataProtection: dataProtection)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]

        let updateStatus = perform(dataProtection: dataProtection) {
            SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        }
        lastStatus = updateStatus
        if updateStatus == errSecSuccess { return true }
        guard updateStatus == errSecItemNotFound else {
            if updateStatus != errSecMissingEntitlement {
                Log.auth.error("KeychainHelper.update failed key=\(key, privacy: .public) status=\(updateStatus, privacy: .public)")
            }
            return false
        }

        var add = query
        for (attributeKey, value) in attributes {
            add[attributeKey] = value
        }
        let status = perform(dataProtection: dataProtection) { SecItemAdd(add as CFDictionary, nil) }
        lastStatus = status
        if status != errSecSuccess {
            if status != errSecMissingEntitlement {
                Log.auth.error("KeychainHelper.save failed key=\(key, privacy: .public) status=\(status, privacy: .public)")
            }
            return false
        }
        return true
    }

    static func load(key: String) -> String? {
        // Try both stores: the item may live in either depending on the
        // signing/sandbox mode that wrote it, and SecItemCopyMatching does
        // not reliably surface errSecMissingEntitlement (an unavailable
        // data-protection store can read as item-not-found). Skip legacy
        // entries that are not accessible without user interaction.
        if let value = load(key: key, dataProtection: true) { return value }
        if let value = load(key: key, dataProtection: false) { return value }
        // Last resort: the container-file fallback written when both
        // keychains were unavailable (sandbox + ad-hoc dev signing).
        return loadContainerFallback(key: key)
    }

    private static func load(key: String, dataProtection: Bool) -> String? {
        let query = loadQuery(key: key, dataProtection: dataProtection)
        var result: AnyObject?
        let status = perform(dataProtection: dataProtection) { SecItemCopyMatching(query as CFDictionary, &result) }
        lastStatus = status
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(key: String) {
        // Best-effort in both stores — an item may exist in either after a
        // signing-mode change.
        SecItemDelete(baseQuery(key: key, dataProtection: true) as CFDictionary)
        _ = perform(dataProtection: false) { SecItemDelete(legacyQuery(key: key) as CFDictionary) }
        deleteContainerFallback(key: key)
    }
}
