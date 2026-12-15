import Foundation

enum ConfigurationError: Error { case usage, invalid }

// Storage identifiers come from the signed bundle in a Finder launch.
// The optional instance is only a URL suggestion, never a credential.
struct ApplicationConfiguration: Sendable {
    let appGroup: String
    let keychainGroup: String
    let instance: String

    static func bundled(in bundle: Bundle = .main) throws -> Self {
        guard let values = bundle.object(forInfoDictionaryKey: "CirrusRetainedStorage") as? [String: String],
              Set(values.keys) == ["appGroup", "keychainGroup"],
              let group = values["appGroup"], isIdentifier(group),
              let keychain = values["keychainGroup"], isIdentifier(keychain), group != keychain
        else { throw ConfigurationError.invalid }
        let defaultInstance = bundle.object(forInfoDictionaryKey: "CirrusDefaultInstance") ?? ""
        guard let instance = defaultInstance as? String, instance.isEmpty || isInstanceURL(instance)
        else { throw ConfigurationError.invalid }
        return Self(appGroup: group, keychainGroup: keychain, instance: instance)
    }

    static func isInstanceURL(_ value: String) -> Bool {
        guard isText(value),
              let parts = URLComponents(string: value),
              parts.scheme == "https", let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil
        else { return false }
        return true
    }

    private static func isText(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 4096 &&
            !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
    }

    private static func isIdentifier(_ value: String) -> Bool {
        isText(value) && !value.contains("$(")
    }

    static func read(_ path: String) throws -> Self {
        let url = URL(fileURLWithPath: path)
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let data = try handle.read(upToCount: 16385), data.count <= 16384,
              let values = try JSONSerialization.jsonObject(with: data) as? [String: String],
              Set(values.keys) == ["appGroup", "keychainGroup", "instance"],
              let group = values["appGroup"], isIdentifier(group),
              let keychain = values["keychainGroup"], isIdentifier(keychain),
              let instance = values["instance"], isInstanceURL(instance)
        else { throw ConfigurationError.invalid }
        return Self(appGroup: group, keychainGroup: keychain, instance: instance)
    }
}
