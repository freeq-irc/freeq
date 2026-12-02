import Foundation

/// Deployment resolved once per process. Editing the saved override must not
/// change transport or API URLs while an existing session still holds tokens.
struct ServerConfig {
    struct Deployment: Codable, Equatable {
        let ircServer: String
        let authBrokerBase: String

        init(ircServer: String, authBrokerBase: String) {
            self.ircServer = ircServer
            self.authBrokerBase = authBrokerBase
        }

        /// A blank broker means the HTTPS origin of an embedded broker.
        static func custom(address: String, broker: String) -> Self? {
            let address = address.trimmingCharacters(in: .whitespacesAndNewlines)
            let parts = address.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 2, validHost(String(parts[0])),
                  !parts[1].isEmpty, parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
                  let port = Int(parts[1]), (1...65535).contains(port) else { return nil }
            let host = parts[0].lowercased()
            let broker = broker.trimmingCharacters(in: .whitespacesAndNewlines)
            let origin: String
            if broker.isEmpty {
                origin = "https://\(host)"
            } else {
                guard var url = URLComponents(string: broker), url.scheme?.lowercased() == "https",
                      let brokerHost = url.host, validHost(brokerHost),
                      url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
                      url.path.isEmpty || url.path == "/",
                      url.port.map({ (1...65535).contains($0) }) ?? true else { return nil }
                url.scheme = "https"
                url.host = brokerHost.lowercased()
                url.path = ""
                guard let normalized = url.string else { return nil }
                origin = normalized
            }
            return Self(ircServer: "\(host):\(port)", authBrokerBase: origin)
        }

        private static func validHost(_ host: String) -> Bool {
            let labels = host.split(separator: ".", omittingEmptySubsequences: false)
            return host.utf8.count <= 253 && !labels.isEmpty && labels.allSatisfy { label in
                (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
                    && label.utf8.allSatisfy { (48...57).contains($0) || (65...90).contains($0)
                        || (97...122).contains($0) || $0 == 45 }
            }
        }
    }

    private static let storageKey = "freeq.customDeployment"
    static let buildDefault = Deployment(
        ircServer: plistValue("IRC_SERVER") ?? "irc.freeq.at:6667",
        authBrokerBase: plistValue("AUTH_BROKER_BASE") ?? "https://auth.freeq.at"
    )

    static func savedOverride(in defaults: UserDefaults = .standard) -> Deployment? {
        guard let data = defaults.data(forKey: storageKey),
              let saved = try? JSONDecoder().decode(Deployment.self, from: data) else { return nil }
        return Deployment.custom(address: saved.ircServer, broker: saved.authBrokerBase)
    }

    static func saveOverride(_ deployment: Deployment?, in defaults: UserDefaults = .standard) {
        if let deployment, let data = try? JSONEncoder().encode(deployment) {
            defaults.set(data, forKey: storageKey)
        } else {
            defaults.removeObject(forKey: storageKey)
        }
    }

    static func resolve(defaults: UserDefaults, environment: [String: String], build: Deployment) -> Deployment {
        let server = environment["IRC_SERVER"].flatMap { $0.isEmpty ? nil : $0 }
        let broker = environment["AUTH_BROKER_BASE"].flatMap { $0.isEmpty ? nil : $0 }
        // Explicit scheme/automation overrides never mix with a saved pair.
        if server != nil || broker != nil {
            return Deployment(ircServer: server ?? build.ircServer, authBrokerBase: broker ?? build.authBrokerBase)
        }
        return savedOverride(in: defaults) ?? build
    }

    static let active = resolve(defaults: .standard, environment: ProcessInfo.processInfo.environment, build: buildDefault)
    static var ircServer: String { active.ircServer }
    static var authBrokerBase: String { active.authBrokerBase }

    /// Host portion of `ircServer`, without the port.
    static var host: String { ircServer.components(separatedBy: ":").first ?? ircServer }

    /// Primary IRC transport — same WebSocket endpoint the web client uses.
    /// Lives on port 443, so it traverses every firewall that allows HTTPS.
    static var wssServer: String { "wss://\(host)/irc" }

    /// HTTPS API base URL.
    static var apiBaseUrl: String { "https://\(host)" }

    /// MoQ SFU base URL — the dedicated QUIC/WebTransport listener on :8080,
    /// the same endpoint the web client and the `freeq-eliza` bot use.
    /// NOT the :443 reverse proxy: nginx proxies `/av/moq` there as an older
    /// `moq-lite-02` WebSocket that delivers audio in starved bursts. The
    /// :8080 listener speaks `moq-lite-03` over QUIC and is stable.
    static var sfuBaseUrl: String { "https://\(host):8080" }

    /// Stable identifier for the active deployment (server + broker). Lets the
    /// app notice when a build was retargeted at a different host so it can
    /// drop stale auth state — deployments share a bundle id and keychain.
    static var deploymentID: String { "\(ircServer)|\(authBrokerBase)" }

    /// Ignore unset build settings and unsubstituted `$(VAR)` placeholders.
    private static func plistValue(_ key: String) -> String? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
              !value.isEmpty, !value.hasPrefix("$(") else { return nil }
        return value
    }
}
