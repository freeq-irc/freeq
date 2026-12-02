import Foundation
import XCTest
@testable import FreeqIosCore

final class ServerConfigTests: XCTestCase {
    typealias Deployment = ServerConfig.Deployment

    func testEmbeddedAndStandaloneBrokers() {
        XCTAssertEqual(
            Deployment.custom(address: " Chat.Example.org:6697 ", broker: ""),
            Deployment(ircServer: "chat.example.org:6697", authBrokerBase: "https://chat.example.org")
        )
        XCTAssertEqual(
            Deployment.custom(address: "chat.example.org:6667", broker: " HTTPS://Auth.Example.org:8443/ "),
            Deployment(ircServer: "chat.example.org:6667", authBrokerBase: "https://auth.example.org:8443")
        )
    }

    func testRejectsAddressesThatCannotBeUsedToDeriveSafeEndpoints() {
        for address in ["chat.example.org", "chat.example.org:0", "chat.example.org:65536",
                        "https://chat.example.org:6697", "chat.example.org/path:6697",
                        "x@chat.example.org:6697", "chat..example.org:6697", "chat.example.org:+6697"] {
            XCTAssertNil(Deployment.custom(address: address, broker: ""), address)
        }
        for broker in ["http://auth.example.org", "https://user@auth.example.org",
                       "https://auth.example.org/path", "https://auth.example.org/?param=value",
                       "https://auth.example.org/#fragment", "https://auth.example.org:65536",
                       "https://auth.example.org:0"] {
            XCTAssertNil(Deployment.custom(address: "chat.example.org:6697", broker: broker), broker)
        }
    }

    func testSavedOverrideCanBeRestoredOrBypassedByExplicitLaunchConfiguration() throws {
        let suite = "ServerConfigTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let build = Deployment(ircServer: "chat.example.org:6667", authBrokerBase: "https://auth.example.org")
        let custom = try XCTUnwrap(Deployment.custom(address: "local.example.org:6697", broker: ""))
        XCTAssertEqual(ServerConfig.resolve(defaults: defaults, environment: [:], build: build), build)
        ServerConfig.saveOverride(custom, in: defaults)
        XCTAssertEqual(ServerConfig.resolve(defaults: defaults, environment: [:], build: build), custom)
        XCTAssertEqual(
            ServerConfig.resolve(defaults: defaults, environment: ["IRC_SERVER": "staging.example.org:6667"], build: build),
            Deployment(ircServer: "staging.example.org:6667", authBrokerBase: build.authBrokerBase)
        )
        ServerConfig.saveOverride(nil, in: defaults)
        XCTAssertEqual(ServerConfig.resolve(defaults: defaults, environment: [:], build: build), build)
    }
}
