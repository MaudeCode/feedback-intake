import Foundation
#if canImport(DeviceCheck)
import DeviceCheck
#endif

/// Protocol over Apple's `DCAppAttestService` so tests can inject a deterministic fake device.
public protocol DeviceAttestation: Sendable {
    var isSupported: Bool { get }
    func generateKey() async throws -> String
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

/// Real App Attest implementation backed by `DCAppAttestService`.
public struct AppleDeviceAttestation: DeviceAttestation, Sendable {
    public init() {}

    #if canImport(DeviceCheck)
    public var isSupported: Bool { DCAppAttestService.shared.isSupported }

    public func generateKey() async throws -> String {
        try await DCAppAttestService.shared.generateKey()
    }

    public func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash)
    }

    public func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash)
    }
    #else
    public var isSupported: Bool { false }

    public func generateKey() async throws -> String {
        throw FeedbackAttestor.UnsupportedError()
    }

    public func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        throw FeedbackAttestor.UnsupportedError()
    }

    public func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        throw FeedbackAttestor.UnsupportedError()
    }
    #endif
}

/// Key-value storage abstraction for persisting the attested key ID.
public protocol FeedbackKeyStore: Sendable {
    func string(forKey key: String) -> String?
    func set(_ value: String?, forKey key: String)
}

/// `UserDefaults`-backed key store.
public final class UserDefaultsFeedbackKeyStore: FeedbackKeyStore, @unchecked Sendable {
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    public func string(forKey key: String) -> String? {
        defaults.string(forKey: key)
    }

    public func set(_ value: String?, forKey key: String) {
        if let value {
            defaults.set(value, forKey: key)
        } else {
            defaults.removeObject(forKey: key)
        }
    }
}

/// Registers one App Attest key per `(origin, appId)` install and signs each feedback submission.
public final class FeedbackAttestor: Sendable {
    public struct UnsupportedError: Error, Equatable, Sendable {
        public init() {}
    }

    public static let keyIdHeader = "X-Feedback-Key-Id"
    public static let assertionHeader = "X-Feedback-Assertion"

    private let device: any DeviceAttestation
    private let client: FeedbackClient
    private let keyStore: any FeedbackKeyStore
    private let storageKey: String

    public init(
        device: any DeviceAttestation = AppleDeviceAttestation(),
        client: FeedbackClient,
        keyStore: any FeedbackKeyStore = UserDefaultsFeedbackKeyStore()
    ) {
        self.device = device
        self.client = client
        self.keyStore = keyStore
        let host = client.endpoint.origin.host ?? "default"
        self.storageKey = "feedbackAttestKey.\(client.endpoint.appId).\(host)"
    }

    public func headers(for body: Data) async throws -> [String: String] {
        guard device.isSupported else { throw UnsupportedError() }
        let keyId = try await registeredKey()
        let clientData = ["POST", client.endpoint.feedbackPath, body.feedbackSHA256.feedbackBase64URL].joined(separator: "\n")
        do {
            let assertion = try await device.generateAssertion(keyId, clientDataHash: Data(clientData.utf8).feedbackSHA256)
            return [
                Self.keyIdHeader: keyId,
                Self.assertionHeader: assertion.base64EncodedString(),
            ]
        } catch {
            #if canImport(DeviceCheck)
            // Replace only a key the device itself no longer holds; an unconfirmed report awaiting Retry
            // must keep using the same key so the intake recognizes the idempotent retry rather than returning 409.
            if (error as? DCError)?.code == .invalidKey {
                forget()
            }
            #endif
            throw error
        }
    }

    /// Clears the persisted key so the next submission registers a fresh attested key.
    public func forget() {
        keyStore.set(nil, forKey: storageKey)
    }

    private func registeredKey() async throws -> String {
        if let existing = keyStore.string(forKey: storageKey), !existing.isEmpty {
            return existing
        }
        let keyId = try await device.generateKey()
        let challenge = try await client.challenge()
        let attestation = try await device.attestKey(keyId, clientDataHash: Data(challenge.utf8).feedbackSHA256)
        try await client.register(keyId: keyId, challenge: challenge, attestation: attestation)
        keyStore.set(keyId, forKey: storageKey)
        return keyId
    }
}
