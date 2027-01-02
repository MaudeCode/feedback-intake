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

/// App Attest identifiers belong to the device that generated the key.
public struct KeychainFeedbackKeyStore: FeedbackKeyStore {
    private let items: any FeedbackKeychainItems

    public init() {
        self.init(items: KeychainFeedbackReceiptStore(
            service: "FeedbackIntakeClient.attestation.v1", useDataProtection: true
        ))
    }

    init(items: any FeedbackKeychainItems) {
        self.items = items
    }

    public func string(forKey key: String) -> String? {
        try? load(key)
    }

    fileprivate func load(_ key: String) throws -> String? {
        guard let data = try items.read(key) else { return nil }
        guard let value = String(data: data, encoding: .utf8) else { throw FeedbackRefusal.unavailable }
        return value
    }

    public func set(_ value: String?, forKey key: String) {
        if let value {
            try? items.write(Data(value.utf8), for: key, replacing: true)
        } else {
            try? items.remove(key)
        }
    }
}

extension FeedbackKeyStore {
    /// A locked Keychain throws: it is not a missing value, so nothing may replace what it holds.
    func loadUnlocked(_ key: String) throws -> String? {
        if let keychain = self as? KeychainFeedbackKeyStore { return try keychain.load(key) }
        return string(forKey: key)
    }

    /// `set` cannot report a failed write, so read the value back.
    func setVerified(_ value: String, forKey key: String) throws {
        set(value, forKey: key)
        guard string(forKey: key) == value else { throw FeedbackRefusal.unavailable }
    }
}

/// Explicit opt-in for clients still using `UserDefaults`.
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

// Actor isolation alone permits another submission to enter at every await.
actor SubmissionGate {
    // A present, empty queue means the current owner has no waiters.
    private var queues: [String: [CheckedContinuation<Void, Never>]] = [:]

    private func acquire(_ key: String) async -> Bool {
        if queues[key] == nil {
            queues[key] = []
            return false
        }
        await withCheckedContinuation { queues[key]?.append($0) }
        return true
    }

    private func release(_ key: String) {
        if queues[key]?.isEmpty == true {
            queues[key] = nil
        } else {
            queues[key]?.removeFirst().resume()
        }
    }

    nonisolated func run<T>(for key: String, _ operation: (Bool) async throws -> T) async throws -> T {
        let waited = await acquire(key)
        let result: Result<T, Error>
        do {
            try Task.checkCancellation()
            result = .success(try await operation(waited))
        } catch {
            result = .failure(error)
        }
        await release(key)
        return try result.get()
    }
}

/// Registers one App Attest key per `(origin, appId)` install and vouches for each feedback submission.
///
/// With a `tokenIssuer`, the key only signs requests for one-time tokens and each report spends one, so the
/// intake cannot link two reports from one install. Call `refillTokens()` at launch. Without one, every
/// report carries the key's identifier, which the intake accepts only until the date in
/// `docs/one-time-tokens.md`.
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
    private let tokens: FeedbackTokenStock?
    private let submissions = SubmissionGate()

    public init(
        device: any DeviceAttestation = AppleDeviceAttestation(),
        client: FeedbackClient,
        keyStore: any FeedbackKeyStore = KeychainFeedbackKeyStore(),
        tokenIssuer: FeedbackTokenIssuer? = nil
    ) {
        self.device = device
        self.client = client
        self.keyStore = keyStore
        let host = client.endpoint.origin.host ?? "default"
        self.storageKey = "feedbackAttestKey.\(client.endpoint.appId).\(host)"
        self.tokens = tokenIssuer.map {
            FeedbackTokenStock(issuer: $0, appId: client.endpoint.appId, keyStore: keyStore,
                               storageKey: "feedbackTokens.\(client.endpoint.appId).\(host)")
        }
    }

    public func headers(for body: Data) async throws -> [String: String] {
        try await withCredential(for: body) { $0 }
    }

    /// Fetches a batch of tokens when few are left. Call it at launch, or at another moment that has nothing to
    /// do with reporting: a fetch beside a report would let its time and address pair the two.
    public func refillTokens() async throws {
        try await tokens?.refill(using: issueTokens)
    }

    private func issueTokens(_ body: Data) async throws -> Data {
        let path = client.endpoint.tokensPath
        let headers = try await makeHeaders(for: body, path: path)
        do {
            return try await client.sendRequest("POST", path, body: body, headers: headers, expecting: 200).0
        } catch FeedbackRefusal.unverified {
            forget()
            throw FeedbackRefusal.unverified
        }
    }

    /// The intake refused this credential. A refused token says nothing about the attested key.
    func discardCredential(for body: Data) async {
        if tokens == nil { forget() } else { await releaseToken(for: body) }
    }

    /// The report is settled, so no retry needs its token again.
    func releaseToken(for body: Data) async {
        await tokens?.release(body)
    }

    // Keep registration, signing and the POST response in the same turn. Intake
    // rejects a lower assertion counter even if it belongs to a different report.
    func withCredential<T: Sendable>(
        for body: Data, operation: @Sendable ([String: String]) async -> T
    ) async throws -> T {
        if let tokens {
            let token = try await tokens.token(for: body, using: issueTokens)
            return await operation([FeedbackTokenStock.header: token.feedbackBase64URL])
        }
        return try await submissions.run(for: storageKey) { _ in
            let headers = try await self.makeHeaders(for: body, path: client.endpoint.feedbackPath)
            return await operation(headers)
        }
    }

    private func makeHeaders(for body: Data, path: String) async throws -> [String: String] {
        guard device.isSupported else { throw UnsupportedError() }
        let keyId = try await registeredKey()
        let clientData = ["POST", path, body.feedbackSHA256.feedbackBase64URL].joined(separator: "\n")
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
        let stored = try keyStore.loadUnlocked(storageKey)
        if keyStore is KeychainFeedbackKeyStore {
            // Discard the old backed-up identifier without importing it onto a restored device.
            UserDefaults.standard.removeObject(forKey: storageKey)
        }
        if let existing = stored, !existing.isEmpty {
            return existing
        }
        let keyId = try await device.generateKey()
        let challenge = try await client.challenge()
        let attestation = try await device.attestKey(keyId, clientDataHash: Data(challenge.utf8).feedbackSHA256)
        try await client.register(keyId: keyId, challenge: challenge, attestation: attestation)
        // Do not submit a report if a retry would lose its signing identity.
        try keyStore.setVerified(keyId, forKey: storageKey)
        return keyId
    }
}
