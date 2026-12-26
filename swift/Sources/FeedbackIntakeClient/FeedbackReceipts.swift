import CryptoKit
import Foundation
import Security

/// Keep receipt material in protected, non-synchronizing storage. Insertion must
/// be atomic across concurrent sends and must never replace an existing value.
public protocol FeedbackReceiptStore: Sendable {
    func read(_ key: String) throws -> Data?
    func insertIfAbsent(_ data: Data, for key: String) throws
    func remove(_ key: String) throws
}

// App Attest must also be able to replace a key. Receipt insertion stays write-once.
protocol FeedbackKeychainItems: FeedbackReceiptStore {
    func write(_ data: Data, for key: String, replacing: Bool) throws
}

public struct KeychainFeedbackReceiptStore: FeedbackKeychainItems {
    private let service: String
    private let useDataProtection: Bool

    public init() {
        // Preserve access to existing macOS receipts in the legacy keychain.
        self.init(service: "FeedbackIntakeClient.receipt.v1", useDataProtection: false)
    }

    init(service: String, useDataProtection: Bool) {
        self.service = service
        self.useDataProtection = useDataProtection
    }

    private func query(_ key: String) -> [String: Any] {
        var attributes = [kSecClass as String: kSecClassGenericPassword,
                          kSecAttrService as String: service,
                          kSecAttrAccount as String: key] as [String: Any]
        if useDataProtection {
            attributes[kSecUseDataProtectionKeychain as String] = true
        }
        return attributes
    }

    public func read(_ key: String) throws -> Data? {
        var attributes = query(key)
        attributes[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let bytes = item as? Data else { throw FeedbackRefusal.unavailable }
        return bytes
    }

    public func insertIfAbsent(_ data: Data, for key: String) throws {
        try write(data, for: key, replacing: false)
    }

    func write(_ data: Data, for key: String, replacing: Bool) throws {
        var attributes = query(key)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData as String] = data
        let status = SecItemAdd(attributes as CFDictionary, nil)
        if status == errSecDuplicateItem {
            guard replacing else { return }
            let update = [kSecValueData as String: data]
            guard SecItemUpdate(query(key) as CFDictionary, update as CFDictionary) == errSecSuccess else {
                throw FeedbackRefusal.unavailable
            }
        } else if status != errSecSuccess {
            throw FeedbackRefusal.unavailable
        }
    }

    public func remove(_ key: String) throws {
        let status = SecItemDelete(query(key) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw FeedbackRefusal.unavailable }
    }
}

private struct PendingReceipt: Codable {
    let fingerprint: Data
    let issuedAt: Int64
    let privateKey: Data?
    let secret: String?

    init(fingerprint: Data, supported: Bool, now: () -> Date) {
        self.fingerprint = fingerprint
        issuedAt = Int64(now().timeIntervalSince1970 * 1000)
        privateKey = supported ? P256.KeyAgreement.PrivateKey().rawRepresentation : nil
        secret = supported ? SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).feedbackBase64URL } : nil
    }

    private struct FollowingSubmission: Encodable {
        let payload: FeedbackSubmissionPayload
        let issuedAt: Int64
        let publicKey: String
        let verifier: String

        enum Field: CodingKey { case follow, version, issuedAt, publicKey, verifier }

        func encode(to encoder: Encoder) throws {
            try payload.encode(to: encoder)
            var fields = encoder.container(keyedBy: Field.self)
            var follow = fields.nestedContainer(keyedBy: Field.self, forKey: .follow)
            try follow.encode(1, forKey: .version)
            try follow.encode(issuedAt, forKey: .issuedAt)
            try follow.encode(publicKey, forKey: .publicKey)
            try follow.encode(verifier, forKey: .verifier)
        }
    }

    func submission(_ payload: FeedbackSubmissionPayload) throws -> Data? {
        let data = payload.encoded()
        guard data.feedbackSHA256 == fingerprint else { return nil }
        guard let privateKey, let secret else { return data }
        let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        return try JSONEncoder.feedbackCanonical().encode(FollowingSubmission(
            payload: payload, issuedAt: issuedAt,
            publicKey: key.publicKey.x963Representation.feedbackBase64URL,
            verifier: Data(secret.utf8).feedbackSHA256.feedbackBase64URL
        ))
    }
}

extension FeedbackClient {
    // Keychain receipts are shared across client and attestor instances.
    private static let receiptOperations = SubmissionGate()

    private func receiptKey(_ requestId: String) throws -> String {
        guard endpoint.isValid, UUID(uuidString: requestId) != nil else { throw FeedbackRefusal.invalid }
        return Data("\(endpoint.origin.absoluteString)\n\(endpoint.appId)\n\(requestId.lowercased())".utf8).feedbackSHA256Hex
    }

    private func receipt(_ key: String, in store: any FeedbackReceiptStore) throws -> PendingReceipt? {
        try store.read(key).map { try JSONDecoder().decode(PendingReceipt.self, from: $0) }
    }

    /// Explicit opt-in. Persist the draft's requestId for retry. An edit is a new
    /// submission and must use a fresh requestId (the payload initializer default).
    public func deliverFollowing(
        _ payload: FeedbackSubmissionPayload, attachments: [Data], attestor: FeedbackAttestor,
        previouslyUnconfirmed: Bool = false, store: any FeedbackReceiptStore = KeychainFeedbackReceiptStore(),
        now: () -> Date = Date.init
    ) async -> FeedbackDeliveryOutcome {
        guard payload.client.platform == "ios" else { return .refused(.invalid, unconfirmed: previouslyUnconfirmed) }
        do {
            let key = try receiptKey(payload.requestId)
            return try await Self.receiptOperations.run(for: key) { waited in
                let existing = try store.read(key) != nil
                if !existing {
                    // Older servers reject unknown JSON fields. Pin the negotiated format before the first POST.
                    let (_, response) = try await sendRequest("OPTIONS", endpoint.feedbackPath, body: Data(), expecting: 204)
                    let pending = PendingReceipt(fingerprint: payload.encoded().feedbackSHA256,
                                                 supported: response.value(forHTTPHeaderField: "X-Feedback-Follow") == "1",
                                                 now: now)
                    try store.insertIfAbsent(JSONEncoder().encode(pending), for: key)
                }
                guard let pending = try receipt(key, in: store) else { throw FeedbackRefusal.unavailable }
                guard let body = try pending.submission(payload) else { return .conflict }
                // A queued send can inherit an accepted or unresolved receipt. Its
                // own refusal cannot rule out admission by the preceding send.
                let unresolved = previouslyUnconfirmed || (waited && existing)
                let outcome = await deliver(body: body, attachments: attachments, attestor: attestor,
                                            previouslyUnconfirmed: unresolved, following: pending.privateKey != nil)
                switch outcome {
                case .confirmed(let confirmation) where confirmation.follow == .accepted:
                    break
                case .confirmed, .refused(_, unconfirmed: false):
                    try? store.remove(key)
                case .unconfirmed, .conflict, .refused(_, unconfirmed: true):
                    break
                }
                return outcome
            }
        } catch let refusal as FeedbackRefusal {
            return .refused(refusal, unconfirmed: previouslyUnconfirmed)
        } catch {
            return .unconfirmed(error)
        }
    }

    /// Only remove the local receipt after the server confirms retirement.
    public func revokeFollow(requestId: String, store: any FeedbackReceiptStore = KeychainFeedbackReceiptStore()) async throws {
        let key = try receiptKey(requestId)
        try await Self.receiptOperations.run(for: key) { _ in
            if let secret = try receipt(key, in: store)?.secret {
                let body = try JSONEncoder().encode(["secret": secret])
                let (data, _) = try await sendRequest("POST", endpoint.followRevokePath, body: body, expecting: 200)
                guard try JSONDecoder().decode([String: String].self, from: data)["status"] == "revoked" else {
                    throw URLError(.badServerResponse)
                }
            }
            try store.remove(key)
        }
    }

    /// Load the locally matched recipient. Persist the last applied revision with
    /// the app's history and restore it here after relaunch or publisher rotation.
    public func updateReader(
        requestId: String, after revision: UInt32,
        store: any FeedbackReceiptStore = KeychainFeedbackReceiptStore()
    ) throws -> FeedbackUpdateReader {
        guard let key = try receipt(receiptKey(requestId), in: store)?.privateKey else {
            throw FeedbackRefusal.unavailable
        }
        return try FeedbackUpdateReader(privateKey: key, appId: endpoint.appId, after: revision)
    }
}

/// Verifies a versioned HPKE Auth envelope against app-pinned publisher keys.
public struct FeedbackUpdateReader: Sendable {
    struct Envelope: Decodable, Sendable {
        let version: Int
        let keyId: String
        let enc: Data
        let ciphertext: Data
    }

    private struct Message: Decodable {
        let revision: UInt32
        let payload: Data
    }

    let key: P256.KeyAgreement.PrivateKey
    private let appId: String
    public private(set) var revision: UInt32

    init(privateKey: Data, appId: String, after revision: UInt32) throws {
        self.key = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        self.appId = appId
        self.revision = revision
    }

    /// Keys are uncompressed P-256 points provisioned independently of the envelope.
    public mutating func open(_ data: Data, publishers: [String: Data]) throws -> Data {
        guard data.count <= 8192 else { throw FeedbackRefusal.invalid }
        return try open(JSONDecoder().decode(Envelope.self, from: data), publishers: publishers)
    }

    mutating func open(_ envelope: Envelope, publishers: [String: Data]) throws -> Data {
        guard envelope.version == 1, envelope.enc.count == 65,
              (1...32).contains(envelope.keyId.utf8.count),
              envelope.keyId.utf8.allSatisfy({ byte in
                  (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || byte == 45 || byte == 95
              }),
              let publisher = publishers[envelope.keyId] else { throw FeedbackRefusal.invalid }
        let info = Data("feedback-update/v1\n\(appId)\n\(envelope.keyId)".utf8)
        var recipient = try HPKE.Recipient(
            privateKey: key, ciphersuite: .P256_SHA256_AES_GCM_256, info: info, encapsulatedKey: envelope.enc,
            authenticatedBy: P256.KeyAgreement.PublicKey(x963Representation: publisher)
        )
        let message = try JSONDecoder().decode(Message.self, from: recipient.open(envelope.ciphertext))
        guard message.revision > revision, message.payload.count <= 4096 else { throw FeedbackRefusal.invalid }
        revision = message.revision
        return message.payload
    }
}
