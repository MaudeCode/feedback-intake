import CryptoKit
import Foundation
import Security

/// Keep receipt material in protected, non-synchronizing storage. Insertion must
/// be atomic across concurrent sends and must never replace an existing value.
public protocol FeedbackReceiptStore: Sendable {
    func read(_ key: String) throws -> Data?
    func insertIfAbsent(_ data: Data, for key: String) throws
    /// Returns the value that won the atomic insertion, including a concurrent writer's receipt.
    func insertOrRead(_ data: Data, for key: String) throws -> Data
    func remove(_ key: String) throws
}

public extension FeedbackReceiptStore {
    func insertOrRead(_ data: Data, for key: String) throws -> Data {
        try insertIfAbsent(data, for: key)
        guard let winner = try read(key) else { throw FeedbackRefusal.unavailable }
        return winner
    }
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
        _ = try insert(data, for: key)
    }

    public func insertOrRead(_ data: Data, for key: String) throws -> Data {
        if try insert(data, for: key) { return data }
        guard let winner = try read(key) else { throw FeedbackRefusal.unavailable }
        return winner
    }

    private func insert(_ data: Data, for key: String) throws -> Bool {
        var attributes = query(key)
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData as String] = data
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw FeedbackRefusal.unavailable }
        return status == errSecSuccess
    }

    func write(_ data: Data, for key: String, replacing: Bool) throws {
        if try insert(data, for: key) || !replacing { return }
        let update = [kSecValueData as String: data]
        guard SecItemUpdate(query(key) as CFDictionary, update as CFDictionary) == errSecSuccess else {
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

    private struct Follow: Encodable {
        let version = 1
        let issuedAt: Int64
        let publicKey: String
        let verifier: String
    }

    func addFollow(to data: inout Data, hasInstallId: Bool) throws {
        guard let privateKey, let secret else { return }
        let key = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        let follow = Follow(issuedAt: issuedAt, publicKey: key.publicKey.x963Representation.feedbackBase64URL,
                            verifier: Data(secret.utf8).feedbackSHA256.feedbackBase64URL)
        // Sorted payload keys place follow immediately before installId or kind. Search from
        // the end to skip nested diagnostic kinds. Quotes inside string values are escaped.
        let successor = hasInstallId ? #","installId":"# : #","kind":"#
        guard let position = data.range(of: Data(successor.utf8), options: .backwards)?.lowerBound else {
            throw FeedbackRefusal.invalid
        }
        var field = Data(#","follow":"#.utf8)
        field.append(try JSONEncoder.feedbackCanonical().encode(follow))
        data.insert(contentsOf: field, at: position)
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
                var body = payload.encoded()
                let fingerprint = body.feedbackSHA256
                let pending: PendingReceipt
                let inherited: Bool
                if let existing = try receipt(key, in: store) {
                    pending = existing
                    inherited = waited
                } else {
                    // Older servers reject unknown JSON fields. Pin the negotiated format before the first POST.
                    let (_, response) = try await sendRequest("OPTIONS", endpoint.feedbackPath, body: Data(), expecting: 204)
                    let proposed = PendingReceipt(fingerprint: fingerprint,
                                                  supported: response.value(forHTTPHeaderField: "X-Feedback-Follow") == "1",
                                                  now: now)
                    let bytes = try JSONEncoder().encode(proposed)
                    let winner = try store.insertOrRead(bytes, for: key)
                    inherited = winner != bytes
                    pending = inherited ? try JSONDecoder().decode(PendingReceipt.self, from: winner) : proposed
                }
                guard pending.fingerprint == fingerprint else { return .conflict }
                try pending.addFollow(to: &body, hasInstallId: payload.installId != nil)
                // A queued send or a competing Keychain writer may already have submitted
                // this receipt. Our own refusal cannot rule out that admission.
                let unresolved = previouslyUnconfirmed || inherited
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

    private let key: P256.KeyAgreement.PrivateKey
    let bucketDigest: Data
    private let appId: String
    public private(set) var revision: UInt32

    init(privateKey: Data, appId: String, after revision: UInt32) throws {
        self.key = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        bucketDigest = key.publicKey.x963Representation.feedbackSHA256
        self.appId = appId
        self.revision = revision
    }

    var contributorSubject: Data? {
        guard appId == "xenon" else { return nil }
        return (Data("feedback-contributor/v1\n".utf8) + key.publicKey.x963Representation).feedbackSHA256
    }

    static func validKeyID(_ id: String) -> Bool {
        id.wholeMatch(of: /[A-Za-z0-9_-]{1,32}/) != nil
    }

    typealias Publisher = (key: P256.KeyAgreement.PublicKey, info: Data)

    func preparedPublishers(_ publishers: [String: Data]) -> [String: Publisher] {
        var pins: [String: Publisher] = [:]
        for (id, bytes) in publishers {
            guard let key = try? P256.KeyAgreement.PublicKey(x963Representation: bytes) else { continue }
            pins[id] = (key, Data("feedback-update/v1\n\(appId)\n\(id)".utf8))
        }
        return pins
    }

    /// Keys are uncompressed P-256 points provisioned independently of the envelope.
    public mutating func open(_ data: Data, publishers: [String: Data]) throws -> Data {
        guard data.count <= 8192 else { throw FeedbackRefusal.invalid }
        return try open(JSONDecoder().decode(Envelope.self, from: data), publishers: preparedPublishers(publishers))
    }

    mutating func open(_ envelope: Envelope, publishers: [String: Publisher]) throws -> Data {
        guard envelope.version == 1, envelope.enc.count == 65,
              Self.validKeyID(envelope.keyId),
              let publisher = publishers[envelope.keyId] else { throw FeedbackRefusal.invalid }
        var recipient = try HPKE.Recipient(
            privateKey: key, ciphersuite: .P256_SHA256_AES_GCM_256, info: publisher.info, encapsulatedKey: envelope.enc,
            authenticatedBy: publisher.key
        )
        let message = try JSONDecoder().decode(Message.self, from: recipient.open(envelope.ciphertext))
        guard message.revision > revision, message.payload.count <= 4096 else { throw FeedbackRefusal.invalid }
        revision = message.revision
        return message.payload
    }
}
