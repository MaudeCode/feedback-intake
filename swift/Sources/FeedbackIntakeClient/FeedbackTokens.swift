import CryptoKit
internal import CryptoExtras
import Foundation

/// The issuer key an app build pins. Every install of that build blinds its tokens for this one key, so the
/// intake cannot mark an install by signing with another.
public struct FeedbackTokenIssuer: Sendable {
    typealias Key = _RSA.BlindSigning.PublicKey<SHA384>

    let key: Key
    /// RFC 9578 section 6.5: SHA-256 of the published key.
    let keyId: Data

    /// - Parameter publicKey: the DER key `GET /v1/apps/{appId}/tokens` publishes in base64.
    public init(publicKey: Data) throws {
        // Only the signing key type reads the id-RSASSA-PSS form that RFC 9578 prescribes.
        let pkcs1 = try _RSA.Signing.PublicKey(derRepresentation: publicKey).pkcs1DERRepresentation
        key = try Key(derRepresentation: pkcs1, parameters: .RSABSSA_SHA384_PSS_Deterministic)
        guard key.keySizeInBits == 2048 else { throw FeedbackRefusal.invalid }
        keyId = publicKey.feedbackSHA256
    }

    /// One RFC 9578 type 2 token before its issuer has signed it.
    struct Blinded {
        private let issuer: FeedbackTokenIssuer
        private let input: Data
        private let message: _RSA.BlindSigning.PreparedMessage
        private let blinding: _RSA.BlindSigning.BlindingResult
        var request: Data { blinding.blindedMessage }

        init(issuer: FeedbackTokenIssuer, appId: String) throws {
            self.issuer = issuer
            // The app's constant RFC 9577 TokenChallenge keeps one app's tokens out of another.
            var challenge = Data([0, 2])
            for (field, separator) in [("feedback-intake", Data([0])), (appId, Data())] {
                challenge += Data([0, UInt8(field.utf8.count)]) + Data(field.utf8) + separator
            }
            let nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
            input = Data([0, 2]) + nonce + challenge.feedbackSHA256 + issuer.keyId
            message = issuer.key.prepare(input)
            blinding = try issuer.key.blind(message)
        }

        /// Fails unless the pinned key made the signature.
        func finalize(_ signature: Data) throws -> Data {
            let signature = try issuer.key.finalize(
                .init(rawRepresentation: signature), for: message, blindingInverse: blinding.inverse
            )
            return input + signature.rawRepresentation
        }
    }
}

/// Unspent tokens, and the token each unsettled report was last sent with. Use a store from one process only:
/// two processes could spend the same token.
struct FeedbackTokenStock: Sendable {
    typealias Issue = @Sendable (Data) async throws -> Data

    static let header = "X-Feedback-Token"
    /// Every request asks for a whole batch, so its size does not tell how many reports were sent.
    static let batchSize = 10
    static let refillThreshold = 4
    /// Unsettled reports whose token is kept for a retry. An older one spends a fresh token.
    private static let assignmentLimit = 10
    // Attestors share stored tokens, as clients share receipts.
    private static let gate = SubmissionGate()

    private struct Stored: Codable {
        struct Assignment: Codable {
            let report: Data
            let token: Data
        }

        let issuer: Data
        var tokens: [Data] = []
        var assignments: [Assignment] = []
    }

    private struct Request: Encodable {
        let issuerKeyId: String
        let blindedMessages: [Data]
    }

    private struct Response: Decodable {
        let blindSignatures: [Data]
    }

    let issuer: FeedbackTokenIssuer
    let appId: String
    let keyStore: any FeedbackKeyStore
    let storageKey: String

    func refill(using issue: @escaping Issue) async throws {
        try await Self.gate.run(for: storageKey) { _ in
            var stored = try load()
            guard stored.tokens.count <= Self.refillThreshold else { return }
            stored.tokens += try await batch(using: issue)
            try save(stored)
        }
    }

    /// The same report always gets the same token back, and a token once sent never serves another report:
    /// the intake would see the two share it.
    func token(for body: Data, using issue: @escaping Issue) async throws -> Data {
        // An installation ID in the report would link what the token keeps apart.
        let fields = try? JSONSerialization.jsonObject(with: body) as? [String: Any]
        guard fields?["installId"] == nil else { throw FeedbackRefusal.invalid }
        let report = body.feedbackSHA256
        return try await Self.gate.run(for: storageKey) { _ in
            var stored = try load()
            if let assigned = stored.assignments.first(where: { $0.report == report }) { return assigned.token }
            if stored.tokens.isEmpty { stored.tokens = try await batch(using: issue) }
            let token = stored.tokens.removeFirst()
            stored.assignments = (stored.assignments + [.init(report: report, token: token)])
                .suffix(Self.assignmentLimit)
            try save(stored)
            return token
        }
    }

    func release(_ body: Data) async {
        let report = body.feedbackSHA256
        // A failed write keeps the assignment, which only matters to another retry of this same report.
        try? await Self.gate.run(for: storageKey) { _ in
            var stored = try load()
            stored.assignments.removeAll { $0.report == report }
            try save(stored)
        }
    }

    private func batch(using issue: Issue) async throws -> [Data] {
        let blinded = try (0..<Self.batchSize).map { _ in try FeedbackTokenIssuer.Blinded(issuer: issuer, appId: appId) }
        let request = Request(issuerKeyId: issuer.keyId.feedbackBase64URL, blindedMessages: blinded.map(\.request))
        let data = try await issue(JSONEncoder().encode(request))
        do {
            let signatures = try JSONDecoder().decode(Response.self, from: data).blindSignatures
            guard signatures.count == blinded.count else { throw FeedbackRefusal.unavailable }
            return try zip(blinded, signatures).map { try $0.finalize($1) }
        } catch {
            throw FeedbackRefusal.unavailable
        }
    }

    private func load() throws -> Stored {
        guard let text = try keyStore.loadUnlocked(storageKey),
              let stored = try? JSONDecoder().decode(Stored.self, from: Data(text.utf8)),
              // Tokens of a key this build no longer pins are worthless or about to be.
              stored.issuer == issuer.keyId else { return Stored(issuer: issuer.keyId) }
        return stored
    }

    private func save(_ stored: Stored) throws {
        try keyStore.setVerified(String(decoding: JSONEncoder().encode(stored), as: UTF8.self), forKey: storageKey)
    }
}
