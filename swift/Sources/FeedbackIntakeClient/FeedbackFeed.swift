import CryptoKit
import Foundation

public struct FeedbackMilestone: Codable, Equatable, Sendable {
    public enum Stage: String, Codable, Sendable {
        case accepted, ticketCreated, confirmedExisting, inProgress, fixReady, available, closedWithoutFix
        /// The issue is finished and needed no app update.
        case resolved
    }

    public enum Reason: String, Codable, Sendable {
        case cannotReproduce = "cannot_reproduce", outOfScope = "out_of_scope", noAction = "no_action"
    }

    public struct Release: Codable, Equatable, Sendable {
        public enum Channel: String, Codable, Sendable { case testflight, store }
        public let channel: Channel
        public let version: String
        public let build: String
        /// The release note's anchor. Nil when the fix shipped without a note of its own.
        public let note: String?
    }

    public let stage: Stage
    public let reason: Reason?
    public let channels: [Release]

    fileprivate var valid: Bool {
        (stage == .closedWithoutFix) == (reason != nil) &&
        (stage == .available) == !channels.isEmpty &&
        Set(channels.map(\.channel)).count == channels.count &&
        channels.allSatisfy {
            $0.version.wholeMatch(of: /[0-9]{1,8}\.[0-9]{1,8}(\.[0-9]{1,8})?/) != nil &&
            $0.build.wholeMatch(of: /[0-9]{1,12}(\.[0-9]{1,8}){0,2}/) != nil &&
            ($0.note.map { $0.wholeMatch(of: /note-[0-9a-f]{32}/) != nil } ?? true)
        }
    }
}

/// A Xenon Contributor award verified with a dedicated Ed25519 pin.
/// Persist only the proof. The subject identifies a single receipt across rebuilds and pin changes.
public struct FeedbackContributorGrant: Sendable, Equatable {
    public let proof: String
    public let subject: Data
    public let channels: [FeedbackMilestone.Release.Channel]

    /// Reverify previously imported proof from trusted local storage, even after forgetting the report.
    /// For first import use the receipt reader's authenticated match with contributor pins.
    public init?(restoring proof: String, pins: [String: Data]) {
        guard proof.utf8.count <= 256 else { return nil }
        let fields = proof.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard fields.count == 7, fields[0] == "feedback-reward/v1", fields[1] == "xenon",
              fields[2] == "contributor", FeedbackUpdateReader.validKeyID(fields[3]),
              let pin = pins[fields[3]], let key = try? Curve25519.Signing.PublicKey(rawRepresentation: pin),
              let subject = Data(base64Encoded: fields[4]), subject.count == 32,
              subject.base64EncodedString() == fields[4],
              let signature = Data(base64Encoded: fields[6]), signature.count == 64,
              signature.base64EncodedString() == fields[6],
              key.isValidSignature(signature, for: Data(fields.dropLast().joined(separator: ":").utf8))
        else { return nil }
        switch fields[5] {
        case "testflight": channels = [.testflight]
        case "store": channels = [.store]
        case "testflight,store": channels = [.testflight, .store]
        default: return nil
        }
        self.proof = proof
        self.subject = subject
    }
}

/// The current bucket depth and the buckets fetched for local readers. Keep it and pass it
/// back as `previous` on the next refresh, so unchanged buckets revalidate with 304.
public struct FeedbackBuckets: Sendable {
    /// Intake pads a bucket to 64 envelopes, but serves every live entry of a fuller one, up to
    /// its 256-entry read limit. That page is 1,092,147 JSON bytes: 256 envelopes of 4,265 bytes
    /// (a 32-character key ID) and a 24-bit bucket name. The default transport's bound adds 3.5 KiB.
    static let pageLimit = 1070 * 1024
    public var depth: Int { head.depth }
    fileprivate let head: SignedDepth
    fileprivate let tag: String?
    fileprivate typealias Page = (tag: String?, envelopes: [FeedbackUpdateReader.Envelope])
    fileprivate let pages: [String: Page]
}

/// The feed's depth, signed by the publisher at `generation`. A depth the receipts do not justify
/// would make a bucket prefix name its receipt, so the intake's word alone is never enough.
private struct SignedDepth: Decodable, Sendable {
    let depth: Int
    let generation: UInt32
    let keyId: String
    let signature: Data

    func isValid(appId: String, publishers: [String: Data]) -> Bool {
        guard (0...24).contains(depth), let pin = publishers[keyId],
              let key = try? P256.Signing.PublicKey(x963Representation: pin),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
        return key.isValidSignature(signature, for: Data("feedback-depth/v1:\(appId):\(generation):\(depth)".utf8))
    }
}

extension FeedbackClient {
    /// Fetches the depth, then only the buckets of `readers` at it. A bucket not yet committed
    /// at a new depth (HTTP 409) is left out until the next refresh. `publishers` are the pins
    /// `match` takes. Throws `.invalid` before any bucket request, leaving `previous` usable, when
    /// none of them signed the depth for this app or the signature is older than `previous`.
    public func feedbackBuckets(
        for readers: [FeedbackUpdateReader], publishers: [String: Data], previous: FeedbackBuckets? = nil
    ) async throws -> FeedbackBuckets {
        struct Page: Decodable {
            let bucket: String
            let envelopes: [FeedbackUpdateReader.Envelope]
        }
        let root = try endpoint.bucketsPath()
        guard let answer = try await feedGet(root, tag: previous?.tag, limit: 1024) else { throw FeedbackRefusal.unavailable }
        // A 304 reuses the previous answer, checked again in case its pin was withdrawn.
        let served = if let data = answer.data { try? JSONDecoder().decode(SignedDepth.self, from: data) } else { previous?.head }
        guard let head = served, head.isValid(appId: endpoint.appId, publishers: publishers),
              head.generation >= previous?.head.generation ?? 0 else { throw FeedbackRefusal.invalid }
        let depth = head.depth
        let prefixes = Set(readers.map { $0.bucketPrefix(depth: depth) })
        let pages = try await concurrentResults(Array(prefixes), limit: 6) { prefix -> (String, FeedbackBuckets.Page)? in
            let cached = previous?.depth == depth ? previous?.pages[prefix] : nil
            guard let reply = try await feedGet(endpoint.bucketsPath(prefix: prefix), tag: cached?.tag, limit: FeedbackBuckets.pageLimit) else {
                return nil
            }
            guard let data = reply.data else { return cached.map { (prefix, $0) } }
            let page = try JSONDecoder().decode(Page.self, from: data)
            guard page.bucket == prefix, (64...256).contains(page.envelopes.count) else { throw FeedbackRefusal.invalid }
            return (prefix, (reply.tag, page.envelopes))
        }
        return FeedbackBuckets(head: head, tag: answer.tag, pages: Dictionary(uniqueKeysWithValues: pages.compactMap { $0 }))
    }

    /// An anonymous GET with no cookies or credentials. `data` is nil for 304, which only a
    /// request carrying `tag` accepts. Nil for 409, which means retry on the next refresh.
    private func feedGet(_ path: String, tag: String? = nil, limit: Int) async throws -> (data: Data?, tag: String?)? {
        let url = endpoint.url(forPath: path)
        var request = URLRequest(url: url)
        request.httpShouldHandleCookies = false
        request.setValue(tag, forHTTPHeaderField: "If-None-Match")
        let (data, response) = try await transport(request)
        switch response.statusCode {
        case 409: return nil
        case 304 where tag != nil: return (nil, tag)
        case 200 where response.url.map(normalizingHost) == normalizingHost(url) && data.count <= limit:
            return (data, response.value(forHTTPHeaderField: "ETag"))
        default: throw FeedbackRefusal.unavailable
        }
    }

    private func normalizingHost(_ url: URL) -> URL {
        guard var components = URLComponents(url: url, resolvingAgainstBaseURL: true) else { return url }
        components.percentEncodedHost = components.percentEncodedHost?.lowercased()
        return components.url ?? url
    }
}

extension FeedbackUpdateReader {
    /// This receipt's bucket at `depth` (0 to 24): the leading `depth` bits of SHA-256 over
    /// its raw public key, as `0`/`1` text, most significant bit first. Register these with the relay.
    public func bucketPrefix(depth: Int) -> String {
        return String((0..<min(max(depth, 0), 24)).map { bucketDigest[$0 / 8] & (0x80 >> ($0 % 8)) == 0 ? "0" : "1" })
    }

    /// Matches only this receipt's own bucket. Its authenticated revision is that bucket's generation.
    /// An authenticated snapshot replaces the previous history, including corrections.
    /// Persist revision and history together. Unmatched, stale or invalid input changes neither.
    public mutating func match(_ buckets: FeedbackBuckets, publishers: [String: Data], now: Date = Date()) -> [FeedbackMilestone]? {
        match(buckets, publishers: publishers, contributorPins: [:], now: now)?.events
    }

    /// First import requires this receipt and a fresh snapshot. Missing or invalid awards
    /// never suppress a valid status update. Pins are raw Ed25519 public keys by key ID.
    public mutating func match(
        _ buckets: FeedbackBuckets, publishers: [String: Data], contributorPins: [String: Data], now: Date = Date()
    ) -> (events: [FeedbackMilestone], contributor: FeedbackContributorGrant?)? {
        struct Reward: Decodable { let contributor: String }
        struct Snapshot: Decodable {
            let expiresAt: Int64
            let events: [FeedbackMilestone]
        }
        guard let page = buckets.pages[bucketPrefix(depth: buckets.depth)] else { return nil }
        let pins = preparedPublishers(publishers)
        for envelope in page.envelopes where envelope.ciphertext.count == 3072 {
            var candidate = self
            guard let data = try? candidate.open(envelope, publishers: pins),
                  let snapshot = try? JSONDecoder().decode(Snapshot.self, from: data),
                  Double(snapshot.expiresAt) > now.timeIntervalSince1970 * 1000,
                  (1...4).contains(snapshot.events.count), snapshot.events.allSatisfy(\.valid) else { continue }
            self = candidate
            if !contributorPins.isEmpty, let subject = contributorSubject,
               let reward = try? JSONDecoder().decode(Reward.self, from: data),
               let grant = FeedbackContributorGrant(restoring: reward.contributor, pins: contributorPins),
               grant.subject == subject, let latest = snapshot.events.last, latest.stage == .available,
               Set(grant.channels).isSubset(of: latest.channels.map(\.channel)) {
                return (snapshot.events, grant)
            }
            return (snapshot.events, nil)
        }
        return nil
    }

    public mutating func matchAsync(
        _ buckets: FeedbackBuckets, publishers: [String: Data], contributorPins: [String: Data], now: Date = Date()
    ) async -> (events: [FeedbackMilestone], contributor: FeedbackContributorGrant?)? {
        match(buckets, publishers: publishers, contributorPins: contributorPins, now: now)
    }

    /// Match away from the caller's actor, advancing the revision only for a valid snapshot.
    public mutating func matchAsync(
        _ buckets: FeedbackBuckets, publishers: [String: Data], now: Date = Date()
    ) async -> [FeedbackMilestone]? {
        match(buckets, publishers: publishers, now: now)
    }
}
