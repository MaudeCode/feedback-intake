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

/// The current bucket depth and the buckets fetched for local readers. Keep it and pass it
/// back as `previous` on the next refresh, so unchanged buckets revalidate with 304.
public struct FeedbackBuckets: Sendable {
    /// Intake pads a bucket to 64 envelopes, but serves every live entry of a fuller one, up to
    /// its 256-entry read limit. That page is 1,092,147 JSON bytes: 256 envelopes of 4,265 bytes
    /// (a 32-character key ID) and a 24-bit bucket name. The default transport's bound adds 3.5 KiB.
    static let pageLimit = 1070 * 1024
    public let depth: Int
    fileprivate let tag: String?
    fileprivate let pages: [String: (tag: String?, envelopes: [FeedbackUpdateReader.Envelope])]
}

extension FeedbackClient {
    /// Fetches the depth, then only the buckets of `readers` at it. A bucket not yet committed
    /// at a new depth (HTTP 409) is left out until the next refresh.
    public func feedbackBuckets(for readers: [FeedbackUpdateReader], previous: FeedbackBuckets? = nil) async throws -> FeedbackBuckets {
        struct Depth: Decodable { let depth: Int }
        struct Page: Decodable {
            let bucket: String
            let envelopes: [FeedbackUpdateReader.Envelope]
        }
        let root = try feedPath("buckets")
        guard let head = try await feedGet(root, tag: previous?.tag, limit: 1024) else { throw FeedbackRefusal.unavailable }
        let depth = try head.data.map { try JSONDecoder().decode(Depth.self, from: $0).depth } ?? previous!.depth
        guard (0...24).contains(depth) else { throw FeedbackRefusal.invalid }
        var pages: [String: (tag: String?, envelopes: [FeedbackUpdateReader.Envelope])] = [:]
        for prefix in Set(readers.map { $0.bucketPrefix(depth: depth) }).sorted() {
            let cached = previous?.depth == depth ? previous?.pages[prefix] : nil
            guard let reply = try await feedGet(root + "/p" + prefix, tag: cached?.tag, limit: FeedbackBuckets.pageLimit) else {
                continue
            }
            guard let data = reply.data else {
                pages[prefix] = (reply.tag, cached!.envelopes)
                continue
            }
            let page = try JSONDecoder().decode(Page.self, from: data)
            guard page.bucket == prefix, (64...256).contains(page.envelopes.count) else { throw FeedbackRefusal.invalid }
            pages[prefix] = (reply.tag, page.envelopes)
        }
        return FeedbackBuckets(depth: depth, tag: head.tag, pages: pages)
    }

    private func feedPath(_ route: String) throws -> String {
        let origin = endpoint.origin
        guard origin.scheme == "https", origin.host != nil, origin.user == nil, origin.password == nil,
              origin.query == nil, origin.fragment == nil, origin.path.isEmpty || origin.path == "/",
              FeedbackEndpoint.isValidAppId(endpoint.appId) else { throw FeedbackRefusal.invalid }
        return "/v1/apps/\(endpoint.appId)/\(route)"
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
        case 200 where response.url == url && data.count <= limit: return (data, response.value(forHTTPHeaderField: "ETag"))
        default: throw FeedbackRefusal.unavailable
        }
    }
}

extension FeedbackUpdateReader {
    /// This receipt's bucket at `depth` (0 to 24): the leading `depth` bits of SHA-256 over
    /// its raw public key, as `0`/`1` text, most significant bit first. Register these with the relay.
    public func bucketPrefix(depth: Int) -> String {
        let digest = Array(SHA256.hash(data: key.publicKey.x963Representation))
        return String((0..<min(max(depth, 0), 24)).map { digest[$0 / 8] & (0x80 >> ($0 % 8)) == 0 ? "0" : "1" })
    }

    /// Matches only this receipt's own bucket. Its authenticated revision is that bucket's generation.
    /// An authenticated snapshot replaces the previous history, including corrections.
    /// Persist revision and history together. Unmatched, stale or invalid input changes neither.
    public mutating func match(_ buckets: FeedbackBuckets, publishers: [String: Data], now: Date = Date()) -> [FeedbackMilestone]? {
        struct Snapshot: Decodable {
            let expiresAt: Int64
            let events: [FeedbackMilestone]
        }
        guard let page = buckets.pages[bucketPrefix(depth: buckets.depth)] else { return nil }
        for envelope in page.envelopes where envelope.ciphertext.count == 3072 {
            var candidate = self
            guard let data = try? candidate.open(envelope, publishers: publishers),
                  let snapshot = try? JSONDecoder().decode(Snapshot.self, from: data),
                  Double(snapshot.expiresAt) > now.timeIntervalSince1970 * 1000,
                  (1...4).contains(snapshot.events.count), snapshot.events.allSatisfy(\.valid) else { continue }
            self = candidate
            return snapshot.events
        }
        return nil
    }
}
