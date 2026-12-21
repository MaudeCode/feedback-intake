import Foundation

public struct FeedbackMilestone: Codable, Equatable, Sendable {
    public enum Stage: String, Codable, Sendable {
        case accepted, ticketCreated, confirmedExisting, inProgress, fixReady, available, closedWithoutFix
    }

    public enum Reason: String, Codable, Sendable {
        case cannotReproduce = "cannot_reproduce", outOfScope = "out_of_scope", noAction = "no_action"
    }

    public struct Release: Codable, Equatable, Sendable {
        public enum Channel: String, Codable, Sendable { case testflight, store }
        public let channel: Channel
        public let version: String
        public let build: String
        public let note: String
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
            $0.note.wholeMatch(of: /note-[0-9a-f]{32}/) != nil
        }
    }
}

/// Fetch once per refresh, then match against each local receipt without further requests.
public struct FeedbackFeed: Sendable {
    static let pageLimit = 72 * 1024
    fileprivate let generation: UInt32
    fileprivate let envelopes: [FeedbackUpdateReader.Envelope]
}

extension FeedbackClient {
    public func feedbackFeed() async throws -> FeedbackFeed {
        struct Page: Decodable {
            let generation: UInt32
            let envelopes: [FeedbackUpdateReader.Envelope]
            let next: String?
        }
        let origin = endpoint.origin
        guard origin.scheme == "https", origin.host != nil, origin.user == nil, origin.password == nil,
              origin.query == nil, origin.fragment == nil, origin.path.isEmpty || origin.path == "/",
              FeedbackEndpoint.isValidAppId(endpoint.appId) else { throw FeedbackRefusal.invalid }
        let root = "/v1/apps/\(endpoint.appId)/updates"
        var path = root
        var generation: UInt32?
        var envelopes: [FeedbackUpdateReader.Envelope] = []
        for index in 0..<8 {
            let url = endpoint.url(forPath: path)
            var request = URLRequest(url: url)
            request.httpShouldHandleCookies = false
            let (data, response) = try await transport(request)
            guard response.statusCode == 200, response.url == url, data.count <= FeedbackFeed.pageLimit else {
                throw FeedbackRefusal.unavailable
            }
            let page = try JSONDecoder().decode(Page.self, from: data)
            guard generation == nil || generation == page.generation, page.envelopes.count <= 16 else {
                throw FeedbackRefusal.invalid
            }
            generation = page.generation
            envelopes.append(contentsOf: page.envelopes)
            guard let next = page.next else {
                return FeedbackFeed(generation: page.generation, envelopes: envelopes)
            }
            guard next == "\(page.generation)-\(index + 1)" else { throw FeedbackRefusal.invalid }
            path = root + "/" + next
        }
        throw FeedbackRefusal.invalid
    }
}

extension FeedbackUpdateReader {
    /// An authenticated snapshot replaces the previous history, including corrections.
    /// Persist revision and history together. Unmatched, stale or invalid input changes neither.
    public mutating func match(_ feed: FeedbackFeed, publishers: [String: Data], now: Date = Date()) -> [FeedbackMilestone]? {
        struct Snapshot: Decodable {
            let expiresAt: Int64
            let events: [FeedbackMilestone]
        }
        guard feed.generation > revision else { return nil }
        for envelope in feed.envelopes where envelope.ciphertext.count == 3072 {
            var candidate = self
            guard let data = try? candidate.open(envelope, publishers: publishers),
                  candidate.revision == feed.generation,
                  let snapshot = try? JSONDecoder().decode(Snapshot.self, from: data),
                  Double(snapshot.expiresAt) > now.timeIntervalSince1970 * 1000,
                  (1...4).contains(snapshot.events.count), snapshot.events.allSatisfy(\.valid) else { continue }
            self = candidate
            return snapshot.events
        }
        return nil
    }
}
