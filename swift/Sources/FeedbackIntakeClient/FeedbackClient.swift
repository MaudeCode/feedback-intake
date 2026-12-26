import Foundation
import os

/// Identifies one app's routes on the centralized feedback intake.
public struct FeedbackEndpoint: Equatable, Sendable {
    public let origin: URL
    public let appId: String

    public init(origin: URL, appId: String) {
        self.origin = origin
        self.appId = appId
    }

    /// Parses an HTTPS origin string (e.g. from Info.plist) and validates the app slug.
    public static func parse(origin value: String?, appId: String) -> FeedbackEndpoint? {
        guard let raw = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let url = URL(string: raw) else { return nil }
        let endpoint = FeedbackEndpoint(origin: url, appId: appId)
        return endpoint.isValid ? endpoint : nil
    }

    static func isValidOrigin(_ url: URL) -> Bool {
        let path = url.path(percentEncoded: true)
        return url.scheme == "https" && url.host?.isEmpty == false &&
            url.user == nil && url.password == nil && url.query == nil && url.fragment == nil &&
            (path.isEmpty || path == "/")
    }

    public static func isValidAppId(_ value: String) -> Bool {
        value.wholeMatch(of: /[a-z0-9][a-z0-9_-]{0,63}/) != nil
    }

    var isValid: Bool {
        Self.isValidOrigin(origin) && Self.isValidAppId(appId)
    }

    private var appPath: String { "/v1/apps/\(appId)" }

    func validatedPath(_ suffix: String) throws -> String {
        guard isValid else { throw FeedbackRefusal.invalid }
        return "\(appPath)/\(suffix)"
    }

    func bucketsPath(prefix: String? = nil) throws -> String {
        try validatedPath(prefix.map { "buckets/p\($0)" } ?? "buckets")
    }

    var followRevokePath: String {
        get throws { try validatedPath("follow/revoke") }
    }

    public var challengePath: String { "\(appPath)/attest/challenge" }
    public var registerPath: String { "\(appPath)/attest/register" }
    public var feedbackPath: String { "\(appPath)/feedback" }

    public func attachmentPath(reportId: String, index: Int) -> String {
        let encoded = reportId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? reportId
        return "\(feedbackPath)/\(encoded)/attachments/\(index)"
    }

    public func url(forPath path: String) -> URL {
        origin.appending(path: path, directoryHint: .notDirectory)
    }
}

private class FeedbackRedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        // Never forward signed report bodies, upload credentials or revocation secrets.
        completionHandler(nil)
    }
}

// Each task owns its buffer. URLSession delivers its callbacks on a serial delegate queue.
private final class FeedbackPageDelegate: FeedbackRedirectPolicy, URLSessionDataDelegate, @unchecked Sendable {
    private let completion: CheckedContinuation<(Data, HTTPURLResponse), Error>
    private var page: Data? = Data()

    init(_ completion: CheckedContinuation<(Data, HTTPURLResponse), Error>) {
        self.completion = completion
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard let count = page?.count else { return }
        guard data.count <= FeedbackBuckets.pageLimit - count else {
            page = nil
            dataTask.cancel()
            return
        }
        page?.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        // Refusal takes precedence over the cancellation it triggered.
        guard let page else { return completion.resume(throwing: FeedbackRefusal.invalid) }
        if let error { return completion.resume(throwing: error) }
        guard let http = task.response as? HTTPURLResponse else {
            return completion.resume(throwing: URLError(.badServerResponse))
        }
        completion.resume(returning: (page, http))
    }
}

/// HTTP transport and retry coordinator for the centralized multi-app intake.
public struct FeedbackClient: Sendable {
    public typealias Transport = @Sendable (URLRequest) async throws -> (Data, HTTPURLResponse)

    public let endpoint: FeedbackEndpoint
    public let transport: Transport

    public init(
        endpoint: FeedbackEndpoint,
        transport: @escaping Transport = FeedbackClient.defaultTransport
    ) {
        self.endpoint = endpoint
        self.transport = transport
    }

    private static let getTransport = makeGETTransport(configuration: .ephemeral)

    static func makeGETTransport(configuration: URLSessionConfiguration) -> Transport {
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        let session = URLSession(configuration: configuration)
        return { request in
            let active = OSAllocatedUnfairLock<URLSessionDataTask?>(initialState: nil)
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { completion in
                    let task = session.dataTask(with: request)
                    task.delegate = FeedbackPageDelegate(completion)
                    active.withLock { $0 = task }
                    // Cancellation may already have run before the delegate was installed.
                    if Task.isCancelled { task.cancel() } else { task.resume() }
                }
            } onCancel: {
                active.withLock { $0 }?.cancel()
            }
        }
    }

    public static let defaultTransport: Transport = { request in
        if request.httpMethod == "GET" { return try await getTransport(request) }
        let (data, response) = try await URLSession.shared.data(for: request, delegate: FeedbackRedirectPolicy())
        guard let http = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }
        return (data, http)
    }

    public func challenge() async throws -> String {
        struct ChallengeResponse: Decodable { let challenge: String }
        let (data, _) = try await sendRequest("POST", endpoint.challengePath, body: Data("{}".utf8), expecting: 200)
        return try JSONDecoder().decode(ChallengeResponse.self, from: data).challenge
    }

    public func register(keyId: String, challenge: String, attestation: Data) async throws {
        let payload = [
            "keyId": keyId,
            "challenge": challenge,
            "attestation": attestation.base64EncodedString(),
        ]
        let body = try JSONEncoder().encode(payload)
        _ = try await sendRequest("POST", endpoint.registerPath, body: body, expecting: 200)
    }

    public func submit(_ body: Data, headers: [String: String]) async throws -> FeedbackAcceptedResponse {
        let (data, _) = try await sendRequest("POST", endpoint.feedbackPath, body: body, headers: headers, expecting: 202)
        return try JSONDecoder().decode(FeedbackAcceptedResponse.self, from: data)
    }

    /// Uploads one admitted attachment. Returns `false` when the intake explicitly refuses the file;
    /// throws on transport errors so the caller treats the send as unconfirmed or drops cleanly.
    public func upload(_ fileData: Data, reportId: String, index: Int, token: String) async throws -> Bool {
        do {
            _ = try await sendRequest(
                "PUT",
                endpoint.attachmentPath(reportId: reportId, index: index),
                body: fileData,
                headers: [
                    "Authorization": "Bearer \(token)",
                    "Content-Type": "application/octet-stream",
                ],
                expecting: 200
            )
            return true
        } catch is FeedbackRefusal {
            return false
        }
    }

    /// Delivers a serialized report body using App Attest headers, retrying once on unknown transport errors
    /// with the exact same bytes and uploading every admitted attachment.
    public func deliver(
        body: Data,
        attachments: [Data],
        attestor: FeedbackAttestor,
        previouslyUnconfirmed: Bool = false
    ) async -> FeedbackDeliveryOutcome {
        await deliver(body: body, attachments: attachments, attestor: attestor,
                      previouslyUnconfirmed: previouslyUnconfirmed, following: nil)
    }

    func deliver(
        body: Data, attachments: [Data], attestor: FeedbackAttestor,
        previouslyUnconfirmed: Bool, following: Bool?
    ) async -> FeedbackDeliveryOutcome {
        var unresolved = previouslyUnconfirmed
        var lastError: Error = URLError(.unknown)

        for _ in 1...2 {
            let headers: [String: String]
            do {
                headers = try await attestor.headers(for: body)
            } catch {
                if unresolved {
                    lastError = error
                    break
                }
                return .unconfirmed(error)
            }

            do {
                let accepted = try await submit(body, headers: headers)
                var dropped = 0
                for admission in accepted.attachments ?? [] where admission.status != "stored" {
                    guard admission.status == "accepted",
                          let token = admission.uploadToken,
                          attachments.indices.contains(admission.index),
                          try await upload(attachments[admission.index], reportId: accepted.reportId, index: admission.index, token: token)
                    else {
                        dropped += 1
                        continue
                    }
                }
                let status: FeedbackFollowStatus
                switch following {
                case nil: status = .withoutFollow
                case .some(let supported):
                    status = supported ? (accepted.follow ?? .unsupported) : .unsupported
                }
                return .confirmed(FeedbackConfirmation(reportId: accepted.reportId, droppedAttachments: dropped, follow: status))
            } catch FeedbackRefusal.conflict {
                return .conflict
            } catch let refusal as FeedbackRefusal {
                if refusal == .unverified {
                    attestor.forget()
                }
                return .refused(refusal, unconfirmed: unresolved)
            } catch {
                unresolved = true
                lastError = error
            }
        }

        return .unconfirmed(lastError)
    }

    public static let unconfirmedGuidance = "The send could not be confirmed. Retry to check the same report."

    public static func userMessage(for error: Error) -> String {
        switch error {
        case FeedbackRefusal.rateLimited(let seconds):
            let wait = seconds.map {
                Duration.seconds($0).formatted(.units(allowed: [.hours, .minutes, .seconds], width: .wide, maximumUnitCount: 1))
            }
            return "Too many reports from this device. Try again " + (wait.map { "in " + $0 } ?? "later") + "."
        case FeedbackRefusal.invalid:
            return "The report service could not accept this report. Edit it and send again."
        case FeedbackRefusal.conflict:
            return "This report may already have arrived. Send it again to file it as a new report."
        case FeedbackRefusal.unavailable, is URLError:
            return "Reports are unavailable right now. Nothing was sent, and your draft is kept."
        default:
            return "This device could not be verified, so nothing was sent. Your draft is kept; try again."
        }
    }

    func sendRequest(
        _ method: String,
        _ path: String,
        body: Data,
        headers: [String: String] = [:],
        expecting expectedStatus: Int
    ) async throws -> (Data, HTTPURLResponse) {
        var request = URLRequest(url: endpoint.url(forPath: path))
        request.httpMethod = method
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        let (data, response) = try await transport(request)
        switch response.statusCode {
        case expectedStatus:
            return (data, response)
        case 400, 410:
            throw FeedbackRefusal.invalid
        case 401:
            throw FeedbackRefusal.unverified
        case 404, 503:
            throw FeedbackRefusal.unavailable
        case 409:
            throw FeedbackRefusal.conflict
        case 429:
            let retryAfter = response.value(forHTTPHeaderField: "Retry-After").flatMap { Int($0) }
            throw FeedbackRefusal.rateLimited(seconds: retryAfter)
        default:
            throw URLError(.badServerResponse)
        }
    }
}
