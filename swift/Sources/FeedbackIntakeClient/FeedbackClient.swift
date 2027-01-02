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
    var tokensPath: String { "\(appPath)/tokens" }

    /// Keep the identifier in one path segment. An invalid index has no path.
    public func attachmentPath(reportId: String, index: Int) -> String {
        let allowed = CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/."))
        guard index >= 0, let encoded = reportId.addingPercentEncoding(withAllowedCharacters: allowed) else { return "" }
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
private final class FeedbackResponseDelegate: FeedbackRedirectPolicy, URLSessionDataDelegate, @unchecked Sendable {
    private let completion: CheckedContinuation<(Data, HTTPURLResponse), Error>
    private let limit: Int
    private var body: Data? = Data()

    init(_ completion: CheckedContinuation<(Data, HTTPURLResponse), Error>, limit: Int) {
        self.limit = limit
        self.completion = completion
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard let count = body?.count else { return }
        guard data.count <= limit - count else {
            body = nil
            dataTask.cancel()
            return
        }
        body?.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        // Refusal takes precedence over the cancellation it triggered.
        guard let body else { return completion.resume(throwing: FeedbackRefusal.invalid) }
        if let error { return completion.resume(throwing: error) }
        guard let http = task.response as? HTTPURLResponse else {
            return completion.resume(throwing: URLError(.badServerResponse))
        }
        completion.resume(returning: (body, http))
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

    public static let defaultTransport: Transport = makeTransport(configuration: .ephemeral)

    static func makeTransport(configuration: URLSessionConfiguration) -> Transport {
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        let session = URLSession(configuration: configuration)
        return { request in
            let active = OSAllocatedUnfairLock<URLSessionDataTask?>(initialState: nil)
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { completion in
                    let task = session.dataTask(with: request)
                    let limit = request.httpMethod == "GET" ? FeedbackBuckets.pageLimit : 64 * 1024
                    task.delegate = FeedbackResponseDelegate(completion, limit: limit)
                    active.withLock { $0 = task }
                    // Cancellation may already have run before the delegate was installed.
                    if Task.isCancelled { task.cancel() } else { task.resume() }
                }
            } onCancel: {
                active.withLock { $0 }?.cancel()
            }
        }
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

    /// Run independent requests in a sliding window. Results arrive in completion order.
    func concurrentResults<Input: Sendable, Output: Sendable>(
        _ inputs: [Input], limit: Int, operation: @escaping @Sendable (Input) async throws -> Output
    ) async throws -> [Output] {
        try await withThrowingTaskGroup(of: Output.self) { group in
            var results: [Output] = []
            for (index, input) in inputs.enumerated() {
                if index >= limit, let result = try await group.next() {
                    results.append(result)
                }
                try Task.checkCancellation()
                group.addTask { try await operation(input) }
            }
            for try await result in group { results.append(result) }
            return results
        }
    }

    /// Uploads one admitted attachment. Returns `false` when the intake explicitly refuses the file;
    /// throws on transport errors so the caller treats the send as unconfirmed or drops cleanly.
    public func upload(_ fileData: Data, reportId: String, index: Int, token: String) async throws -> Bool {
        guard index >= 0, reportId.wholeMatch(of: /[A-Za-z0-9_-]{1,128}/) != nil else {
            throw FeedbackRefusal.invalid
        }
        let (_, response) = try await sendRequest(
            "PUT", endpoint.attachmentPath(reportId: reportId, index: index), body: fileData,
            headers: ["Authorization": "Bearer \(token)", "Content-Type": "application/octet-stream"]
        )
        do {
            try checkStatus(response, expecting: 200)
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
            // Only an attempted POST can introduce uncertainty or trigger a retry.
            let submission: Result<FeedbackAcceptedResponse, Error>
            do {
                submission = try await attestor.withCredential(for: body) { headers in
                    do {
                        return .success(try await submit(body, headers: headers))
                    } catch {
                        // Invalidate before the next waiting submission reads the key.
                        if error as? FeedbackRefusal == .unverified { await attestor.discardCredential(for: body) }
                        return .failure(error)
                    }
                }
            } catch let refusal as FeedbackRefusal {
                return .refused(refusal, unconfirmed: unresolved)
            } catch {
                return .unconfirmed(error)
            }

            do {
                let accepted = try submission.get()
                // A later upload failure cannot rule out admission of this report.
                unresolved = true
                let admissions = (accepted.attachments ?? []).filter { $0.status != "stored" }
                let uploads = try await concurrentResults(admissions, limit: 3) { admission in
                    guard admission.status == "accepted", let token = admission.uploadToken,
                          attachments.indices.contains(admission.index) else { return false }
                    return try await upload(attachments[admission.index], reportId: accepted.reportId,
                                            index: admission.index, token: token)
                }
                let dropped = uploads.filter { !$0 }.count
                let status: FeedbackFollowStatus
                switch following {
                case nil: status = .withoutFollow
                case .some(let supported):
                    status = supported ? (accepted.follow ?? .unsupported) : .unsupported
                }
                await attestor.releaseToken(for: body)
                return .confirmed(FeedbackConfirmation(reportId: accepted.reportId, droppedAttachments: dropped, follow: status))
            } catch FeedbackRefusal.conflict {
                return .conflict
            } catch let refusal as FeedbackRefusal {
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
        let result = try await sendRequest(method, path, body: body, headers: headers)
        try checkStatus(result.1, expecting: expectedStatus)
        return result
    }

    private func sendRequest(
        _ method: String, _ path: String, body: Data, headers: [String: String]
    ) async throws -> (Data, HTTPURLResponse) {
        guard endpoint.isValid else { throw FeedbackRefusal.invalid }
        var request = URLRequest(url: endpoint.url(forPath: path), cachePolicy: .reloadIgnoringLocalAndRemoteCacheData)
        request.httpShouldHandleCookies = false
        request.httpMethod = method
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        return try await transport(request)
    }

    private func checkStatus(_ response: HTTPURLResponse, expecting expectedStatus: Int) throws {
        switch response.statusCode {
        case expectedStatus:
            return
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
