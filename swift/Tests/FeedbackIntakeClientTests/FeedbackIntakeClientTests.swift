import CryptoKit
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers
import XCTest
@testable import FeedbackIntakeClient

private final class InMemoryKeyStore: FeedbackKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: String] = [:]

    func string(forKey key: String) -> String? {
        lock.withLock { values[key] }
    }

    func set(_ value: String?, forKey key: String) {
        lock.withLock {
            if let value {
                values[key] = value
            } else {
                values.removeValue(forKey: key)
            }
        }
    }
}

private final class FakeDeviceAttestation: DeviceAttestation, @unchecked Sendable {
    private let lock = NSLock()
    let isSupported: Bool
    var generatedKeys: [String] = []
    var attestedHashes: [Data] = []
    var assertedHashes: [Data] = []
    private var nextKeyNumber = 1

    init(isSupported: Bool = true) {
        self.isSupported = isSupported
    }

    func generateKey() async throws -> String {
        lock.withLock {
            let key = "key-\(nextKeyNumber)"
            nextKeyNumber += 1
            generatedKeys.append(key)
            return key
        }
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        lock.withLock {
            attestedHashes.append(clientDataHash)
            return Data("attestation-\(keyId)".utf8)
        }
    }

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        lock.withLock {
            assertedHashes.append(clientDataHash)
            return Data(String(assertedHashes.count).utf8)
        }
    }
}

private final class ChunkedResponseProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let url = request.url!
        let response = HTTPURLResponse(
            url: url, statusCode: 200, httpVersion: nil,
            headerFields: ["X-Task-ID": String(task!.taskIdentifier)]
        )!
        client!.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let limit = request.httpMethod == "GET" ? FeedbackBuckets.pageLimit : 65_536
        client!.urlProtocol(self, didLoad: Data(repeating: 1, count: limit - 1))
        client!.urlProtocol(self, didLoad: url.path == "/overflow" ? Data([2, 3]) : Data([2]))
        client!.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

// Rendezvous inside the transport, so neither response is available until both requests arrive.
private actor RequestPair {
    private let caller = withUnsafeCurrentTask { $0?.hashValue }
    private var first: CheckedContinuation<Void, Never>?
    private(set) var overlapped = false

    func meet() async {
        // A serial call on the parent cannot reach its sibling while suspended here.
        guard withUnsafeCurrentTask(body: { $0?.hashValue }) != caller else { return }
        if let first {
            overlapped = true
            self.first = nil
            first.resume()
        } else {
            await withCheckedContinuation { first = $0 }
        }
    }
}

private final class RecordedTransport: @unchecked Sendable {
    private let lock = NSLock()
    private var handlers: [(URLRequest) async throws -> (Data, Int, [String: String])]
    var requests: [URLRequest] = []

    init(_ handlers: [(URLRequest) async throws -> (Data, Int, [String: String])]) {
        self.handlers = handlers
    }

    func call(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let handler = lock.withLock { () -> ((URLRequest) async throws -> (Data, Int, [String: String])) in
            requests.append(request)
            precondition(!handlers.isEmpty, "Unexpected request: \(request.httpMethod ?? "?") \(request.url?.path ?? "?")")
            return handlers.removeFirst()
        }
        let (data, status, headers) = try await handler(request)
        let response = HTTPURLResponse(
            url: request.url ?? URL(string: "https://intake.example.com")!,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: headers
        )!
        return (data, response)
    }
}

/// Depth answers as a disposable publisher signs them, and the pin that verifies them.
private enum DepthPublisher {
    private static let key = P256.Signing.PrivateKey()
    static let pins = ["depth": key.publicKey.x963Representation]

    static func answer(_ depth: Int, generation: UInt32 = 1, appId: String = "xenon") throws -> Data {
        let signature = try key.signature(for: Data("feedback-depth/v1:\(appId):\(generation):\(depth)".utf8))
        let encoded = signature.rawRepresentation.base64EncodedString()
        return Data(#"{"depth":\#(depth),"generation":\#(generation),"keyId":"depth","signature":"\#(encoded)"}"#.utf8)
    }
}

final class FeedbackIntakeClientTests: XCTestCase {
    func testUserMessagesExplainHowToRecover() {
        let wait = Duration.seconds(120).formatted(.units(allowed: [.minutes], width: .wide))
        let unavailable = "Reports are unavailable right now. Nothing was sent, and your draft is kept."
        let cases: [(Error, String)] = [
            (FeedbackRefusal.rateLimited(seconds: 120), "Too many reports from this device. Try again in \(wait)."),
            (FeedbackRefusal.rateLimited(seconds: nil), "Too many reports from this device. Try again later."),
            (FeedbackRefusal.invalid, "The report service could not accept this report. Edit it and send again."),
            (FeedbackRefusal.conflict, "This report may already have arrived. Send it again to file it as a new report."),
            (FeedbackRefusal.unavailable, unavailable),
            (URLError(.notConnectedToInternet), unavailable),
            (FeedbackAttestor.UnsupportedError(), "This device could not be verified, so nothing was sent. Your draft is kept; try again."),
        ]
        for (error, message) in cases {
            XCTAssertEqual(FeedbackClient.userMessage(for: error), message, "\(error)")
        }
    }

    func testUTF16PrefixKeepsWholeCharacters() {
        let prefix = String(repeating: "é", count: 16_382)
        let text = prefix + "e\u{301}😀"
        XCTAssertEqual(text.utf16Prefix(16_383), prefix)
        XCTAssertEqual(text.utf16Prefix(16_384), prefix + "e\u{301}")
        XCTAssertEqual(text.utf16Prefix(-1), "")
        XCTAssertEqual("A😀B".utf16Prefix(2), "A")
        XCTAssertEqual("A😀B".utf16Prefix(3), "A😀")
        XCTAssertEqual("👩‍💻!".utf16Prefix(4), "")
        XCTAssertEqual("👩‍💻!".utf16Prefix(5), "👩‍💻")
    }

    func testEndpointParsingAndPaths() {
        XCTAssertNil(FeedbackEndpoint.parse(origin: nil, appId: "xenon"))
        XCTAssertNil(FeedbackEndpoint.parse(origin: "", appId: "xenon"))

        let endpoint = FeedbackEndpoint.parse(origin: " https://intake.example.com ", appId: "xenon")
        XCTAssertEqual(endpoint?.feedbackPath, "/v1/apps/xenon/feedback")
        XCTAssertEqual(endpoint?.challengePath, "/v1/apps/xenon/attest/challenge")
        XCTAssertEqual(endpoint?.registerPath, "/v1/apps/xenon/attest/register")
        XCTAssertEqual(
            endpoint?.attachmentPath(reportId: "rep-123", index: 0),
            "/v1/apps/xenon/feedback/rep-123/attachments/0"
        )
    }

    private func expectInvalid(_ operation: () async throws -> Void, line: UInt = #line) async throws {
        do {
            try await operation()
            XCTFail("Expected invalid request or response", line: line)
        } catch let error as FeedbackRefusal {
            XCTAssertEqual(error, .invalid, line: line)
        }
    }

    func testEndpointValidationAcrossParsingBucketsAndRevocation() async throws {
        let origin = "https://intake.example.com"
        let requestId = "11111111-1111-4111-8111-111111111111"
        func check(_ value: String, _ appId: String, valid: Bool) async throws {
            let label = "\(value) \(appId)"
            let endpoint = FeedbackEndpoint(origin: try XCTUnwrap(URL(string: value)), appId: appId)
            XCTAssertEqual(FeedbackEndpoint.parse(origin: value, appId: appId), valid ? endpoint : nil, label)
            let transport = RecordedTransport([{ _ in (try DepthPublisher.answer(0, appId: appId), 200, [:]) }])
            let client = FeedbackClient(endpoint: endpoint, transport: transport.call)
            let store = ReceiptVault()
            do {
                let buckets = try await client.feedbackBuckets(for: [], publishers: DepthPublisher.pins)
                XCTAssertTrue(valid, "Fetched buckets for \(label)")
                XCTAssertEqual(buckets.depth, 0)
            } catch let error as FeedbackRefusal {
                XCTAssertEqual(error, valid ? nil : .invalid, label)
            }
            do {
                try await client.revokeFollow(requestId: requestId, store: store)
                XCTAssertTrue(valid, "Accepted revocation for \(label)")
            } catch let error as FeedbackRefusal {
                XCTAssertEqual(error, valid ? nil : .invalid, label)
            }
            XCTAssertEqual(transport.requests.compactMap { $0.url?.path }, valid ? ["/v1/apps/\(appId)/buckets"] : [], label)
            XCTAssertEqual(store.readCount, valid ? 1 : 0, label)
            if !valid {
                let blocked = FeedbackClient(endpoint: endpoint) { _ in
                    XCTFail("Sent a request to \(label)")
                    throw FeedbackRefusal.invalid
                }
                try await expectInvalid { _ = try await blocked.challenge() }
                try await expectInvalid { _ = try await blocked.submit(Data(), headers: [:]) }
                try await expectInvalid { _ = try await blocked.upload(Data(), reportId: "r", index: 0, token: "t") }
            }
        }
        for value in ["http://intake.example.com", "https:///", "https://user@intake.example.com",
                      "https://user:pass@intake.example.com", origin + "?query", origin + "#fragment", origin + "/path"] {
            try await check(value, "xenon", valid: false)
        }
        for appId in ["", "-app", "_app", "UPPER", "a/b", "café", String(repeating: "a", count: 65)] {
            try await check(origin, appId, valid: false)
        }
        try await check(origin, "0", valid: true)
        for length in [33, 64] {
            try await check(origin + "/", "1-_" + String(repeating: "a", count: length - 3), valid: true)
        }
    }

    func testUploadConfinesReportToOnePathSegment() async throws {
        let endpoint = FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "app")!
        XCTAssertEqual(endpoint.attachmentPath(reportId: "a/b", index: 0), "/v1/apps/app/feedback/a%2Fb/attachments/0")
        XCTAssertFalse(endpoint.attachmentPath(reportId: "..", index: 0).contains("/../"))
        XCTAssertTrue(endpoint.attachmentPath(reportId: "r", index: -1).isEmpty)
        let longest = "AZ_-" + String(repeating: "9", count: 124)
        let client = FeedbackClient(endpoint: endpoint) { request in
            XCTAssertEqual(request.url?.path, "/v1/apps/app/feedback/\(longest)/attachments/0")
            return (Data(), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }
        for id in ["", "..", "../../other/route", "a/b", "a%2Fb", "é", "x\n", longest + "9"] {
            try await expectInvalid { _ = try await client.upload(Data(), reportId: id, index: 0, token: "t") }
        }
        try await expectInvalid { _ = try await client.upload(Data(), reportId: "r", index: -1, token: "t") }
        let accepted = try await client.upload(Data(), reportId: longest, index: 0, token: "t")
        XCTAssertTrue(accepted)
        let refused = FeedbackClient(endpoint: endpoint) { _ in throw FeedbackRefusal.invalid }
        try await expectInvalid { _ = try await refused.upload(Data(), reportId: "r", index: 0, token: "t") }
    }

    func testPayloadEncodesInstallIdOnlyWhenSupplied() throws {
        let requestId = try XCTUnwrap(UUID(uuidString: "11111111-1111-4111-8111-111111111111"))
        let client = FeedbackClientMetadata(platform: "ios", appVersion: "1.0")
        let legacy = FeedbackSubmissionPayload(
            requestId: requestId,
            installId: try XCTUnwrap(UUID(uuidString: "22222222-2222-4222-8222-222222222222")),
            kind: .bug,
            title: "Title",
            body: "Body",
            client: client
        )
        XCTAssertEqual(
            String(decoding: legacy.encoded(), as: UTF8.self),
            #"{"body":"Body","client":{"appVersion":"1.0","platform":"ios"},"installId":"22222222-2222-4222-8222-222222222222","kind":"bug","requestId":"11111111-1111-4111-8111-111111111111","title":"Title"}"#
        )

        let anonymous = FeedbackSubmissionPayload(
            requestId: requestId,
            kind: .bug,
            title: "Title",
            body: "Body",
            client: client
        )
        XCTAssertEqual(
            String(decoding: anonymous.encoded(), as: UTF8.self),
            #"{"body":"Body","client":{"appVersion":"1.0","platform":"ios"},"kind":"bug","requestId":"11111111-1111-4111-8111-111111111111","title":"Title"}"#
        )
    }

    func testImagePreparerDownsamplesAndStripsExifMetadata() async throws {
        let width = 3_000
        let height = 1_500
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let context = try XCTUnwrap(CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: width * 4,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ))
        context.setFillColor(red: 0.2, green: 0.5, blue: 0.8, alpha: 1.0)
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let cgImage = try XCTUnwrap(context.makeImage())

        let sourceData = NSMutableData()
        let destination = try XCTUnwrap(CGImageDestinationCreateWithData(sourceData, UTType.jpeg.identifier as CFString, 1, nil))
        let metadata: [CFString: Any] = [
            kCGImagePropertyGPSDictionary: [
                kCGImagePropertyGPSLatitude: 37.3349,
                kCGImagePropertyGPSLongitude: -122.0090,
            ],
            kCGImagePropertyExifDictionary: [
                kCGImagePropertyExifUserComment: "sensitive-exif-comment",
            ],
        ]
        CGImageDestinationAddImage(destination, cgImage, metadata as CFDictionary)
        XCTAssertTrue(CGImageDestinationFinalize(destination))

        let prepared = try XCTUnwrap(FeedbackImagePreparer.prepare(sourceData as Data, format: .jpeg))
        XCTAssertEqual(prepared.image.contentType, "image/jpeg")
        XCTAssertEqual(prepared.image.bytes, prepared.data.count)
        XCTAssertEqual(prepared.image.sha256, prepared.data.feedbackSHA256Hex)

        let preparedSource = try XCTUnwrap(CGImageSourceCreateWithData(prepared.data as CFData, nil))
        let props = try XCTUnwrap(CGImageSourceCopyPropertiesAtIndex(preparedSource, 0, nil) as? [CFString: Any])
        XCTAssertEqual(props[kCGImagePropertyPixelWidth] as? Int, FeedbackImagePreparer.maxPixelSize)
        XCTAssertEqual(props[kCGImagePropertyPixelHeight] as? Int, 1_280)
        XCTAssertNil(props[kCGImagePropertyGPSDictionary])
        let exif = props[kCGImagePropertyExifDictionary] as? [CFString: Any]
        XCTAssertNil(exif?[kCGImagePropertyExifUserComment])

        let thumbnail = await FeedbackImagePreparer.prepareAsync(sourceData as Data, format: .png, maxPixelSize: 32)
        let png = try XCTUnwrap(thumbnail)
        XCTAssertEqual(png.image.bytes, png.data.count)
        XCTAssertEqual(png.image.sha256, png.data.feedbackSHA256Hex)
        XCTAssertEqual(png.image.contentType, "image/png")
        let pngSource = try XCTUnwrap(CGImageSourceCreateWithData(png.data as CFData, nil))
        XCTAssertEqual(CGImageSourceGetType(pngSource) as String?, UTType.png.identifier)
        for (limit, fits) in [(png.data.count, true), (png.data.count - 1, false)] {
            let result = FeedbackImagePreparer.prepare(sourceData as Data, format: .png, maxPixelSize: 32, maxBytes: limit)
            XCTAssertEqual(result != nil, fits)
        }
        XCTAssertNil(FeedbackImagePreparer.prepare(Data("not-an-image".utf8)))
    }

    func testDeliverRegistersKeyRetriesOnceAndUploadsAttachments() async throws {
        let device = FakeDeviceAttestation()
        let imageBytes = Data("synthetic-image-bytes".utf8)
        let payload = FeedbackSubmissionPayload(
            requestId: UUID(uuidString: "11111111-1111-4111-8111-111111111111")!,
            installId: UUID(uuidString: "22222222-2222-4222-8222-222222222222")!,
            kind: .bug,
            title: "Page freezes",
            body: "Scrolling stops after opening reader mode.",
            client: FeedbackClientMetadata(platform: "ios", appVersion: "1.0", osVersion: "iOS 18.2", deviceModel: "iPhone18,1"),
            diagnostics: "Shields: standard",
            attachments: [
                FeedbackAttachmentManifest(contentType: "image/jpeg", bytes: imageBytes.count, sha256: imageBytes.feedbackSHA256Hex),
                FeedbackAttachmentManifest(contentType: "image/png", bytes: 4, sha256: Data("1234".utf8).feedbackSHA256Hex),
            ]
        )
        let body = payload.encoded()

        let acceptedJSON = try JSONEncoder().encode(FeedbackAcceptedResponse(
            reportId: "abcdef1234567890",
            attachments: [
                FeedbackAdmission(index: 0, status: "accepted", uploadToken: "tok-0"),
                FeedbackAdmission(index: 1, status: "refused", reason: "budget"),
            ]
        ))

        let transport = RecordedTransport([
            // 1. Challenge
            { req in
                XCTAssertEqual(req.url?.path, "/v1/apps/xenon/attest/challenge")
                return (Data(#"{"challenge":"chal-1"}"#.utf8), 200, [:])
            },
            // 2. Register
            { req in
                XCTAssertEqual(req.url?.path, "/v1/apps/xenon/attest/register")
                return (Data(#"{"status":"registered"}"#.utf8), 200, [:])
            },
            // 3. First submit returns transient 502 (unknown outcome) -> auto-retried once
            { req in
                XCTAssertEqual(req.url?.path, "/v1/apps/xenon/feedback")
                XCTAssertEqual(req.value(forHTTPHeaderField: FeedbackAttestor.keyIdHeader), "key-1")
                XCTAssertNotNil(req.value(forHTTPHeaderField: FeedbackAttestor.assertionHeader))
                return (Data(), 502, [:])
            },
            // 4. Retry succeeds with identical body and same attested key
            { req in
                XCTAssertEqual(req.httpBody, body)
                XCTAssertEqual(req.value(forHTTPHeaderField: FeedbackAttestor.keyIdHeader), "key-1")
                return (acceptedJSON, 202, [:])
            },
            // 5. Attachment 0 uploaded using single-use upload token
            { req in
                XCTAssertEqual(req.httpMethod, "PUT")
                XCTAssertEqual(req.url?.path, "/v1/apps/xenon/feedback/abcdef1234567890/attachments/0")
                XCTAssertEqual(req.value(forHTTPHeaderField: "Authorization"), "Bearer tok-0")
                XCTAssertEqual(req.httpBody, imageBytes)
                return (Data(#"{"status":"stored"}"#.utf8), 200, [:])
            },
        ])

        let (client, attestor) = makeClient(transport: transport, preAttested: false, device: device)
        let outcome = await client.deliver(body: body, attachments: [imageBytes, Data("1234".utf8)], attestor: attestor)

        guard case .confirmed(let confirmation) = outcome else {
            return XCTFail("Expected confirmed delivery, got \(outcome)")
        }
        XCTAssertEqual(confirmation.reportId, "abcdef1234567890")
        XCTAssertEqual(confirmation.reference, "abcdef12")
        XCTAssertEqual(confirmation.droppedAttachments, 1)
        for request in transport.requests {
            XCTAssertFalse(request.httpShouldHandleCookies)
            XCTAssertEqual(request.cachePolicy, .reloadIgnoringLocalAndRemoteCacheData)
        }
        XCTAssertEqual(device.generatedKeys, ["key-1"])
        XCTAssertEqual(device.attestedHashes, [Data("chal-1".utf8).feedbackSHA256])
        let expectedClientData = "POST\n/v1/apps/xenon/feedback\n\(body.feedbackSHA256.feedbackBase64URL)"
        XCTAssertEqual(device.assertedHashes.count, 2)
        XCTAssertEqual(device.assertedHashes[0], Data(expectedClientData.utf8).feedbackSHA256)
    }

    func testDefaultAttestorDoesNotSignWithRestoredDefaults() async throws {
        let app = UUID().uuidString.lowercased()
        let key = "feedbackAttestKey.\(app).intake.example.com"
        let defaults = UserDefaultsFeedbackKeyStore()
        defaults.set("restored", forKey: key)
        defer { defaults.set(nil, forKey: key) }
        let endpoint = FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: app)!
        let client = FeedbackClient(endpoint: endpoint) { _ in throw FeedbackRefusal.invalid }
        let device = FakeDeviceAttestation()
        let optedIn = FeedbackAttestor(device: device, client: client, keyStore: defaults)
        let headers = try await optedIn.headers(for: Data())
        XCTAssertEqual(headers[FeedbackAttestor.keyIdHeader], "restored")
        let attestor = FeedbackAttestor(device: device, client: client)
        try await expectInvalid { _ = try await attestor.headers(for: Data()) }
        XCTAssertNil(defaults.string(forKey: key))
        XCTAssertEqual(device.generatedKeys, ["key-1"])
    }

    @available(macOS 15.4, iOS 18.4, *)
    private func concurrentDeliveries(
        on queue: DispatchQueue, send: @escaping @Sendable (String) async -> FeedbackDeliveryOutcome
    ) async -> [FeedbackDeliveryOutcome] {
        queue.suspend()
        let tasks = ["first", "second"].map { name in
            Task(executorPreference: queue) { await send(name) }
        }
        queue.resume()
        var outcomes: [FeedbackDeliveryOutcome] = []
        for task in tasks { outcomes.append(await task.value) }
        return outcomes
    }

    @available(macOS 15.4, iOS 18.4, *)
    func testConcurrentDeliveriesRegisterOnceAndSubmitInCounterOrder() async throws {
        let queue = DispatchQueue(label: "concurrent-deliveries")
        for registered in [false, true] {
            let device = FakeDeviceAttestation()
            let store = InMemoryKeyStore()
            let endpoint = FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "xenon")!
            let key = "feedbackAttestKey.xenon.intake.example.com"
            if registered { store.set("existing", forKey: key) }

            // The serial executor lets the other send run up to its first suspension
            // before resuming a held challenge or accepting the first signed POST.
            var counters: [Int] = []
            let server = RecordedTransport(Array(repeating: { request in
                switch request.url?.path {
                case endpoint.challengePath: return (Data(#"{"challenge":"challenge"}"#.utf8), 200, [:])
                case endpoint.registerPath: return (Data(), 200, [:])
                default:
                    let assertion = try XCTUnwrap(request.value(forHTTPHeaderField: FeedbackAttestor.assertionHeader))
                    let bytes = try XCTUnwrap(Data(base64Encoded: assertion))
                    let counter = try XCTUnwrap(Int(String(decoding: bytes, as: UTF8.self)))
                    let stale = counter <= (counters.last ?? 0)
                    counters.append(counter)
                    return (Data(#"{"reportId":"accepted"}"#.utf8), stale ? 401 : 202, [:])
                }
            }, count: 6))
            let client = FeedbackClient(endpoint: endpoint) { request in
                if request.url?.path == endpoint.challengePath ||
                    request.value(forHTTPHeaderField: FeedbackAttestor.assertionHeader) == Data("1".utf8).base64EncodedString() {
                    await withCheckedContinuation { continuation in
                        queue.async { continuation.resume() }
                    }
                }
                return try await server.call(request)
            }
            let attestor = FeedbackAttestor(device: device, client: client, keyStore: store)
            let outcomes = await concurrentDeliveries(on: queue) { body in
                await client.deliver(body: Data(body.utf8), attachments: [], attestor: attestor)
            }
            for outcome in outcomes {
                guard case .confirmed = outcome else {
                    XCTFail("Unexpected delivery: \(outcome)")
                    continue
                }
            }
            XCTAssertEqual(device.generatedKeys.count, registered ? 0 : 1)
            XCTAssertEqual(server.requests.filter { $0.url?.path == endpoint.registerPath }.count, registered ? 0 : 1)
            XCTAssertEqual(counters, [1, 2])
            XCTAssertEqual(store.string(forKey: key), registered ? "existing" : "key-1")
        }
    }

    func testUnverifiedForgetsKeyAndRateLimitParsesRetryAfter() async throws {
        let device = FakeDeviceAttestation()
        let keyStore = InMemoryKeyStore()

        let transport = RecordedTransport([
            { _ in (Data(#"{"error":"unauthorized"}"#.utf8), 401, [:]) },
            { _ in (Data(#"{"challenge":"chal-2"}"#.utf8), 200, [:]) },
            { _ in (Data(#"{"status":"registered"}"#.utf8), 200, [:]) },
            { _ in (Data(#"{"error":"rate_limited"}"#.utf8), 429, ["Retry-After": "120"]) },
        ])
        let (client, attestor) = makeClient(transport: transport, device: device, keyStore: keyStore)

        let first = await client.deliver(body: Data("{}".utf8), attachments: [], attestor: attestor)
        guard case .refused(.unverified, unconfirmed: false) = first else {
            return XCTFail("Expected unverified refusal, got \(first)")
        }
        XCTAssertNil(keyStore.string(forKey: "feedbackAttestKey.xenon.intake.example.com"))

        let second = await client.deliver(body: Data("{}".utf8), attachments: [], attestor: attestor)
        guard case .refused(.rateLimited(seconds: 120), unconfirmed: false) = second else {
            return XCTFail("Expected rateLimited(120), got \(second)")
        }
        XCTAssertEqual(device.generatedKeys, ["key-1"])
    }

    func testDiagnosticCacheTracksRecordsAndExpiry() throws {
        let directory = diagnosticDirectory()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func report(_ date: Date) -> FeedbackDiagnosticReport {
            .init(kind: .hang, start: now.ISO8601Format(), end: date.ISO8601Format(), build: "1", frames: [])
        }
        let old = report(now)
        FeedbackDiagnosticStore(directory: directory).record([old], now: now)
        let store = FeedbackDiagnosticStore(directory: directory)
        let cached = try XCTUnwrap(store.recent(now: now).first)
        let file = directory.appending(path: "\(cached.id).json")
        // An external edit cannot change the already loaded snapshot.
        try Data("invalid".utf8).write(to: file)
        XCTAssertEqual(store.recent(now: now), [cached])
        let later = now.addingTimeInterval(60)
        let new = report(later)
        store.record([new], now: later)
        XCTAssertEqual(store.recent(now: later).map(\.report), [new, old])
        let cutoff = later.addingTimeInterval(FeedbackDiagnosticStore.maximumAge)
        XCTAssertEqual(store.recent(now: cutoff).map(\.report), [new])
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        XCTAssertEqual(FeedbackDiagnosticStore(directory: directory).recent(now: cutoff).map(\.report), [new])
    }

    private func diagnosticDirectory() -> URL {
        let tempDir = FileManager.default.temporaryDirectory
            .appending(path: "FeedbackDiagnosticStoreTests-\(UUID().uuidString)", directoryHint: .isDirectory)
        addTeardownBlock { try? FileManager.default.removeItem(at: tempDir) }
        return tempDir
    }

    func testDiagnosticStoreRetainsFractionalSecondsAcrossReload() async throws {
        let directory = diagnosticDirectory()
        let report = FeedbackDiagnosticReport(
            kind: .crash, start: "2026-01-01T00:00:00Z", end: "2026-01-01T00:00:00.123Z",
            build: "1.0", frames: []
        )
        let now = Date(timeIntervalSince1970: 1_767_225_601)
        FeedbackDiagnosticStore(directory: directory).record([report], now: now)

        let recent = await FeedbackDiagnosticStore(directory: directory).recentAsync(now: now)
        XCTAssertEqual(recent.map(\.report), [report])
        XCTAssertEqual(try XCTUnwrap(recent.first).end.timeIntervalSince1970, 1_767_225_600.123, accuracy: 0.000_001)
    }

    func testDiagnosticStoreProjectsAllowlistedFramesAndEnforcesRetention() throws {
        let attributedUUID = "11111111-1111-4111-8111-111111111111"
        let backgroundUUID = "22222222-2222-4222-8222-222222222222"
        let stackJSON = """
        {
          "callStackTree": {
            "callStacks": [
              {
                "threadAttributed": false,
                "callStackRootFrames": [
                  { "binaryUUID": "\(backgroundUUID)", "offsetIntoBinaryTextSegment": 64, "binaryName": "SecretName" }
                ]
              },
              {
                "threadAttributed": true,
                "callStackRootFrames": [
                  {
                    "binaryUUID": "\(attributedUUID)",
                    "offsetIntoBinaryTextSegment": 128,
                    "subFrames": [
                      { "binaryUUID": "\(attributedUUID)", "offsetIntoBinaryTextSegment": 256 }
                    ]
                  }
                ]
              }
            ]
          }
        }
        """
        let baseDate = Date(timeIntervalSince1970: 1_800_000_000)
        let projected = FeedbackDiagnosticReport.project(
            kind: .crash,
            start: baseDate.addingTimeInterval(-60),
            end: baseDate,
            build: "1.2.3",
            stackTree: Data(stackJSON.utf8)
        )
        XCTAssertEqual(projected.build, "1.2.3")
        XCTAssertEqual(projected.frames, [
            "\(attributedUUID) + 128",
            "\(attributedUUID) + 256",
            "\(backgroundUUID) + 64",
        ])

        let unsafeBuild = FeedbackDiagnosticReport.project(
            kind: .hang,
            start: baseDate,
            end: baseDate,
            build: "1.0-dirty;rm",
            stackTree: Data("{}".utf8)
        )
        XCTAssertEqual(unsafeBuild.build, "unknown")

        let store = FeedbackDiagnosticStore(directory: diagnosticDirectory())
        let expired = FeedbackDiagnosticReport(
            kind: .crash,
            start: baseDate.addingTimeInterval(-20 * 86_400).ISO8601Format(),
            end: baseDate.addingTimeInterval(-15 * 86_400).ISO8601Format(),
            build: "1.0",
            frames: []
        )
        var batch: [FeedbackDiagnosticReport] = [expired]
        for index in 0..<12 {
            let end = baseDate.addingTimeInterval(TimeInterval(-index * 60))
            batch.append(FeedbackDiagnosticReport(
                kind: .crash,
                start: end.addingTimeInterval(-30).ISO8601Format(),
                end: end.ISO8601Format(),
                build: "1.\(index)",
                frames: ["\(attributedUUID) + \(index)"]
            ))
        }
        store.record(batch, now: baseDate)

        let retained = store.recent(now: baseDate)
        XCTAssertEqual(retained.count, FeedbackDiagnosticStore.maximumCount)
        XCTAssertEqual(retained.first?.report.build, "1.0")
        XCTAssertEqual(retained.last?.report.build, "1.9")
    }
}

private final class ReceiptVault: FeedbackKeychainItems, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Data] = [:]
    private var reads = 0
    var isEmpty: Bool { lock.withLock { values.isEmpty } }
    var firstReceipt: (key: String, value: Data)? { lock.withLock { values.first } }
    var readCount: Int { lock.withLock { reads } }
    func read(_ key: String) -> Data? {
        lock.withLock {
            reads += 1
            return values[key]
        }
    }
    func insertIfAbsent(_ data: Data, for key: String) {
        _ = insertOrRead(data, for: key)
    }
    func write(_ data: Data, for key: String, replacing: Bool) {
        if replacing { lock.withLock { values[key] = data } }
        else { insertIfAbsent(data, for: key) }
    }
    func insertOrRead(_ data: Data, for key: String) -> Data {
        lock.withLock {
            if let winner = values[key] { return winner }
            values[key] = data
            return data
        }
    }
    func remove(_ key: String) { lock.withLock { values[key] = nil } }
}

extension FeedbackIntakeClientTests {
    func testKeychainAttestorReusesRegistrationUntilForgotten() async throws {
        let items = ReceiptVault()
        let device = FakeDeviceAttestation()
        let transport = RecordedTransport([
            { _ in (Data(#"{"challenge":"fresh"}"#.utf8), 200, [:]) },
            { _ in (Data(), 200, [:]) },
        ])
        let app = UUID().uuidString.lowercased()
        let endpoint = FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: app)!
        let client = FeedbackClient(endpoint: endpoint, transport: transport.call)
        func attestor() -> FeedbackAttestor {
            FeedbackAttestor(device: device, client: client, keyStore: KeychainFeedbackKeyStore(items: items))
        }
        let first = try await attestor().headers(for: Data())
        let restored = try await attestor().headers(for: Data())
        XCTAssertEqual(first[FeedbackAttestor.keyIdHeader], "key-1")
        XCTAssertEqual(restored[FeedbackAttestor.keyIdHeader], "key-1")
        XCTAssertEqual(device.generatedKeys, ["key-1"])
        let key = "feedbackAttestKey.\(app).intake.example.com"
        XCTAssertEqual(items.read(key), Data("key-1".utf8))
        attestor().forget()
        XCTAssertNil(items.read(key))
    }

    private func makeClient(
        transport: RecordedTransport, preAttested: Bool = true,
        device: FakeDeviceAttestation = FakeDeviceAttestation(), keyStore: InMemoryKeyStore = InMemoryKeyStore()
    ) -> (FeedbackClient, FeedbackAttestor) {
        let endpoint = FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "xenon")!
        let client = FeedbackClient(endpoint: endpoint, transport: transport.call)
        if preAttested {
            keyStore.set("attested", forKey: "feedbackAttestKey.xenon.intake.example.com")
        }
        return (client, FeedbackAttestor(device: device, client: client, keyStore: keyStore))
    }

    func testDeliveryMapsDefinitiveHTTPFailuresWithoutRetrying() async {
        let cases: [(Int, FeedbackRefusal)] = [
            (400, .invalid), (410, .invalid), (404, .unavailable), (503, .unavailable), (409, .conflict),
        ]
        for (status, expected) in cases {
            let transport = RecordedTransport([{ _ in (Data(), status, [:]) }])
            let (client, attestor) = makeClient(transport: transport)
            let outcome = await client.deliver(body: Data("{}".utf8), attachments: [], attestor: attestor)
            switch outcome {
            case .conflict: XCTAssertEqual(expected, .conflict)
            case .refused(let reason, unconfirmed: false):
                XCTAssertNotEqual(expected, .conflict)
                XCTAssertEqual(reason, expected, "HTTP \(status)")
            default: XCTFail("HTTP \(status) returned \(outcome)")
            }
            XCTAssertEqual(transport.requests.count, 1)
        }
    }

    func testUnsupportedDeviceStopsBeforeSending() async {
        let transport = RecordedTransport([])
        let (client, attestor) = makeClient(transport: transport, device: FakeDeviceAttestation(isSupported: false))
        let outcome = await client.deliver(body: Data("{}".utf8), attachments: [], attestor: attestor)
        guard case .unconfirmed(let error) = outcome else { return XCTFail("Unexpected outcome \(outcome)") }
        XCTAssertTrue(error is FeedbackAttestor.UnsupportedError)
        XCTAssertTrue(transport.requests.isEmpty)
    }

    func testAdmittedUploadsOverlapAndCountRefusals() async throws {
        let pair = RequestPair()
        let files = [Data("a".utf8), Data("b".utf8), Data("c".utf8)]
        let accepted = try JSONEncoder().encode(FeedbackAcceptedResponse(reportId: "report", attachments: [
            .init(index: 0, status: "accepted", uploadToken: "zero"),
            .init(index: 1, status: "accepted", uploadToken: "one"),
            .init(index: 2, status: "refused"),
        ]))
        func upload(_ request: URLRequest) async throws -> (Data, Int, [String: String]) {
            await pair.meet()
            let index = try XCTUnwrap(request.url?.lastPathComponent)
            XCTAssertEqual(request.httpMethod, "PUT")
            XCTAssertEqual(request.httpBody, files[index == "0" ? 0 : 1])
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), index == "0" ? "Bearer zero" : "Bearer one")
            return (Data(), index == "0" ? 200 : 410, [:])
        }
        let transport = RecordedTransport([{ _ in (accepted, 202, [:]) }, upload, upload])
        let (client, attestor) = makeClient(transport: transport)
        let outcome = await client.deliver(body: Data("{}".utf8), attachments: files, attestor: attestor)
        guard case .confirmed(let result) = outcome else { return XCTFail("Delivery failed") }
        let overlapped = await pair.overlapped
        XCTAssertTrue(overlapped, "Both uploads must start before either returns")
        XCTAssertEqual(result.droppedAttachments, 2)
    }

    func testRefusedUploadDropsOnlyTheAttachment() async {
        let transport = RecordedTransport([
            { _ in (Data(#"{"reportId":"abcdefgh123","attachments":[{"index":0,"status":"accepted","uploadToken":"token"}]}"#.utf8), 202, [:]) },
            { _ in (Data(), 410, [:]) },
        ])
        let (client, attestor) = makeClient(transport: transport)
        let outcome = await client.deliver(body: Data("{}".utf8), attachments: [Data("photo".utf8)], attestor: attestor)
        guard case .confirmed(let result) = outcome else { return XCTFail("Unexpected outcome \(outcome)") }
        XCTAssertEqual(transport.requests.map(\.httpMethod), ["POST", "PUT"])
        XCTAssertEqual(result.droppedAttachments, 1)
    }

    func testPreSubmissionRefusalsPreservePriorUncertainty() async throws {
        let payload = FeedbackSubmissionPayload(kind: .bug, title: "Draft", body: "Detail", client: .init())
        let cases: [(String, Int, FeedbackRefusal, Bool)] = [
            ("OPTIONS", 503, .unavailable, false), ("OPTIONS", 429, .rateLimited(seconds: 60), true),
            ("OPTIONS", 409, .conflict, false),
            ("challenge", 429, .rateLimited(seconds: 60), false), ("challenge", 503, .unavailable, true),
        ]
        for (stage, status, reason, unresolved) in cases {
            let store = ReceiptVault()
            let transport = RecordedTransport([
                { request in
                    if stage == "OPTIONS" { XCTAssertEqual(request.httpMethod, "OPTIONS") }
                    else { XCTAssertEqual(request.url?.lastPathComponent, "challenge") }
                    return (Data(), status, ["Retry-After": "60"])
                },
                { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
                { _ in (Data(#"{"challenge":"retry"}"#.utf8), 200, [:]) },
                { _ in (Data(), 200, [:]) },
                { _ in (Data(#"{"reportId":"retry","follow":"accepted"}"#.utf8), 202, [:]) },
            ])
            let (client, attestor) = makeClient(transport: transport, preAttested: false)
            let outcome = stage == "OPTIONS"
                ? await client.deliverFollowing(payload, attachments: [], attestor: attestor,
                                                previouslyUnconfirmed: unresolved, store: store)
                : await client.deliver(body: payload.encoded(), attachments: [], attestor: attestor,
                                       previouslyUnconfirmed: unresolved)
            guard case .refused(let refusal, let unconfirmed) = outcome else {
                XCTFail("\(stage) HTTP \(status) returned \(outcome)")
                continue
            }
            XCTAssertEqual(refusal, reason)
            XCTAssertEqual(unconfirmed, unresolved)
            XCTAssertEqual(transport.requests.count, 1)
            XCTAssertTrue(store.isEmpty)
            guard case .confirmed = await client.deliverFollowing(
                payload, attachments: [], attestor: attestor, previouslyUnconfirmed: unresolved,
                store: store, now: { Date(timeIntervalSince1970: 1_800_000_000) }
            ) else { return XCTFail("A refused preflight must allow the next submission") }
        }
    }

    @available(macOS 15.4, iOS 18.4, *)
    func testConcurrentDraftRefusalPreservesTheAcceptedReceipt() async throws {
        let queue = DispatchQueue(label: "same-draft")
        let payload = FeedbackSubmissionPayload(kind: .bug, title: "Draft", body: "Detail", client: .init())
        for firstRefused in [true, false] {
            let store = ReceiptVault()
            var posts = 0
            let server = RecordedTransport(Array(repeating: { request in
                if request.httpMethod == "OPTIONS" { return (Data(), 204, ["X-Feedback-Follow": "1"]) }
                posts += 1
                if (posts == 1) == firstRefused { return (Data(), 503, [:]) }
                return (Data(#"{"reportId":"shared","follow":"accepted"}"#.utf8), 202, [:])
            }, count: 4))
            let (base, attestor) = makeClient(transport: server)
            let client = FeedbackClient(endpoint: base.endpoint) { request in
                if request.httpMethod == "POST" {
                    // Let the competing send start before returning a decision.
                    await withCheckedContinuation { continuation in
                        queue.async { continuation.resume() }
                    }
                }
                return try await server.call(request)
            }
            let outcomes = await concurrentDeliveries(on: queue) { _ in
                await client.deliverFollowing(payload, attachments: [], attestor: attestor, store: store,
                                              now: { Date(timeIntervalSince1970: 1_800_000_000) })
            }
            XCTAssertEqual(posts, 2)
            XCTAssertEqual(outcomes.filter {
                if case .refused(.unavailable, _) = $0 { return true }
                return false
            }.count, 1)
            XCTAssertEqual(outcomes.filter {
                if case .confirmed(let result) = $0 { return result.follow == .accepted }
                return false
            }.count, 1)
            XCTAssertNoThrow(try client.updateReader(requestId: payload.requestId, after: 0, store: store),
                             "Accepted follow lost after concurrent refusal, refused first: \(firstRefused)")
        }
    }

    func testRefusedDraftRenegotiatesReceiptUnlessAdmissionIsUncertain() async throws {
        let payload = FeedbackSubmissionPayload(kind: .bug, title: "Draft", body: "Detail", client: .init())
        let store = ReceiptVault()
        let transport = RecordedTransport([
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in (Data(), 429, [:]) },
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in throw URLError(.timedOut) },
            { _ in (Data(), 503, [:]) },
            { _ in (Data(#"{"reportId":"recovered","follow":"accepted"}"#.utf8), 202, [:]) },
        ])
        let (client, attestor) = makeClient(transport: transport)
        func send(_ time: TimeInterval, retry: Bool = false) async -> FeedbackDeliveryOutcome {
            await client.deliverFollowing(payload, attachments: [], attestor: attestor,
                previouslyUnconfirmed: retry, store: store, now: { Date(timeIntervalSince1970: time) })
        }
        guard case .refused(.rateLimited, unconfirmed: false) = await send(1_800_000_000) else {
            return XCTFail("Expected definitive refusal")
        }
        XCTAssertTrue(store.isEmpty, "A refused draft must discard its stale receipt")
        guard case .refused(.unavailable, unconfirmed: true) = await send(1_800_100_000) else {
            return XCTFail("A later refusal cannot settle the lost POST")
        }
        XCTAssertFalse(store.isEmpty)
        guard case .confirmed(let result) = await send(1_800_200_000, retry: true) else {
            return XCTFail("Expected recovery")
        }
        XCTAssertEqual(result.follow, .accepted)
        let body = try XCTUnwrap(transport.requests[3].httpBody)
        let wire = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertEqual((wire["follow"] as? [String: Any])?["issuedAt"] as? Int64, 1_800_100_000_000)
        XCTAssertEqual(transport.requests.last?.httpBody, body)
        XCTAssertNoThrow(try client.updateReader(requestId: payload.requestId, after: 0, store: store))
    }

    func testFollowRequiresIOSAndHonorsServerOptOut() async throws {
        let transport = RecordedTransport([
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in (Data(#"{"reportId":"abcdefgh123","follow":"withoutFollow"}"#.utf8), 202, [:]) },
        ])
        let (client, attestor) = makeClient(transport: transport)
        let store = ReceiptVault()
        let web = FeedbackSubmissionPayload(kind: .bug, title: "Web", body: "Detail", client: .init(platform: "web"))
        guard case .refused(.invalid, unconfirmed: false) = await client.deliverFollowing(
            web, attachments: [], attestor: attestor, store: store
        ) else { return XCTFail("Non-iOS follow must be refused locally") }
        XCTAssertTrue(transport.requests.isEmpty)

        let ios = FeedbackSubmissionPayload(kind: .bug, title: "iOS", body: "Detail", client: .init())
        guard case .confirmed(let result) = await client.deliverFollowing(
            ios, attachments: [], attestor: attestor, store: store, now: { Date(timeIntervalSince1970: 1_800_000_000) }
        ) else { return XCTFail("The report should be accepted without updates") }
        let body = try XCTUnwrap(transport.requests.last?.httpBody)
        let wire = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertNotNil(wire["follow"])
        XCTAssertEqual(result.follow, .withoutFollow)
        XCTAssertTrue(store.isEmpty)
    }

    func testInvalidUploadResponseCannotDiscardAnAcceptedFollow() async throws {
        let store = ReceiptVault()
        let image = Data("photo".utf8)
        let payload = FeedbackSubmissionPayload(kind: .bug, title: "Draft", body: "Detail", client: .init(),
            attachments: [.init(contentType: "image/jpeg", bytes: image.count, sha256: image.feedbackSHA256Hex)])
        let transport = RecordedTransport([
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in (Data(#"{"reportId":"shared","follow":"accepted","attachments":[{"index":0,"status":"accepted","uploadToken":"token"}]}"#.utf8), 202, [:]) },
            { request in
                XCTAssertEqual(request.httpMethod, "PUT")
                throw FeedbackRefusal.invalid // The transport rejected an oversized response.
            },
        ])
        let (client, attestor) = makeClient(transport: transport)
        let outcome = await client.deliverFollowing(payload, attachments: [image], attestor: attestor,
            store: store, now: { Date(timeIntervalSince1970: 1_800_000_000) })
        XCTAssertNoThrow(try client.updateReader(requestId: payload.requestId, after: 0, store: store))
        guard case .refused(.invalid, unconfirmed: true) = outcome else {
            return XCTFail("Upload failure misclassified the admitted report: \(outcome)")
        }
    }

    func testReceiptSurvivesLostResponsePartialUploadAndRelaunch() async throws {
        let store = ReceiptVault()
        let image = Data("photo".utf8)
        let diagnostic = FeedbackDiagnosticReport(kind: .crash, start: "2026-01-01T00:00:00Z", end: "2026-01-01T00:01:00Z",
                                                  build: "1", frames: ["frame/1"])
        let payload = FeedbackSubmissionPayload(kind: .bug, title: "First", body: #"Detail,"kind":"example""#,
            client: .init(diagnosticReports: [diagnostic]), diagnostics: "detail/1",
            attachments: [.init(contentType: "image/jpeg", bytes: image.count, sha256: image.feedbackSHA256Hex)])
        let first = RecordedTransport([
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in throw URLError(.timedOut) },
            { _ in (Data(#"{"reportId":"abcdefgh123","follow":"accepted","attachments":[{"index":0,"status":"accepted","uploadToken":"token"}]}"#.utf8), 202, [:]) },
            { _ in throw URLError(.networkConnectionLost) },
        ])
        let (client, attestor) = makeClient(transport: first)
        guard case .unconfirmed(let error) = await client.deliverFollowing(
            payload, attachments: [image], attestor: attestor, store: store,
            now: { Date(timeIntervalSince1970: 1_800_000_000.125) }
        ) else { return XCTFail("An interrupted upload must be retryable") }
        XCTAssertEqual((error as? URLError)?.code, .networkConnectionLost)
        XCTAssertEqual(store.readCount, 1, "Fresh receipt must not require a second read")
        let body = try XCTUnwrap(first.requests[1].httpBody)
        let wire = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        let follow = try XCTUnwrap(wire["follow"] as? [String: Any])
        XCTAssertEqual(follow["issuedAt"] as? Int64, 1_800_000_000_125)
        var expected = try XCTUnwrap(JSONSerialization.jsonObject(with: payload.encoded()) as? [String: Any])
        expected["follow"] = follow
        XCTAssertEqual(body, try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys, .withoutEscapingSlashes]))
        XCTAssertEqual(first.requests[2].httpBody, body)
        let retry = RecordedTransport([
            { _ in (Data(#"{"reportId":"abcdefgh123","follow":"accepted","attachments":[{"index":0,"status":"stored"}]}"#.utf8), 202, [:]) },
        ])
        let (relaunched, newAttestor) = makeClient(transport: retry)
        guard case .confirmed(let result) = await relaunched.deliverFollowing(payload, attachments: [image], attestor: newAttestor, previouslyUnconfirmed: true, store: store)
        else { return XCTFail("Retry failed") }
        XCTAssertEqual(result.follow, .accepted)
        XCTAssertEqual(result.reference, "abcdefgh")
        XCTAssertEqual(retry.requests[0].httpBody, body)
        XCTAssertEqual(store.readCount, 2)
    }

    func testFollowUsesReceiptInsertedDuringNegotiation() async throws {
        let store = ReceiptVault()
        let payload = FeedbackSubmissionPayload(installId: UUID(), kind: .other, title: "Title", body: "Body", client: .init())
        let supported = (Data(), 204, ["X-Feedback-Follow": "1"])
        let accepted = Data(#"{"reportId":"report","follow":"accepted"}"#.utf8)
        let winner = RecordedTransport([{ _ in supported }, { _ in (accepted, 202, [:]) }])
        let (other, otherAttestor) = makeClient(transport: winner)
        let otherStore = ReceiptVault()
        guard case .confirmed = await other.deliverFollowing(payload, attachments: [], attestor: otherAttestor,
            store: otherStore, now: { Date(timeIntervalSince1970: 1_800_000_000) })
        else { return XCTFail("Expected the other sender to be accepted") }
        let receipt = try XCTUnwrap(otherStore.firstReceipt)
        let transport = RecordedTransport([
            { _ in
                // A different process can insert during OPTIONS despite the in-process receipt gate.
                store.insertIfAbsent(receipt.value, for: receipt.key)
                return supported
            },
            { _ in (Data(), 503, [:]) },
        ])
        let (client, attestor) = makeClient(transport: transport)
        let outcome = await client.deliverFollowing(payload, attachments: [], attestor: attestor,
            store: store, now: { Date(timeIntervalSince1970: 1_800_000_001) })
        XCTAssertEqual(store.firstReceipt?.value, receipt.value, "A refusal must preserve the winning receipt")
        guard case .refused(.unavailable, unconfirmed: true) = outcome else {
            return XCTFail("A competing send may already have been accepted")
        }
        let body = try XCTUnwrap(transport.requests.last?.httpBody)
        XCTAssertEqual(body, winner.requests.last?.httpBody)
        let wire = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertEqual(wire["installId"] as? String, payload.installId)
        XCTAssertNotNil(wire["follow"])
        XCTAssertEqual(body, try JSONSerialization.data(withJSONObject: wire, options: [.sortedKeys, .withoutEscapingSlashes]))
    }

    func testEditedDraftAndIndependentRevocation() async throws {
        let store = ReceiptVault()
        let retry = RecordedTransport([
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in (Data(#"{"reportId":"abcdefgh123","follow":"accepted"}"#.utf8), 202, [:]) },
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in (Data(#"{"reportId":"abcdefgh456","follow":"accepted"}"#.utf8), 202, [:]) },
            { _ in (Data(#"{"status":"unknown"}"#.utf8), 200, [:]) },
            { _ in (Data(#"{"status":"revoked"}"#.utf8), 200, [:]) },
        ])
        let (relaunched, newAttestor) = makeClient(transport: retry)
        let payload = FeedbackSubmissionPayload(kind: .bug, title: "First", body: "Detail", client: .init())
        guard case .confirmed = await relaunched.deliverFollowing(payload, attachments: [], attestor: newAttestor, store: store)
        else { return XCTFail("First submission failed") }
        let body = try XCTUnwrap(retry.requests[1].httpBody)
        let edit = FeedbackSubmissionPayload(requestId: UUID(uuidString: payload.requestId)!, kind: .bug, title: "Edit", body: "Detail", client: .init())
        guard case .conflict = await relaunched.deliverFollowing(edit, attachments: [], attestor: newAttestor, store: store)
        else { return XCTFail("Edited draft reused an old receipt") }
        let second = FeedbackSubmissionPayload(kind: .bug, title: "Edit", body: "Detail", client: .init())
        guard case .confirmed = await relaunched.deliverFollowing(second, attachments: [], attestor: newAttestor, store: store)
        else { return XCTFail("Independent submission failed") }
        func follow(_ data: Data) throws -> [String: Any] {
            let wire = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            let fields = try XCTUnwrap(wire["follow"] as? [String: Any])
            XCTAssertEqual(Set(fields.keys), ["publicKey", "verifier", "issuedAt", "version"])
            return fields
        }
        let a = try follow(body), b = try follow(XCTUnwrap(retry.requests[3].httpBody))
        for field in ["publicKey", "verifier"] {
            XCTAssertNotEqual(try XCTUnwrap(a[field] as? String), try XCTUnwrap(b[field] as? String))
        }
        do {
            try await relaunched.revokeFollow(requestId: payload.requestId, store: store)
            return XCTFail("Unacknowledged revocation discarded the receipt")
        } catch {
            XCTAssertNoThrow(try relaunched.updateReader(requestId: payload.requestId, after: 0, store: store))
        }
        try await relaunched.revokeFollow(requestId: payload.requestId, store: store)
        XCTAssertThrowsError(try relaunched.updateReader(requestId: payload.requestId, after: 0, store: store))
        XCTAssertNoThrow(try relaunched.updateReader(requestId: second.requestId, after: 0, store: store))
        try await relaunched.revokeFollow(requestId: payload.requestId, store: store)
        try await relaunched.revokeFollow(requestId: UUID().uuidString, store: store)
        XCTAssertEqual(retry.requests.count, 6)
        let revoke = retry.requests[5]
        XCTAssertEqual(revoke.url?.absoluteString, "https://intake.example.com/v1/apps/xenon/follow/revoke")
        let secret = try XCTUnwrap(JSONDecoder().decode([String: String].self, from: XCTUnwrap(revoke.httpBody))["secret"])
        XCTAssertEqual(Data(secret.utf8).feedbackSHA256.feedbackBase64URL, a["verifier"] as? String)
    }

    func testUnsupportedIntakeReceivesLegacyBody() async throws {
        let transport = RecordedTransport([
            { _ in (Data(), 204, [:]) },
            { _ in (Data(#"{"reportId":"legacy"}"#.utf8), 202, [:]) },
        ])
        let (client, attestor) = makeClient(transport: transport)
        let payload = FeedbackSubmissionPayload(kind: .other, title: "Old", body: "Report", client: .init())
        let store = ReceiptVault()
        guard case .confirmed(let result) = await client.deliverFollowing(
            payload, attachments: [], attestor: attestor, store: store, now: { Date(timeIntervalSince1970: 1_800_000_000) }
        )
        else { return XCTFail("Legacy intake failed") }
        XCTAssertEqual(transport.requests[1].httpBody, payload.encoded())
        XCTAssertEqual(result.follow, .unsupported)
        XCTAssertTrue(store.isEmpty)
    }
}

extension FeedbackIntakeClientTests {
    private var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
    }

    func testAuthenticatedServerVectorAndRotation() throws {
        struct Vector: Decodable {
            let publisher: Data
            let recipientPrivate: Data
        }
        let fixture = try Data(contentsOf: repositoryRoot.appending(path: "intake/tests/update-v1.json"))
        let vector = try JSONDecoder().decode(Vector.self, from: fixture)
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: fixture) as? [String: Any])
        let envelope = try XCTUnwrap(fields["envelope"] as? [String: Any])
        let data = try JSONSerialization.data(withJSONObject: envelope)
        let other = P256.KeyAgreement.PrivateKey()
        let pins = ["old": other.publicKey.x963Representation, "next": vector.publisher]
        var wrongDevice = try FeedbackUpdateReader(privateKey: other.rawRepresentation, appId: "xenon", after: 0)
        XCTAssertThrowsError(try wrongDevice.open(data, publishers: pins))
        var wrongApp = try FeedbackUpdateReader(privateKey: vector.recipientPrivate, appId: "other", after: 0)
        XCTAssertThrowsError(try wrongApp.open(data, publishers: pins))
        var reader = try FeedbackUpdateReader(privateKey: vector.recipientPrivate, appId: "xenon", after: 6)
        XCTAssertThrowsError(try reader.open(data, publishers: ["next": other.publicKey.x963Representation]))
        XCTAssertThrowsError(try reader.open(data, publishers: ["old": vector.publisher]))
        var changed = envelope
        changed["version"] = 2
        XCTAssertThrowsError(try reader.open(JSONSerialization.data(withJSONObject: changed), publishers: pins))
        changed = envelope
        var ciphertext = try XCTUnwrap(Data(base64Encoded: XCTUnwrap(envelope["ciphertext"] as? String)))
        ciphertext[0] ^= 1
        changed["ciphertext"] = ciphertext.base64EncodedString()
        XCTAssertThrowsError(try reader.open(JSONSerialization.data(withJSONObject: changed), publishers: pins))
        XCTAssertEqual(reader.revision, 6)
        XCTAssertEqual(try reader.open(data, publishers: pins), Data("ok".utf8))
        XCTAssertEqual(reader.revision, 7)
        XCTAssertThrowsError(try reader.open(data, publishers: pins))
    }
}

extension FeedbackIntakeClientTests {
    /// Two independent synthetic receipts, their bucket prefixes and the actual publisher's third common snapshot.
    private struct FeedVector: Decodable {
        let pin: Data
        let keys: [Data]
        let prefixes: [String]
        struct Reward: Decodable {
            let publisher: Data
            let pin: Data
        }
        let reward: Reward
        struct Depth: Decodable {
            let publisher: Data
        }
        let depth: Depth
    }

    private func feedFixture(reward: Bool = false) throws -> (FeedVector, [[String: Any]]) {
        let data = try Data(contentsOf: repositoryRoot.appending(path: "intake/tests/feed-v1.json"))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let vector = try JSONDecoder().decode(FeedVector.self, from: data)
        if reward {
            let award = try XCTUnwrap(object["reward"] as? [String: Any])
            return (vector, [try XCTUnwrap(award["envelope"] as? [String: Any])])
        }
        let snapshot = try XCTUnwrap(object["snapshot"] as? [String: Any])
        return (vector, try XCTUnwrap(snapshot["envelopes"] as? [[String: Any]]))
    }
}

extension FeedbackIntakeClientTests {
    private func bucketPage(_ bucket: String, envelopes: [[String: Any]]) throws -> Data {
        try JSONSerialization.data(withJSONObject: ["bucket": bucket, "envelopes": envelopes], options: .withoutEscapingSlashes)
    }

    func testDefaultTransportReusesSessionAndBoundsChunkedResponses() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ChunkedResponseProtocol.self]
        let send = FeedbackClient.makeTransport(configuration: configuration)
        var request = URLRequest(url: URL(string: "https://intake.example.com/page")!)
        let (page, first) = try await send(request)
        XCTAssertEqual(page, Data(repeating: 1, count: FeedbackBuckets.pageLimit - 1) + Data([2]))
        for method in ["GET", "POST", "PUT", "OPTIONS"] {
            request.httpMethod = method
            var overflow = request
            overflow.url = URL(string: "https://intake.example.com/overflow")!
            try await expectInvalid { _ = try await send(overflow) }
            if method != "GET" {
                let (body, _) = try await send(request)
                XCTAssertEqual(body, Data(repeating: 1, count: 65_535) + Data([2]))
            }
        }
        // Task identifiers are unique within a session, even across a cancelled transfer.
        request.httpMethod = "GET"
        let (next, last) = try await send(request)
        XCTAssertEqual(next, page)
        XCTAssertNotEqual(first.value(forHTTPHeaderField: "X-Task-ID"), last.value(forHTTPHeaderField: "X-Task-ID"))
    }

    func testBucketResponseAllowsOnlyHostCaseDifferences() async throws {
        let endpoint = FeedbackEndpoint(origin: URL(string: "https://Intake.Example.com")!, appId: "xenon")
        let expected = "https://intake.example.com/v1/apps/xenon/buckets"
        for address in [expected, "https://other.example.com/v1/apps/xenon/buckets",
                        "https://intake.example.com/v1/apps/Xenon/buckets", expected + "?extra"] {
            let client = FeedbackClient(endpoint: endpoint) { _ in
                let response = HTTPURLResponse(url: URL(string: address)!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (try DepthPublisher.answer(4), response)
            }
            do {
                let buckets = try await client.feedbackBuckets(for: [], publishers: DepthPublisher.pins)
                XCTAssertEqual(address, expected)
                XCTAssertEqual(buckets.depth, 4)
            } catch let error as FeedbackRefusal {
                XCTAssertEqual(error, address == expected ? nil : .unavailable, address)
            }
        }
    }

    func testBucketResponseLimitsAndUnsolicitedRevalidation() async throws {
        let (vector, envelopes) = try feedFixture()
        let reader = try FeedbackUpdateReader(privateKey: vector.keys[0], appId: "xenon", after: 0)
        let prefix = vector.prefixes[0]
        func check(_ transport: RecordedTransport, expecting refusal: FeedbackRefusal?) async throws {
            let (client, _) = makeClient(transport: transport)
            do {
                let buckets = try await client.feedbackBuckets(for: [reader], publishers: DepthPublisher.pins)
                XCTAssertNil(refusal)
                XCTAssertEqual(buckets.depth, 24)
            } catch let error as FeedbackRefusal {
                XCTAssertEqual(error, refusal)
            }
        }
        for depth in [-1, 25] {
            try await check(RecordedTransport([
                { _ in (try DepthPublisher.answer(depth), 200, [:]) },
            ]), expecting: .invalid)
        }
        for status in [304, 503] {
            try await check(RecordedTransport([{ _ in (Data(), status, [:]) }]), expecting: .unavailable)
        }
        for (bucket, count) in [(vector.prefixes[1], 64), (prefix, 63), (prefix, 257), (prefix, 256)] {
            let page = try bucketPage(bucket, envelopes: Array(repeating: envelopes[0], count: count))
            // Even the over-count page must clear the independent byte limit.
            XCTAssertLessThanOrEqual(page.count, FeedbackBuckets.pageLimit)
            try await check(RecordedTransport([
                { _ in (try DepthPublisher.answer(24), 200, [:]) },
                { _ in (page, 200, [:]) },
            ]), expecting: count == 256 ? nil : .invalid)
        }
    }

    /// Bucket requests sent after a refused depth answer, or nil when the depth was accepted.
    private func bucketRequestsAfterRefusal(
        _ answer: Data, status: Int = 200, appId: String = "xenon", pins: [String: Data], previous: FeedbackBuckets? = nil
    ) async throws -> Int? {
        let transport = RecordedTransport([{ _ in (answer, status, ["ETag": #""d""#]) }, { _ in (Data(), 409, [:]) }])
        let endpoint = FeedbackEndpoint(origin: URL(string: "https://intake.example.com")!, appId: appId)
        let reader = try FeedbackUpdateReader(privateKey: feedFixture().0.keys[0], appId: appId, after: 0)
        do {
            _ = try await FeedbackClient(endpoint: endpoint, transport: transport.call)
                .feedbackBuckets(for: [reader], publishers: pins, previous: previous)
            XCTAssertEqual(transport.requests.last?.url?.lastPathComponent, "p100")
            return nil
        } catch let error as FeedbackRefusal {
            XCTAssertEqual(error, .invalid)
            return transport.requests.count - 1
        }
    }

    func testDepthThePublisherDidNotSignSendsNoBucketRequest() async throws {
        let (vector, _) = try feedFixture()
        let pins = ["first": vector.depth.publisher]
        let fixture = try Data(contentsOf: repositoryRoot.appending(path: "intake/tests/feed-v1.json"))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: fixture) as? [String: Any])
        let signed = try XCTUnwrap((object["depth"] as? [String: Any])?["answer"] as? [String: Any])
        func changing(_ field: String, to value: Any?) -> [String: Any] {
            var answer = signed
            answer[field] = value
            return answer
        }
        // The TypeScript publisher's own signature is accepted, and only as it was signed.
        let genuine = try JSONSerialization.data(withJSONObject: signed)
        let accepted = try await bucketRequestsAfterRefusal(genuine, pins: pins)
        XCTAssertNil(accepted)
        for (label, answer) in [
            ("unsigned", ["depth": 3]),
            ("no signature", changing("signature", to: nil)),
            ("inflated depth", changing("depth", to: 24)),
            ("another generation", changing("generation", to: 2)),
            ("unpinned key", changing("keyId", to: "next")),
            ("malformed signature", changing("signature", to: "AAAA")),
        ] {
            let sent = try await bucketRequestsAfterRefusal(JSONSerialization.data(withJSONObject: answer), pins: pins)
            XCTAssertEqual(sent, 0, label)
        }
        let wrongKey = try await bucketRequestsAfterRefusal(genuine, pins: ["first": vector.pin])
        XCTAssertEqual(wrongKey, 0)
        let otherApp = try await bucketRequestsAfterRefusal(genuine, appId: "other", pins: pins)
        XCTAssertEqual(otherApp, 0)
    }

    func testReplayedDepthOrWithdrawnPinSendsNoBucketRequest() async throws {
        let (client, _) = makeClient(transport: RecordedTransport([
            { _ in (try DepthPublisher.answer(3, generation: 5), 200, ["ETag": #""d""#]) },
        ]))
        let previous = try await client.feedbackBuckets(for: [], publishers: DepthPublisher.pins)
        for (generation, expected) in [(4, 0), (5, nil)] as [(UInt32, Int?)] {
            let replayed = try await bucketRequestsAfterRefusal(
                DepthPublisher.answer(3, generation: generation), pins: DepthPublisher.pins, previous: previous)
            XCTAssertEqual(replayed, expected, "generation \(generation)")
        }
        let revalidated = try await bucketRequestsAfterRefusal(Data(), status: 304, pins: DepthPublisher.pins, previous: previous)
        XCTAssertNil(revalidated)
        let withdrawn = try await bucketRequestsAfterRefusal(Data(), status: 304, pins: [:], previous: previous)
        XCTAssertEqual(withdrawn, 0)
    }

    func testDistinctBucketsOverlap() async throws {
        let (vector, _) = try feedFixture()
        let readers = try vector.keys.map { try FeedbackUpdateReader(privateKey: $0, appId: "xenon", after: 0) }
        let pair = RequestPair()
        func uncommitted(_ request: URLRequest) async -> (Data, Int, [String: String]) {
            await pair.meet()
            return (Data(), 409, [:])
        }
        let transport = RecordedTransport([
            { _ in (try DepthPublisher.answer(4), 200, [:]) }, uncommitted, uncommitted,
        ])
        let (client, _) = makeClient(transport: transport)
        _ = try await client.feedbackBuckets(for: readers + readers, publishers: DepthPublisher.pins)
        let overlapped = await pair.overlapped
        XCTAssertTrue(overlapped, "Both buckets must start before either returns")
        XCTAssertEqual(transport.requests.dropFirst().compactMap { $0.url?.lastPathComponent }.sorted(), ["p1000", "p1001"])
    }

    func testBucketReadersFetchOnlyTheirBucketsAndFollowDepthGrowth() async throws {
        let (vector, envelopes) = try feedFixture()
        let pins = ["first": vector.pin, "invalid": Data()]
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let readers = try vector.keys.map { try FeedbackUpdateReader(privateKey: $0, appId: "xenon", after: 1) }
        XCTAssertEqual(readers.map { $0.bucketPrefix(depth: 24) }, vector.prefixes)
        XCTAssertEqual(readers.map { $0.bucketPrefix(depth: 0) }, ["", ""])
        XCTAssertEqual(readers.map { $0.bucketPrefix(depth: 4) }, ["1000", "1001"])
        // A valid point reaches authenticated open even though the dummy ciphertext cannot pass it.
        let point = try P256.KeyAgreement.PublicKey(x963Representation: vector.pin)
        let dummy: [String: Any] = [
            "version": 1, "keyId": "first",
            "enc": point.x963Representation.base64EncodedString(),
            "ciphertext": Data(repeating: 0, count: 3072).base64EncodedString(),
        ]
        func page(_ bucket: String, _ real: [[String: Any]], tag: String) throws -> (Data, Int, [String: String]) {
            // Matching must skip a failed open before it can reach a genuine snapshot.
            let body = try bucketPage(bucket, envelopes: [dummy] + real + Array(repeating: dummy, count: 63 - real.count))
            return (body, 200, ["ETag": tag])
        }
        let firstPage = try page("1000", [envelopes[0]], tag: #""b1000""#)
        let secondPage = try page("1001", [envelopes[1]], tag: #""b1001""#)
        func growing(_ request: URLRequest) -> (Data, Int, [String: String]) {
            request.url?.lastPathComponent == "p1000" ? firstPage : (Data(), 409, [:])
        }
        func committed(_ request: URLRequest) -> (Data, Int, [String: String]) {
            request.url?.lastPathComponent == "p1000" ? (Data(), 304, [:]) : secondPage
        }
        let transport = RecordedTransport([
            // Depth 1: both receipts share bucket 1, fetched once.
            { _ in (try DepthPublisher.answer(1), 200, ["ETag": #""d1""#]) },
            { _ in try page("1", envelopes, tag: #""b1""#) },
            // Unchanged: both revalidate with 304.
            { _ in (Data(), 304, ["ETag": #""d1""#]) },
            { _ in (Data(), 304, ["ETag": #""b1""#]) },
            // Depth grows to 4 while followed; bucket 1001 is not committed yet.
            { _ in (try DepthPublisher.answer(4, generation: 2), 200, ["ETag": #""d4""#]) },
            growing, growing,
            // Next refresh: 1000 unchanged, 1001 committed.
            { _ in (Data(), 304, ["ETag": #""d4""#]) },
            committed, committed,
        ])
        let (client, _) = makeClient(transport: transport)
        var matched = readers
        let first = try await client.feedbackBuckets(for: readers, publishers: DepthPublisher.pins)
        XCTAssertEqual(first.depth, 1)
        for index in matched.indices {
            // The snapshot expires an hour before this; an expired match changes nothing.
            XCTAssertNil(matched[index].match(first, publishers: pins, now: now.addingTimeInterval(3600)))
            XCTAssertEqual(matched[index].revision, 1)
            let events = try XCTUnwrap(matched[index].match(first, publishers: pins, now: now))
            XCTAssertEqual(events.map(\.stage.rawValue), ["accepted", "resolved", "available", "available"])
            XCTAssertEqual(events.flatMap(\.channels).map { $0.note as String? }, [nil, "note-" + String(repeating: "1", count: 32)])
            XCTAssertEqual(matched[index].revision, 3)
        }
        var stranger = try FeedbackUpdateReader(privateKey: P256.KeyAgreement.PrivateKey().rawRepresentation, appId: "xenon", after: 0)
        XCTAssertNil(stranger.match(first, publishers: pins, now: now))

        let unchanged = try await client.feedbackBuckets(for: readers, publishers: DepthPublisher.pins, previous: first)
        for index in matched.indices { XCTAssertNil(matched[index].match(unchanged, publishers: pins, now: now)) }
        var fresh = readers[0]
        XCTAssertNotNil(fresh.match(unchanged, publishers: pins, now: now), "A 304 reuses the cached bucket")

        let grown = try await client.feedbackBuckets(for: readers, publishers: DepthPublisher.pins, previous: unchanged)
        XCTAssertEqual(grown.depth, 4)
        var a = readers[0], b = readers[1]
        XCTAssertEqual(try XCTUnwrap(a.match(grown, publishers: pins, now: now)).count, 4)
        XCTAssertNil(b.match(grown, publishers: pins, now: now), "An uncommitted bucket waits for the next refresh")
        let settled = try await client.feedbackBuckets(for: readers, publishers: DepthPublisher.pins, previous: grown)
        let events = await b.matchAsync(settled, publishers: pins, now: now)
        XCTAssertEqual(try XCTUnwrap(events).count, 4)
        XCTAssertEqual(b.revision, 3)

        // Preserve refresh order while allowing each pair of independent GETs to start in either order.
        var requests = transport.requests
        XCTAssertEqual(requests.count, 10)
        guard requests.count == 10 else { return }
        for range in [5...6, 8...9] {
            requests[range].sort { $0.url!.path < $1.url!.path }
        }
        XCTAssertEqual(requests.map { $0.url?.path }, [
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1",
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1",
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1000", "/v1/apps/xenon/buckets/p1001",
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1000", "/v1/apps/xenon/buckets/p1001",
        ])
        XCTAssertEqual(requests.map { $0.value(forHTTPHeaderField: "If-None-Match") }, [
            nil, nil, #""d1""#, #""b1""#, #""d1""#, nil, nil, #""d4""#, #""b1000""#, nil,
        ])
        for request in transport.requests {
            XCTAssertEqual(request.httpMethod, "GET")
            XCTAssertFalse(request.httpShouldHandleCookies)
            XCTAssertNil(request.httpBody)
            XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        }
    }
}

extension FeedbackIntakeClientTests {
    private func sealedEnvelope(
        publisher: P256.KeyAgreement.PrivateKey, recipient: P256.KeyAgreement.PublicKey,
        appId: String = "xenon", keyId: String = "first", revision: UInt32 = 1, payload: Data, padForBucket: Bool = false
    ) throws -> [String: Any] {
        var message = Data(#"{"revision":\#(revision),"payload":"\#(payload.base64EncodedString())"}"#.utf8)
        if padForBucket { message.append(Data(repeating: 0x20, count: 3056 - message.count)) }
        var sender = try HPKE.Sender(
            recipientKey: recipient, ciphersuite: .P256_SHA256_AES_GCM_256,
            info: Data("feedback-update/v1\n\(appId)\n\(keyId)".utf8), authenticatedBy: publisher
        )
        return [
            "version": 1, "keyId": keyId, "enc": sender.encapsulatedKey.base64EncodedString(),
            "ciphertext": try sender.seal(message).base64EncodedString(),
        ]
    }

    private func singleBucket(_ envelope: [String: Any], reader: FeedbackUpdateReader) async throws -> FeedbackBuckets {
        let page = try bucketPage("", envelopes: Array(repeating: envelope, count: 64))
        let (client, _) = makeClient(transport: RecordedTransport([
            { _ in (try DepthPublisher.answer(0), 200, [:]) }, { _ in (page, 200, [:]) },
        ]))
        return try await client.feedbackBuckets(for: [reader], publishers: DepthPublisher.pins)
    }

    func testContributorSnapshotRemainsReadableWithoutRewardSupport() async throws {
        let (vector, envelopes) = try feedFixture(reward: true)
        var reader = try FeedbackUpdateReader(privateKey: vector.keys[0], appId: "xenon", after: 0)
        let buckets = try await singleBucket(envelopes[0], reader: reader)
        let events = try XCTUnwrap(reader.match(buckets, publishers: ["first": vector.reward.publisher],
                                                now: Date(timeIntervalSince1970: 1_800_000_000)))
        XCTAssertEqual(events.last?.channels.map(\.channel), [.testflight, .store])
        XCTAssertEqual(reader.revision, 1)
    }

    func testContributorImportsPublisherProofOnceAndRestoresWithoutTheReceipt() async throws {
        let (vector, envelopes) = try feedFixture(reward: true)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var reader = try FeedbackUpdateReader(privateKey: vector.keys[0], appId: "xenon", after: 0)
        let buckets = try await singleBucket(envelopes[0], reader: reader)
        let pins = ["next": vector.reward.pin]
        let publishers = ["first": vector.reward.publisher]
        let result = await reader.matchAsync(buckets, publishers: publishers, contributorPins: pins, now: now)
        let grant = try XCTUnwrap(result?.contributor)
        XCTAssertEqual(grant.channels, [.testflight, .store])
        XCTAssertNil(reader.match(buckets, publishers: publishers, contributorPins: pins, now: now))
        XCTAssertEqual(FeedbackContributorGrant(restoring: grant.proof, pins: pins), grant)
        XCTAssertNil(FeedbackContributorGrant(restoring: grant.proof, pins: ["next": Data(repeating: 1, count: 32)]))
        for field in ["feedback-reward/v1", "xenon", "contributor", "testflight,store"] {
            let changed = grant.proof.replacingOccurrences(of: field, with: "store")
            XCTAssertNil(FeedbackContributorGrant(restoring: changed, pins: pins))
        }
    }

    func testContributorRejectsForeignOrMalformedProofWithoutLosingStatus() async throws {
        let (vector, envelopes) = try feedFixture(reward: true)
        var original = try FeedbackUpdateReader(privateKey: vector.keys[0], appId: "xenon", after: 0)
        let payload = try original.open(JSONSerialization.data(withJSONObject: envelopes[0]),
                                        publishers: ["first": vector.reward.publisher])
        var snapshot = try XCTUnwrap(JSONSerialization.jsonObject(with: payload) as? [String: Any])
        let proof = try XCTUnwrap(snapshot["contributor"] as? String)
        let publisher = P256.KeyAgreement.PrivateKey()
        let wrong = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        for (index, app, award, pin) in [
            (1, "xenon", proof as Any, vector.reward.pin),
            (0, "other", proof, vector.reward.pin),
            (0, "xenon", proof, wrong),
            (0, "xenon", proof.replacingOccurrences(of: "testflight,store", with: "store"), vector.reward.pin),
            (0, "xenon", 42, vector.reward.pin),
        ] {
            let recipient = try P256.KeyAgreement.PrivateKey(rawRepresentation: vector.keys[index])
            snapshot["contributor"] = award
            let envelope = try sealedEnvelope(publisher: publisher, recipient: recipient.publicKey, appId: app,
                                              payload: JSONSerialization.data(withJSONObject: snapshot), padForBucket: true)
            var reader = try FeedbackUpdateReader(privateKey: vector.keys[index], appId: app, after: 0)
            let buckets = try await singleBucket(envelope, reader: reader)
            let result = try XCTUnwrap(reader.match(buckets, publishers: ["first": publisher.publicKey.x963Representation],
                                                     contributorPins: ["next": pin], now: Date(timeIntervalSince1970: 1_800_000_000)))
            XCTAssertEqual(result.events.last?.stage, .available)
            XCTAssertNil(result.contributor)
            XCTAssertEqual(reader.revision, 1)
        }
    }

    func testUpdateReaderEnforcesWireAndAuthenticatedMessageBounds() throws {
        let publisher = P256.KeyAgreement.PrivateKey(), recipient = P256.KeyAgreement.PrivateKey()
        let keyId = String(repeating: "a", count: 30) + "-_"
        let pin = publisher.publicKey.x963Representation
        let payload = Data(repeating: 42, count: 4096)
        var reader = try FeedbackUpdateReader(privateKey: recipient.rawRepresentation, appId: "xenon", after: 0)
        func encoded(_ id: String, revision: UInt32 = 2, bytes: Data = Data(), encSize: Int? = nil) throws -> Data {
            var envelope = try sealedEnvelope(publisher: publisher, recipient: recipient.publicKey,
                                              keyId: id, revision: revision, payload: bytes)
            if let encSize { envelope["enc"] = Data(repeating: 0, count: encSize).base64EncodedString() }
            return try JSONSerialization.data(withJSONObject: envelope, options: .withoutEscapingSlashes)
        }
        func reject(_ data: Data, id: String, line: UInt = #line) {
            let before = reader.revision
            XCTAssertThrowsError(try reader.open(data, publishers: [id: pin]), line: line) {
                XCTAssertEqual($0 as? FeedbackRefusal, .invalid, line: line)
            }
            XCTAssertEqual(reader.revision, before, line: line)
        }
        for id in ["", "bad.id", keyId + "x"] {
            reject(try encoded(id), id: id)
        }
        for size in [64, 66] {
            reject(try encoded(keyId, encSize: size), id: keyId)
        }
        reject(try encoded(keyId, revision: 0), id: keyId)
        reject(try encoded(keyId, bytes: payload + Data([0])), id: keyId)
        var data = try encoded(keyId, bytes: payload)
        data.append(Data(repeating: 0x20, count: 8192 - data.count))
        reject(data + Data([0x20]), id: keyId)
        XCTAssertEqual(try reader.open(data, publishers: [keyId: pin]), payload)
        XCTAssertEqual(reader.revision, 2)
        reject(data, id: keyId)
        reject(try encoded(keyId, revision: 1), id: keyId)
    }

    func testMilestonesAcceptAMissingNoteAndResolvedButNothingMalformed() async throws {
        let publisher = P256.KeyAgreement.PrivateKey(), recipient = P256.KeyAgreement.PrivateKey()
        /// The event as the app would encode it again, or nil when the snapshot is ignored.
        func received(_ event: String) async throws -> NSDictionary? {
            let snapshot = Data(#"{"expiresAt":1800000001000,"events":[\#(event)]}"#.utf8)
            let envelope = try sealedEnvelope(publisher: publisher, recipient: recipient.publicKey,
                                              payload: snapshot, padForBucket: true)
            var reader = try FeedbackUpdateReader(privateKey: recipient.rawRepresentation, appId: "xenon", after: 0)
            let buckets = try await singleBucket(envelope, reader: reader)
            let events = reader.match(
                buckets, publishers: ["first": publisher.publicKey.x963Representation], now: Date(timeIntervalSince1970: 1_800_000_000)
            )
            return try events.map { try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode($0[0])) as? NSDictionary) }
        }
        let release = #""channel":"testflight","version":"1.2.0","build":"42""#
        let note = "note-" + String(repeating: "1", count: 32)
        for event in [
            #"{"stage":"available","channels":[{\#(release),"note":"\#(note)"}]}"#,
            #"{"stage":"available","channels":[{\#(release)}]}"#,
            #"{"stage":"resolved","channels":[]}"#,
        ] {
            let sent = try JSONSerialization.jsonObject(with: Data(event.utf8)) as? NSDictionary
            let decoded = try await received(event)
            XCTAssertEqual(decoded, sent, event)
        }
        for event in [
            #"{"stage":"available","channels":[{\#(release),"note":"note-1"}]}"#,
            #"{"stage":"available","channels":[{\#(release),"note":""}]}"#,
            #"{"stage":"available","channels":[]}"#,
            #"{"stage":"resolved","channels":[{\#(release)}]}"#,
            #"{"stage":"resolved","reason":"no_action","channels":[]}"#,
        ] {
            let decoded = try await received(event)
            XCTAssertNil(decoded, event)
        }
    }
}
