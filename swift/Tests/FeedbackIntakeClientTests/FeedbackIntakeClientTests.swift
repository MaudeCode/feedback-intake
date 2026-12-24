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
            return Data("assertion-\(keyId)".utf8)
        }
    }
}

private final class RecordedTransport: @unchecked Sendable {
    private let lock = NSLock()
    private var handlers: [(URLRequest) throws -> (Data, Int, [String: String])]
    var requests: [URLRequest] = []

    init(_ handlers: [(URLRequest) throws -> (Data, Int, [String: String])]) {
        self.handlers = handlers
    }

    func call(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let handler = lock.withLock { () -> ((URLRequest) throws -> (Data, Int, [String: String])) in
            requests.append(request)
            precondition(!handlers.isEmpty, "Unexpected request: \(request.httpMethod ?? "?") \(request.url?.path ?? "?")")
            return handlers.removeFirst()
        }
        let (data, status, headers) = try handler(request)
        let response = HTTPURLResponse(
            url: request.url ?? URL(string: "https://intake.example.com")!,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: headers
        )!
        return (data, response)
    }
}

final class FeedbackIntakeClientTests: XCTestCase {
    func testAcceptancePreservesFollowDecision() throws {
        let wire = Data(#"{"reportId":"abcdefgh1234","follow":"accepted"}"#.utf8)
        let response = try JSONDecoder().decode(FeedbackAcceptedResponse.self, from: wire)
        let forwarded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(response)) as? [String: String]
        XCTAssertEqual(forwarded?["follow"], "accepted")
    }

    func testEndpointParsingAndPaths() {
        XCTAssertNil(FeedbackEndpoint.parse(origin: nil, appId: "xenon"))
        XCTAssertNil(FeedbackEndpoint.parse(origin: "", appId: "xenon"))
        XCTAssertNil(FeedbackEndpoint.parse(origin: "http://insecure.example.com", appId: "xenon"))
        XCTAssertNil(FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "UPPER"))

        let endpoint = FeedbackEndpoint.parse(origin: " https://intake.example.com ", appId: "xenon")
        XCTAssertEqual(endpoint?.feedbackPath, "/v1/apps/xenon/feedback")
        XCTAssertEqual(endpoint?.challengePath, "/v1/apps/xenon/attest/challenge")
        XCTAssertEqual(endpoint?.registerPath, "/v1/apps/xenon/attest/register")
        XCTAssertEqual(
            endpoint?.attachmentPath(reportId: "rep-123", index: 0),
            "/v1/apps/xenon/feedback/rep-123/attachments/0"
        )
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

    func testImagePreparerDownsamplesAndStripsExifMetadata() throws {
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

        XCTAssertNil(FeedbackImagePreparer.prepare(Data("not-an-image".utf8)))
    }

    func testDeliverRegistersKeyRetriesOnceAndUploadsAttachments() async throws {
        let endpoint = try XCTUnwrap(FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "xenon"))
        let device = FakeDeviceAttestation()
        let keyStore = InMemoryKeyStore()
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

        let client = FeedbackClient(endpoint: endpoint, transport: transport.call)
        let attestor = FeedbackAttestor(device: device, client: client, keyStore: keyStore)
        let outcome = await client.deliver(body: body, attachments: [imageBytes, Data("1234".utf8)], attestor: attestor)

        guard case .confirmed(let confirmation) = outcome else {
            return XCTFail("Expected confirmed delivery, got \(outcome)")
        }
        XCTAssertEqual(confirmation.reportId, "abcdef1234567890")
        XCTAssertEqual(confirmation.reference, "abcdef12")
        XCTAssertEqual(confirmation.droppedAttachments, 1)
        XCTAssertEqual(device.generatedKeys, ["key-1"])
        XCTAssertEqual(device.attestedHashes, [Data("chal-1".utf8).feedbackSHA256])
        let expectedClientData = "POST\n/v1/apps/xenon/feedback\n\(body.feedbackSHA256.feedbackBase64URL)"
        XCTAssertEqual(device.assertedHashes.count, 2)
        XCTAssertEqual(device.assertedHashes[0], Data(expectedClientData.utf8).feedbackSHA256)
    }

    func testUnverifiedForgetsKeyAndRateLimitParsesRetryAfter() async throws {
        let endpoint = try XCTUnwrap(FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "xenon"))
        let device = FakeDeviceAttestation()
        let keyStore = InMemoryKeyStore()
        keyStore.set("stale-key", forKey: "feedbackAttestKey.xenon.intake.example.com")

        let transport = RecordedTransport([
            { _ in (Data(#"{"error":"unauthorized"}"#.utf8), 401, [:]) },
            { _ in (Data(#"{"challenge":"chal-2"}"#.utf8), 200, [:]) },
            { _ in (Data(#"{"status":"registered"}"#.utf8), 200, [:]) },
            { _ in (Data(#"{"error":"rate_limited"}"#.utf8), 429, ["Retry-After": "120"]) },
        ])
        let client = FeedbackClient(endpoint: endpoint, transport: transport.call)
        let attestor = FeedbackAttestor(device: device, client: client, keyStore: keyStore)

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

    func testDiagnosticStoreProjectsAllowlistedFramesAndEnforcesRetention() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appending(path: "FeedbackDiagnosticStoreTests-\(UUID().uuidString)", directoryHint: .isDirectory)
        defer { try? FileManager.default.removeItem(at: tempDir) }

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

        let store = FeedbackDiagnosticStore(directory: tempDir)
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

private final class ReceiptVault: FeedbackReceiptStore, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Data] = [:]
    func read(_ key: String) -> Data? { lock.withLock { values[key] } }
    func insertIfAbsent(_ data: Data, for key: String) {
        lock.withLock { if values[key] == nil { values[key] = data } }
    }
    func remove(_ key: String) { lock.withLock { values[key] = nil } }
}

extension FeedbackIntakeClientTests {
    private func followClient(_ transport: RecordedTransport) -> (FeedbackClient, FeedbackAttestor) {
        let endpoint = FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "xenon")!
        let client = FeedbackClient(endpoint: endpoint, transport: transport.call)
        let keys = InMemoryKeyStore()
        keys.set("attested", forKey: "feedbackAttestKey.xenon.intake.example.com")
        return (client, FeedbackAttestor(device: FakeDeviceAttestation(), client: client, keyStore: keys))
    }

    func testReceiptSurvivesLostResponsePartialUploadAndRelaunch() async throws {
        let store = ReceiptVault()
        let image = Data("photo".utf8)
        let payload = FeedbackSubmissionPayload(kind: .bug, title: "First", body: "Detail", client: .init(),
            attachments: [.init(contentType: "image/jpeg", bytes: image.count, sha256: image.feedbackSHA256Hex)])
        let first = RecordedTransport([
            { _ in (Data(), 204, ["X-Feedback-Follow": "1"]) },
            { _ in throw URLError(.timedOut) },
            { _ in (Data(#"{"reportId":"abcdefgh123","follow":"accepted","attachments":[{"index":0,"status":"accepted","uploadToken":"token"}]}"#.utf8), 202, [:]) },
            { _ in throw URLError(.networkConnectionLost) },
        ])
        let (client, attestor) = followClient(first)
        guard case .unconfirmed = await client.deliverFollowing(payload, attachments: [image], attestor: attestor, store: store)
        else { return XCTFail("An interrupted upload must be retryable") }
        let body = try XCTUnwrap(first.requests[1].httpBody)
        XCTAssertEqual(first.requests[2].httpBody, body)
        let retry = RecordedTransport([
            { _ in (Data(#"{"reportId":"abcdefgh123","follow":"accepted","attachments":[{"index":0,"status":"stored"}]}"#.utf8), 202, [:]) },
        ])
        let (relaunched, newAttestor) = followClient(retry)
        guard case .confirmed(let result) = await relaunched.deliverFollowing(payload, attachments: [image], attestor: newAttestor, previouslyUnconfirmed: true, store: store)
        else { return XCTFail("Retry failed") }
        XCTAssertEqual(result.follow, .accepted)
        XCTAssertEqual(result.reference, "abcdefgh")
        XCTAssertEqual(retry.requests[0].httpBody, body)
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
        let (relaunched, newAttestor) = followClient(retry)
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
        let (client, attestor) = followClient(transport)
        let payload = FeedbackSubmissionPayload(kind: .other, title: "Old", body: "Report", client: .init())
        guard case .confirmed(let result) = await client.deliverFollowing(payload, attachments: [], attestor: attestor, store: ReceiptVault())
        else { return XCTFail("Legacy intake failed") }
        XCTAssertEqual(transport.requests[1].httpBody, payload.encoded())
        XCTAssertEqual(result.follow, .unsupported)
    }
}

extension FeedbackIntakeClientTests {
    func testAuthenticatedServerVectorAndRotation() throws {
        struct Vector: Decodable {
            let publisher: Data
            let recipientPrivate: Data
        }
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let fixture = try Data(contentsOf: root.appending(path: "intake/tests/update-v1.json"))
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
    }

    private func feedFixture() throws -> (FeedVector, [[String: Any]]) {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appending(path: "intake/tests/feed-v1.json"))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let snapshot = try XCTUnwrap(object["snapshot"] as? [String: Any])
        return (try JSONDecoder().decode(FeedVector.self, from: data), try XCTUnwrap(snapshot["envelopes"] as? [[String: Any]]))
    }
}

extension FeedbackIntakeClientTests {
    func testBucketReadersFetchOnlyTheirBucketsAndFollowDepthGrowth() async throws {
        let (vector, envelopes) = try feedFixture()
        let pins = ["first": vector.pin]
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let readers = try vector.keys.map { try FeedbackUpdateReader(privateKey: $0, appId: "xenon", after: 1) }
        XCTAssertEqual(readers.map { $0.bucketPrefix(depth: 24) }, vector.prefixes)
        XCTAssertEqual(readers.map { $0.bucketPrefix(depth: 0) }, ["", ""])
        XCTAssertEqual(readers.map { $0.bucketPrefix(depth: 4) }, ["1000", "1001"])
        let dummy: [String: Any] = [
            "version": 1, "keyId": "first",
            "enc": Data((0..<65).map { _ in UInt8.random(in: 0...255) }).base64EncodedString(),
            "ciphertext": Data((0..<3072).map { _ in UInt8.random(in: 0...255) }).base64EncodedString(),
        ]
        func page(_ bucket: String, _ real: [[String: Any]], tag: String) throws -> (Data, Int, [String: String]) {
            let body: [String: Any] = ["bucket": bucket, "envelopes": real + Array(repeating: dummy, count: 64 - real.count)]
            return (try JSONSerialization.data(withJSONObject: body), 200, ["ETag": tag])
        }
        let transport = RecordedTransport([
            // Depth 1: both receipts share bucket 1, fetched once.
            { _ in (Data(#"{"depth":1}"#.utf8), 200, ["ETag": #""d1""#]) },
            { _ in try page("1", envelopes, tag: #""b1""#) },
            // Unchanged: both revalidate with 304.
            { _ in (Data(), 304, ["ETag": #""d1""#]) },
            { _ in (Data(), 304, ["ETag": #""b1""#]) },
            // Depth grows to 4 while followed; bucket 1001 is not committed yet.
            { _ in (Data(#"{"depth":4}"#.utf8), 200, ["ETag": #""d4""#]) },
            { _ in try page("1000", [envelopes[0]], tag: #""b1000""#) },
            { _ in (Data("{}".utf8), 409, [:]) },
            // Next refresh: 1000 unchanged, 1001 committed.
            { _ in (Data(), 304, ["ETag": #""d4""#]) },
            { _ in (Data(), 304, ["ETag": #""b1000""#]) },
            { _ in try page("1001", [envelopes[1]], tag: #""b1001""#) },
        ])
        let (client, _) = followClient(transport)
        var matched = readers
        let first = try await client.feedbackBuckets(for: readers)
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

        let unchanged = try await client.feedbackBuckets(for: readers, previous: first)
        for index in matched.indices { XCTAssertNil(matched[index].match(unchanged, publishers: pins, now: now)) }
        var fresh = readers[0]
        XCTAssertNotNil(fresh.match(unchanged, publishers: pins, now: now), "A 304 reuses the cached bucket")

        let grown = try await client.feedbackBuckets(for: readers, previous: unchanged)
        XCTAssertEqual(grown.depth, 4)
        var a = readers[0], b = readers[1]
        XCTAssertEqual(try XCTUnwrap(a.match(grown, publishers: pins, now: now)).count, 4)
        XCTAssertNil(b.match(grown, publishers: pins, now: now), "An uncommitted bucket waits for the next refresh")
        let settled = try await client.feedbackBuckets(for: readers, previous: grown)
        XCTAssertEqual(try XCTUnwrap(b.match(settled, publishers: pins, now: now)).count, 4)

        XCTAssertEqual(transport.requests.map { $0.url?.path }, [
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1",
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1",
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1000", "/v1/apps/xenon/buckets/p1001",
            "/v1/apps/xenon/buckets", "/v1/apps/xenon/buckets/p1000", "/v1/apps/xenon/buckets/p1001",
        ])
        XCTAssertEqual(transport.requests.map { $0.value(forHTTPHeaderField: "If-None-Match") }, [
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
    func testMilestonesAcceptAMissingNoteAndResolvedButNothingMalformed() async throws {
        let publisher = P256.KeyAgreement.PrivateKey(), recipient = P256.KeyAgreement.PrivateKey()
        /// The event as the app would encode it again, or nil when the snapshot is ignored.
        func received(_ event: String) async throws -> NSDictionary? {
            let snapshot = Data(#"{"expiresAt":1800000001000,"events":[\#(event)]}"#.utf8)
            let message = Data(#"{"revision":1,"payload":"\#(snapshot.base64EncodedString())"}"#.utf8)
            var sender = try HPKE.Sender(
                recipientKey: recipient.publicKey, ciphersuite: .P256_SHA256_AES_GCM_256,
                info: Data("feedback-update/v1\nxenon\nfirst".utf8), authenticatedBy: publisher
            )
            let sealed = try sender.seal(message + Data(repeating: 0x20, count: 3056 - message.count))
            let envelope: [String: Any] = [
                "version": 1, "keyId": "first", "enc": sender.encapsulatedKey.base64EncodedString(),
                "ciphertext": sealed.base64EncodedString(),
            ]
            let page = try JSONSerialization.data(withJSONObject: ["bucket": "", "envelopes": Array(repeating: envelope, count: 64)])
            let (client, _) = followClient(RecordedTransport([
                { _ in (Data(#"{"depth":0}"#.utf8), 200, [:]) }, { _ in (page, 200, [:]) },
            ]))
            var reader = try FeedbackUpdateReader(privateKey: recipient.rawRepresentation, appId: "xenon", after: 0)
            let buckets = try await client.feedbackBuckets(for: [reader])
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
