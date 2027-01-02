import CryptoExtras
import CryptoKit
import Foundation
import os
import XCTest
@testable import FeedbackIntakeClient

/// Answers like the intake: it signs blinded tokens with its issuer key and accepts each token for one report.
private final class TokenIntake: Sendable {
    typealias SigningKey = _RSA.BlindSigning.PrivateKey<SHA384>

    struct State {
        var requests: [URLRequest] = []
        var spent: [String: Data] = [:]
        /// Replaces the answer to the next report. `nil` inside loses the response after the report was filed.
        var nextReport: [Int?] = []
    }

    static let endpoint = FeedbackEndpoint.parse(origin: "https://intake.example.com", appId: "xenon")!
    let state = OSAllocatedUnfairLock(initialState: State())
    private let signingKey: SigningKey

    init(signingKey: SigningKey) {
        self.signingKey = signingKey
    }

    var client: FeedbackClient {
        FeedbackClient(endpoint: Self.endpoint) { [self] request in try respond(to: request) }
    }

    func requests(_ path: String) -> [URLRequest] {
        state.withLock { $0.requests.filter { $0.url?.path == path } }
    }

    var spentTokens: [String] {
        requests(Self.endpoint.feedbackPath).compactMap { $0.value(forHTTPHeaderField: "X-Feedback-Token") }
    }

    private func respond(to request: URLRequest) throws -> (Data, HTTPURLResponse) {
        state.withLock { $0.requests.append(request) }
        let (status, body): (Int, Data)
        switch request.url?.path {
        case Self.endpoint.challengePath: (status, body) = (200, Data(#"{"challenge":"challenge"}"#.utf8))
        case Self.endpoint.registerPath: (status, body) = (200, Data())
        case Self.endpoint.tokensPath: (status, body) = (200, try sign(XCTUnwrap(request.httpBody)))
        default: (status, body) = (try file(request), Data(#"{"reportId":"accepted"}"#.utf8))
        }
        return (body, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!)
    }

    private func sign(_ body: Data) throws -> Data {
        let request = try JSONDecoder().decode([String: Either].self, from: body)
        let signatures = try XCTUnwrap(request["blindedMessages"]?.list).map {
            try signingKey.blindSignature(for: $0).rawRepresentation
        }
        return try JSONEncoder().encode(["blindSignatures": signatures])
    }

    private func file(_ request: URLRequest) throws -> Int {
        let token = request.value(forHTTPHeaderField: "X-Feedback-Token") ?? ""
        return try state.withLock { state in
            let scripted = state.nextReport.isEmpty ? 202 : state.nextReport.removeFirst()
            if let scripted, scripted != 202 { return scripted }
            if let report = state.spent[token], report != request.httpBody { return 401 }
            state.spent[token] = request.httpBody
            guard let scripted else { throw URLError(.networkConnectionLost) }
            return scripted
        }
    }

    private enum Either: Decodable {
        case text(String), blobs([Data])

        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            self = try (try? container.decode([Data].self)).map(Either.blobs) ?? .text(container.decode(String.self))
        }

        var list: [Data]? { if case .blobs(let list) = self { list } else { nil } }
    }
}

final class FeedbackTokenTests: XCTestCase {
    private struct Vector: Decodable {
        let issuerPrivateKey: Data
        let issuerPublicKey: Data
    }

    private struct Fixture: Decodable {
        let token: String
    }

    private static func fixture<T: Decodable>(_ name: String) throws -> T {
        let file = URL(filePath: #filePath).deletingLastPathComponent()
            .appending(path: "../../../intake/tests/\(name).json")
        return try JSONDecoder().decode(T.self, from: Data(contentsOf: file))
    }

    private let vector: Vector = try! fixture("rfc9578-type2")
    private let device = FakeDeviceAttestation()
    private let store = InMemoryKeyStore()

    private func signingKey() throws -> TokenIntake.SigningKey {
        try .init(derRepresentation: vector.issuerPrivateKey, parameters: .RSABSSA_SHA384_PSS_Deterministic)
    }

    private func attestor(_ client: FeedbackClient) throws -> FeedbackAttestor {
        FeedbackAttestor(device: device, client: client, keyStore: store,
                         tokenIssuer: try FeedbackTokenIssuer(publicKey: vector.issuerPublicKey))
    }

    private func deliver(_ report: String, _ client: FeedbackClient, _ attestor: FeedbackAttestor) async -> FeedbackDeliveryOutcome {
        await client.deliver(body: Data(#"{"title":"\#(report)"}"#.utf8), attachments: [], attestor: attestor)
    }

    private func assertConfirmed(_ outcome: FeedbackDeliveryOutcome, line: UInt = #line) {
        guard case .confirmed = outcome else { return XCTFail("Unexpected delivery: \(outcome)", line: line) }
    }

    func testReportsSpendTokensFetchedAheadInWholeBatches() async throws {
        let intake = TokenIntake(signingKey: try signingKey())
        let client = intake.client
        let attestor = try attestor(client)
        let tokensPath = TokenIntake.endpoint.tokensPath
        let feedbackPath = TokenIntake.endpoint.feedbackPath

        try await attestor.refillTokens()
        XCTAssertEqual(intake.requests(tokensPath).count, 1)
        XCTAssertEqual(intake.requests(tokensPath).first?.value(forHTTPHeaderField: "X-Feedback-Key-Id"), "key-1")
        for index in 0..<5 { assertConfirmed(await deliver("\(index)", client, attestor)) }
        try await attestor.refillTokens()
        XCTAssertEqual(intake.requests(tokensPath).count, 1, "five tokens are still enough")
        assertConfirmed(await deliver("5", client, attestor))
        XCTAssertEqual(intake.requests(tokensPath).count, 1, "a report never triggers a refill")
        try await attestor.refillTokens()
        XCTAssertEqual(intake.requests(tokensPath).count, 2)

        for request in intake.requests(feedbackPath) {
            XCTAssertNil(request.value(forHTTPHeaderField: "X-Feedback-Key-Id"))
            XCTAssertNil(request.value(forHTTPHeaderField: "X-Feedback-Assertion"))
        }
        let spent = intake.spentTokens
        XCTAssertEqual(Set(spent).count, 6)

        // Each token is the published key's signature over the app's challenge. The intake's own test accepts
        // the recorded token, so equal constant fields mean the two sides build the same message.
        let recorded = try XCTUnwrap(Data(base64URL: (Self.fixture("token-v1") as Fixture).token))
        let publicKey = try signingKey().publicKey
        for value in spent {
            let token = try XCTUnwrap(Data(base64URL: value))
            XCTAssertEqual(token.count, recorded.count)
            XCTAssertEqual(token.prefix(2), recorded.prefix(2))
            XCTAssertEqual(token[34..<98], recorded[34..<98])
            XCTAssertTrue(publicKey.isValidSignature(
                .init(rawRepresentation: token[98...]), for: publicKey.prepare(token.prefix(98))
            ))
        }
    }

    func testAnotherIssuerKeyIsRefusedBeforeAnythingIsSent() async throws {
        // A key signs only numbers below its modulus, and a blinded message can be anything below the pinned one.
        // The modulus is followed by the five bytes of the public exponent.
        let pinnedModulus = vector.issuerPublicKey.suffix(261).prefix(256)
        var other: TokenIntake.SigningKey
        repeat {
            other = try .init(keySize: .bits2048, parameters: .RSABSSA_SHA384_PSS_Deterministic)
        } while (try? other.blindSignature(for: pinnedModulus)) == nil
        let intake = TokenIntake(signingKey: other)
        let client = intake.client
        let outcome = await deliver("one", client, try attestor(client))
        guard case .refused(.unavailable, unconfirmed: false) = outcome else {
            return XCTFail("Unexpected delivery: \(outcome)")
        }
        XCTAssertEqual(intake.requests(TokenIntake.endpoint.tokensPath).count, 1)
        XCTAssertTrue(intake.requests(TokenIntake.endpoint.feedbackPath).isEmpty)
    }

    func testARetryKeepsItsTokenAndNoOtherReportReusesIt() async throws {
        let intake = TokenIntake(signingKey: try signingKey())
        let client = intake.client
        // Both automatic attempts file the report and lose the response.
        intake.state.withLock { $0.nextReport = [nil, nil] }
        guard case .unconfirmed = await deliver("one", client, try attestor(client)) else {
            return XCTFail("Expected an unconfirmed delivery")
        }
        // A new attestor stands for a relaunch. An edited report is a different report.
        let relaunched = try attestor(client)
        assertConfirmed(await deliver("edited", client, relaunched))
        assertConfirmed(await deliver("one", client, relaunched))
        let spent = intake.spentTokens
        guard spent.count == 4 else { return XCTFail("Expected four attempts with a token, got \(spent.count)") }
        XCTAssertEqual(Set([spent[0], spent[1], spent[3]]).count, 1)
        XCTAssertNotEqual(spent[2], spent[0])
    }

    func testARefusedTokenIsReplacedWithoutRegisteringAgain() async throws {
        let intake = TokenIntake(signingKey: try signingKey())
        let client = intake.client
        let attestor = try attestor(client)
        intake.state.withLock { $0.nextReport = [401] }
        guard case .refused(.unverified, unconfirmed: false) = await deliver("one", client, attestor) else {
            return XCTFail("Expected a refused token")
        }
        assertConfirmed(await deliver("one", client, attestor))
        XCTAssertEqual(Set(intake.spentTokens).count, 2)
        XCTAssertEqual(intake.requests(TokenIntake.endpoint.registerPath).count, 1)
    }

    func testAnInstallationIDNeverTravelsWithAToken() async throws {
        let intake = TokenIntake(signingKey: try signingKey())
        let client = intake.client
        let payload = FeedbackSubmissionPayload(
            installId: UUID(), kind: .bug, title: "Title", body: "Body", client: FeedbackClientMetadata()
        )
        let outcome = await client.deliver(body: payload.encoded(), attachments: [], attestor: try attestor(client))
        guard case .refused(.invalid, unconfirmed: false) = outcome else {
            return XCTFail("Unexpected delivery: \(outcome)")
        }
        XCTAssertTrue(intake.state.withLock { $0.requests.isEmpty })
    }
}

private extension Data {
    init?(base64URL: String) {
        let text = base64URL.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        self.init(base64Encoded: text.padding(toLength: (text.count + 3) / 4 * 4, withPad: "=", startingAt: 0))
    }
}
