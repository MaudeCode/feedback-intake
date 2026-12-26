import CryptoKit
import Foundation

/// Namespace marker for the centralized feedback intake Swift client.
@available(*, deprecated, message: "Unused bootstrap marker; scheduled for removal in the next major release.")
public enum FeedbackIntakeModule {
    public static let apiVersion = "v1"
}

/// The intake's report `kind`: bug, feature request, or general/other.
public enum FeedbackKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case bug
    case feature
    case other

    public var id: String { rawValue }

    public var label: String {
        switch self {
        case .bug: "Bug"
        case .feature: "Feature request"
        case .other: "Other"
        }
    }
}

/// Allowlisted MetricKit diagnostic summary safe to attach to feedback reports.
public struct FeedbackDiagnosticReport: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Equatable, Sendable {
        case crash
        case hang
        case cpuException
        case diskWrite
    }

    public let kind: Kind
    public let start: String
    public let end: String
    public let build: String
    public let frames: [String]

    public init(kind: Kind, start: String, end: String, build: String, frames: [String]) {
        self.kind = kind
        self.start = start
        self.end = end
        self.build = build
        self.frames = frames
    }
}

/// Client metadata included in `POST /v1/apps/{appId}/feedback`.
public struct FeedbackClientMetadata: Codable, Equatable, Sendable {
    public var platform: String
    public var appVersion: String?
    public var osVersion: String?
    public var deviceModel: String?
    public var diagnosticReports: [FeedbackDiagnosticReport]?

    public init(
        platform: String = "ios",
        appVersion: String? = nil,
        osVersion: String? = nil,
        deviceModel: String? = nil,
        diagnosticReports: [FeedbackDiagnosticReport]? = nil
    ) {
        self.platform = platform
        self.appVersion = appVersion
        self.osVersion = osVersion
        self.deviceModel = deviceModel
        self.diagnosticReports = diagnosticReports
    }
}

/// Manifest entry for an image attachment uploaded after report admission.
public struct FeedbackAttachmentManifest: Codable, Equatable, Sendable {
    public var contentType: String
    public let bytes: Int
    public let sha256: String

    public init(contentType: String, bytes: Int, sha256: String) {
        self.contentType = contentType
        self.bytes = bytes
        self.sha256 = sha256
    }
}

/// Wire payload for `POST /v1/apps/{appId}/feedback`.
///
/// Omit `installId` only for an app whose intake config sets `anonymousVerifiedReports`, and only after
/// that intake is deployed: the intake accepts reports without it for App Attest verified iOS
/// submissions to such an app and still requires it everywhere else.
public struct FeedbackSubmissionPayload: Codable, Equatable, Sendable {
    public let requestId: String
    public let installId: String?
    public let kind: FeedbackKind
    public let title: String
    public let body: String
    public let client: FeedbackClientMetadata
    public let diagnostics: String?
    public let attachments: [FeedbackAttachmentManifest]?

    public init(
        requestId: UUID = UUID(),
        installId: UUID? = nil,
        kind: FeedbackKind,
        title: String,
        body: String,
        client: FeedbackClientMetadata,
        diagnostics: String? = nil,
        attachments: [FeedbackAttachmentManifest]? = nil
    ) {
        self.requestId = requestId.uuidString.lowercased()
        self.installId = installId?.uuidString.lowercased()
        self.kind = kind
        self.title = title
        self.body = body
        self.client = client
        self.diagnostics = diagnostics
        self.attachments = attachments?.isEmpty == true ? nil : attachments
    }

    public func encoded() -> Data {
        (try? JSONEncoder.feedbackCanonical().encode(self)) ?? Data()
    }
}

internal extension JSONEncoder {
    static func feedbackCanonical() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}

/// Per-attachment decision returned by the intake upon accepting a report.
public struct FeedbackAdmission: Codable, Equatable, Sendable {
    public let index: Int
    public let status: String
    public let uploadToken: String?
    public let reason: String?

    public init(index: Int, status: String, uploadToken: String? = nil, reason: String? = nil) {
        self.index = index
        self.status = status
        self.uploadToken = uploadToken
        self.reason = reason
    }
}

/// A missing decision from a legacy intake is distinct from an explicit opt-out.
public enum FeedbackFollowStatus: String, Codable, Sendable {
    case accepted, unsupported, withoutFollow
}

/// Response body returned by `POST /v1/apps/{appId}/feedback` on HTTP 202.
public struct FeedbackAcceptedResponse: Codable, Equatable, Sendable {
    public let reportId: String
    public let attachments: [FeedbackAdmission]?

    public let follow: FeedbackFollowStatus?

    public init(reportId: String, attachments: [FeedbackAdmission]? = nil, follow: FeedbackFollowStatus? = nil) {
        self.follow = follow
        self.reportId = reportId
        self.attachments = attachments
    }
}

/// A definitive refusal from the intake: nothing was stored, so the client must not auto-retry.
public enum FeedbackRefusal: Error, Equatable, Sendable {
    case invalid
    case unverified
    case unavailable
    case conflict
    case rateLimited(seconds: Int?)
}

/// Confirmation shown to the user once the intake accepted the report.
public struct FeedbackConfirmation: Equatable, Sendable {
    public let reportId: String
    public let reference: String
    public let droppedAttachments: Int

    public let follow: FeedbackFollowStatus

    public init(reportId: String, droppedAttachments: Int = 0, follow: FeedbackFollowStatus = .withoutFollow) {
        self.follow = follow
        self.reportId = reportId
        self.reference = String(reportId.prefix(8))
        self.droppedAttachments = droppedAttachments
    }
}

/// Outcome of a single delivery attempt (including one automatic retry on unknown failures).
public enum FeedbackDeliveryOutcome: Sendable {
    case confirmed(FeedbackConfirmation)
    case conflict
    case refused(FeedbackRefusal, unconfirmed: Bool)
    case unconfirmed(Error)
}

public extension String {
    /// Whole characters up to `limit` UTF-16 code units, matching JavaScript's `String.length`.
    func utf16Prefix(_ limit: Int) -> String {
        var count = 0
        var end = startIndex
        while end < endIndex {
            let next = index(after: end)
            count += self[end..<next].utf16.count
            guard count <= limit else { break }
            end = next
        }
        return String(self[..<end])
    }
}

public extension Data {
    var feedbackSHA256Hex: String {
        SHA256.hash(data: self).map { String(format: "%02x", $0) }.joined()
    }

    var feedbackSHA256: Data {
        Data(SHA256.hash(data: self))
    }

    var feedbackBase64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
