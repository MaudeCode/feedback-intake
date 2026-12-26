import Foundation
import ImageIO
import UniformTypeIdentifiers

public enum FeedbackImageFormat: String, Codable, Equatable, Sendable {
    case jpeg = "image/jpeg"
    case png = "image/png"

    public var fileExtension: String {
        switch self {
        case .jpeg: "jpg"
        case .png: "png"
        }
    }

    var utTypeIdentifier: CFString {
        switch self {
        case .jpeg: UTType.jpeg.identifier as CFString
        case .png: UTType.png.identifier as CFString
        }
    }
}

/// Metadata for a prepared image staged beside the user's draft.
public struct PreparedFeedbackImage: Codable, Equatable, Identifiable, Sendable {
    public let id: UUID
    public let contentType: String
    public let bytes: Int
    public let sha256: String

    public init(id: UUID = UUID(), contentType: String, bytes: Int, sha256: String) {
        self.id = id
        self.contentType = contentType
        self.bytes = bytes
        self.sha256 = sha256
    }

    public var fileName: String {
        let ext = (FeedbackImageFormat(rawValue: contentType) ?? .jpeg).fileExtension
        return "\(id.uuidString).\(ext)"
    }

    public var manifest: FeedbackAttachmentManifest {
        FeedbackAttachmentManifest(contentType: contentType, bytes: bytes, sha256: sha256)
    }
}

/// Downsamples and re-encodes images from pixels alone so no EXIF, GPS, TIFF, or XMP metadata survives.
public enum FeedbackImagePreparer: Sendable {
    public static let maxPixelSize = 2_560
    public static let maxBytes = 10_000_000

    /// Downsample away from the caller's actor.
    public static func prepareAsync(
        _ data: Data,
        format: FeedbackImageFormat = .jpeg,
        maxPixelSize: Int = maxPixelSize,
        maxBytes: Int = maxBytes,
        jpegQuality: Double = 0.8
    ) async -> (image: PreparedFeedbackImage, data: Data)? {
        prepare(data, format: format, maxPixelSize: maxPixelSize, maxBytes: maxBytes, jpegQuality: jpegQuality)
    }

    public static func prepare(
        _ data: Data,
        format: FeedbackImageFormat = .jpeg,
        maxPixelSize: Int = maxPixelSize,
        maxBytes: Int = maxBytes,
        jpegQuality: Double = 0.8
    ) -> (image: PreparedFeedbackImage, data: Data)? {
        guard let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary),
              let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, [
                  kCGImageSourceCreateThumbnailFromImageAlways: true,
                  kCGImageSourceCreateThumbnailWithTransform: true,
                  kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
              ] as CFDictionary)
        else {
            return nil
        }

        let output = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(output, format.utTypeIdentifier, 1, nil) else {
            return nil
        }

        let properties: CFDictionary? = switch format {
        case .jpeg:
            [kCGImageDestinationLossyCompressionQuality: jpegQuality] as CFDictionary
        case .png:
            nil
        }
        CGImageDestinationAddImage(destination, cgImage, properties)
        guard CGImageDestinationFinalize(destination), output.length > 0, output.length <= maxBytes else {
            return nil
        }

        let encoded = Data(referencing: output)
        let prepared = PreparedFeedbackImage(
            contentType: format.rawValue,
            bytes: encoded.count,
            sha256: encoded.feedbackSHA256Hex
        )
        return (prepared, encoded)
    }
}
