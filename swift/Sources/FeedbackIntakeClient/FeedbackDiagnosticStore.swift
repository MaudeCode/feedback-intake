import Foundation
import os
#if os(iOS)
import MetricKit
#endif

/// Stores only allowlisted MetricKit diagnostic summaries (`binaryUUID + offset` stacks), never raw payloads.
public final class FeedbackDiagnosticStore: Sendable {
    public static let shared = FeedbackDiagnosticStore(
        directory: URL.applicationSupportDirectory.appending(path: "FeedbackDiagnostics", directoryHint: .isDirectory)
    )

    public static let maximumCount = 10
    public static let maximumAge: TimeInterval = 14 * 86_400
    public static let maximumBytes = 2 * 1_024 * 1_024

    private let directory: URL
    // One store owns the directory. Keep only entries that survived retention and persistence.
    private let cache = OSAllocatedUnfairLock<[Entry]?>(initialState: nil)
    private static let timestamp = Date.ISO8601FormatStyle()
    private static let fractionalTimestamp = Date.ISO8601FormatStyle(includingFractionalSeconds: true)

    /// Reuse one instance per directory. Entries are loaded once, then updated by this store.
    public init(directory: URL) {
        self.directory = directory
    }

    public struct Entry: Equatable, Sendable {
        public let id: String
        public let report: FeedbackDiagnosticReport
        public let end: Date
        public let data: Data
    }

    public func recent(now: Date = .now) -> [Entry] {
        cache.withLock { entries in
            if let entries, entries.last.map({ $0.end >= now.addingTimeInterval(-Self.maximumAge) }) ?? true {
                return entries
            }
            return retain([], now: now, cache: &entries)
        }
    }

    /// Load and prune diagnostics away from the caller's actor.
    public func recentAsync(now: Date = .now) async -> [Entry] {
        recent(now: now)
    }

    public func record(_ reports: [FeedbackDiagnosticReport], now: Date = .now) {
        cache.withLock { _ = retain(reports, now: now, cache: &$0) }
    }

    private func parseISO8601(_ value: String) -> Date? {
        // Older Foundation versions require an explicit fractional-seconds style.
        (try? Self.timestamp.parse(value))
            ?? (try? Self.fractionalTimestamp.parse(value))
    }

    private func load(complete: inout Bool) -> [Entry] {
        let files: [URL]
        do {
            files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        } catch {
            complete = (error as? CocoaError)?.code == .fileReadNoSuchFile
            return []
        }
        let decoder = JSONDecoder()
        var entries: [Entry] = []
        for file in files where file.pathExtension == "json" {
            guard let data = try? Data(contentsOf: file) else {
                complete = false
                continue
            }
            guard let report = try? decoder.decode(FeedbackDiagnosticReport.self, from: data),
                  let end = parseISO8601(report.end) else {
                try? FileManager.default.removeItem(at: file)
                continue
            }
            let id = file.deletingPathExtension().lastPathComponent
            entries.append(Entry(id: id, report: report, end: end, data: data))
        }
        return entries
    }

    private func retain(_ reports: [FeedbackDiagnosticReport], now: Date, cache: inout [Entry]?) -> [Entry] {
        // Retry transient file protection failures on the next access instead of caching an empty store.
        var complete = true
        let current = cache ?? load(complete: &complete)
        let cutoff = now.addingTimeInterval(-Self.maximumAge)
        let existingIDs = Set(current.map(\.id))
        var entries: [String: Entry] = [:]
        for entry in current where entry.end >= cutoff { entries[entry.id] = entry }
        let encoder = JSONEncoder.feedbackCanonical()
        for report in reports {
            guard let end = parseISO8601(report.end),
                  end >= cutoff,
                  let data = try? encoder.encode(report),
                  data.count + 2 <= Self.maximumBytes
            else {
                continue
            }
            let id = data.feedbackSHA256Hex
            entries[id] = Entry(id: id, report: report, end: end, data: data)
        }

        let ordered = entries.values.sorted {
            $0.end == $1.end ? $0.id < $1.id : $0.end > $1.end
        }
        // Account for JSON array brackets and comma separators in the 2 MiB wire budget.
        var bytes = 1
        var retained: [Entry] = []
        for entry in ordered.prefix(Self.maximumCount) {
            bytes += entry.data.count + 1
            guard bytes <= Self.maximumBytes else { break }
            retained.append(entry)
        }
        let keptIDs = Set(retained.map(\.id))
        for id in existingIDs.subtracting(keptIDs) {
            try? FileManager.default.removeItem(at: reportURL(id))
        }

        if !keptIDs.isSubset(of: existingIDs) {
            let ready = prepareDirectory()
            retained = retained.filter { existingIDs.contains($0.id) || (ready && write($0)) }
        }
        cache = complete ? retained : nil
        return retained
    }

    private func reportURL(_ id: String) -> URL {
        directory.appending(path: "\(id).json")
    }

    private func prepareDirectory() -> Bool {
        do {
            var targetDir = directory
            try FileManager.default.createDirectory(at: targetDir, withIntermediateDirectories: true)
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try targetDir.setResourceValues(values)
            return true
        } catch {
            return false
        }
    }

    private func write(_ entry: Entry) -> Bool {
        do {
            #if os(iOS)
            try entry.data.write(to: reportURL(entry.id), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            #else
            try entry.data.write(to: reportURL(entry.id), options: .atomic)
            #endif
            return true
        } catch {
            return false
        }
    }
}

public extension FeedbackDiagnosticReport {
    /// Projects Apple's `MXCallStackTree` JSON down to allowlisted `binaryUUID + offset` frames.
    static func project(kind: Kind, start: Date, end: Date, build: String, stackTree: Data) -> Self {
        let document = (try? JSONSerialization.jsonObject(with: stackTree)) as? [String: Any]
        let tree = document?["callStackTree"] as? [String: Any]
        let stacks = tree?["callStacks"] as? [[String: Any]] ?? []
        let attributed = stacks.filter { $0["threadAttributed"] as? Bool == true }
        let roots = (attributed + stacks.filter { $0["threadAttributed"] as? Bool != true })
            .flatMap { $0["callStackRootFrames"] as? [[String: Any]] ?? [] }
        var pending = Array(roots.reversed())
        var frames: [String] = []
        while frames.count < 8_192, let frame = pending.popLast() {
            if let rawUUID = frame["binaryUUID"] as? String,
               let uuid = UUID(uuidString: rawUUID),
               let offset = frame["offsetIntoBinaryTextSegment"] as? UInt64
            {
                frames.append("\(uuid.uuidString) + \(offset)")
            }
            if let children = frame["subFrames"] as? [[String: Any]] {
                pending.append(contentsOf: children.reversed())
            }
        }
        let safeBuild = !build.isEmpty && build.utf8.count <= 64
            && build.utf8.allSatisfy { $0 == 46 || (48...57).contains($0) }
        return Self(
            kind: kind,
            start: start.ISO8601Format(),
            end: end.ISO8601Format(),
            build: safeBuild ? build : "unknown",
            frames: frames
        )
    }
}

#if os(iOS)
public extension FeedbackDiagnosticStore {
    @MainActor
    static func startCollection() {
        MXMetricManager.shared.add(MetricKitSubscriber.shared)
        Task.detached(priority: .utility) { _ = shared.recent() }
    }
}

private final class MetricKitSubscriber: NSObject, MXMetricManagerSubscriber, Sendable {
    static let shared = MetricKitSubscriber()

    nonisolated func didReceive(_ payloads: [MXDiagnosticPayload]) {
        for payload in payloads {
            func project(_ diagnostic: MXDiagnostic, kind: FeedbackDiagnosticReport.Kind, stack: MXCallStackTree) -> FeedbackDiagnosticReport {
                .project(
                    kind: kind,
                    start: payload.timeStampBegin,
                    end: payload.timeStampEnd,
                    build: diagnostic.metaData.applicationBuildVersion,
                    stackTree: stack.jsonRepresentation()
                )
            }
            let reports = (payload.crashDiagnostics ?? []).map { project($0, kind: .crash, stack: $0.callStackTree) }
                + (payload.hangDiagnostics ?? []).map { project($0, kind: .hang, stack: $0.callStackTree) }
                + (payload.cpuExceptionDiagnostics ?? []).map { project($0, kind: .cpuException, stack: $0.callStackTree) }
                + (payload.diskWriteExceptionDiagnostics ?? []).map { project($0, kind: .diskWrite, stack: $0.callStackTree) }
            FeedbackDiagnosticStore.shared.record(reports)
        }
    }
}
#endif
