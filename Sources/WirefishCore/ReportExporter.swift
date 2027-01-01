import Foundation

public enum ExportError: Error, LocalizedError, Sendable {
    case tsharkFailed(String)

    public var errorDescription: String? {
        switch self {
        case .tsharkFailed(let detail):
            return "Export failed: \(detail)"
        }
    }
}

/// Saves full or filtered `.pcapng` captures and renders shareable Markdown incident reports.
public enum ReportExporter {
    /// Exports either the full capture (fast file copy) or a display-filtered `.pcapng` subset via `tshark`.
    /// When `comments` are provided with `editcapURL` and no display filter changes frame numbers,
    /// packet bookmarks/notes are embedded natively as `.pcapng` frame comments.
    public static func exportCapture(
        tsharkURL: URL,
        sourceURL: URL,
        destinationURL: URL,
        displayFilter: String?,
        comments: [Int: String] = [:],
        editcapURL: URL? = nil
    ) async throws {
        let trimmedFilter = displayFilter?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        try await Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            let destDir = destinationURL.deletingLastPathComponent()

            func replaceAtomically(from tempURL: URL) throws {
                if fm.fileExists(atPath: destinationURL.path) {
                    _ = try fm.replaceItemAt(destinationURL, withItemAt: tempURL)
                } else {
                    try fm.moveItem(at: tempURL, to: destinationURL)
                }
            }

            if trimmedFilter.isEmpty {
                let nonEmptyComments = comments.filter { !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
                if !nonEmptyComments.isEmpty, let editcapURL {
                    let tempOut = destDir.appendingPathComponent(".wirefish-tmp-\(UUID().uuidString).pcapng")
                    defer { try? fm.removeItem(at: tempOut) }

                    var args = ["-F", "pcapng", "--preserve-packet-comments"]
                    for (frame, note) in nonEmptyComments.sorted(by: { $0.key < $1.key }) {
                        args.append("-a")
                        args.append("\(frame):\(note)")
                    }
                    args.append(sourceURL.path)
                    args.append(tempOut.path)

                    let process = Process()
                    process.executableURL = editcapURL
                    process.arguments = args
                    let stderr = Pipe()
                    process.standardOutput = FileHandle.nullDevice
                    process.standardError = stderr
                    try process.run()
                    let errData = stderr.fileHandleForReading.readDataToEndOfFile()
                    process.waitUntilExit()

                    if process.terminationStatus != 0 {
                        let msg = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
                        throw ExportError.tsharkFailed(msg?.isEmpty == false ? msg! : "editcap exited with status \(process.terminationStatus)")
                    }
                    try replaceAtomically(from: tempOut)
                    return
                }

                if sourceURL.standardizedFileURL == destinationURL.standardizedFileURL {
                    return
                }
                let tempOut = destDir.appendingPathComponent(".wirefish-tmp-\(UUID().uuidString).pcapng")
                defer { try? fm.removeItem(at: tempOut) }
                try fm.copyItem(at: sourceURL, to: tempOut)
                try replaceAtomically(from: tempOut)
                return
            }

            let tempOut = destDir.appendingPathComponent(".wirefish-tmp-\(UUID().uuidString).pcapng")
            defer { try? fm.removeItem(at: tempOut) }

            let process = Process()
            process.executableURL = tsharkURL
            process.arguments = [
                "-r", sourceURL.path,
                "-Y", trimmedFilter,
                "-w", tempOut.path,
                "-F", "pcapng"
            ]
            let stderr = Pipe()
            process.standardOutput = FileHandle.nullDevice
            process.standardError = stderr
            try process.run()
            let errData = stderr.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()

            if process.terminationStatus != 0 {
                let msg = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
                throw ExportError.tsharkFailed(msg?.isEmpty == false ? msg! : "tshark exited with status \(process.terminationStatus)")
            }
            try replaceAtomically(from: tempOut)
        }.value
    }

    /// Generates a plain-English Markdown incident report for an `ActivityStory`,
    /// optionally anonymizing IPv4 (RFC 5737) and IPv6 (RFC 3849) addresses.
    public static func generateIncidentReport(
        story: ActivityStory,
        packets: [PacketSummary],
        explanation: ExplanationResult,
        anonymizeIPs: Bool,
        includeDiagram: Bool = true,
        bookmarks: [Int: String] = [:]
    ) -> String {
        let storyPackets = packets
            .filter { story.packetNumbers.contains($0.number) }
            .sorted { $0.number < $1.number }

        var reportRedactions: [String] = []
        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(story.totalBytes), countStyle: .file)
        var lines: [String] = []
        let safeTitle = AIRedactionBuilder.redactSensitiveText(story.title, redactions: &reportRedactions)
        lines.append("# Wirefish Incident Report: \(safeTitle)")
        lines.append("")
        lines.append("- **Health:** \(story.healthSummary) (\(story.health.badgeLabel))")
        if let proc = story.processName, !proc.isEmpty {
            lines.append("- **App:** \(proc)")
        }
        lines.append("- **Protocol:** \(story.protocolBadge)\(story.isEncrypted ? " (Encrypted)" : (story.isPlaintextRisk ? " (Unencrypted)" : ""))")
        lines.append("- **Traffic:** \(story.packetNumbers.count) packets · \(sizeText) · \(story.durationMilliseconds) ms")
        if story.retransmissionCount > 0 {
            let pct = String(format: "%.1f%%", Double(story.retransmissionCount) / Double(max(1, story.packetNumbers.count)) * 100.0)
            lines.append("- **Retransmissions:** \(story.retransmissionCount) (~\(pct))")
        }
        if story.duplicateAckCount > 0 {
            lines.append("- **Duplicate ACKs:** \(story.duplicateAckCount)")
        }
        if story.resetCount > 0 {
            lines.append("- **TCP Resets:** \(story.resetCount)")
        }
        if story.dnsErrorCount > 0 {
            lines.append("- **DNS Errors:** \(story.dnsErrorCount)")
        }
        if story.httpErrorCount > 0 {
            lines.append("- **HTTP Errors (4xx/5xx):** \(story.httpErrorCount)")
        }
        lines.append("- **Wireshark Filter:** `\(story.displayFilter)`")
        lines.append("")
        lines.append("## Plain-English Summary")
        lines.append(AIRedactionBuilder.redactSensitiveText(story.plainEnglishNarrative, redactions: &reportRedactions))
        lines.append("")
        lines.append("## Diagnosis")
        lines.append(AIRedactionBuilder.redactSensitiveText(explanation.contextualDetails, redactions: &reportRedactions))
        lines.append("")
        if !storyPackets.isEmpty {
            lines.append("## Packet Timeline (first \(min(25, storyPackets.count)) of \(storyPackets.count))")
            lines.append("| # | Time | From → To | Protocol | Summary |")
            lines.append("|---|------|-----------|----------|---------|")
            for pkt in storyPackets.prefix(25) {
                let timeStr = String(format: "%.3fs", pkt.timeRelative)
                let scrubbed = AIRedactionBuilder.redactSensitiveText(pkt.humanSummary, redactions: &reportRedactions)
                let summary = scrubbed.replacingOccurrences(of: "|", with: "\\|")
                lines.append("| \(pkt.number) | \(timeStr) | \(pkt.resolvedSource) → \(pkt.resolvedDestination) | \(pkt.protocolName) | \(summary) |")
            }
        }

        if includeDiagram {
            let diagramDoc = ActivityDiagramBuilder.buildForStory(
                story: story,
                allPackets: packets,
                bookmarks: bookmarks,
                options: DiagramOptions(
                    kind: .sequence,
                    scope: .selectedStory,
                    labelStyle: .plainEnglish,
                    anonymizeIPs: anonymizeIPs,
                    collapseRepeatedData: true,
                    includeBookmarks: !bookmarks.isEmpty,
                    maxSteps: 30
                )
            )
            lines.append("")
            lines.append("## Activity Diagram")
            lines.append(MermaidDiagramRenderer.renderMarkdownBlock(diagramDoc))
        }

        let report = lines.joined(separator: "\n")
        return anonymizeIPs ? anonymizeAddresses(in: report) : report
    }

    public static func anonymizeAddresses(in text: String) -> String {
        var anonymizer = IPAnonymizer()
        return anonymizer.anonymize(text)
    }
}

/// Deterministic, stateful IPv4/IPv6 anonymizer using RFC 5737 / RFC 3849 documentation blocks
/// with `Darwin.inet_pton` validation and sentence-punctuation-safe lookaheads.
public struct IPAnonymizer: Sendable {
    private var ipv4Map: [String: String] = [:]
    private var ipv6Map: [String: String] = [:]
    private var nextV4 = 1
    private var nextV6 = 1

    public init() {}

    public mutating func anonymize(_ text: String) -> String {
        var output = text

        // 1. Replace IPv6 addresses first (handles compressed forms like ::1, fe80::, ::ffff:10.0.0.1)
        // in forward order of appearance so numbering is deterministic across strings.
        if let regex = try? NSRegularExpression(pattern: #"(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?![0-9a-f:]|\.\d)"#) {
            let matches = regex.matches(in: output, range: NSRange(output.startIndex..., in: output))
            var replacements: [(Range<String.Index>, String)] = []
            for match in matches {
                guard let range = Range(match.range, in: output) else { continue }
                let ip = String(output[range])
                let lower = ip.lowercased()
                if lower.hasPrefix("2001:db8::") || ip == "::" || !ip.contains(":") { continue }
                // Skip MAC addresses (6 colon-separated 2-char hex pairs)
                let colons = ip.filter { $0 == ":" }.count
                let segments = ip.split(separator: ":")
                if colons == 5 && segments.count == 6 && segments.allSatisfy({ $0.count == 2 }) {
                    continue
                }
                guard LocalNetworkContext.isValidIPv6(ip) else { continue }
                let replacement: String
                if let existing = ipv6Map[lower] {
                    replacement = existing
                } else {
                    let created = "2001:db8::\(nextV6)"
                    nextV6 += 1
                    ipv6Map[lower] = created
                    replacement = created
                }
                replacements.append((range, replacement))
            }
            for (range, replacement) in replacements.reversed() {
                output.replaceSubrange(range, with: replacement)
            }
        }

        // 2. Replace valid IPv4 addresses deterministically in forward order using RFC 5737 doc blocks.
        if let regex = try? NSRegularExpression(pattern: #"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9]|\.\d)"#) {
            let matches = regex.matches(in: output, range: NSRange(output.startIndex..., in: output))
            var replacements: [(Range<String.Index>, String)] = []
            for match in matches {
                guard let range = Range(match.range, in: output) else { continue }
                let ip = String(output[range])
                if ip.hasPrefix("192.0.2.") { continue }
                guard LocalNetworkContext.isValidIPv4(ip) else { continue }
                let replacement: String
                if let existing = ipv4Map[ip] {
                    replacement = existing
                } else {
                    let created: String
                    if nextV4 <= 254 {
                        created = "192.0.2.\(nextV4)"
                    } else if nextV4 <= 508 {
                        created = "198.51.100.\(nextV4 - 254)"
                    } else {
                        created = "203.0.113.\(min(254, nextV4 - 508))"
                    }
                    nextV4 += 1
                    ipv4Map[ip] = created
                    replacement = created
                }
                replacements.append((range, replacement))
            }
            for (range, replacement) in replacements.reversed() {
                output.replaceSubrange(range, with: replacement)
            }
        }

        return output
    }
}

/// Extracts and replaces the trailing Wireshark field token for `sharkd` autocomplete.
public enum FilterCompletionHelper {
    public static func extractTrailingToken(from filter: String) -> (token: String, range: Range<String.Index>)? {
        guard !filter.isEmpty else { return nil }
        // Must end with a field character (letter, digit, _, ., -)
        guard let last = filter.last, isFieldChar(last) else { return nil }

        var start = filter.endIndex
        while start > filter.startIndex {
            let prev = filter.index(before: start)
            if isFieldChar(filter[prev]) {
                start = prev
            } else {
                break
            }
        }

        let token = String(filter[start..<filter.endIndex])
        guard token.count >= 2, let first = token.first, first.isLetter else {
            return nil
        }
        return (token, start..<filter.endIndex)
    }

    public static func replacingTrailingToken(in filter: String, with field: String) -> String {
        guard let match = extractTrailingToken(from: filter) else {
            return filter + field
        }
        var copy = filter
        copy.replaceSubrange(match.range, with: field)
        return copy
    }

    private static func isFieldChar(_ ch: Character) -> Bool {
        ch.isLetter || ch.isNumber || ch == "." || ch == "_" || ch == "-"
    }
}
