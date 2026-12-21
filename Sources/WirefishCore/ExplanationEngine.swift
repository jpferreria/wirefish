import Foundation

/// Protocol designed so Wirefish can pair today's instant Offline Guide
/// with an optional AI Deep Diagnosis provider in v2.
public protocol ExplanationProvider: Sendable {
    var providerName: String { get }
    func explain(packet: PacketSummary) -> ExplanationResult
    func explain(treeNode: ProtocolTreeNode, in packet: PacketSummary?) -> ExplanationResult
    func explain(story: ActivityStory) -> ExplanationResult
    func explain(port: Int) -> ExplanationResult
}

private struct KnowledgeCatalog: Decodable, Sendable {
    struct ProtocolEntry: Decodable, Sendable {
        let title: String
        let tldr: String
        let details: String
        let analogy: String?
        let suggestedFilter: String?
    }

    struct FieldEntry: Decodable, Sendable {
        let title: String
        let tldr: String
        let details: String
        let analogy: String?
    }

    struct PortEntry: Decodable, Sendable {
        let service: String
        let summary: String
        let encrypted: Bool
    }

    let protocols: [String: ProtocolEntry]
    let fields: [String: FieldEntry]
    let ports: [String: PortEntry]
}

/// Instant, zero-latency, 100% offline explainer driven by `knowledge_base.json`
/// and live packet field interpolation.
public final class OfflineExplanationEngine: ExplanationProvider, @unchecked Sendable {
    public let providerName = "Wirefish Offline Guide"
    private let catalog: KnowledgeCatalog

    public init() {
        if let url = Bundle.module.url(forResource: "knowledge_base", withExtension: "json"),
           let data = try? Data(contentsOf: url),
           let decoded = try? JSONDecoder().decode(KnowledgeCatalog.self, from: data) {
            self.catalog = decoded
        } else {
            self.catalog = KnowledgeCatalog(protocols: [:], fields: [:], ports: [:])
        }
    }

    public func explain(packet: PacketSummary) -> ExplanationResult {
        // 1. Check high-signal diagnostic conditions first.
        if packet.isRetransmission {
            let field = catalog.fields["tcp.analysis.retransmission"]
            return ExplanationResult(
                title: field?.title ?? "Packet Retry (TCP Retransmission)",
                tldr: "Your network didn't confirm the previous packet in time, so \(packet.resolvedSource) sent it again.",
                contextualDetails: "Packet #\(packet.number) between \(packet.resolvedSource) and \(packet.resolvedDestination) is a retry. \(field?.details ?? "")",
                analogy: field?.analogy,
                health: .warning,
                healthBadgeText: "Retry / Possible Lag",
                wiresharkTerm: "tcp.analysis.retransmission",
                suggestedFilter: "tcp.analysis.retransmission",
                providerName: providerName
            )
        }

        if let flags = packet.tcpFlags?.uppercased(), flags.contains("R") {
            let field = catalog.fields["tcp.flags.reset"]
            return ExplanationResult(
                title: field?.title ?? "Connection Abruptly Closed (TCP Reset)",
                tldr: "\(packet.resolvedSource) abruptly hung up on \(packet.resolvedDestination) instead of closing politely.",
                contextualDetails: "A TCP Reset (`RST`) flag was set on packet #\(packet.number)\(portPhrase(for: packet)). \(field?.details ?? "")",
                analogy: field?.analogy,
                health: .error,
                healthBadgeText: "Connection Reset",
                wiresharkTerm: "tcp.flags.reset == 1",
                suggestedFilter: "tcp.flags.reset == 1",
                providerName: providerName
            )
        }

        if let rcode = packet.dnsRcode, rcode != 0 {
            let domain = packet.dnsQuery ?? "that domain"
            let meaning = rcode == 3 ? "that website name does not exist (NXDOMAIN)" : "the DNS server returned error code \(rcode)"
            return ExplanationResult(
                title: "Website Lookup Failed (DNS Error)",
                tldr: "Your Mac asked for `\(domain)`, and the DNS server replied that \(meaning).",
                contextualDetails: "DNS lookups normally return code `0` (No Error). Here, packet #\(packet.number) failed with `rcode \(rcode)`.",
                analogy: "Like dialing directory assistance and hearing 'There is no listing under that name.'",
                health: .error,
                healthBadgeText: "Lookup Failed",
                wiresharkTerm: "dns.flags.rcode == \(rcode)",
                suggestedFilter: "dns.flags.rcode != 0",
                providerName: providerName
            )
        }

        if packet.protocolName.uppercased() == "HTTP" {
            let target = (packet.httpHost ?? packet.resolvedDestination) + (packet.httpURI ?? "")
            let tldr: String
            if let method = packet.httpMethod {
                tldr = "\(packet.resolvedSource) sent an unencrypted `\(method)` web request to `\(target)`."
            } else if let code = packet.httpStatusCode {
                tldr = "\(packet.resolvedSource) sent an unencrypted web reply (`HTTP \(code)`) back to \(packet.resolvedDestination)."
            } else {
                tldr = "This packet carries readable, unencrypted web traffic between \(packet.resolvedSource) and \(packet.resolvedDestination)."
            }
            return ExplanationResult(
                title: "Unencrypted Web Traffic (HTTP)",
                tldr: tldr,
                contextualDetails: "Unlike HTTPS (port 443), plain HTTP (port 80) does not scramble its contents. Anyone capturing Wi-Fi packets can read URLs and data inside.",
                analogy: catalog.protocols["HTTP"]?.analogy,
                health: .caution,
                healthBadgeText: "Unencrypted",
                wiresharkTerm: "http",
                suggestedFilter: "http && !tls",
                providerName: providerName
            )
        }

        if let sni = packet.tlsSNI {
            return ExplanationResult(
                title: "Starting Encrypted HTTPS Connection",
                tldr: "\(packet.resolvedSource) is setting up a private encrypted tunnel specifically to `\(sni)`.",
                contextualDetails: "In packet #\(packet.number), the TLS Client Hello advertises Server Name Indication (SNI) `\(sni)` on port \(packet.destinationPort ?? 443) so the server sends the right security certificate.",
                analogy: catalog.protocols["TLS"]?.analogy,
                health: .normal,
                healthBadgeText: "Encrypted",
                wiresharkTerm: "tls.handshake.extensions_server_name == \"\(sni)\"",
                suggestedFilter: "tls.handshake.extensions_server_name",
                providerName: providerName
            )
        }

        // 2. Fallback to protocol lookup with real packet endpoints interpolated.
        let protoKey = packet.protocolName.uppercased()
        if let entry = catalog.protocols[protoKey] ?? catalog.protocols[protoKey.replacingOccurrences(of: ".", with: "")] {
            return ExplanationResult(
                title: entry.title,
                tldr: "\(entry.tldr) (Between \(packet.resolvedSource) and \(packet.resolvedDestination).)",
                contextualDetails: "\(entry.details)\n\nIn packet #\(packet.number): \(packet.humanSummary)\(portPhrase(for: packet)).",
                analogy: entry.analogy,
                health: packet.severity,
                healthBadgeText: packet.severity.badgeLabel,
                wiresharkTerm: entry.suggestedFilter ?? packet.protocolName.lowercased(),
                suggestedFilter: entry.suggestedFilter,
                providerName: providerName
            )
        }

        // 3. Universal intelligent fallback so no packet is ever unexplained.
        return ExplanationResult(
            title: "\(packet.protocolName) Packet (#\(packet.number))",
            tldr: packet.humanSummary,
            contextualDetails: "Sent from \(packet.resolvedSource) to \(packet.resolvedDestination) (\(packet.length) bytes)\(portPhrase(for: packet)).",
            analogy: nil,
            health: packet.severity,
            healthBadgeText: packet.severity.badgeLabel,
            wiresharkTerm: packet.protocolName.lowercased(),
            suggestedFilter: packet.protocolName.lowercased(),
            providerName: providerName
        )
    }

    public func explain(treeNode: ProtocolTreeNode, in packet: PacketSummary?) -> ExplanationResult {
        let rawKey = (treeNode.fieldKey ?? "").lowercased()
        let packetSuffix = packet.map { " in packet #\($0.number)" } ?? ""

        // Exact match on field key, then parent prefix match (e.g. `tcp.flags.reset` -> `tcp.flags` -> `tcp`)
        if let matched = findBestFieldMatch(for: rawKey) {
            let health: PacketSeverity
            if rawKey.contains("reset") || treeNode.severity == "error" {
                health = .error
            } else if rawKey.contains("retransmission") || rawKey.contains("duplicate_ack") || treeNode.severity == "warn" {
                health = .warning
            } else {
                health = packet?.severity ?? .normal
            }

            return ExplanationResult(
                title: matched.entry.title,
                tldr: matched.entry.tldr,
                contextualDetails: "Observed value\(packetSuffix): \"\(treeNode.label)\".\n\n\(matched.entry.details)",
                analogy: matched.entry.analogy,
                health: health,
                healthBadgeText: health.badgeLabel,
                wiresharkTerm: treeNode.filterExpression ?? matched.key,
                suggestedFilter: treeNode.filterExpression ?? matched.key,
                providerName: providerName
            )
        }

        // Check protocol table if top-level node matches a protocol name
        if let protoEntry = catalog.protocols[rawKey.uppercased()] {
            return ExplanationResult(
                title: protoEntry.title,
                tldr: protoEntry.tldr,
                contextualDetails: "Observed layer\(packetSuffix): \"\(treeNode.label)\".\n\n\(protoEntry.details)",
                analogy: protoEntry.analogy,
                health: packet?.severity ?? .normal,
                healthBadgeText: (packet?.severity ?? .normal).badgeLabel,
                wiresharkTerm: treeNode.filterExpression ?? rawKey,
                suggestedFilter: protoEntry.suggestedFilter,
                providerName: providerName
            )
        }

        // Smart heuristic fallback for any of Wireshark's 250,000+ dissector fields.
        let cleanTitle = humanizeNodeLabel(treeNode.label)
        let prefix = rawKey.split(separator: ".").first.map { String($0).uppercased() } ?? "Protocol"
        return ExplanationResult(
            title: cleanTitle,
            tldr: "A \(prefix) detail recorded in this packet: \"\(treeNode.label)\".",
            contextualDetails: "This field comes from Wireshark's \(prefix) dissector\(packetSuffix). You can filter for packets with this exact value using the filter expression below.",
            analogy: nil,
            health: treeNode.severity == "error" ? .error : (treeNode.severity == "warn" ? .warning : .normal),
            healthBadgeText: treeNode.severity == "error" ? "Error" : (treeNode.severity == "warn" ? "Warning" : "Field Detail"),
            wiresharkTerm: treeNode.filterExpression ?? (rawKey.isEmpty ? nil : rawKey),
            suggestedFilter: treeNode.filterExpression ?? (rawKey.isEmpty ? nil : rawKey),
            providerName: providerName
        )
    }

    public func explain(story: ActivityStory) -> ExplanationResult {
        let protoKey = story.protocolBadge.uppercased()
        let protoEntry = catalog.protocols[protoKey]
        let packetCount = max(1, story.packetNumbers.count)
        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(story.totalBytes), countStyle: .file)

        let encryptionNote = story.isEncrypted
            ? "This conversation is encrypted, keeping its contents private."
            : (story.isPlaintextRisk
                ? "Caution: this traffic is unencrypted, so anyone on the same network could read it."
                : "This is standard local/control traffic.")

        // Rich root-cause diagnosis when concrete problems exist
        if story.resetCount > 0 {
            let retryPhrase = story.retransmissionCount > 0
                ? " Before dropping, \(story.retransmissionCount) packet(s) also had to be retried."
                : ""
            return ExplanationResult(
                title: story.title,
                tldr: story.plainEnglishNarrative,
                contextualDetails: "Wirefish saw \(story.resetCount) abrupt TCP Reset (`RST`) packet(s) across \(packetCount) total packets (\(sizeText) over \(story.durationMilliseconds) ms).\(retryPhrase)\n\nResets usually happen when a server port is closed, a firewall drops the connection, or an app cancels a request mid-flight.",
                analogy: "Like someone slamming the phone down mid-sentence instead of saying goodbye.",
                health: .error,
                healthBadgeText: story.healthSummary,
                wiresharkTerm: story.displayFilter,
                suggestedFilter: "(\(story.displayFilter)) && tcp.flags.reset == 1",
                providerName: providerName
            )
        }

        if story.retransmissionCount > 0 {
            let pct = Double(story.retransmissionCount) / Double(packetCount) * 100.0
            let pctFormatted = String(format: "%.1f%%", pct)
            let severityHint: String
            if pct >= 8.0 {
                severityHint = "That is heavy packet loss — usually caused by weak Wi-Fi signal, interference, or a congested router."
            } else if pct >= 2.0 {
                severityHint = "That is moderate packet loss — you may notice brief pauses, slower loads, or buffering."
            } else {
                severityHint = "A small number of retries (<2%) is normal on Wi-Fi and TCP recovers automatically."
            }
            let dupAckNote = story.duplicateAckCount > 0
                ? " The receiver also sent \(story.duplicateAckCount) duplicate ACK(s) while waiting for missing pieces."
                : ""

            return ExplanationResult(
                title: story.title,
                tldr: story.plainEnglishNarrative,
                contextualDetails: "\(story.retransmissionCount) of \(packetCount) packets (~\(pctFormatted) packet loss) had to be resent.\(dupAckNote) \(severityHint)\n\n\(encryptionNote) Total transferred: \(sizeText) over \(story.durationMilliseconds) ms.",
                analogy: "Repeating yourself on a crackly phone call because the other person didn't hear your last sentence.",
                health: story.health,
                healthBadgeText: story.healthSummary,
                wiresharkTerm: story.displayFilter,
                suggestedFilter: "(\(story.displayFilter)) && tcp.analysis.retransmission",
                providerName: providerName
            )
        }

        if story.dnsErrorCount > 0 {
            return ExplanationResult(
                title: story.title,
                tldr: story.plainEnglishNarrative,
                contextualDetails: "This lookup recorded \(story.dnsErrorCount) DNS error response(s). Most commonly `NXDOMAIN` means a typo in the domain name, an outdated bookmark, or a retired hostname.",
                analogy: "Like calling directory assistance and hearing 'There is no listing under that name.'",
                health: .error,
                healthBadgeText: story.healthSummary,
                wiresharkTerm: story.displayFilter,
                suggestedFilter: "dns.flags.rcode != 0",
                providerName: providerName
            )
        }

        if story.httpErrorCount > 0 {
            return ExplanationResult(
                title: story.title,
                tldr: story.plainEnglishNarrative,
                contextualDetails: "The server returned \(story.httpErrorCount) HTTP error status code(s) (4xx client error or 5xx server error). \(encryptionNote)",
                analogy: "Like knocking on a store door and getting handed a 'Not Found' or 'Out of Order' slip.",
                health: story.health,
                healthBadgeText: story.healthSummary,
                wiresharkTerm: story.displayFilter,
                suggestedFilter: "(\(story.displayFilter)) && http.response.code >= 400",
                providerName: providerName
            )
        }

        return ExplanationResult(
            title: story.title,
            tldr: story.plainEnglishNarrative,
            contextualDetails: "\(encryptionNote) It spans \(packetCount) packet(s) totaling \(sizeText) over \(story.durationMilliseconds) ms.\(protoEntry.map { "\n\n\($0.details)" } ?? "")",
            analogy: protoEntry?.analogy,
            health: story.health,
            healthBadgeText: story.healthSummary,
            wiresharkTerm: story.displayFilter,
            suggestedFilter: story.displayFilter,
            providerName: providerName
        )
    }

    public func explain(alert: SecurityAlert) -> ExplanationResult {
        ExplanationResult(
            title: alert.title,
            tldr: alert.summary,
            contextualDetails: "\(alert.details)\n\nCommon benign cause: \(alert.falsePositiveNote)",
            analogy: alert.rule.shortDescription,
            health: alert.severity.packetSeverity,
            healthBadgeText: alert.severity.badgeLabel,
            wiresharkTerm: alert.displayFilter,
            suggestedFilter: alert.displayFilter,
            providerName: providerName
        )
    }

    public func explain(latencyPhase: LatencyPhase) -> ExplanationResult {
        let analogy: String
        switch latencyPhase.kind {
        case .dnsLookup:
            analogy = "Like flipping through the phonebook before dialing — slow DNS delays every site even on fast Wi-Fi."
        case .tcpConnect:
            analogy = "Like ringing someone's phone and waiting for them to say 'Hello' — reflects network distance or Wi-Fi lag."
        case .tlsHandshake:
            analogy = "Like comparing IDs and locking a briefcase before sharing secrets."
        case .firstResponse:
            analogy = "Like waiting in line after ordering coffee — reflects how busy the remote server is."
        }
        let health: PacketSeverity = latencyPhase.isSlow ? .warning : .normal
        let filter = latencyPhase.packetNumbers.isEmpty
            ? nil
            : "frame.number in {\(latencyPhase.packetNumbers.map(String.init).joined(separator: " "))}"
        return ExplanationResult(
            title: "\(latencyPhase.title) — \(Int(latencyPhase.durationMs.rounded())) ms",
            tldr: latencyPhase.detail,
            contextualDetails: latencyPhase.isSlow
                ? "This phase exceeded its typical healthy threshold (>\(Int(latencyPhase.kind.slowThresholdMs)) ms) and may be making this connection feel sluggish."
                : "This timing looks healthy (typical target ≤ \(Int(latencyPhase.kind.slowThresholdMs)) ms).",
            analogy: analogy,
            health: health,
            healthBadgeText: latencyPhase.isSlow ? "Slow Step" : "Fast",
            wiresharkTerm: filter,
            suggestedFilter: filter,
            providerName: providerName
        )
    }

    public func explain(port: Int) -> ExplanationResult {
        if let entry = catalog.ports[String(port)] {
            return ExplanationResult(
                title: "Port \(port) — \(entry.service)",
                tldr: entry.summary,
                contextualDetails: entry.encrypted
                    ? "Port \(port) is normally encrypted, protecting credentials and data in transit."
                    : "Port \(port) is not encrypted by default unless wrapped in TLS/VPN.",
                analogy: "Think of port numbers like apartment numbers inside a building (the IP address) — port \(port) belongs to \(entry.service).",
                health: entry.encrypted ? .normal : .caution,
                healthBadgeText: entry.encrypted ? "Encrypted Service" : "Plaintext Service",
                wiresharkTerm: "tcp.port == \(port) || udp.port == \(port)",
                suggestedFilter: "tcp.port == \(port) || udp.port == \(port)",
                providerName: providerName
            )
        }

        let isEphemeral = port >= 49152
        return ExplanationResult(
            title: isEphemeral ? "Port \(port) — Temporary App Port" : "Port \(port)",
            tldr: isEphemeral
                ? "A temporary ('ephemeral') door number your OS picked just for this single connection."
                : "A custom or registered application port number.",
            contextualDetails: isEphemeral
                ? "Whenever you open a website tab, your Mac picks a random high port (49152–65535) so replies return to the right app."
                : "Services listen on fixed port numbers so clients know which door to knock on.",
            analogy: "Like a temporary order number at a coffee shop so the barista calls the right person.",
            health: .normal,
            healthBadgeText: "Port Info",
            wiresharkTerm: "tcp.port == \(port) || udp.port == \(port)",
            suggestedFilter: "tcp.port == \(port) || udp.port == \(port)",
            providerName: providerName
        )
    }

    // MARK: - Helpers

    private func findBestFieldMatch(for key: String) -> (key: String, entry: KnowledgeCatalog.FieldEntry)? {
        guard !key.isEmpty else { return nil }
        if let exact = catalog.fields[key] {
            return (key, exact)
        }
        var parts = key.split(separator: ".").map(String.init)
        while parts.count > 1 {
            parts.removeLast()
            let candidate = parts.joined(separator: ".")
            if let match = catalog.fields[candidate] {
                return (candidate, match)
            }
        }
        return nil
    }

    private func portPhrase(for packet: PacketSummary) -> String {
        let port = [packet.destinationPort, packet.sourcePort]
            .compactMap { $0 }
            .first { catalog.ports[String($0)] != nil }
        guard let port, let entry = catalog.ports[String(port)] else {
            return ""
        }
        return " (Port \(port): \(entry.service) — \(entry.summary))"
    }

    private func humanizeNodeLabel(_ label: String) -> String {
        if let colon = label.firstIndex(of: ":") {
            let prefix = String(label[..<colon]).trimmingCharacters(in: .whitespaces)
            if !prefix.isEmpty { return prefix }
        }
        return label.count > 48 ? String(label.prefix(48)) + "…" : label
    }
}
