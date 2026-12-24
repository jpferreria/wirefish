import Foundation

// MARK: - Diagram Models

public enum DiagramKind: String, Sendable, Hashable, CaseIterable, Identifiable {
    case sequence
    case topology
    case appFlow

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .sequence: return "Sequence Diagram"
        case .topology: return "Network Topology"
        case .appFlow: return "App-to-Host Flow"
        }
    }

    public var shortTitle: String {
        switch self {
        case .sequence: return "Sequence"
        case .topology: return "Topology"
        case .appFlow: return "App Flow"
        }
    }

    public var symbolName: String {
        switch self {
        case .sequence: return "arrow.left.arrow.right.square"
        case .topology: return "point.3.connected.trianglepath.dotted"
        case .appFlow: return "app.connected.to.app.below.fill"
        }
    }
}

public enum DiagramScope: String, Sendable, Hashable, CaseIterable, Identifiable {
    case selectedStory
    case filteredSession

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .selectedStory: return "Selected Activity"
        case .filteredSession: return "Current Filtered View"
        }
    }
}

public enum DiagramLabelStyle: String, Sendable, Hashable, CaseIterable, Identifiable {
    case plainEnglish
    case technical

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .plainEnglish: return "Plain English"
        case .technical: return "Technical"
        }
    }
}

public struct DiagramOptions: Sendable, Hashable {
    public var kind: DiagramKind
    public var scope: DiagramScope
    public var labelStyle: DiagramLabelStyle
    public var anonymizeIPs: Bool
    public var collapseRepeatedData: Bool
    public var includeBookmarks: Bool
    public var maxSteps: Int
    public var maxPeers: Int

    public init(
        kind: DiagramKind = .sequence,
        scope: DiagramScope = .selectedStory,
        labelStyle: DiagramLabelStyle = .plainEnglish,
        anonymizeIPs: Bool = false,
        collapseRepeatedData: Bool = true,
        includeBookmarks: Bool = true,
        maxSteps: Int = 40,
        maxPeers: Int = 14
    ) {
        self.kind = kind
        self.scope = scope
        self.labelStyle = labelStyle
        self.anonymizeIPs = anonymizeIPs
        self.collapseRepeatedData = collapseRepeatedData
        self.includeBookmarks = includeBookmarks
        self.maxSteps = maxSteps
        self.maxPeers = maxPeers
    }
}

public enum DiagramParticipantRole: String, Sendable, Hashable {
    case localMac
    case app
    case router
    case localDevice
    case dns
    case external

    public var symbolName: String {
        switch self {
        case .localMac: return "desktopcomputer"
        case .app: return "app"
        case .router: return "wifi.router"
        case .localDevice: return "laptopcomputer"
        case .dns: return "magnifyingglass"
        case .external: return "globe"
        }
    }
}

public struct DiagramParticipant: Sendable, Hashable, Identifiable {
    public let id: String
    public let label: String
    public let subtitle: String?
    public let role: DiagramParticipantRole

    public init(id: String, label: String, subtitle: String? = nil, role: DiagramParticipantRole) {
        self.id = id
        self.label = label
        self.subtitle = subtitle
        self.role = role
    }
}

public struct DiagramStep: Sendable, Hashable, Identifiable {
    public let id: String
    public let fromID: String
    public let toID: String
    public let label: String
    public let detail: String?
    public let relativeTimeMs: Int
    public let packetNumbers: [Int]
    public let byteCount: Int
    public let severity: PacketSeverity
    public let isDashed: Bool
    public let isEncrypted: Bool
    public let isPlaintextRisk: Bool
    public let bookmarkNote: String?
    public let collapsedCount: Int

    public init(
        id: String,
        fromID: String,
        toID: String,
        label: String,
        detail: String? = nil,
        relativeTimeMs: Int,
        packetNumbers: [Int],
        byteCount: Int,
        severity: PacketSeverity,
        isDashed: Bool,
        isEncrypted: Bool,
        isPlaintextRisk: Bool,
        bookmarkNote: String? = nil,
        collapsedCount: Int = 1
    ) {
        self.id = id
        self.fromID = fromID
        self.toID = toID
        self.label = label
        self.detail = detail
        self.relativeTimeMs = relativeTimeMs
        self.packetNumbers = packetNumbers
        self.byteCount = byteCount
        self.severity = severity
        self.isDashed = isDashed
        self.isEncrypted = isEncrypted
        self.isPlaintextRisk = isPlaintextRisk
        self.bookmarkNote = bookmarkNote
        self.collapsedCount = collapsedCount
    }
}

public struct DiagramNode: Sendable, Hashable, Identifiable {
    public let id: String
    public let label: String
    public let subtitle: String?
    public let role: DiagramParticipantRole
    public let column: Int
    public let packetCount: Int
    public let byteCount: Int
    public let worstHealth: PacketSeverity

    public init(
        id: String,
        label: String,
        subtitle: String? = nil,
        role: DiagramParticipantRole,
        column: Int,
        packetCount: Int,
        byteCount: Int,
        worstHealth: PacketSeverity
    ) {
        self.id = id
        self.label = label
        self.subtitle = subtitle
        self.role = role
        self.column = column
        self.packetCount = packetCount
        self.byteCount = byteCount
        self.worstHealth = worstHealth
    }
}

public struct DiagramEdge: Sendable, Hashable, Identifiable {
    public let id: String
    public let fromID: String
    public let toID: String
    public let protocolBadge: String
    public let packetCount: Int
    public let byteCount: Int
    public let health: PacketSeverity
    public let issueSummary: String?
    public let isEncrypted: Bool
    public let isPlaintextRisk: Bool

    public init(
        id: String,
        fromID: String,
        toID: String,
        protocolBadge: String,
        packetCount: Int,
        byteCount: Int,
        health: PacketSeverity,
        issueSummary: String? = nil,
        isEncrypted: Bool,
        isPlaintextRisk: Bool
    ) {
        self.id = id
        self.fromID = fromID
        self.toID = toID
        self.protocolBadge = protocolBadge
        self.packetCount = packetCount
        self.byteCount = byteCount
        self.health = health
        self.issueSummary = issueSummary
        self.isEncrypted = isEncrypted
        self.isPlaintextRisk = isPlaintextRisk
    }
}

public struct DiagramDocument: Sendable, Hashable {
    public let kind: DiagramKind
    public let scope: DiagramScope
    public let title: String
    public let subtitle: String
    public let summaryStats: String
    public let overallHealth: PacketSeverity
    public let participants: [DiagramParticipant]
    public let steps: [DiagramStep]
    public let nodes: [DiagramNode]
    public let edges: [DiagramEdge]
    public let omittedCount: Int
    public let isAnonymized: Bool

    public init(
        kind: DiagramKind,
        scope: DiagramScope,
        title: String,
        subtitle: String,
        summaryStats: String,
        overallHealth: PacketSeverity,
        participants: [DiagramParticipant] = [],
        steps: [DiagramStep] = [],
        nodes: [DiagramNode] = [],
        edges: [DiagramEdge] = [],
        omittedCount: Int = 0,
        isAnonymized: Bool = false
    ) {
        self.kind = kind
        self.scope = scope
        self.title = title
        self.subtitle = subtitle
        self.summaryStats = summaryStats
        self.overallHealth = overallHealth
        self.participants = participants
        self.steps = steps
        self.nodes = nodes
        self.edges = edges
        self.omittedCount = omittedCount
        self.isAnonymized = isAnonymized
    }
}

// MARK: - Consistent IP Anonymizer

private struct IPAnonymizer {
    private var ipv4Map: [String: String] = [:]
    private var ipv6Map: [String: String] = [:]
    private var nextV4 = 1
    private var nextV6 = 1

    mutating func anonymize(_ text: String) -> String {
        var output = text

        if let regex = try? NSRegularExpression(pattern: #"\b(?:\d{1,3}\.){3}\d{1,3}\b"#) {
            let matches = regex.matches(in: output, range: NSRange(output.startIndex..., in: output))
            for match in matches.reversed() {
                guard let range = Range(match.range, in: output) else { continue }
                let ip = String(output[range])
                if ip.hasPrefix("192.0.2.") { continue }
                let replacement: String
                if let existing = ipv4Map[ip] {
                    replacement = existing
                } else {
                    let created = "192.0.2.\(min(254, nextV4))"
                    nextV4 += 1
                    ipv4Map[ip] = created
                    replacement = created
                }
                output.replaceSubrange(range, with: replacement)
            }
        }

        if let regex = try? NSRegularExpression(pattern: #"(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b"#) {
            let matches = regex.matches(in: output, range: NSRange(output.startIndex..., in: output))
            for match in matches.reversed() {
                guard let range = Range(match.range, in: output) else { continue }
                let ip = String(output[range])
                let lower = ip.lowercased()
                if lower.hasPrefix("2001:db8::") || ip == "::" || !ip.contains(":") { continue }
                let colons = ip.filter { $0 == ":" }.count
                let segments = ip.split(separator: ":")
                if colons == 5 && segments.count == 6 && segments.allSatisfy({ $0.count == 2 }) {
                    continue
                }
                let replacement: String
                if let existing = ipv6Map[lower] {
                    replacement = existing
                } else {
                    let created = "2001:db8::\(nextV6)"
                    nextV6 += 1
                    ipv6Map[lower] = created
                    replacement = created
                }
                output.replaceSubrange(range, with: replacement)
            }
        }

        return output
    }
}

// MARK: - Diagram Builder

public enum ActivityDiagramBuilder {
    public static func build(
        selectedStory: ActivityStory?,
        stories: [ActivityStory],
        packets: [PacketSummary],
        allPackets: [PacketSummary],
        bookmarks: [Int: String] = [:],
        localContext: LocalNetworkContext = .empty,
        sessionTitle: String = "",
        options: DiagramOptions
    ) -> DiagramDocument {
        let effectiveScope: DiagramScope = (options.scope == .selectedStory && selectedStory != nil)
            ? .selectedStory
            : .filteredSession
        var opts = options
        opts.scope = effectiveScope

        var document: DiagramDocument
        switch opts.kind {
        case .sequence:
            if effectiveScope == .selectedStory, let story = selectedStory {
                document = buildSequenceForStory(
                    story: story,
                    allPackets: allPackets,
                    bookmarks: bookmarks,
                    localContext: localContext,
                    options: opts
                )
            } else {
                let targetPackets = packets.isEmpty ? allPackets : packets
                let title = sessionTitle.isEmpty ? "Filtered Network Activity" : sessionTitle
                document = buildSequenceFromPackets(
                    packets: targetPackets.sorted { $0.number < $1.number },
                    title: title,
                    subtitle: "Sequence across \(stories.count) activity group(s)",
                    bookmarks: bookmarks,
                    localContext: localContext,
                    options: opts
                )
            }
        case .topology:
            let targetPackets: [PacketSummary]
            let title: String
            let subtitle: String
            if effectiveScope == .selectedStory, let story = selectedStory {
                let set = Set(story.packetNumbers)
                targetPackets = allPackets.filter { set.contains($0.number) }.sorted { $0.number < $1.number }
                title = story.title
                subtitle = "\(story.protocolBadge) · \(story.healthSummary)"
            } else {
                targetPackets = (packets.isEmpty ? allPackets : packets).sorted { $0.number < $1.number }
                title = sessionTitle.isEmpty ? "Network Topology" : sessionTitle
                subtitle = "\(stories.count) activity group(s)"
            }
            document = buildTopology(
                packets: targetPackets,
                title: title,
                subtitle: subtitle,
                localContext: localContext,
                options: opts
            )
        case .appFlow:
            let targetStories: [ActivityStory]
            let title: String
            let subtitle: String
            if effectiveScope == .selectedStory, let story = selectedStory {
                targetStories = [story]
                title = story.title
                subtitle = "App-to-host view for selected activity"
            } else {
                targetStories = stories
                title = sessionTitle.isEmpty ? "App-to-Host Flow" : sessionTitle
                subtitle = "Aggregated from \(stories.count) activity group(s)"
            }
            document = buildAppFlow(
                stories: targetStories,
                allPackets: allPackets,
                title: title,
                subtitle: subtitle,
                localContext: localContext,
                options: opts
            )
        }

        if opts.anonymizeIPs {
            document = applyConsistentAnonymization(to: document)
        }
        return document
    }

    public static func buildForStory(
        story: ActivityStory,
        allPackets: [PacketSummary],
        bookmarks: [Int: String] = [:],
        localContext: LocalNetworkContext = .empty,
        options: DiagramOptions = DiagramOptions()
    ) -> DiagramDocument {
        var opts = options
        opts.scope = .selectedStory
        return build(
            selectedStory: story,
            stories: [story],
            packets: allPackets.filter { story.packetNumbers.contains($0.number) },
            allPackets: allPackets,
            bookmarks: bookmarks,
            localContext: localContext,
            sessionTitle: story.title,
            options: opts
        )
    }

    /// Builds a 3-column diagram (`AI App / Runtime` -> `Local LLM / MCP` -> `External Services / Tools`)
    /// from an `AITraceReport`, ready for PNG, PDF, or Mermaid export.
    public static func buildForAITrace(
        report: AITraceReport,
        title: String = "AI & MCP Activity Trace",
        options: DiagramOptions = DiagramOptions(kind: .appFlow, scope: .filteredSession)
    ) -> DiagramDocument {
        struct NodeAcc {
            let label: String
            let subtitle: String?
            let role: DiagramParticipantRole
            let column: Int
            var packetCount = 0
            var byteCount = 0
            var worstHealth: PacketSeverity = .normal
        }

        var nodeAccs: [String: NodeAcc] = [:]
        var edges: [DiagramEdge] = []
        var totalBytes = 0
        var worstOverall: PacketSeverity = .normal

        for ev in report.events {
            totalBytes += ev.totalBytes
            if ev.health > worstOverall { worstOverall = ev.health }

            let actorKey = "actor:\(ev.actorName.lowercased())"
            let targetLabel = ev.provider == .mcp ? (ev.endpointPath ?? ev.endpointHost) : "\(ev.provider.displayName) (\(ev.endpointHost))"
            let targetKey = "target:\(targetLabel.lowercased())"
            let targetCol = ev.isOutboundExternal ? 2 : 1
            let targetRole: DiagramParticipantRole = ev.provider == .mcp ? .localDevice : (ev.isOutboundExternal ? .external : .localMac)

            var aAcc = nodeAccs[actorKey] ?? NodeAcc(
                label: ev.actorName,
                subtitle: "AI Actor",
                role: ev.provider.isLocalRuntime ? .localMac : .app,
                column: 0
            )
            aAcc.packetCount += max(1, ev.packetNumbers.count)
            aAcc.byteCount += ev.totalBytes
            if ev.health > aAcc.worstHealth { aAcc.worstHealth = ev.health }
            nodeAccs[actorKey] = aAcc

            var tAcc = nodeAccs[targetKey] ?? NodeAcc(
                label: targetLabel,
                subtitle: ev.modelName.map { "Model: \($0)" } ?? ev.role.badgeLabel,
                role: targetRole,
                column: targetCol
            )
            tAcc.packetCount += max(1, ev.packetNumbers.count)
            tAcc.byteCount += ev.totalBytes
            if ev.health > tAcc.worstHealth { tAcc.worstHealth = ev.health }
            nodeAccs[targetKey] = tAcc

            let badge = ev.modelName ?? ev.mcpMethod ?? ev.provider.displayName
            let issue = ev.isUnexpectedLocalEgress ? "Unexpected Egress" : (ev.toolNames.isEmpty ? nil : ev.toolNames.prefix(2).joined(separator: ", "))
            edges.append(DiagramEdge(
                id: "E\(edges.count)",
                fromID: actorKey,
                toID: targetKey,
                protocolBadge: badge,
                packetCount: max(1, ev.packetNumbers.count),
                byteCount: ev.totalBytes,
                health: ev.health,
                issueSummary: issue,
                isEncrypted: ev.visibility == .encryptedMetadataOnly,
                isPlaintextRisk: ev.isUnexpectedLocalEgress
            ))
        }

        var keyToID: [String: String] = [:]
        var nodes: [DiagramNode] = []
        for (key, acc) in nodeAccs.sorted(by: { $0.value.byteCount > $1.value.byteCount }) {
            let id = "N\(nodes.count)"
            keyToID[key] = id
            nodes.append(DiagramNode(
                id: id,
                label: acc.label,
                subtitle: acc.subtitle,
                role: acc.role,
                column: acc.column,
                packetCount: acc.packetCount,
                byteCount: acc.byteCount,
                worstHealth: acc.worstHealth
            ))
        }

        let resolvedEdges = edges.compactMap { e -> DiagramEdge? in
            guard let f = keyToID[e.fromID], let t = keyToID[e.toID] else { return nil }
            return DiagramEdge(
                id: e.id, fromID: f, toID: t,
                protocolBadge: e.protocolBadge,
                packetCount: e.packetCount,
                byteCount: e.byteCount,
                health: e.health,
                issueSummary: e.issueSummary,
                isEncrypted: e.isEncrypted,
                isPlaintextRisk: e.isPlaintextRisk
            )
        }

        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(totalBytes), countStyle: .file)
        let doc = DiagramDocument(
            kind: .appFlow,
            scope: .filteredSession,
            title: title,
            subtitle: "\(report.events.count) AI/MCP event(s) · \(report.unexpectedLocalEgressCount) unexpected outbound",
            summaryStats: "\(nodes.count) nodes · \(sizeText)",
            overallHealth: worstOverall,
            nodes: nodes,
            edges: resolvedEdges,
            isAnonymized: options.anonymizeIPs
        )
        return options.anonymizeIPs ? applyConsistentAnonymization(to: doc) : doc
    }

    // MARK: - Sequence Builder

    private static func buildSequenceForStory(
        story: ActivityStory,
        allPackets: [PacketSummary],
        bookmarks: [Int: String],
        localContext: LocalNetworkContext,
        options: DiagramOptions
    ) -> DiagramDocument {
        let storySet = Set(story.packetNumbers)
        let storyPackets = allPackets.filter { storySet.contains($0.number) }.sorted { $0.number < $1.number }

        // Opportunistically prepend matching DNS lookup/reply packets shortly before the story starts.
        var combined = storyPackets
        if let firstTime = storyPackets.first?.timeRelative {
            let targetDomain = extractTargetHost(from: story.title, packets: storyPackets)?.lowercased()
            if let targetDomain, !targetDomain.isEmpty,
               story.protocolBadge.uppercased() != "DNS",
               story.protocolBadge.uppercased() != "MDNS" {
                let dnsPackets = allPackets.filter { pkt in
                    guard !storySet.contains(pkt.number) else { return false }
                    let proto = pkt.protocolName.uppercased()
                    guard proto == "DNS" || proto == "MDNS" else { return false }
                    guard let query = pkt.dnsQuery?.lowercased(), query == targetDomain else { return false }
                    return pkt.timeRelative <= firstTime + 0.05 && pkt.timeRelative >= firstTime - 2.5
                }
                if !dnsPackets.isEmpty {
                    combined = (dnsPackets + storyPackets).sorted { $0.number < $1.number }
                }
            }
        }

        return buildSequenceFromPackets(
            packets: combined,
            title: story.title,
            subtitle: "\(story.protocolBadge) · \(story.healthSummary)",
            bookmarks: bookmarks,
            localContext: localContext,
            options: options
        )
    }

    private static func buildSequenceFromPackets(
        packets: [PacketSummary],
        title: String,
        subtitle: String,
        bookmarks: [Int: String],
        localContext: LocalNetworkContext,
        options: DiagramOptions
    ) -> DiagramDocument {
        guard let firstPacket = packets.first else {
            return DiagramDocument(
                kind: .sequence,
                scope: options.scope,
                title: title,
                subtitle: subtitle,
                summaryStats: "0 packets",
                overallHealth: .normal,
                isAnonymized: options.anonymizeIPs
            )
        }

        let baseTime = firstPacket.timeRelative
        var participantMap: [String: DiagramParticipant] = [:]
        var participantOrder: [String] = []

        func ensureParticipant(rawIP: String, resolvedLabel: String, isDNSContext: Bool) -> DiagramParticipant {
            let cleanLabel = displayLabel(for: resolvedLabel, rawIP: rawIP)
            let key = cleanLabel.lowercased()
            if let existing = participantMap[key] {
                return existing
            }
            let pid = "P\(participantOrder.count)"
            let role = classifyRole(rawIP: rawIP, label: cleanLabel, isDNS: isDNSContext, localContext: localContext)
            let subtitle: String?
            if cleanLabel != rawIP && !rawIP.isEmpty && role != .localMac {
                subtitle = rawIP
            } else {
                subtitle = nil
            }
            let participant = DiagramParticipant(id: pid, label: cleanLabel, subtitle: subtitle, role: role)
            participantMap[key] = participant
            participantOrder.append(key)
            return participant
        }

        struct RawStep {
            let fromID: String
            let toID: String
            let label: String
            let detail: String?
            let relativeTimeMs: Int
            let packetNumber: Int
            let byteCount: Int
            let severity: PacketSeverity
            let isDashed: Bool
            let isEncrypted: Bool
            let isPlaintextRisk: Bool
            let bookmarkNote: String?
            let isCollapsible: Bool
            let protocolName: String
        }

        var rawSteps: [RawStep] = []
        var totalBytes = 0
        var worstHealth: PacketSeverity = .normal

        for pkt in packets {
            totalBytes += pkt.length
            if pkt.severity > worstHealth { worstHealth = pkt.severity }

            let protoUpper = pkt.protocolName.uppercased()
            let isDNS = protoUpper == "DNS" || protoUpper == "MDNS"
            let srcIsDNS = isDNS && (pkt.sourcePort == 53 || pkt.sourcePort == 5353)
            let dstIsDNS = isDNS && (pkt.destinationPort == 53 || pkt.destinationPort == 5353)

            let fromP = ensureParticipant(rawIP: pkt.source, resolvedLabel: pkt.resolvedSource, isDNSContext: srcIsDNS)
            let toP = ensureParticipant(rawIP: pkt.destination, resolvedLabel: pkt.resolvedDestination, isDNSContext: dstIsDNS)

            let relMs = max(0, Int(((pkt.timeRelative - baseTime) * 1000).rounded()))
            let bookmarkNote: String? = options.includeBookmarks
                ? bookmarks[pkt.number]?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
                : nil

            let isDashed = isResponsePacket(pkt)
            let isEncrypted = protoUpper.contains("TLS") || protoUpper.contains("QUIC") || pkt.destinationPort == 443 || pkt.sourcePort == 443
            let isPlaintextRisk = protoUpper == "HTTP" || pkt.severity == .caution

            let label = stepLabel(for: pkt, style: options.labelStyle)
            let detail = stepDetail(for: pkt, style: options.labelStyle)
            let collapsible = options.collapseRepeatedData && canCollapse(packet: pkt, hasBookmark: bookmarkNote != nil)

            rawSteps.append(RawStep(
                fromID: fromP.id,
                toID: toP.id,
                label: label,
                detail: detail,
                relativeTimeMs: relMs,
                packetNumber: pkt.number,
                byteCount: pkt.length,
                severity: pkt.severity,
                isDashed: isDashed,
                isEncrypted: isEncrypted,
                isPlaintextRisk: isPlaintextRisk,
                bookmarkNote: bookmarkNote,
                isCollapsible: collapsible,
                protocolName: pkt.protocolName
            ))
        }

        // Collapse adjacent healthy/caution data or ACK packets
        var collapsedSteps: [DiagramStep] = []
        var idx = 0
        while idx < rawSteps.count {
            let current = rawSteps[idx]
            if current.isCollapsible {
                var group = [current]
                var next = idx + 1
                while next < rawSteps.count {
                    let cand = rawSteps[next]
                    if cand.isCollapsible
                        && cand.fromID == current.fromID
                        && cand.toID == current.toID
                        && cand.isDashed == current.isDashed
                        && cand.severity == current.severity {
                        group.append(cand)
                        next += 1
                    } else {
                        break
                    }
                }
                if group.count > 1 {
                    let sumBytes = group.reduce(0) { $0 + $1.byteCount }
                    let nums = group.map(\.packetNumber)
                    let labelText: String
                    if current.isEncrypted {
                        labelText = "\(group.count)× Encrypted Data"
                    } else if options.labelStyle == .plainEnglish {
                        labelText = "\(group.count)× \(current.protocolName) Packets"
                    } else {
                        labelText = "\(group.count)× \(current.protocolName) Frames"
                    }
                    collapsedSteps.append(DiagramStep(
                        id: "S\(collapsedSteps.count)",
                        fromID: current.fromID,
                        toID: current.toID,
                        label: labelText,
                        detail: "Packets #\(nums.first!)–#\(nums.last!)",
                        relativeTimeMs: current.relativeTimeMs,
                        packetNumbers: nums,
                        byteCount: sumBytes,
                        severity: current.severity,
                        isDashed: current.isDashed,
                        isEncrypted: current.isEncrypted,
                        isPlaintextRisk: current.isPlaintextRisk,
                        bookmarkNote: nil,
                        collapsedCount: group.count
                    ))
                    idx = next
                    continue
                }
            }

            collapsedSteps.append(DiagramStep(
                id: "S\(collapsedSteps.count)",
                fromID: current.fromID,
                toID: current.toID,
                label: current.label,
                detail: current.detail,
                relativeTimeMs: current.relativeTimeMs,
                packetNumbers: [current.packetNumber],
                byteCount: current.byteCount,
                severity: current.severity,
                isDashed: current.isDashed,
                isEncrypted: current.isEncrypted,
                isPlaintextRisk: current.isPlaintextRisk,
                bookmarkNote: current.bookmarkNote,
                collapsedCount: 1
            ))
            idx += 1
        }

        let limit = max(5, options.maxSteps)
        let omitted = max(0, collapsedSteps.count - limit)
        let finalSteps = Array(collapsedSteps.prefix(limit))

        // Sort participants so local Mac appears first, LAN/DNS in the middle, external last
        let allParticipants = participantOrder.compactMap { participantMap[$0] }
        let sortedParticipants = allParticipants.sorted { lhs, rhs in
            let lRank = roleSortRank(lhs.role)
            let rRank = roleSortRank(rhs.role)
            if lRank != rRank { return lRank < rRank }
            return lhs.id < rhs.id
        }

        let durationMs = max(0, Int((((packets.last?.timeRelative ?? baseTime) - baseTime) * 1000).rounded()))
        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(totalBytes), countStyle: .file)
        let summaryStats = "\(packets.count) packets · \(sizeText) · \(durationMs) ms"

        return DiagramDocument(
            kind: .sequence,
            scope: options.scope,
            title: title,
            subtitle: subtitle,
            summaryStats: summaryStats,
            overallHealth: worstHealth,
            participants: sortedParticipants,
            steps: finalSteps,
            omittedCount: omitted,
            isAnonymized: options.anonymizeIPs
        )
    }

    // MARK: - Topology Builder

    private static func buildTopology(
        packets: [PacketSummary],
        title: String,
        subtitle: String,
        localContext: LocalNetworkContext,
        options: DiagramOptions
    ) -> DiagramDocument {
        guard !packets.isEmpty else {
            return DiagramDocument(
                kind: .topology,
                scope: options.scope,
                title: title,
                subtitle: subtitle,
                summaryStats: "0 packets",
                overallHealth: .normal,
                isAnonymized: options.anonymizeIPs
            )
        }

        struct NodeAcc {
            let label: String
            var subtitle: String?
            let role: DiagramParticipantRole
            let column: Int
            var packetCount = 0
            var byteCount = 0
            var worstHealth: PacketSeverity = .normal
        }

        struct EdgeAcc {
            let fromKey: String
            let toKey: String
            var protocolCounts: [String: Int] = [:]
            var packetCount = 0
            var byteCount = 0
            var worstHealth: PacketSeverity = .normal
            var retransmitCount = 0
            var resetCount = 0
            var dnsErrorCount = 0
            var httpErrorCount = 0
            var hasEncrypted = false
            var hasPlaintextRisk = false
        }

        var nodeAccs: [String: NodeAcc] = [:]
        var edgeAccs: [String: EdgeAcc] = [:]
        var totalBytes = 0
        var worstOverall: PacketSeverity = .normal

        for pkt in packets {
            totalBytes += pkt.length
            if pkt.severity > worstOverall { worstOverall = pkt.severity }

            let protoUpper = pkt.protocolName.uppercased()
            let isDNS = protoUpper == "DNS" || protoUpper == "MDNS"
            let srcLabel = displayLabel(for: pkt.resolvedSource, rawIP: pkt.source)
            let dstLabel = displayLabel(for: pkt.resolvedDestination, rawIP: pkt.destination)
            let srcKey = srcLabel.lowercased()
            let dstKey = dstLabel.lowercased()

            let srcRole = classifyRole(
                rawIP: pkt.source,
                label: srcLabel,
                isDNS: isDNS && (pkt.sourcePort == 53 || pkt.sourcePort == 5353),
                localContext: localContext
            )
            let dstRole = classifyRole(
                rawIP: pkt.destination,
                label: dstLabel,
                isDNS: isDNS && (pkt.destinationPort == 53 || pkt.destinationPort == 5353),
                localContext: localContext
            )

            let srcCol = columnForRole(srcRole)
            let dstCol = columnForRole(dstRole)

            var sAcc = nodeAccs[srcKey] ?? NodeAcc(
                label: srcLabel,
                subtitle: (srcLabel != pkt.source && srcRole != .localMac) ? pkt.source : nil,
                role: srcRole,
                column: srcCol
            )
            sAcc.packetCount += 1
            sAcc.byteCount += pkt.length
            if pkt.severity > sAcc.worstHealth { sAcc.worstHealth = pkt.severity }
            nodeAccs[srcKey] = sAcc

            var dAcc = nodeAccs[dstKey] ?? NodeAcc(
                label: dstLabel,
                subtitle: (dstLabel != pkt.destination && dstRole != .localMac) ? pkt.destination : nil,
                role: dstRole,
                column: dstCol
            )
            dAcc.packetCount += 1
            dAcc.byteCount += pkt.length
            if pkt.severity > dAcc.worstHealth { dAcc.worstHealth = pkt.severity }
            nodeAccs[dstKey] = dAcc

            // Orient edge left-to-right based on column so topology flows naturally
            let (fromKey, toKey): (String, String)
            if srcCol < dstCol {
                (fromKey, toKey) = (srcKey, dstKey)
            } else if dstCol < srcCol {
                (fromKey, toKey) = (dstKey, srcKey)
            } else {
                (fromKey, toKey) = srcKey <= dstKey ? (srcKey, dstKey) : (dstKey, srcKey)
            }
            let eKey = "\(fromKey)->\(toKey)"
            var eAcc = edgeAccs[eKey] ?? EdgeAcc(fromKey: fromKey, toKey: toKey)
            let badge = friendlyProtocolBadge(for: pkt)
            eAcc.protocolCounts[badge, default: 0] += 1
            eAcc.packetCount += 1
            eAcc.byteCount += pkt.length
            if pkt.severity > eAcc.worstHealth { eAcc.worstHealth = pkt.severity }
            if pkt.isRetransmission { eAcc.retransmitCount += 1 }
            if (pkt.tcpFlags ?? "").uppercased().contains("R") { eAcc.resetCount += 1 }
            if (pkt.dnsRcode ?? 0) != 0 { eAcc.dnsErrorCount += 1 }
            if (pkt.httpStatusCode ?? 0) >= 400 { eAcc.httpErrorCount += 1 }
            if badge == "HTTPS" || protoUpper.contains("TLS") || protoUpper.contains("QUIC") { eAcc.hasEncrypted = true }
            if badge == "HTTP" || pkt.severity == .caution { eAcc.hasPlaintextRisk = true }
            edgeAccs[eKey] = eAcc
        }

        // Keep localMac/router always; cap other peers by problems first, then bytes descending
        let maxPeers = max(3, options.maxPeers)
        let anchoredKeys = nodeAccs.filter { $0.value.role == .localMac || $0.value.role == .router }.map(\.key)
        let peerKeysSorted = nodeAccs
            .filter { $0.value.role != .localMac && $0.value.role != .router }
            .sorted { lhs, rhs in
                let lp = lhs.value.worstHealth >= .warning
                let rp = rhs.value.worstHealth >= .warning
                if lp != rp { return lp }
                return lhs.value.byteCount > rhs.value.byteCount
            }
            .map(\.key)

        let keptPeerKeys = Array(peerKeysSorted.prefix(maxPeers))
        let overflowPeerKeys = Set(peerKeysSorted.dropFirst(maxPeers))
        let keptSet = Set(anchoredKeys + keptPeerKeys)

        var keyToID: [String: String] = [:]
        var nodes: [DiagramNode] = []

        for key in (anchoredKeys + keptPeerKeys) {
            guard let acc = nodeAccs[key] else { continue }
            let id = "N\(nodes.count)"
            keyToID[key] = id
            nodes.append(DiagramNode(
                id: id,
                label: acc.label,
                subtitle: acc.subtitle,
                role: acc.role,
                column: acc.column,
                packetCount: acc.packetCount,
                byteCount: acc.byteCount,
                worstHealth: acc.worstHealth
            ))
        }

        var overflowID: String?
        if !overflowPeerKeys.isEmpty {
            let overflowPackets = overflowPeerKeys.compactMap { nodeAccs[$0]?.packetCount }.reduce(0, +)
            let overflowBytes = overflowPeerKeys.compactMap { nodeAccs[$0]?.byteCount }.reduce(0, +)
            let overflowHealth = overflowPeerKeys.compactMap { nodeAccs[$0]?.worstHealth }.max() ?? .normal
            let id = "N\(nodes.count)"
            overflowID = id
            nodes.append(DiagramNode(
                id: id,
                label: "+\(overflowPeerKeys.count) other hosts",
                subtitle: "Grouped peers",
                role: .external,
                column: 2,
                packetCount: overflowPackets,
                byteCount: overflowBytes,
                worstHealth: overflowHealth
            ))
        }

        var collapsedEdges: [String: EdgeAcc] = [:]
        for e in edgeAccs.values {
            let mappedFrom = keptSet.contains(e.fromKey) ? keyToID[e.fromKey] : overflowID
            let mappedTo = keptSet.contains(e.toKey) ? keyToID[e.toKey] : overflowID
            guard let fID = mappedFrom, let tID = mappedTo, fID != tID else { continue }
            let mergedKey = "\(fID)->\(tID)"
            var existing = collapsedEdges[mergedKey] ?? EdgeAcc(fromKey: fID, toKey: tID)
            for (k, v) in e.protocolCounts {
                existing.protocolCounts[k, default: 0] += v
            }
            existing.packetCount += e.packetCount
            existing.byteCount += e.byteCount
            if e.worstHealth > existing.worstHealth { existing.worstHealth = e.worstHealth }
            existing.retransmitCount += e.retransmitCount
            existing.resetCount += e.resetCount
            existing.dnsErrorCount += e.dnsErrorCount
            existing.httpErrorCount += e.httpErrorCount
            existing.hasEncrypted = existing.hasEncrypted || e.hasEncrypted
            existing.hasPlaintextRisk = existing.hasPlaintextRisk || e.hasPlaintextRisk
            collapsedEdges[mergedKey] = existing
        }

        let edges = collapsedEdges.values
            .sorted { lhs, rhs in
                if lhs.worstHealth != rhs.worstHealth { return lhs.worstHealth > rhs.worstHealth }
                return lhs.byteCount > rhs.byteCount
            }
            .enumerated()
            .map { idx, e in
                let dominantProto = e.protocolCounts.max { $0.value < $1.value }?.key ?? "Network"
                let issue = edgeIssueSummary(
                    retransmits: e.retransmitCount,
                    resets: e.resetCount,
                    dnsErrors: e.dnsErrorCount,
                    httpErrors: e.httpErrorCount,
                    isPlaintext: e.hasPlaintextRisk
                )
                return DiagramEdge(
                    id: "E\(idx)",
                    fromID: e.fromKey,
                    toID: e.toKey,
                    protocolBadge: dominantProto,
                    packetCount: e.packetCount,
                    byteCount: e.byteCount,
                    health: e.worstHealth,
                    issueSummary: issue,
                    isEncrypted: e.hasEncrypted,
                    isPlaintextRisk: e.hasPlaintextRisk
                )
            }

        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(totalBytes), countStyle: .file)
        let summaryStats = "\(nodes.count) nodes · \(packets.count) packets · \(sizeText)"

        return DiagramDocument(
            kind: .topology,
            scope: options.scope,
            title: title,
            subtitle: subtitle,
            summaryStats: summaryStats,
            overallHealth: worstOverall,
            nodes: nodes,
            edges: edges,
            omittedCount: overflowPeerKeys.count,
            isAnonymized: options.anonymizeIPs
        )
    }

    // MARK: - App-to-Host Flow Builder

    private static func buildAppFlow(
        stories: [ActivityStory],
        allPackets: [PacketSummary],
        title: String,
        subtitle: String,
        localContext: LocalNetworkContext,
        options: DiagramOptions
    ) -> DiagramDocument {
        guard !stories.isEmpty else {
            return DiagramDocument(
                kind: .appFlow,
                scope: options.scope,
                title: title,
                subtitle: subtitle,
                summaryStats: "0 flows",
                overallHealth: .normal,
                isAnonymized: options.anonymizeIPs
            )
        }

        let packetByNumber = Dictionary(uniqueKeysWithValues: allPackets.map { ($0.number, $0) })

        struct NodeAcc {
            let label: String
            let subtitle: String?
            let role: DiagramParticipantRole
            let column: Int
            var packetCount = 0
            var byteCount = 0
            var worstHealth: PacketSeverity = .normal
        }

        struct EdgeAcc {
            let appKey: String
            let hostKey: String
            var protocolCounts: [String: Int] = [:]
            var packetCount = 0
            var byteCount = 0
            var worstHealth: PacketSeverity = .normal
            var retransmitCount = 0
            var resetCount = 0
            var dnsErrorCount = 0
            var httpErrorCount = 0
            var hasEncrypted = false
            var hasPlaintextRisk = false
        }

        var appAccs: [String: NodeAcc] = [:]
        var hostAccs: [String: NodeAcc] = [:]
        var edgeAccs: [String: EdgeAcc] = [:]
        var totalPackets = 0
        var totalBytes = 0
        var worstOverall: PacketSeverity = .normal

        for story in stories {
            let storyPackets = story.packetNumbers.compactMap { packetByNumber[$0] }
            let appName = story.processName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty ?? "System / Background"
            let hostLabel = extractTargetHost(from: story.title, packets: storyPackets) ?? story.protocolBadge
            let appKey = "app:\(appName.lowercased())"
            let hostKey = "host:\(hostLabel.lowercased())"

            totalPackets += story.packetNumbers.count
            totalBytes += story.totalBytes
            if story.health > worstOverall { worstOverall = story.health }

            var aAcc = appAccs[appKey] ?? NodeAcc(
                label: appName,
                subtitle: story.processPID.map { "PID \($0)" },
                role: .app,
                column: 0
            )
            aAcc.packetCount += story.packetNumbers.count
            aAcc.byteCount += story.totalBytes
            if story.health > aAcc.worstHealth { aAcc.worstHealth = story.health }
            appAccs[appKey] = aAcc

            let hostRole: DiagramParticipantRole
            if story.protocolBadge.uppercased() == "DNS" || story.protocolBadge.uppercased() == "MDNS" {
                hostRole = .dns
            } else if hostLabel.hasPrefix("Your Router") {
                hostRole = .router
            } else if isPrivateHost(hostLabel, localContext: localContext) {
                hostRole = .localDevice
            } else {
                hostRole = .external
            }

            var hAcc = hostAccs[hostKey] ?? NodeAcc(
                label: hostLabel,
                subtitle: nil,
                role: hostRole,
                column: hostRole == .external ? 2 : 1
            )
            hAcc.packetCount += story.packetNumbers.count
            hAcc.byteCount += story.totalBytes
            if story.health > hAcc.worstHealth { hAcc.worstHealth = story.health }
            hostAccs[hostKey] = hAcc

            let eKey = "\(appKey)->\(hostKey)"
            var eAcc = edgeAccs[eKey] ?? EdgeAcc(appKey: appKey, hostKey: hostKey)
            eAcc.protocolCounts[story.protocolBadge, default: 0] += story.packetNumbers.count
            eAcc.packetCount += story.packetNumbers.count
            eAcc.byteCount += story.totalBytes
            if story.health > eAcc.worstHealth { eAcc.worstHealth = story.health }
            eAcc.retransmitCount += story.retransmissionCount
            eAcc.resetCount += story.resetCount
            eAcc.dnsErrorCount += story.dnsErrorCount
            eAcc.httpErrorCount += story.httpErrorCount
            eAcc.hasEncrypted = eAcc.hasEncrypted || story.isEncrypted
            eAcc.hasPlaintextRisk = eAcc.hasPlaintextRisk || story.isPlaintextRisk
            edgeAccs[eKey] = eAcc
        }

        let maxPeers = max(3, options.maxPeers)
        let sortedHosts = hostAccs.sorted { lhs, rhs in
            let lp = lhs.value.worstHealth >= .warning
            let rp = rhs.value.worstHealth >= .warning
            if lp != rp { return lp }
            return lhs.value.byteCount > rhs.value.byteCount
        }
        let keptHostKeys = sortedHosts.prefix(maxPeers).map(\.key)
        let keptHostSet = Set(keptHostKeys)
        let overflowHostKeys = Set(sortedHosts.dropFirst(maxPeers).map(\.key))

        var keyToID: [String: String] = [:]
        var nodes: [DiagramNode] = []

        for (key, acc) in appAccs.sorted(by: { $0.value.byteCount > $1.value.byteCount }) {
            let id = "N\(nodes.count)"
            keyToID[key] = id
            nodes.append(DiagramNode(
                id: id,
                label: acc.label,
                subtitle: acc.subtitle,
                role: acc.role,
                column: 0,
                packetCount: acc.packetCount,
                byteCount: acc.byteCount,
                worstHealth: acc.worstHealth
            ))
        }

        for key in keptHostKeys {
            guard let acc = hostAccs[key] else { continue }
            let id = "N\(nodes.count)"
            keyToID[key] = id
            nodes.append(DiagramNode(
                id: id,
                label: acc.label,
                subtitle: acc.subtitle,
                role: acc.role,
                column: acc.column,
                packetCount: acc.packetCount,
                byteCount: acc.byteCount,
                worstHealth: acc.worstHealth
            ))
        }

        var overflowID: String?
        if !overflowHostKeys.isEmpty {
            let overflowPackets = overflowHostKeys.compactMap { hostAccs[$0]?.packetCount }.reduce(0, +)
            let overflowBytes = overflowHostKeys.compactMap { hostAccs[$0]?.byteCount }.reduce(0, +)
            let overflowHealth = overflowHostKeys.compactMap { hostAccs[$0]?.worstHealth }.max() ?? .normal
            let id = "N\(nodes.count)"
            overflowID = id
            nodes.append(DiagramNode(
                id: id,
                label: "+\(overflowHostKeys.count) other hosts",
                subtitle: "Grouped destinations",
                role: .external,
                column: 2,
                packetCount: overflowPackets,
                byteCount: overflowBytes,
                worstHealth: overflowHealth
            ))
        }

        var mergedEdges: [String: EdgeAcc] = [:]
        for e in edgeAccs.values {
            guard let fID = keyToID[e.appKey],
                  let tID = keptHostSet.contains(e.hostKey) ? keyToID[e.hostKey] : overflowID else {
                continue
            }
            let mKey = "\(fID)->\(tID)"
            var existing = mergedEdges[mKey] ?? EdgeAcc(appKey: fID, hostKey: tID)
            for (k, v) in e.protocolCounts {
                existing.protocolCounts[k, default: 0] += v
            }
            existing.packetCount += e.packetCount
            existing.byteCount += e.byteCount
            if e.worstHealth > existing.worstHealth { existing.worstHealth = e.worstHealth }
            existing.retransmitCount += e.retransmitCount
            existing.resetCount += e.resetCount
            existing.dnsErrorCount += e.dnsErrorCount
            existing.httpErrorCount += e.httpErrorCount
            existing.hasEncrypted = existing.hasEncrypted || e.hasEncrypted
            existing.hasPlaintextRisk = existing.hasPlaintextRisk || e.hasPlaintextRisk
            mergedEdges[mKey] = existing
        }

        let edges = mergedEdges.values
            .sorted { lhs, rhs in
                if lhs.worstHealth != rhs.worstHealth { return lhs.worstHealth > rhs.worstHealth }
                return lhs.byteCount > rhs.byteCount
            }
            .enumerated()
            .map { idx, e in
                let proto = e.protocolCounts.max { $0.value < $1.value }?.key ?? "Network"
                let issue = edgeIssueSummary(
                    retransmits: e.retransmitCount,
                    resets: e.resetCount,
                    dnsErrors: e.dnsErrorCount,
                    httpErrors: e.httpErrorCount,
                    isPlaintext: e.hasPlaintextRisk
                )
                return DiagramEdge(
                    id: "E\(idx)",
                    fromID: e.appKey,
                    toID: e.hostKey,
                    protocolBadge: proto,
                    packetCount: e.packetCount,
                    byteCount: e.byteCount,
                    health: e.worstHealth,
                    issueSummary: issue,
                    isEncrypted: e.hasEncrypted,
                    isPlaintextRisk: e.hasPlaintextRisk
                )
            }

        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(totalBytes), countStyle: .file)
        let summaryStats = "\(appAccs.count) app(s) · \(hostAccs.count) host(s) · \(totalPackets) packets · \(sizeText)"

        return DiagramDocument(
            kind: .appFlow,
            scope: options.scope,
            title: title,
            subtitle: subtitle,
            summaryStats: summaryStats,
            overallHealth: worstOverall,
            nodes: nodes,
            edges: edges,
            omittedCount: overflowHostKeys.count,
            isAnonymized: options.anonymizeIPs
        )
    }

    // MARK: - Helpers

    private static func applyConsistentAnonymization(to doc: DiagramDocument) -> DiagramDocument {
        var anon = IPAnonymizer()
        let newTitle = anon.anonymize(doc.title)
        let newSubtitle = anon.anonymize(doc.subtitle)
        let newParticipants = doc.participants.map { p in
            DiagramParticipant(
                id: p.id,
                label: anon.anonymize(p.label),
                subtitle: p.subtitle.map { anon.anonymize($0) },
                role: p.role
            )
        }
        let newSteps = doc.steps.map { s in
            DiagramStep(
                id: s.id,
                fromID: s.fromID,
                toID: s.toID,
                label: anon.anonymize(s.label),
                detail: s.detail.map { anon.anonymize($0) },
                relativeTimeMs: s.relativeTimeMs,
                packetNumbers: s.packetNumbers,
                byteCount: s.byteCount,
                severity: s.severity,
                isDashed: s.isDashed,
                isEncrypted: s.isEncrypted,
                isPlaintextRisk: s.isPlaintextRisk,
                bookmarkNote: s.bookmarkNote.map { anon.anonymize($0) },
                collapsedCount: s.collapsedCount
            )
        }
        let newNodes = doc.nodes.map { n in
            DiagramNode(
                id: n.id,
                label: anon.anonymize(n.label),
                subtitle: n.subtitle.map { anon.anonymize($0) },
                role: n.role,
                column: n.column,
                packetCount: n.packetCount,
                byteCount: n.byteCount,
                worstHealth: n.worstHealth
            )
        }
        return DiagramDocument(
            kind: doc.kind,
            scope: doc.scope,
            title: newTitle,
            subtitle: newSubtitle,
            summaryStats: doc.summaryStats,
            overallHealth: doc.overallHealth,
            participants: newParticipants,
            steps: newSteps,
            nodes: newNodes,
            edges: doc.edges,
            omittedCount: doc.omittedCount,
            isAnonymized: true
        )
    }

    private static func displayLabel(for resolved: String, rawIP: String) -> String {
        let trimmed = resolved.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return rawIP.isEmpty ? "Unknown Host" : rawIP
    }

    private static func classifyRole(
        rawIP: String,
        label: String,
        isDNS: Bool,
        localContext: LocalNetworkContext
    ) -> DiagramParticipantRole {
        let lowerLabel = label.lowercased()
        if localContext.isLocalAddress(rawIP) || lowerLabel.hasPrefix("your mac") {
            return .localMac
        }
        if localContext.isGatewayAddress(rawIP) || lowerLabel.hasPrefix("your router") {
            return .router
        }
        if isDNS {
            return .dns
        }
        if isPrivateHost(rawIP, localContext: localContext) || isPrivateHost(label, localContext: localContext) {
            return .localDevice
        }
        return .external
    }

    private static func columnForRole(_ role: DiagramParticipantRole) -> Int {
        switch role {
        case .localMac, .app: return 0
        case .router, .localDevice, .dns: return 1
        case .external: return 2
        }
    }

    private static func roleSortRank(_ role: DiagramParticipantRole) -> Int {
        switch role {
        case .localMac: return 0
        case .app: return 1
        case .router: return 2
        case .dns: return 3
        case .localDevice: return 4
        case .external: return 5
        }
    }

    private static func isPrivateHost(_ value: String, localContext: LocalNetworkContext) -> Bool {
        let norm = LocalNetworkContext.normalize(value)
        if norm.isEmpty { return false }
        if localContext.isLocalAddress(norm) || localContext.isGatewayAddress(norm) { return true }
        if norm.hasPrefix("10.") || norm.hasPrefix("192.168.") || norm.hasPrefix("169.254.") { return true }
        if norm.hasPrefix("172.") {
            let parts = norm.split(separator: ".")
            if parts.count >= 2, let second = Int(parts[1]), (16...31).contains(second) {
                return true
            }
        }
        if norm.hasPrefix("fe80:") || norm.hasPrefix("fc") || norm.hasPrefix("fd") || norm.hasPrefix("224.") || norm.hasPrefix("ff02:") {
            return true
        }
        if norm == "broadcast" || norm.hasSuffix(".local") {
            return true
        }
        return false
    }

    private static func isResponsePacket(_ pkt: PacketSummary) -> Bool {
        let proto = pkt.protocolName.uppercased()
        if proto == "DNS" || proto == "MDNS" {
            return pkt.dnsAnswer != nil || pkt.dnsRcode != nil
        }
        if pkt.httpStatusCode != nil {
            return true
        }
        if proto == "ICMP" || proto == "ICMPV6" {
            return pkt.info.lowercased().contains("reply")
        }
        if let srcPort = pkt.sourcePort, let dstPort = pkt.destinationPort, srcPort < 49152 && dstPort >= 49152 {
            return true
        }
        return false
    }

    private static func canCollapse(packet pkt: PacketSummary, hasBookmark: Bool) -> Bool {
        if hasBookmark { return false }
        if pkt.severity >= .warning { return false }
        if pkt.isRetransmission || pkt.isDuplicateAck { return false }
        if pkt.dnsQuery != nil || pkt.httpMethod != nil || pkt.httpStatusCode != nil || pkt.tlsSNI != nil {
            return false
        }
        let flags = (pkt.tcpFlags ?? "").uppercased()
        if flags.contains("S") || flags.contains("F") || flags.contains("R") {
            return false
        }
        let proto = pkt.protocolName.uppercased()
        if proto == "ARP" || proto == "ICMP" || proto == "ICMPV6" || proto == "DNS" || proto == "MDNS" {
            return false
        }
        return true
    }

    private static func stepLabel(for pkt: PacketSummary, style: DiagramLabelStyle) -> String {
        let proto = pkt.protocolName.uppercased()
        let flags = (pkt.tcpFlags ?? "").uppercased()

        if style == .technical {
            let ports: String
            if let sp = pkt.sourcePort, let dp = pkt.destinationPort {
                ports = ":\(sp) → :\(dp)"
            } else {
                ports = ""
            }
            if let method = pkt.httpMethod {
                return truncate("HTTP \(method) \(pkt.httpURI ?? "/")", maxLength: 48)
            }
            if let status = pkt.httpStatusCode {
                return "HTTP \(status)"
            }
            if let query = pkt.dnsQuery {
                if let rcode = pkt.dnsRcode, rcode != 0 {
                    return truncate("DNS RCODE \(rcode) (\(query))", maxLength: 48)
                }
                if let ans = pkt.dnsAnswer {
                    return truncate("DNS Reply \(query) → \(ans)", maxLength: 48)
                }
                return truncate("DNS Query \(query)", maxLength: 48)
            }
            if let sni = pkt.tlsSNI {
                return truncate("\(pkt.protocolName) Client Hello (\(sni))", maxLength: 48)
            }
            if !flags.isEmpty {
                let compactFlags = flags.filter { $0.isLetter }
                let flagText = compactFlags.isEmpty ? "" : " [\(compactFlags)]"
                return truncate("\(pkt.protocolName) \(ports)\(flagText)", maxLength: 48)
            }
            return truncate("\(pkt.protocolName) \(pkt.info)", maxLength: 48)
        }

        // Plain English labels
        if pkt.isRetransmission {
            return "Retransmission (Retry)"
        }
        if pkt.isDuplicateAck {
            return "Duplicate ACK (Packet Missing)"
        }
        if flags.contains("R") {
            return "TCP Reset (Connection Closed)"
        }
        if proto == "DNS" || proto == "MDNS" {
            let q = pkt.dnsQuery ?? "domain"
            if let rcode = pkt.dnsRcode, rcode != 0 {
                return rcode == 3 ? truncate("DNS Error (Not Found): \(q)", maxLength: 48) : "DNS Error (\(rcode)): \(q)"
            }
            if let ans = pkt.dnsAnswer, !ans.isEmpty {
                return truncate("DNS Reply: \(ans)", maxLength: 48)
            }
            return truncate("DNS Lookup: \(q)", maxLength: 48)
        }
        if let method = pkt.httpMethod {
            let uri = pkt.httpURI ?? "/"
            return truncate("HTTP \(method) \(uri)", maxLength: 48)
        }
        if let status = pkt.httpStatusCode {
            if status >= 500 { return "HTTP \(status) Server Error" }
            if status >= 400 { return "HTTP \(status) Client Error" }
            if status == 200 { return "HTTP 200 OK" }
            return "HTTP \(status) Reply"
        }
        if let sni = pkt.tlsSNI {
            return truncate("TLS Handshake (\(sni))", maxLength: 48)
        }
        if flags.contains("S") && flags.contains("A") {
            return "TCP Handshake Reply (SYN-ACK)"
        }
        if flags.contains("S") {
            return "TCP Connect (SYN)"
        }
        if flags.contains("F") {
            return "TCP Close (FIN)"
        }
        if proto.contains("TLS") || proto.contains("QUIC") {
            return "Encrypted Data"
        }
        if proto == "ICMP" || proto == "ICMPV6" {
            return pkt.info.lowercased().contains("reply") ? "Ping Reply" : "Ping Request"
        }
        if proto == "ARP" {
            return pkt.info.lowercased().contains("who has") ? "ARP Ask (Who has IP?)" : "ARP Reply"
        }
        return truncate(pkt.humanSummary, maxLength: 48)
    }

    private static func stepDetail(for pkt: PacketSummary, style: DiagramLabelStyle) -> String? {
        if style == .technical {
            return "Frame #\(pkt.number)"
        }
        if let dp = pkt.destinationPort, dp < 49152 {
            return "Port \(dp)"
        }
        if let sp = pkt.sourcePort, sp < 49152 {
            return "Port \(sp)"
        }
        return nil
    }

    private static func friendlyProtocolBadge(for pkt: PacketSummary) -> String {
        let proto = pkt.protocolName.uppercased()
        if proto.contains("ICMP") { return "Ping" }
        if proto == "DNS" || proto == "MDNS" { return proto }
        if proto == "ARP" { return "ARP" }
        if proto.contains("TLS") || proto.contains("QUIC") || pkt.destinationPort == 443 || pkt.sourcePort == 443 {
            return "HTTPS"
        }
        if proto == "HTTP" || pkt.destinationPort == 80 || pkt.sourcePort == 80 {
            return "HTTP"
        }
        return pkt.protocolName
    }

    private static func edgeIssueSummary(
        retransmits: Int,
        resets: Int,
        dnsErrors: Int,
        httpErrors: Int,
        isPlaintext: Bool
    ) -> String? {
        if resets > 0 { return resets == 1 ? "Reset" : "\(resets) resets" }
        if dnsErrors > 0 { return "DNS error" }
        if httpErrors > 0 { return "HTTP error" }
        if retransmits > 0 { return retransmits == 1 ? "1 retry" : "\(retransmits) retries" }
        if isPlaintext { return "Unencrypted" }
        return nil
    }

    private static func extractTargetHost(from title: String, packets: [PacketSummary]) -> String? {
        if let arrow = title.range(of: "→") {
            let candidate = title[arrow.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
            if !candidate.isEmpty { return candidate }
        }
        if let sni = packets.compactMap(\.tlsSNI).first, !sni.isEmpty { return sni }
        if let host = packets.compactMap(\.httpHost).first, !host.isEmpty { return host }
        if let query = packets.compactMap(\.dnsQuery).first, !query.isEmpty { return query }
        return packets.first?.resolvedDestination
    }

    private static func truncate(_ text: String, maxLength: Int) -> String {
        if text.count <= maxLength { return text }
        let idx = text.index(text.startIndex, offsetBy: max(1, maxLength - 1))
        return String(text[..<idx]) + "…"
    }
}

// MARK: - Mermaid Renderer

public enum MermaidDiagramRenderer {
    public static func render(_ document: DiagramDocument) -> String {
        switch document.kind {
        case .sequence:
            return renderSequence(document)
        case .topology, .appFlow:
            return renderFlowchart(document)
        }
    }

    public static func renderMarkdownBlock(_ document: DiagramDocument) -> String {
        "```mermaid\n\(render(document))\n```"
    }

    private static func renderSequence(_ document: DiagramDocument) -> String {
        var lines: [String] = []
        lines.append("sequenceDiagram")
        lines.append("    autonumber")

        if document.participants.isEmpty {
            lines.append("    Note over A: No packet data to display")
            return lines.joined(separator: "\n")
        }

        for p in document.participants {
            lines.append("    participant \(p.id) as \(sanitizeParticipant(p.label))")
        }

        for step in document.steps {
            let arrow = step.isDashed ? "-->>" : "->>"
            let sizeText = ByteCountFormatter.string(fromByteCount: Int64(step.byteCount), countStyle: .file)
            let prefix: String
            switch step.severity {
            case .error: prefix = "[Problem] "
            case .warning: prefix = "[Warning] "
            case .caution: prefix = "[Unencrypted] "
            case .normal: prefix = ""
            }
            let msg = sanitizeMessage("\(prefix)\(step.label) (+\(step.relativeTimeMs) ms, \(sizeText))")
            lines.append("    \(step.fromID)\(arrow)\(step.toID): \(msg)")

            if let note = step.bookmarkNote, !note.isEmpty {
                let target = step.fromID == step.toID ? step.fromID : "\(step.fromID),\(step.toID)"
                lines.append("    Note over \(target): \(sanitizeMessage("Note: \(note)"))")
            }
        }

        if document.omittedCount > 0,
           let first = document.participants.first,
           let last = document.participants.last {
            let target = first.id == last.id ? first.id : "\(first.id),\(last.id)"
            lines.append("    Note over \(target): ... and \(document.omittedCount) more steps omitted")
        }

        return lines.joined(separator: "\n")
    }

    private static func renderFlowchart(_ document: DiagramDocument) -> String {
        var lines: [String] = []
        lines.append("flowchart LR")

        if document.nodes.isEmpty {
            lines.append("    empty[\"No matching activity\"]")
            return lines.joined(separator: "\n")
        }

        let col0 = document.nodes.filter { $0.column == 0 }
        let col1 = document.nodes.filter { $0.column == 1 }
        let col2 = document.nodes.filter { $0.column >= 2 }
        let nonEmptyCols = [col0, col1, col2].filter { !$0.isEmpty }.count

        if nonEmptyCols > 1 {
            if !col0.isEmpty {
                let title = document.kind == .appFlow ? "macOS Apps" : "This Mac"
                lines.append("    subgraph Local[\"\(title)\"]")
                for node in col0 {
                    lines.append("        \(node.id)[\"\(sanitizeNodeLabel(node.label))\"]")
                }
                lines.append("    end")
            }
            if !col1.isEmpty {
                lines.append("    subgraph LAN[\"Local Network & DNS\"]")
                for node in col1 {
                    lines.append("        \(node.id)[\"\(sanitizeNodeLabel(node.label))\"]")
                }
                lines.append("    end")
            }
            if !col2.isEmpty {
                lines.append("    subgraph External[\"External Services\"]")
                for node in col2 {
                    lines.append("        \(node.id)[\"\(sanitizeNodeLabel(node.label))\"]")
                }
                lines.append("    end")
            }
        } else {
            for node in document.nodes {
                lines.append("    \(node.id)[\"\(sanitizeNodeLabel(node.label))\"]")
            }
        }

        for edge in document.edges {
            let sizeText = ByteCountFormatter.string(fromByteCount: Int64(edge.byteCount), countStyle: .file)
            var parts = [edge.protocolBadge, "\(edge.packetCount) pkts", sizeText]
            if let issue = edge.issueSummary {
                parts.append(issue)
            }
            let label = sanitizeNodeLabel(parts.joined(separator: " · "))
            let connector = (edge.health == .caution || edge.health >= .warning) ? "-.->" : "-->"
            lines.append("    \(edge.fromID) \(connector)|\"\(label)\"| \(edge.toID)")
        }

        // Health styling classes
        lines.append("    classDef normal fill:#eefbf3,stroke:#22a055,stroke-width:1.5px,color:#133d24")
        lines.append("    classDef caution fill:#eef5ff,stroke:#2c7be5,stroke-width:1.5px,color:#153663")
        lines.append("    classDef warning fill:#fff6eb,stroke:#e67e22,stroke-width:1.5px,color:#6b3808")
        lines.append("    classDef error fill:#fff0f0,stroke:#d64545,stroke-width:1.5px,color:#691919")

        for node in document.nodes {
            lines.append("    class \(node.id) \(node.worstHealth.rawValue)")
        }

        return lines.joined(separator: "\n")
    }

    /// Sanitizes labels used inside `participant P0 as ...` (no quotes/colons/semicolons/newlines).
    public static func sanitizeParticipant(_ input: String) -> String {
        input
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\t", with: " ")
            .replacingOccurrences(of: "\"", with: "'")
            .replacingOccurrences(of: ";", with: ",")
            .replacingOccurrences(of: "#", with: "")
            .replacingOccurrences(of: "<", with: "(")
            .replacingOccurrences(of: ">", with: ")")
            .replacingOccurrences(of: "|", with: "/")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Sanitizes sequence arrow messages and notes.
    public static func sanitizeMessage(_ input: String) -> String {
        input
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\t", with: " ")
            .replacingOccurrences(of: "\"", with: "'")
            .replacingOccurrences(of: ";", with: ",")
            .replacingOccurrences(of: "#", with: "No.")
            .replacingOccurrences(of: ":", with: " -")
            .replacingOccurrences(of: "<", with: "(")
            .replacingOccurrences(of: ">", with: ")")
            .replacingOccurrences(of: "|", with: "/")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Sanitizes double-quoted flowchart node and edge labels.
    public static func sanitizeNodeLabel(_ input: String) -> String {
        input
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\t", with: " ")
            .replacingOccurrences(of: "\"", with: "'")
            .replacingOccurrences(of: ";", with: ",")
            .replacingOccurrences(of: "#", with: "")
            .replacingOccurrences(of: "[", with: "(")
            .replacingOccurrences(of: "]", with: ")")
            .replacingOccurrences(of: "<", with: "(")
            .replacingOccurrences(of: ">", with: ")")
            .replacingOccurrences(of: "|", with: "/")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

private extension String {
    var nonEmpty: String? {
        isEmpty ? nil : self
    }
}
