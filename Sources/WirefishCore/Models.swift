import Foundation

/// Paths and capability flags for the locally installed Wireshark binaries.
public struct WiresharkBinaries: Sendable, Hashable {
    public let dumpcapURL: URL?
    public let tsharkURL: URL?
    public let sharkdURL: URL?
    public let version: String?
    public let hasCapturePermission: Bool
    public let hasChmodBPFInstalled: Bool

    public init(
        dumpcapURL: URL?,
        tsharkURL: URL?,
        sharkdURL: URL?,
        version: String?,
        hasCapturePermission: Bool,
        hasChmodBPFInstalled: Bool
    ) {
        self.dumpcapURL = dumpcapURL
        self.tsharkURL = tsharkURL
        self.sharkdURL = sharkdURL
        self.version = version
        self.hasCapturePermission = hasCapturePermission
        self.hasChmodBPFInstalled = hasChmodBPFInstalled
    }

    public var isInspectionReady: Bool {
        tsharkURL != nil && sharkdURL != nil
    }

    public var isLiveCaptureReady: Bool {
        dumpcapURL != nil && tsharkURL != nil && hasCapturePermission
    }
}

/// A local network interface enriched with macOS friendly names and IP addresses.
public struct NetworkInterface: Sendable, Hashable, Identifiable {
    public var id: String { deviceName }
    public let index: Int
    public let deviceName: String
    public let displayName: String
    public let hardwareLabel: String?
    public let ipAddress: String?
    public let isDefault: Bool
    public let isCommon: Bool

    public init(
        index: Int,
        deviceName: String,
        displayName: String,
        hardwareLabel: String? = nil,
        ipAddress: String? = nil,
        isDefault: Bool = false,
        isCommon: Bool = true
    ) {
        self.index = index
        self.deviceName = deviceName
        self.displayName = displayName
        self.hardwareLabel = hardwareLabel
        self.ipAddress = ipAddress
        self.isDefault = isDefault
        self.isCommon = isCommon
    }

    public var symbolName: String {
        let lower = (displayName + " " + deviceName).lowercased()
        if lower.contains("wi-fi") || lower.contains("wifi") {
            return "wifi"
        } else if lower.contains("ethernet") || lower.contains("thunderbolt") {
            return "cable.connector"
        } else if lower.contains("loopback") || deviceName == "lo0" {
            return "arrow.triangle.2.circlepath"
        } else if deviceName.hasPrefix("utun") {
            return "lock.shield"
        } else {
            return "network"
        }
    }
}

/// Beginner-friendly health classification for a packet or activity story.
public enum PacketSeverity: String, Sendable, Hashable, Codable, CaseIterable, Comparable {
    case normal
    case caution
    case warning
    case error

    private var rank: Int {
        switch self {
        case .normal: return 0
        case .caution: return 1
        case .warning: return 2
        case .error: return 3
        }
    }

    public static func < (lhs: PacketSeverity, rhs: PacketSeverity) -> Bool {
        lhs.rank < rhs.rank
    }

    public var badgeLabel: String {
        switch self {
        case .normal: return "Healthy"
        case .caution: return "Heads Up"
        case .warning: return "Slow / Unusual"
        case .error: return "Problem"
        }
    }
}

/// High-level traffic category used for icons and goal-based filtering.
public enum TrafficCategory: String, Sendable, Hashable, Codable, CaseIterable {
    case web
    case dns
    case local
    case security
    case error
    case other
}

/// One-click goal-based filter pills shown in the Wirefish toolbar.
public enum FilterPreset: String, Sendable, Hashable, CaseIterable, Identifiable {
    case all
    case websites
    case dns
    case errors
    case unencrypted
    case localNetwork

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .all: return "All Traffic"
        case .websites: return "Websites"
        case .dns: return "DNS Lookups"
        case .errors: return "Problems"
        case .unencrypted: return "Unencrypted"
        case .localNetwork: return "Local Devices"
        }
    }

    public var symbolName: String {
        switch self {
        case .all: return "tray.full"
        case .websites: return "globe"
        case .dns: return "magnifyingglass"
        case .errors: return "exclamationmark.triangle"
        case .unencrypted: return "lock.open"
        case .localNetwork: return "house.and.flag"
        }
    }

    public var subtitle: String {
        switch self {
        case .all: return "Every captured packet"
        case .websites: return "HTTP, HTTPS, and web traffic"
        case .dns: return "Domain name lookups"
        case .errors: return "Resets, retries, and lookup failures"
        case .unencrypted: return "Plaintext web traffic without HTTPS"
        case .localNetwork: return "ARP, mDNS, Ping, and router discovery"
        }
    }

    public var displayFilter: String {
        switch self {
        case .all: return ""
        case .websites: return "http || tls || quic || tcp.port == 80 || tcp.port == 443"
        case .dns: return "dns || mdns"
        case .errors: return "tcp.analysis.retransmission || tcp.flags.reset == 1 || dns.flags.rcode != 0 || http.response.code >= 400"
        case .unencrypted: return "http && !tls"
        case .localNetwork: return "arp || mdns || icmp || icmpv6 || dhcp"
        }
    }

    public func matches(_ packet: PacketSummary) -> Bool {
        switch self {
        case .all:
            return true
        case .websites:
            let proto = packet.protocolName.uppercased()
            return proto.contains("HTTP") || proto.contains("TLS") || proto.contains("QUIC") ||
                packet.destinationPort == 80 || packet.sourcePort == 80 ||
                packet.destinationPort == 443 || packet.sourcePort == 443
        case .dns:
            let proto = packet.protocolName.uppercased()
            return proto == "DNS" || proto == "MDNS"
        case .errors:
            return packet.severity == .warning || packet.severity == .error || packet.isRetransmission
        case .unencrypted:
            let proto = packet.protocolName.uppercased()
            return proto == "HTTP" || (packet.destinationPort == 80 && proto != "TCP") || packet.severity == .caution
        case .localNetwork:
            let proto = packet.protocolName.uppercased()
            return proto == "ARP" || proto == "MDNS" || proto == "ICMP" || proto == "ICMPV6" || proto == "DHCP" || proto == "SSDP"
        }
    }
}

/// Summary row for a single captured packet, enriched for beginners.
public struct PacketSummary: Sendable, Hashable, Identifiable {
    public var id: Int { number }
    public let number: Int
    public let timeRelative: Double
    public let source: String
    public let destination: String
    public let resolvedSource: String
    public let resolvedDestination: String
    public let protocolName: String
    public let length: Int
    public let info: String
    public let sourcePort: Int?
    public let destinationPort: Int?
    public let tcpFlags: String?
    public let dnsQuery: String?
    public let dnsAnswer: String?
    public let dnsRcode: Int?
    public let tlsSNI: String?
    public let httpMethod: String?
    public let httpHost: String?
    public let httpURI: String?
    public let httpStatusCode: Int?
    public let isRetransmission: Bool
    public let expertSeverity: String?
    public let severity: PacketSeverity
    public let category: TrafficCategory
    public let humanSummary: String
    public let streamId: String?
    public let processName: String?

    public init(
        number: Int,
        timeRelative: Double,
        source: String,
        destination: String,
        resolvedSource: String? = nil,
        resolvedDestination: String? = nil,
        protocolName: String,
        length: Int,
        info: String,
        sourcePort: Int? = nil,
        destinationPort: Int? = nil,
        tcpFlags: String? = nil,
        dnsQuery: String? = nil,
        dnsAnswer: String? = nil,
        dnsRcode: Int? = nil,
        tlsSNI: String? = nil,
        httpMethod: String? = nil,
        httpHost: String? = nil,
        httpURI: String? = nil,
        httpStatusCode: Int? = nil,
        isRetransmission: Bool = false,
        expertSeverity: String? = nil,
        severity: PacketSeverity = .normal,
        category: TrafficCategory = .other,
        humanSummary: String,
        streamId: String? = nil,
        processName: String? = nil
    ) {
        self.number = number
        self.timeRelative = timeRelative
        self.source = source
        self.destination = destination
        self.resolvedSource = resolvedSource ?? source
        self.resolvedDestination = resolvedDestination ?? destination
        self.protocolName = protocolName
        self.length = length
        self.info = info
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.tcpFlags = tcpFlags
        self.dnsQuery = dnsQuery
        self.dnsAnswer = dnsAnswer
        self.dnsRcode = dnsRcode
        self.tlsSNI = tlsSNI
        self.httpMethod = httpMethod
        self.httpHost = httpHost
        self.httpURI = httpURI
        self.httpStatusCode = httpStatusCode
        self.isRetransmission = isRetransmission
        self.expertSeverity = expertSeverity
        self.severity = severity
        self.category = category
        self.humanSummary = humanSummary
        self.streamId = streamId
        self.processName = processName
    }

    public func withHostnames(
        resolvedSource: String,
        resolvedDestination: String,
        processName: String? = nil
    ) -> PacketSummary {
        PacketSummary(
            number: number,
            timeRelative: timeRelative,
            source: source,
            destination: destination,
            resolvedSource: resolvedSource,
            resolvedDestination: resolvedDestination,
            protocolName: protocolName,
            length: length,
            info: info,
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            tcpFlags: tcpFlags,
            dnsQuery: dnsQuery,
            dnsAnswer: dnsAnswer,
            dnsRcode: dnsRcode,
            tlsSNI: tlsSNI,
            httpMethod: httpMethod,
            httpHost: httpHost,
            httpURI: httpURI,
            httpStatusCode: httpStatusCode,
            isRetransmission: isRetransmission,
            expertSeverity: expertSeverity,
            severity: severity,
            category: category,
            humanSummary: humanSummary,
            streamId: streamId,
            processName: processName ?? self.processName
        )
    }
}

/// Recursive protocol dissection tree node returned by `sharkd`.
public struct ProtocolTreeNode: Sendable, Hashable, Identifiable {
    public let id: String
    public let label: String
    public let nodeType: String?
    public let filterExpression: String?
    public let fieldKey: String?
    public let severity: String?
    public let byteRange: Range<Int>?
    public let children: [ProtocolTreeNode]

    public init(
        id: String,
        label: String,
        nodeType: String? = nil,
        filterExpression: String? = nil,
        fieldKey: String? = nil,
        severity: String? = nil,
        byteRange: Range<Int>? = nil,
        children: [ProtocolTreeNode] = []
    ) {
        self.id = id
        self.label = label
        self.nodeType = nodeType
        self.filterExpression = filterExpression
        self.fieldKey = fieldKey
        self.severity = severity
        self.byteRange = byteRange
        self.children = children
    }

    public var optionalChildren: [ProtocolTreeNode]? {
        children.isEmpty ? nil : children
    }
}

/// Stream follow capability advertised by `sharkd` for a packet.
public struct FollowOption: Sendable, Hashable, Identifiable {
    public var id: String { "\(protocolName):\(filter)" }
    public let protocolName: String
    public let filter: String

    public init(protocolName: String, filter: String) {
        self.protocolName = protocolName
        self.filter = filter
    }
}

/// Full protocol tree, raw bytes, and stream follow metadata for one packet.
public struct PacketDetail: Sendable, Hashable {
    public let frameNumber: Int
    public let tree: [ProtocolTreeNode]
    public let rawBytes: Data?
    public let followOptions: [FollowOption]

    public init(
        frameNumber: Int,
        tree: [ProtocolTreeNode],
        rawBytes: Data?,
        followOptions: [FollowOption]
    ) {
        self.frameNumber = frameNumber
        self.tree = tree
        self.rawBytes = rawBytes
        self.followOptions = followOptions
    }
}

/// One directional message chunk in a reconstructed conversation stream.
public struct FollowChunk: Sendable, Hashable, Identifiable {
    public let id: Int
    public let frameNumber: Int
    public let isFromClient: Bool
    public let rawData: Data
    public let text: String

    public init(id: Int, frameNumber: Int, isFromClient: Bool, rawData: Data, text: String) {
        self.id = id
        self.frameNumber = frameNumber
        self.isFromClient = isFromClient
        self.rawData = rawData
        self.text = text
    }
}

/// Reconstructed TCP/UDP/HTTP stream conversation returned by `sharkd`.
public struct FollowStreamResult: Sendable, Hashable {
    public let protocolName: String
    public let filter: String
    public let clientLabel: String
    public let serverLabel: String
    public let clientBytes: Int
    public let serverBytes: Int
    public let chunks: [FollowChunk]

    public init(
        protocolName: String,
        filter: String,
        clientLabel: String,
        serverLabel: String,
        clientBytes: Int,
        serverBytes: Int,
        chunks: [FollowChunk]
    ) {
        self.protocolName = protocolName
        self.filter = filter
        self.clientLabel = clientLabel
        self.serverLabel = serverLabel
        self.clientBytes = clientBytes
        self.serverBytes = serverBytes
        self.chunks = chunks
    }
}

/// Beginner-friendly grouped conversation card ("Activity Story").
public struct ActivityStory: Sendable, Hashable, Identifiable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let protocolBadge: String
    public let packetNumbers: [Int]
    public let totalBytes: Int
    public let startTime: Double
    public let endTime: Double
    public let health: PacketSeverity
    public let healthSummary: String
    public let plainEnglishNarrative: String
    public let isEncrypted: Bool
    public let isPlaintextRisk: Bool
    public let explainTopicKey: String
    public let displayFilter: String
    public let processName: String?

    public init(
        id: String,
        title: String,
        subtitle: String,
        protocolBadge: String,
        packetNumbers: [Int],
        totalBytes: Int,
        startTime: Double,
        endTime: Double,
        health: PacketSeverity,
        healthSummary: String,
        plainEnglishNarrative: String,
        isEncrypted: Bool,
        isPlaintextRisk: Bool,
        explainTopicKey: String,
        displayFilter: String,
        processName: String? = nil
    ) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.protocolBadge = protocolBadge
        self.packetNumbers = packetNumbers
        self.totalBytes = totalBytes
        self.startTime = startTime
        self.endTime = endTime
        self.health = health
        self.healthSummary = healthSummary
        self.plainEnglishNarrative = plainEnglishNarrative
        self.isEncrypted = isEncrypted
        self.isPlaintextRisk = isPlaintextRisk
        self.explainTopicKey = explainTopicKey
        self.displayFilter = displayFilter
        self.processName = processName
    }

    public var durationMilliseconds: Int {
        max(0, Int(((endTime - startTime) * 1000).rounded()))
    }
}

/// Output displayed inside the Wirefish Explain Balloon (`?`) popover.
public struct ExplanationResult: Sendable, Hashable, Identifiable {
    public var id: String { "\(title)::\(wiresharkTerm ?? "")::\(tldr)" }
    public let title: String
    public let tldr: String
    public let contextualDetails: String
    public let analogy: String?
    public let health: PacketSeverity
    public let healthBadgeText: String
    public let wiresharkTerm: String?
    public let suggestedFilter: String?
    public let providerName: String

    public init(
        title: String,
        tldr: String,
        contextualDetails: String,
        analogy: String? = nil,
        health: PacketSeverity = .normal,
        healthBadgeText: String? = nil,
        wiresharkTerm: String? = nil,
        suggestedFilter: String? = nil,
        providerName: String = "Wirefish Offline Guide"
    ) {
        self.title = title
        self.tldr = tldr
        self.contextualDetails = contextualDetails
        self.analogy = analogy
        self.health = health
        self.healthBadgeText = healthBadgeText ?? health.badgeLabel
        self.wiresharkTerm = wiresharkTerm
        self.suggestedFilter = suggestedFilter
        self.providerName = providerName
    }
}
