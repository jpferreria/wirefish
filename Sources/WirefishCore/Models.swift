import Darwin
import Foundation

/// Paths and capability flags for the locally installed Wireshark binaries.
public struct WiresharkBinaries: Sendable, Hashable {
    public let dumpcapURL: URL?
    public let tsharkURL: URL?
    public let sharkdURL: URL?
    public let editcapURL: URL?
    public let version: String?
    public let hasCapturePermission: Bool
    public let hasChmodBPFInstalled: Bool

    public init(
        dumpcapURL: URL?,
        tsharkURL: URL?,
        sharkdURL: URL?,
        editcapURL: URL? = nil,
        version: String?,
        hasCapturePermission: Bool,
        hasChmodBPFInstalled: Bool
    ) {
        self.dumpcapURL = dumpcapURL
        self.tsharkURL = tsharkURL
        self.sharkdURL = sharkdURL
        self.editcapURL = editcapURL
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
    case aiAndMCP

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .all: return "All Traffic"
        case .websites: return "Websites"
        case .dns: return "DNS Lookups"
        case .errors: return "Problems"
        case .unencrypted: return "Unencrypted"
        case .localNetwork: return "Local Devices"
        case .aiAndMCP: return "AI & MCP"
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
        case .aiAndMCP: return "brain"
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
        case .aiAndMCP: return "LLMs (Gemini, OpenAI, Anthropic, Ollama), MCP servers, and AI tools"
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
        case .aiAndMCP: return "tcp.port == 11434 || tcp.port == 1234 || http.request.uri contains \"/mcp\" || http.request.uri contains \"/sse\" || tls.handshake.extensions_server_name contains \"openai\" || tls.handshake.extensions_server_name contains \"anthropic\" || tls.handshake.extensions_server_name contains \"googleapis\" || tls.handshake.extensions_server_name contains \"ollama\""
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
        case .aiAndMCP:
            return AITrafficAnalyzer.isAIPacket(packet)
        }
    }
}

/// Known local IPv4/IPv6 and default gateway addresses for human-friendly naming.
public struct LocalNetworkContext: Sendable, Hashable {
    public let localAddresses: Set<String>
    public let gatewayAddresses: Set<String>

    public static let empty = LocalNetworkContext(localAddresses: [], gatewayAddresses: [])

    public init(localAddresses: Set<String>, gatewayAddresses: Set<String>) {
        self.localAddresses = Set(localAddresses.map { Self.normalize($0) }.filter { !$0.isEmpty })
        self.gatewayAddresses = Set(gatewayAddresses.map { Self.normalize($0) }.filter { !$0.isEmpty })
    }

    public func isLocalAddress(_ ip: String) -> Bool {
        let norm = Self.normalize(ip)
        return Self.isLoopbackAddress(norm) || localAddresses.contains(norm)
    }

    public func isGatewayAddress(_ ip: String) -> Bool {
        let norm = Self.normalize(ip)
        return gatewayAddresses.contains(norm)
    }

    public static func normalize(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let pct = trimmed.firstIndex(of: "%") {
            return String(trimmed[..<pct])
        }
        return trimmed
    }

    /// Returns `true` when `raw` (with optional IPv6 zone suffix stripped) is a valid IPv4 literal.
    public static func isValidIPv4(_ raw: String) -> Bool {
        let norm = normalize(raw)
        guard !norm.isEmpty else { return false }
        var addr = in_addr()
        return norm.withCString { Darwin.inet_pton(AF_INET, $0, &addr) == 1 }
    }

    /// Returns `true` when `raw` (with optional IPv6 zone suffix stripped) is a valid IPv6 literal.
    public static func isValidIPv6(_ raw: String) -> Bool {
        let norm = normalize(raw)
        guard !norm.isEmpty else { return false }
        var addr = in6_addr()
        return norm.withCString { Darwin.inet_pton(AF_INET6, $0, &addr) == 1 }
    }

    /// Returns `true` for `localhost`, IPv4 `127.0.0.0/8`, IPv6 `::1`, and IPv4-mapped `::ffff:127.0.0.0/8`.
    public static func isLoopbackAddress(_ raw: String) -> Bool {
        let norm = normalize(raw)
        guard !norm.isEmpty else { return false }
        if norm == "localhost" { return true }

        var v4 = in_addr()
        if norm.withCString({ Darwin.inet_pton(AF_INET, $0, &v4) == 1 }) {
            let bytes = withUnsafeBytes(of: v4) { Array($0) }
            return bytes.count == 4 && bytes[0] == 127
        }

        var v6 = in6_addr()
        if norm.withCString({ Darwin.inet_pton(AF_INET6, $0, &v6) == 1 }) {
            let bytes = withUnsafeBytes(of: v6) { Array($0) }
            guard bytes.count == 16 else { return false }
            let isV6Loopback = bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
            let isV4MappedLoopback = bytes[0..<10].allSatisfy { $0 == 0 }
                && bytes[10] == 0xFF && bytes[11] == 0xFF && bytes[12] == 127
            return isV6Loopback || isV4MappedLoopback
        }

        return false
    }

    /// Returns `true` for `localhost` and RFC 1918 / loopback / link-local / ULA IP addresses.
    /// Non-IP hostnames (e.g. `fd-exfil.attacker.com`, `fc2.com`) always return `false`.
    public static func isPrivateOrLocalAddress(_ raw: String) -> Bool {
        let norm = normalize(raw)
        guard !norm.isEmpty else { return false }
        if norm == "localhost" { return true }

        var v4 = in_addr()
        if norm.withCString({ Darwin.inet_pton(AF_INET, $0, &v4) == 1 }) {
            let bytes = withUnsafeBytes(of: v4) { Array($0) }
            return bytes.count == 4 && isPrivateIPv4Bytes(bytes[0], bytes[1])
        }

        var v6 = in6_addr()
        if norm.withCString({ Darwin.inet_pton(AF_INET6, $0, &v6) == 1 }) {
            let bytes = withUnsafeBytes(of: v6) { Array($0) }
            guard bytes.count == 16 else { return false }
            let isLoopback = bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
            let isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 // fe80::/10
            let isULA = (bytes[0] & 0xFE) == 0xFC // fc00::/7
            let isV4MappedPrivate = bytes[0..<10].allSatisfy { $0 == 0 }
                && bytes[10] == 0xFF && bytes[11] == 0xFF
                && isPrivateIPv4Bytes(bytes[12], bytes[13])
            return isLoopback || isLinkLocal || isULA || isV4MappedPrivate
        }

        return false
    }

    private static func isPrivateIPv4Bytes(_ b0: UInt8, _ b1: UInt8) -> Bool {
        b0 == 10
            || b0 == 127
            || (b0 == 169 && b1 == 254)
            || (b0 == 172 && (16...31).contains(b1))
            || (b0 == 192 && b1 == 168)
    }
}

/// Builds type-safe Wireshark display filters for IPv4, IPv6, and MAC addresses.
public enum WiresharkFilterHelper {
    public enum Direction: String, Sendable {
        case addr
        case src
        case dst
    }

    /// Builds a valid Wireshark display filter for an IPv4, IPv6, or MAC address,
    /// stripping any IPv6 zone ID (e.g. `%en0`). Returns `nil` for non-address tokens like `"Broadcast"`.
    public static func hostFilter(_ rawAddress: String, direction: Direction = .addr) -> String? {
        let addr = LocalNetworkContext.normalize(rawAddress)
        guard !addr.isEmpty else { return nil }

        // Check MAC address first (6 colon-separated 2-hex-char octets)
        let colonParts = addr.split(separator: ":", omittingEmptySubsequences: false)
        if colonParts.count == 6 && colonParts.allSatisfy({ $0.count == 2 && UInt8($0, radix: 16) != nil }) {
            return "eth.\(direction.rawValue) == \(addr)"
        }

        // IPv6 address (validated via inet_pton)
        if LocalNetworkContext.isValidIPv6(addr) {
            return "ipv6.\(direction.rawValue) == \(addr)"
        }

        // IPv4 address (validated via inet_pton)
        if LocalNetworkContext.isValidIPv4(addr) {
            return "ip.\(direction.rawValue) == \(addr)"
        }

        return nil
    }

    /// Escapes a value for safe interpolation inside a double-quoted Wireshark display filter literal.
    public static func escapeFilterString(_ value: String) -> String {
        var escaped = String()
        escaped.reserveCapacity(value.count)
        for scalar in value.unicodeScalars {
            if scalar.value == 0 {
                continue
            } else if scalar == "\r" || scalar == "\n" {
                escaped.append(" ")
            } else if scalar == "\\" {
                escaped.append("\\\\")
            } else if scalar == "\"" {
                escaped.append("\\\"")
            } else {
                escaped.unicodeScalars.append(scalar)
            }
        }
        return escaped
    }
}

/// Process metadata resolved from `lsof` + `proc_pidpath` + `ps` for native macOS app & MCP attribution.
public struct ProcessInfoRecord: Sendable, Hashable {
    public let pid: Int32
    public let name: String
    public let executablePath: String?
    public let appBundlePath: String?
    public let commandLine: String?
    public let parentProcessName: String?

    public init(
        pid: Int32,
        name: String,
        executablePath: String? = nil,
        appBundlePath: String? = nil,
        commandLine: String? = nil,
        parentProcessName: String? = nil
    ) {
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
        self.appBundlePath = appBundlePath
        self.commandLine = commandLine
        self.parentProcessName = parentProcessName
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
    public let isDuplicateAck: Bool
    public let expertSeverity: String?
    public let ethSource: String?
    public let ethSourceResolved: String?
    public let ethDestinationResolved: String?
    public let arpSrcIP: String?
    public let arpSrcMAC: String?
    public let hasHTTPAuthorization: Bool
    public let severity: PacketSeverity
    public let category: TrafficCategory
    public let humanSummary: String
    public let streamId: String?
    public let processName: String?
    public let processPID: Int32?
    public let appBundlePath: String?
    public let comment: String?
    public let httpContentType: String?
    public let httpUserAgent: String?
    public let aiModelName: String?
    public let aiToolNames: [String]
    public let mcpMethod: String?
    public let processCommandLine: String?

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
        isDuplicateAck: Bool = false,
        expertSeverity: String? = nil,
        ethSource: String? = nil,
        ethSourceResolved: String? = nil,
        ethDestinationResolved: String? = nil,
        arpSrcIP: String? = nil,
        arpSrcMAC: String? = nil,
        hasHTTPAuthorization: Bool = false,
        severity: PacketSeverity = .normal,
        category: TrafficCategory = .other,
        humanSummary: String,
        streamId: String? = nil,
        processName: String? = nil,
        processPID: Int32? = nil,
        appBundlePath: String? = nil,
        comment: String? = nil,
        httpContentType: String? = nil,
        httpUserAgent: String? = nil,
        aiModelName: String? = nil,
        aiToolNames: [String] = [],
        mcpMethod: String? = nil,
        processCommandLine: String? = nil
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
        self.isDuplicateAck = isDuplicateAck
        self.expertSeverity = expertSeverity
        self.ethSource = ethSource
        self.ethSourceResolved = ethSourceResolved
        self.ethDestinationResolved = ethDestinationResolved
        self.arpSrcIP = arpSrcIP
        self.arpSrcMAC = arpSrcMAC
        self.hasHTTPAuthorization = hasHTTPAuthorization
        self.severity = severity
        self.category = category
        self.humanSummary = humanSummary
        self.streamId = streamId
        self.processName = processName
        self.processPID = processPID
        self.appBundlePath = appBundlePath
        self.comment = comment
        self.httpContentType = httpContentType
        self.httpUserAgent = httpUserAgent
        self.aiModelName = aiModelName
        self.aiToolNames = aiToolNames
        self.mcpMethod = mcpMethod
        self.processCommandLine = processCommandLine
    }

    public func withHostnames(
        resolvedSource: String,
        resolvedDestination: String,
        processName: String? = nil,
        processPID: Int32? = nil,
        appBundlePath: String? = nil,
        processCommandLine: String? = nil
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
            isDuplicateAck: isDuplicateAck,
            expertSeverity: expertSeverity,
            ethSource: ethSource,
            ethSourceResolved: ethSourceResolved,
            ethDestinationResolved: ethDestinationResolved,
            arpSrcIP: arpSrcIP,
            arpSrcMAC: arpSrcMAC,
            hasHTTPAuthorization: hasHTTPAuthorization,
            severity: severity,
            category: category,
            humanSummary: humanSummary,
            streamId: streamId,
            processName: processName ?? self.processName,
            processPID: processPID ?? self.processPID,
            appBundlePath: appBundlePath ?? self.appBundlePath,
            comment: comment,
            httpContentType: httpContentType,
            httpUserAgent: httpUserAgent,
            aiModelName: aiModelName,
            aiToolNames: aiToolNames,
            mcpMethod: mcpMethod,
            processCommandLine: processCommandLine ?? self.processCommandLine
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
    public let comment: String?

    public init(
        frameNumber: Int,
        tree: [ProtocolTreeNode],
        rawBytes: Data?,
        followOptions: [FollowOption],
        comment: String? = nil
    ) {
        self.frameNumber = frameNumber
        self.tree = tree
        self.rawBytes = rawBytes
        self.followOptions = followOptions
        self.comment = comment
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
    public let processPID: Int32?
    public let appBundlePath: String?
    public let retransmissionCount: Int
    public let duplicateAckCount: Int
    public let resetCount: Int
    public let dnsErrorCount: Int
    public let httpErrorCount: Int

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
        processName: String? = nil,
        processPID: Int32? = nil,
        appBundlePath: String? = nil,
        retransmissionCount: Int = 0,
        duplicateAckCount: Int = 0,
        resetCount: Int = 0,
        dnsErrorCount: Int = 0,
        httpErrorCount: Int = 0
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
        self.processPID = processPID
        self.appBundlePath = appBundlePath
        self.retransmissionCount = retransmissionCount
        self.duplicateAckCount = duplicateAckCount
        self.resetCount = resetCount
        self.dnsErrorCount = dnsErrorCount
        self.httpErrorCount = httpErrorCount
    }

    public var durationMilliseconds: Int {
        max(0, Int(((endTime - startTime) * 1000).rounded()))
    }
}

/// Aggregated traffic summary for a single macOS app/process ("By App" view).
public struct AppActivitySummary: Sendable, Hashable, Identifiable {
    public let id: String
    public let appName: String
    public let appBundlePath: String?
    public let processPID: Int32?
    public let storyCount: Int
    public let packetCount: Int
    public let totalBytes: Int
    public let problemCount: Int
    public let unencryptedCount: Int
    public let topDomains: [String]
    public let worstHealth: PacketSeverity
    public let isSystemFallback: Bool

    public init(
        id: String,
        appName: String,
        appBundlePath: String? = nil,
        processPID: Int32? = nil,
        storyCount: Int,
        packetCount: Int,
        totalBytes: Int,
        problemCount: Int,
        unencryptedCount: Int,
        topDomains: [String],
        worstHealth: PacketSeverity,
        isSystemFallback: Bool
    ) {
        self.id = id
        self.appName = appName
        self.appBundlePath = appBundlePath
        self.processPID = processPID
        self.storyCount = storyCount
        self.packetCount = packetCount
        self.totalBytes = totalBytes
        self.problemCount = problemCount
        self.unencryptedCount = unencryptedCount
        self.topDomains = topDomains
        self.worstHealth = worstHealth
        self.isSystemFallback = isSystemFallback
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

// MARK: - Suspicious Network Activity & Notifications

/// Severity tier for local suspicious network activity alerts.
public enum AlertSeverity: String, Sendable, Hashable, Codable, CaseIterable, Comparable {
    case low
    case medium
    case high

    private var rank: Int {
        switch self {
        case .low: return 0
        case .medium: return 1
        case .high: return 2
        }
    }

    public static func < (lhs: AlertSeverity, rhs: AlertSeverity) -> Bool {
        lhs.rank < rhs.rank
    }

    public var badgeLabel: String {
        switch self {
        case .low: return "Heads Up"
        case .medium: return "Suspicious"
        case .high: return "High Risk"
        }
    }

    public var packetSeverity: PacketSeverity {
        switch self {
        case .low: return .caution
        case .medium: return .warning
        case .high: return .error
        }
    }
}

/// Anti-noise notification sensitivity presets.
public enum AlertSensitivity: String, Sendable, Hashable, Codable, CaseIterable, Identifiable {
    case quiet
    case balanced
    case strict

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .quiet: return "Quiet"
        case .balanced: return "Balanced"
        case .strict: return "Strict"
        }
    }

    public var subtitle: String {
        switch self {
        case .quiet: return "macOS banners for High-risk alerts only; Medium shows in the Alert Bell."
        case .balanced: return "macOS banners for High & Medium alerts; Low shows in the Alert Bell."
        case .strict: return "macOS banners and in-app alerts for every rule."
        }
    }

    public func shouldNotifySystem(severity: AlertSeverity) -> Bool {
        switch self {
        case .quiet: return severity == .high
        case .balanced: return severity >= .medium
        case .strict: return true
        }
    }

    public func shouldShowInApp(severity: AlertSeverity) -> Bool {
        switch self {
        case .quiet: return severity >= .medium
        case .balanced, .strict: return true
        }
    }
}

/// Built-in offline suspicious activity detection rules.
public enum AlertRuleID: String, Sendable, Hashable, Codable, CaseIterable, Identifiable {
    case plaintextCredentials
    case arpSpoofing
    case portScan
    case riskyLegacyPort
    case directIPConnection
    case suspiciousDNS
    case backgroundUploadSpike
    case externalPlaintextHTTP
    case localAIRuntimeOutbound
    case mcpExternalAccess
    case plaintextAIKey

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .plaintextCredentials: return "Plaintext Credentials / Sensitive HTTP"
        case .arpSpoofing: return "Possible ARP Spoofing (Router Changed)"
        case .portScan: return "Port Scan / Network Sweep"
        case .riskyLegacyPort: return "Risky Legacy Remote Port"
        case .directIPConnection: return "Direct-to-IP Connection"
        case .suspiciousDNS: return "Suspicious DNS Pattern"
        case .backgroundUploadSpike: return "Large Background Upload"
        case .externalPlaintextHTTP: return "Unencrypted External HTTP"
        case .localAIRuntimeOutbound: return "Local AI Runtime Connected Outside"
        case .mcpExternalAccess: return "MCP Server Contacted External Host"
        case .plaintextAIKey: return "AI API Key Sent Unencrypted"
        }
    }

    public var defaultSeverity: AlertSeverity {
        switch self {
        case .plaintextCredentials, .arpSpoofing, .portScan, .riskyLegacyPort, .localAIRuntimeOutbound, .plaintextAIKey:
            return .high
        case .directIPConnection, .suspiciousDNS, .backgroundUploadSpike, .mcpExternalAccess:
            return .medium
        case .externalPlaintextHTTP:
            return .low
        }
    }

    public var shortDescription: String {
        switch self {
        case .plaintextCredentials:
            return "Unencrypted HTTP POST, Authorization header, or login URL sent off-device."
        case .arpSpoofing:
            return "Your router's IP address answered from a different hardware MAC address mid-capture."
        case .portScan:
            return "A device probed 8+ distinct ports or LAN IPs within 10 seconds."
        case .riskyLegacyPort:
            return "Unencrypted Telnet (23), FTP (21), or external SMB (445) traffic detected."
        case .directIPConnection:
            return "Outbound connection straight to a public IP with no prior DNS lookup or TLS domain name."
        case .suspiciousDNS:
            return "Long DNS label (>50 chars) or burst of 10+ failed NXDOMAIN lookups in 30 seconds."
        case .backgroundUploadSpike:
            return "A non-browser app uploaded more than 5 MB to an external host within 30 seconds."
        case .externalPlaintextHTTP:
            return "Regular unencrypted HTTP web traffic to an external host."
        case .localAIRuntimeOutbound:
            return "A local AI runtime (Ollama, LM Studio, llama.cpp) contacted an external host outside your Mac."
        case .mcpExternalAccess:
            return "A local MCP server process opened an outbound connection to an external service."
        case .plaintextAIKey:
            return "An AI API request with an Authorization header or API key parameter was sent over plain HTTP to an external host."
        }
    }

    public var falsePositiveHint: String {
        switch self {
        case .plaintextCredentials:
            return "Internal test dashboards or captive Wi-Fi login portals sometimes use plain HTTP."
        case .arpSpoofing:
            return "Dual-band mesh routers or Wi-Fi failover hardware occasionally switch MAC addresses."
        case .portScan:
            return "Network discovery apps, VPN clients, or developer tools checking local services can look like scans."
        case .riskyLegacyPort:
            return "Older hardware controllers or legacy FTP file mirrors still use these ports."
        case .directIPConnection:
            return "VPN endpoints, game servers, cached DNS entries (looked up before capture started), or NTP/DoT servers often connect by IP."
        case .suspiciousDNS:
            return "Some CDNs, spam filters, or security scanners generate long labels or frequent NXDOMAIN queries."
        case .backgroundUploadSpike:
            return "Cloud backups (iCloud, Dropbox), Docker pushes, or git/Xcode uploads are normal if you recognize the app."
        case .externalPlaintextHTTP:
            return "OS connectivity checks, package mirrors, or RSS feeds sometimes still fetch over plain HTTP."
        case .localAIRuntimeOutbound:
            return "Pulling a new model from registry.ollama.ai or huggingface.co creates outbound downloads (shown at Low severity)."
        case .mcpExternalAccess:
            return "Many MCP tools legitimately call APIs like GitHub, Notion, or Google when you invoke them."
        case .plaintextAIKey:
            return "Only localhost endpoints (127.0.0.1) should ever use unencrypted HTTP for AI APIs."
        }
    }
}

/// Persisted user preferences for suspicious activity alerts and macOS notifications.
public struct AlertSettings: Sendable, Hashable, Codable {
    public var isEnabled: Bool
    public var sensitivity: AlertSensitivity
    public var playSound: Bool
    public var disabledRules: Set<AlertRuleID>
    public var trustedApps: Set<String>
    public var trustedHosts: Set<String>

    public init(
        isEnabled: Bool = true,
        sensitivity: AlertSensitivity = .quiet,
        playSound: Bool = true,
        disabledRules: Set<AlertRuleID> = [],
        trustedApps: Set<String> = [],
        trustedHosts: Set<String> = []
    ) {
        self.isEnabled = isEnabled
        self.sensitivity = sensitivity
        self.playSound = playSound
        self.disabledRules = disabledRules
        self.trustedApps = trustedApps
        self.trustedHosts = trustedHosts
    }

    public func shouldNotifySystem(severity: AlertSeverity) -> Bool {
        isEnabled && sensitivity.shouldNotifySystem(severity: severity)
    }

    public func shouldShowInApp(severity: AlertSeverity) -> Bool {
        isEnabled && sensitivity.shouldShowInApp(severity: severity)
    }

    public func isRuleEnabled(_ rule: AlertRuleID) -> Bool {
        isEnabled && !disabledRules.contains(rule)
    }
}

/// A detected suspicious network event surfaced in the Alert Bell, Toast Banner, and macOS Notification Center.
public struct SecurityAlert: Sendable, Hashable, Identifiable {
    public let id: UUID
    public let dedupeKey: String
    public let rule: AlertRuleID
    public let severity: AlertSeverity
    public let title: String
    public let summary: String
    public let details: String
    public let falsePositiveNote: String
    public let timestamp: Date
    public let source: String
    public let destination: String
    public let processName: String?
    public let packetNumbers: [Int]
    public let displayFilter: String
    public var occurrenceCount: Int
    public var isRead: Bool

    public init(
        id: UUID = UUID(),
        dedupeKey: String,
        rule: AlertRuleID,
        severity: AlertSeverity,
        title: String,
        summary: String,
        details: String,
        falsePositiveNote: String,
        timestamp: Date = Date(),
        source: String,
        destination: String,
        processName: String? = nil,
        packetNumbers: [Int],
        displayFilter: String,
        occurrenceCount: Int = 1,
        isRead: Bool = false
    ) {
        self.id = id
        self.dedupeKey = dedupeKey
        self.rule = rule
        self.severity = severity
        self.title = title
        self.summary = summary
        self.details = details
        self.falsePositiveNote = falsePositiveNote
        self.timestamp = timestamp
        self.source = source
        self.destination = destination
        self.processName = processName
        self.packetNumbers = packetNumbers
        self.displayFilter = displayFilter
        self.occurrenceCount = occurrenceCount
        self.isRead = isRead
    }
}
