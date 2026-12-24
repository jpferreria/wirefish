import Foundation

/// Guided 1-click troubleshooting playbooks for common beginner questions.
public enum DiagnosticPlaybook: String, Sendable, Hashable, CaseIterable, Identifiable {
    case slowInternet
    case connectionFailures
    case localDevices
    case unencryptedLeaks
    case aiAndMCP

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .slowInternet: return "Why is my internet slow?"
        case .connectionFailures: return "Why did a connection fail?"
        case .localDevices: return "What's on my Wi-Fi?"
        case .unencryptedLeaks: return "Check for unencrypted leaks"
        case .aiAndMCP: return "Trace AI & MCP connections"
        }
    }

    public var shortLabel: String {
        switch self {
        case .slowInternet: return "Slow Internet"
        case .connectionFailures: return "Connection Failures"
        case .localDevices: return "Wi-Fi Devices"
        case .unencryptedLeaks: return "Unencrypted Leaks"
        case .aiAndMCP: return "AI & MCP Trace"
        }
    }

    public var subtitle: String {
        switch self {
        case .slowInternet: return "Retransmissions, duplicate ACKs, packet loss, and laggy DNS"
        case .connectionFailures: return "TCP resets, failed DNS lookups, and HTTP 4xx/5xx errors"
        case .localDevices: return "Discover routers, Macs, phones, and smart gadgets on your LAN"
        case .unencryptedLeaks: return "Plaintext HTTP, logins, FTP (21), and Telnet (23) traffic"
        case .aiAndMCP: return "Audit Ollama outbound calls, Gemini/OpenAI APIs, and MCP tools"
        }
    }

    public var symbolName: String {
        switch self {
        case .slowInternet: return "tortoise.fill"
        case .connectionFailures: return "wifi.exclamationmark"
        case .localDevices: return "house.and.flag.fill"
        case .unencryptedLeaks: return "lock.open.trianglebadge.exclamationmark"
        case .aiAndMCP: return "brain"
        }
    }

    public var wiresharkFilter: String {
        switch self {
        case .slowInternet:
            return "tcp.analysis.retransmission || tcp.analysis.duplicate_ack || tcp.analysis.zero_window || dns.time > 0.1"
        case .connectionFailures:
            return "tcp.flags.reset == 1 || dns.flags.rcode != 0 || http.response.code >= 400 || tls.alert_message"
        case .localDevices:
            return "arp || mdns || ssdp || icmp || icmpv6"
        case .unencryptedLeaks:
            return "(http && !tls) || tcp.port == 21 || tcp.port == 23"
        case .aiAndMCP:
            return FilterPreset.aiAndMCP.displayFilter
        }
    }

    public func matches(_ packet: PacketSummary) -> Bool {
        let proto = packet.protocolName.uppercased()
        switch self {
        case .slowInternet:
            return packet.isRetransmission || packet.isDuplicateAck || packet.severity == .warning
        case .connectionFailures:
            let flags = (packet.tcpFlags ?? "").uppercased()
            return flags.contains("R")
                || (packet.dnsRcode ?? 0) != 0
                || (packet.httpStatusCode ?? 0) >= 400
                || packet.severity == .error
        case .localDevices:
            return proto == "ARP" || proto == "MDNS" || proto == "SSDP" || proto == "ICMP" || proto == "ICMPV6"
        case .unencryptedLeaks:
            let ports = [packet.sourcePort, packet.destinationPort].compactMap { $0 }
            return proto == "HTTP" || ports.contains(21) || ports.contains(23) || packet.hasHTTPAuthorization
        case .aiAndMCP:
            return AITrafficAnalyzer.isAIPacket(packet)
        }
    }
}

public enum DeviceRole: String, Sendable, Hashable, Comparable {
    case thisMac
    case router
    case device

    private var rank: Int {
        switch self {
        case .thisMac: return 0
        case .router: return 1
        case .device: return 2
        }
    }

    public static func < (lhs: DeviceRole, rhs: DeviceRole) -> Bool {
        lhs.rank < rhs.rank
    }

    public var label: String {
        switch self {
        case .thisMac: return "This Mac"
        case .router: return "Router / Gateway"
        case .device: return "LAN Device"
        }
    }

    public var symbolName: String {
        switch self {
        case .thisMac: return "laptopcomputer"
        case .router: return "wifi.router"
        case .device: return "network"
        }
    }
}

/// Discovered device on the user's local Wi-Fi / LAN ("What's on my Wi-Fi?").
public struct LocalLANDevice: Sendable, Hashable, Identifiable {
    public let id: String
    public let displayName: String
    public let role: DeviceRole
    public let ipAddresses: [String]
    public let macAddress: String?
    public let vendor: String?
    public let hostnames: [String]
    public let packetCount: Int
    public let totalBytes: Int
    public let protocolsSeen: [String]
    public let displayFilter: String

    public init(
        id: String,
        displayName: String,
        role: DeviceRole,
        ipAddresses: [String],
        macAddress: String? = nil,
        vendor: String? = nil,
        hostnames: [String] = [],
        packetCount: Int,
        totalBytes: Int,
        protocolsSeen: [String],
        displayFilter: String
    ) {
        self.id = id
        self.displayName = displayName
        self.role = role
        self.ipAddresses = ipAddresses
        self.macAddress = macAddress
        self.vendor = vendor
        self.hostnames = hostnames
        self.packetCount = packetCount
        self.totalBytes = totalBytes
        self.protocolsSeen = protocolsSeen
        self.displayFilter = displayFilter
    }
}

public enum LANDiscoveryBuilder {
    public static func discoverDevices(
        from packets: [PacketSummary],
        localContext: LocalNetworkContext
    ) -> [LocalLANDevice] {
        struct Acc {
            let key: String
            var role: DeviceRole = .device
            var ips = Set<String>()
            var mac: String?
            var vendor: String?
            var hostnames = Set<String>()
            var protocols = Set<String>()
            var packetCount = 0
            var totalBytes = 0
        }

        var map: [String: Acc] = [:]
        var keyByIP: [String: String] = [:]

        func recordEndpoint(
            rawIP: String,
            resolvedName: String,
            rawMAC: String?,
            ethResolved: String?,
            proto: String,
            bytes: Int
        ) {
            let normIP = LocalNetworkContext.normalize(rawIP)
            guard isLANAddress(normIP, context: localContext) else { return }

            let cleanMAC = rawMAC.flatMap { isValidUnicastMAC($0) ? $0.lowercased() : nil }
            let key: String
            if let cleanMAC {
                key = cleanMAC
                if let existingIPKey = keyByIP[normIP], existingIPKey != key, let existing = map.removeValue(forKey: existingIPKey) {
                    // Merge earlier IP-only bucket into this MAC bucket.
                    var merged = map[key] ?? Acc(key: key)
                    merged.ips.formUnion(existing.ips)
                    if merged.mac == nil { merged.mac = cleanMAC }
                    if merged.vendor == nil { merged.vendor = existing.vendor }
                    if existing.role < merged.role { merged.role = existing.role }
                    merged.hostnames.formUnion(existing.hostnames)
                    merged.protocols.formUnion(existing.protocols)
                    merged.packetCount += existing.packetCount
                    merged.totalBytes += existing.totalBytes
                    map[key] = merged
                }
                keyByIP[normIP] = key
            } else if let existingKey = keyByIP[normIP] {
                key = existingKey
            } else {
                key = "ip:\(normIP)"
                keyByIP[normIP] = key
            }

            var acc = map[key] ?? Acc(key: key)
            acc.ips.insert(normIP)
            if acc.mac == nil { acc.mac = cleanMAC }
            if acc.vendor == nil, let eth = ethResolved {
                acc.vendor = FlowGrouper.cleanVendorName(eth)
            }
            if localContext.isLocalAddress(normIP) || resolvedName == "Your Mac" {
                acc.role = .thisMac
            } else if acc.role != .thisMac && (localContext.isGatewayAddress(normIP) || resolvedName.hasPrefix("Your Router")) {
                acc.role = .router
            }
            if !resolvedName.isEmpty && resolvedName != normIP && !resolvedName.hasPrefix("Your ") && !resolvedName.contains("Device (") {
                acc.hostnames.insert(resolvedName)
            }
            if !proto.isEmpty { acc.protocols.insert(proto) }
            acc.packetCount += 1
            acc.totalBytes += bytes
            map[key] = acc
        }

        for pkt in packets {
            recordEndpoint(
                rawIP: pkt.source,
                resolvedName: pkt.resolvedSource,
                rawMAC: pkt.arpSrcMAC ?? pkt.ethSource,
                ethResolved: pkt.ethSourceResolved,
                proto: pkt.protocolName,
                bytes: pkt.length
            )
            recordEndpoint(
                rawIP: pkt.destination,
                resolvedName: pkt.resolvedDestination,
                rawMAC: nil,
                ethResolved: pkt.ethDestinationResolved,
                proto: pkt.protocolName,
                bytes: pkt.length
            )
        }

        return map.values.map { acc in
            let sortedIPs = acc.ips.sorted()
            let sortedHosts = acc.hostnames.sorted()
            let sortedProtos = acc.protocols.sorted().prefix(6).map { $0 }

            let displayName: String
            switch acc.role {
            case .thisMac:
                displayName = "Your Mac"
            case .router:
                if let vendor = acc.vendor {
                    displayName = "Your Router (\(vendor))"
                } else {
                    displayName = "Your Router"
                }
            case .device:
                if let host = sortedHosts.first {
                    displayName = host
                } else if let vendor = acc.vendor {
                    displayName = "\(vendor) Device"
                } else {
                    displayName = sortedIPs.first ?? "Unknown Device"
                }
            }

            let filter: String
            if let primaryIP = sortedIPs.first, let hostFilter = WiresharkFilterHelper.hostFilter(primaryIP, direction: .addr) {
                filter = hostFilter
            } else if let mac = acc.mac {
                filter = "eth.addr == \(mac)"
            } else {
                filter = ""
            }

            return LocalLANDevice(
                id: acc.key,
                displayName: displayName,
                role: acc.role,
                ipAddresses: sortedIPs,
                macAddress: acc.mac,
                vendor: acc.vendor,
                hostnames: sortedHosts,
                packetCount: acc.packetCount,
                totalBytes: acc.totalBytes,
                protocolsSeen: Array(sortedProtos),
                displayFilter: filter
            )
        }
        .sorted { lhs, rhs in
            if lhs.role != rhs.role { return lhs.role < rhs.role }
            return lhs.packetCount > rhs.packetCount
        }
    }

    private static func isLANAddress(_ ip: String, context: LocalNetworkContext) -> Bool {
        if context.isLocalAddress(ip) || context.isGatewayAddress(ip) { return true }
        if ip.hasPrefix("192.168.") || ip.hasPrefix("10.") || ip.hasPrefix("169.254.") || ip.hasPrefix("fe80:") {
            return true
        }
        if ip.hasPrefix("172.") {
            let parts = ip.split(separator: ".")
            if parts.count >= 2, let second = Int(parts[1]), (16...31).contains(second) {
                return true
            }
        }
        return false
    }

    private static func isValidUnicastMAC(_ mac: String) -> Bool {
        let lower = mac.lowercased()
        if lower == "ff:ff:ff:ff:ff:ff" || lower == "00:00:00:00:00:00" { return false }
        if lower.hasPrefix("33:33:") || lower.hasPrefix("01:00:5e:") { return false }
        return lower.split(separator: ":").count == 6
    }
}
