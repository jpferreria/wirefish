import Foundation

/// Enriches raw IPv4/IPv6 addresses using DNS answers, TLS SNI, HTTP Host headers,
/// local Mac/router network context, and Ethernet vendor prefixes; groups packets into
/// beginner-friendly `ActivityStory` cards and per-app `AppActivitySummary` rollups.
public struct FlowGrouper: Sendable {
    public let localContext: LocalNetworkContext

    public init(localContext: LocalNetworkContext = .empty) {
        self.localContext = localContext
    }

    public func buildHostnameMap(from packets: [PacketSummary]) -> [String: String] {
        var hostnames: [String: String] = [:]

        // 1. Learn IP -> domain mappings from DNS responses
        for packet in packets {
            if let query = packet.dnsQuery, !query.isEmpty,
               let answer = packet.dnsAnswer, !answer.isEmpty {
                for ip in answer.split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces) }) {
                    if isIPv4OrIPv6(ip) {
                        hostnames[LocalNetworkContext.normalize(ip)] = query
                    }
                }
            }
        }

        // 2. Learn server IP -> hostname from TLS SNI and HTTP Host headers
        for packet in packets {
            let dstKey = LocalNetworkContext.normalize(packet.destination)
            if let sni = packet.tlsSNI, !sni.isEmpty, isIPv4OrIPv6(packet.destination) {
                hostnames[dstKey] = hostnames[dstKey] ?? sni
            }
            if let host = packet.httpHost, !host.isEmpty, isIPv4OrIPv6(packet.destination) {
                let cleanHost = host.split(separator: ":").first.map(String.init) ?? host
                hostnames[dstKey] = hostnames[dstKey] ?? cleanHost
            }
        }

        return hostnames
    }

    public func buildVendorMap(from packets: [PacketSummary]) -> [String: String] {
        var vendors: [String: String] = [:]
        for packet in packets {
            if let srcMac = packet.ethSourceResolved, let vendor = Self.cleanVendorName(srcMac) {
                let srcIP = LocalNetworkContext.normalize(packet.source)
                if isIPv4OrIPv6(srcIP) && vendors[srcIP] == nil {
                    vendors[srcIP] = vendor
                }
            }
            if let dstMac = packet.ethDestinationResolved, let vendor = Self.cleanVendorName(dstMac) {
                let dstIP = LocalNetworkContext.normalize(packet.destination)
                if isIPv4OrIPv6(dstIP) && vendors[dstIP] == nil {
                    vendors[dstIP] = vendor
                }
            }
        }
        return vendors
    }

    public func enrich(
        packets: [PacketSummary],
        processByPort: [Int: String] = [:]
    ) -> [PacketSummary] {
        let converted = processByPort.mapValues { ProcessInfoRecord(pid: 0, name: $0) }
        return enrich(packets: packets, processInfoByPort: converted, localContext: localContext)
    }

    public func enrich(
        packets: [PacketSummary],
        processInfoByPort: [Int: ProcessInfoRecord],
        localContext: LocalNetworkContext? = nil
    ) -> [PacketSummary] {
        let ctx = localContext ?? self.localContext
        let hostnames = buildHostnameMap(from: packets)
        let vendors = buildVendorMap(from: packets)

        return packets.map { packet in
            let src = friendlyHost(packet.source, hostnames: hostnames, vendors: vendors, context: ctx)
            let dst = friendlyHost(packet.destination, hostnames: hostnames, vendors: vendors, context: ctx)

            let procInfo = packet.sourcePort.flatMap { processInfoByPort[$0] }
                ?? packet.destinationPort.flatMap { processInfoByPort[$0] }

            return packet.withHostnames(
                resolvedSource: src,
                resolvedDestination: dst,
                processName: procInfo?.name,
                processPID: procInfo?.pid,
                appBundlePath: procInfo?.appBundlePath,
                processCommandLine: procInfo?.commandLine
            )
        }
    }

    public func groupStories(from enrichedPackets: [PacketSummary]) -> [ActivityStory] {
        guard !enrichedPackets.isEmpty else { return [] }

        var orderedKeys: [String] = []
        var buckets: [String: [PacketSummary]] = [:]

        for packet in enrichedPackets {
            let key = storyKey(for: packet)
            if buckets[key] == nil {
                orderedKeys.append(key)
                buckets[key] = []
            }
            buckets[key]?.append(packet)
        }

        return orderedKeys.compactMap { key in
            guard let group = buckets[key], !group.isEmpty else { return nil }
            return makeStory(key: key, packets: group)
        }
    }

    /// Rolls up `ActivityStory` cards per macOS app/process for the "By App" view.
    public func groupByApp(from stories: [ActivityStory]) -> [AppActivitySummary] {
        struct Acc {
            let id: String
            let appName: String
            var appBundlePath: String?
            var processPID: Int32?
            var storyCount = 0
            var packetCount = 0
            var totalBytes = 0
            var problemCount = 0
            var unencryptedCount = 0
            var domainSet = Set<String>()
            var domainsOrdered: [String] = []
            var worstHealth: PacketSeverity = .normal
            let isSystemFallback: Bool
        }

        var map: [String: Acc] = [:]

        for story in stories {
            let hasApp = story.appBundlePath != nil || (story.processName != nil && !story.processName!.isEmpty)
            let isFallback = !hasApp
            let appName = story.processName?.isEmpty == false ? story.processName! : "System / Background"
            let key = story.appBundlePath ?? (isFallback ? "__system_background__" : "proc:\(appName.lowercased())")

            var acc = map[key] ?? Acc(
                id: key,
                appName: appName,
                appBundlePath: story.appBundlePath,
                processPID: story.processPID,
                isSystemFallback: isFallback
            )

            acc.storyCount += 1
            acc.packetCount += story.packetNumbers.count
            acc.totalBytes += story.totalBytes
            if story.health == .warning || story.health == .error {
                acc.problemCount += 1
            }
            if story.isPlaintextRisk {
                acc.unencryptedCount += 1
            }
            if story.health > acc.worstHealth {
                acc.worstHealth = story.health
            }
            if acc.appBundlePath == nil { acc.appBundlePath = story.appBundlePath }
            if acc.processPID == nil { acc.processPID = story.processPID }

            if let domain = extractTargetLabel(from: story.title),
               !domain.isEmpty,
               acc.domainSet.insert(domain).inserted {
                acc.domainsOrdered.append(domain)
            }

            map[key] = acc
        }

        return map.values.map { acc in
            AppActivitySummary(
                id: acc.id,
                appName: acc.appName,
                appBundlePath: acc.appBundlePath,
                processPID: acc.processPID,
                storyCount: acc.storyCount,
                packetCount: acc.packetCount,
                totalBytes: acc.totalBytes,
                problemCount: acc.problemCount,
                unencryptedCount: acc.unencryptedCount,
                topDomains: Array(acc.domainsOrdered.prefix(4)),
                worstHealth: acc.worstHealth,
                isSystemFallback: acc.isSystemFallback
            )
        }
        .sorted { lhs, rhs in
            if lhs.isSystemFallback != rhs.isSystemFallback {
                if lhs.problemCount > 0 && rhs.problemCount == 0 { return true }
                if rhs.problemCount > 0 && lhs.problemCount == 0 { return false }
                return !lhs.isSystemFallback
            }
            if (lhs.problemCount > 0) != (rhs.problemCount > 0) {
                return lhs.problemCount > 0
            }
            if lhs.problemCount != rhs.problemCount {
                return lhs.problemCount > rhs.problemCount
            }
            return lhs.totalBytes > rhs.totalBytes
        }
    }

    // MARK: - Story Building

    private func storyKey(for packet: PacketSummary) -> String {
        let proto = packet.protocolName.uppercased()
        if proto == "DNS" || proto == "MDNS" {
            let q = packet.dnsQuery ?? "lookup"
            return "dns:\(q)"
        }
        if proto == "ARP" {
            return "arp:lan"
        }
        if proto == "ICMP" || proto == "ICMPV6" {
            let pair = [
                LocalNetworkContext.normalize(packet.source),
                LocalNetworkContext.normalize(packet.destination)
            ].sorted().joined(separator: "<->")
            return "icmp:\(pair)"
        }
        if let streamId = packet.streamId {
            return streamId
        }
        let pair = [
            LocalNetworkContext.normalize(packet.source),
            LocalNetworkContext.normalize(packet.destination)
        ].sorted().joined(separator: "<->")
        return "\(proto):\(pair)"
    }

    private func makeStory(key: String, packets: [PacketSummary]) -> ActivityStory {
        let first = packets[0]
        let last = packets[packets.count - 1]
        let totalBytes = packets.reduce(0) { $0 + $1.length }
        let packetNumbers = packets.map(\.number)
        let worstHealth = packets.map(\.severity).max() ?? .normal
        let processName = packets.compactMap(\.processName).first
        let processPID = packets.compactMap(\.processPID).first
        let appBundlePath = packets.compactMap(\.appBundlePath).first

        let protocols = Set(packets.map { $0.protocolName.uppercased() })
        let retransCount = packets.count(where: \.isRetransmission)
        let dupAckCount = packets.count(where: \.isDuplicateAck)
        let resetCount = packets.count(where: { ($0.tcpFlags ?? "").uppercased().contains("R") })
        let dnsErrorCount = packets.count(where: { ($0.dnsRcode ?? 0) != 0 })
        let httpErrorCount = packets.count(where: { ($0.httpStatusCode ?? 0) >= 400 })
        let dnsError = packets.first(where: { ($0.dnsRcode ?? 0) != 0 })

        let isDNSStory = key.hasPrefix("dns:")
        let isARPStory = key == "arp:lan"
        let isPingStory = key.hasPrefix("icmp:")

        let hasTLS = !isDNSStory && !isARPStory && !isPingStory && (
            protocols.contains(where: { $0.contains("TLS") || $0 == "QUIC" }) ||
            packets.contains(where: { $0.tlsSNI != nil || $0.destinationPort == 443 || $0.sourcePort == 443 })
        )
        let hasHTTP = !isDNSStory && !isARPStory && !isPingStory && protocols.contains("HTTP")

        let protocolBadge: String
        if isDNSStory {
            protocolBadge = "DNS"
        } else if isARPStory {
            protocolBadge = "ARP"
        } else if isPingStory {
            protocolBadge = "Ping"
        } else if hasTLS {
            protocolBadge = "HTTPS"
        } else if hasHTTP {
            protocolBadge = "HTTP"
        } else {
            protocolBadge = first.protocolName
        }

        // Normalize endpoints so local Mac always sits on the left when involved.
        let srcLabel = friendlyDeviceLabel(first.resolvedSource)
        let dstLabel = friendlyDeviceLabel(first.resolvedDestination)
        let inboundStart = isLocalLabel(dstLabel) && !isLocalLabel(srcLabel)

        let leftEndpoint: String
        let rightEndpoint: String
        let explicitDomain = packets.compactMap(\.tlsSNI).first
            ?? packets.compactMap(\.httpHost).first
            ?? packets.compactMap(\.dnsQuery).first

        if inboundStart {
            leftEndpoint = dstLabel
            rightEndpoint = explicitDomain ?? srcLabel
        } else {
            leftEndpoint = srcLabel
            rightEndpoint = explicitDomain ?? dstLabel
        }

        let arrow = inboundStart ? "↔" : "→"
        let title: String
        let subtitle: String
        let narrative: String
        let healthSummary: String
        let displayFilter: String

        if isDNSStory {
            let domain = packets.compactMap(\.dnsQuery).first ?? rightEndpoint
            title = "DNS Lookup → \(domain)"
            if let err = dnsError {
                healthSummary = "Domain Not Found"
                narrative = "Asked for the address of \(domain), but the DNS server failed (code \(err.dnsRcode ?? 3))."
            } else if let ans = packets.compactMap(\.dnsAnswer).first {
                healthSummary = "Resolved"
                narrative = "Looked up \(domain) and found its IP address (\(ans))."
            } else {
                healthSummary = "Healthy"
                narrative = "Queried the DNS phonebook for \(domain)."
            }
            subtitle = "\(packets.count) packet(s) · DNS"
            displayFilter = "dns.qry.name == \"\(WiresharkFilterHelper.escapeFilterString(domain))\""
        } else if isARPStory {
            title = "Local Network Discovery (ARP)"
            subtitle = "\(packets.count) packet(s) · Local Wi-Fi / LAN"
            healthSummary = "Normal Chatter"
            narrative = "Devices on your local network exchanged hardware (MAC) addresses so packets reach your router."
            displayFilter = "arp"
        } else if isPingStory {
            title = "Ping Check → \(rightEndpoint)"
            let protoLabel = protocols.contains("ICMPV6") ? "ICMPv6" : "ICMP"
            subtitle = "\(packets.count) packet(s) · \(protoLabel)"
            healthSummary = worstHealth == .normal ? "Reachable" : worstHealth.badgeLabel
            narrative = "Sent a Ping check to \(rightEndpoint) and measured whether it responded."
            displayFilter = "icmp || icmpv6"
        } else {
            title = "\(leftEndpoint) \(arrow) \(rightEndpoint)"
            if let proc = processName {
                subtitle = "\(proc) · \(protocolBadge) · \(packets.count) packets"
            } else {
                subtitle = "\(protocolBadge) · \(packets.count) packets"
            }

            let lossPercent = String(format: "%.1f", Double(retransCount) / Double(max(1, packets.count)) * 100.0)

            if resetCount > 0 {
                healthSummary = "Connection Reset"
                if retransCount > 0 {
                    narrative = "Started talking to \(rightEndpoint), hit \(retransCount) packet retry/retries (\(lossPercent)%), and then the connection was abruptly reset (`RST`)."
                } else {
                    narrative = "Started talking to \(rightEndpoint), and the connection was abruptly reset (`RST`) \(resetCount) time(s)."
                }
            } else if retransCount > 0 {
                healthSummary = "Slow / Retries"
                narrative = "Exchanged data with \(rightEndpoint), but \(retransCount) of \(packets.count) packets (\(lossPercent)%) had to be resent along the way."
            } else if dupAckCount > 0 {
                healthSummary = "Packet Gaps"
                narrative = "Exchanged data with \(rightEndpoint), and the receiver sent \(dupAckCount) duplicate ACK(s) signaling out-of-order or missing packets."
            } else if httpErrorCount > 0 {
                healthSummary = "Web Error"
                narrative = "Connected to \(rightEndpoint), which returned \(httpErrorCount) HTTP error response(s) (4xx/5xx)."
            } else if hasHTTP {
                let req = packets.compactMap { p -> String? in
                    guard let m = p.httpMethod else { return nil }
                    return "\(m) \(p.httpURI ?? "/")"
                }.first
                healthSummary = "Unencrypted"
                narrative = "Sent an unencrypted HTTP request\(req.map { " (`\($0)`)" } ?? "") to \(rightEndpoint)."
            } else if hasTLS {
                healthSummary = "Encrypted & Healthy"
                narrative = "Opened a private, encrypted HTTPS session with \(rightEndpoint) and transferred data cleanly."
            } else {
                healthSummary = worstHealth.badgeLabel
                narrative = "Exchanged \(packets.count) \(protocolBadge) packet(s) with \(rightEndpoint)."
            }

            if let stream = first.streamId {
                let parts = stream.split(separator: ":")
                if parts.count == 2 {
                    displayFilter = "\(parts[0]).stream eq \(parts[1])"
                } else {
                    displayFilter = "frame.number in {\(packetNumbers.map(String.init).joined(separator: " "))}"
                }
            } else {
                displayFilter = WiresharkFilterHelper.hostFilter(first.destination, direction: .addr)
                    ?? "frame.number in {\(packetNumbers.map(String.init).joined(separator: " "))}"
            }
        }

        return ActivityStory(
            id: key,
            title: title,
            subtitle: subtitle,
            protocolBadge: protocolBadge,
            packetNumbers: packetNumbers,
            totalBytes: totalBytes,
            startTime: first.timeRelative,
            endTime: last.timeRelative,
            health: worstHealth,
            healthSummary: healthSummary,
            plainEnglishNarrative: narrative,
            isEncrypted: hasTLS,
            isPlaintextRisk: hasHTTP,
            explainTopicKey: protocolBadge,
            displayFilter: displayFilter,
            processName: processName,
            processPID: processPID,
            appBundlePath: appBundlePath,
            retransmissionCount: retransCount,
            duplicateAckCount: dupAckCount,
            resetCount: resetCount,
            dnsErrorCount: dnsErrorCount,
            httpErrorCount: httpErrorCount
        )
    }

    // MARK: - Friendly Naming Helpers

    private func friendlyHost(
        _ raw: String,
        hostnames: [String: String],
        vendors: [String: String],
        context: LocalNetworkContext
    ) -> String {
        let norm = LocalNetworkContext.normalize(raw)
        if let mapped = hostnames[norm] {
            return mapped
        }
        if context.isLocalAddress(norm) {
            return "Your Mac"
        }
        if context.isGatewayAddress(norm) {
            if let vendor = vendors[norm] {
                return "Your Router (\(vendor))"
            }
            return "Your Router"
        }
        if isLocalPrivateOrLinkLocal(norm), let vendor = vendors[norm] {
            return "\(vendor) Device (\(raw))"
        }
        return raw
    }

    private func friendlyDeviceLabel(_ host: String) -> String {
        if host == "Your Mac" || host.hasPrefix("Your Router") {
            return host
        }
        if host.hasPrefix("192.168.") || host.hasPrefix("10.") {
            if host.hasSuffix(".1") {
                return "Your Router (\(host))"
            }
            return "Your Mac (\(host))"
        }
        return host
    }

    private func isLocalLabel(_ label: String) -> Bool {
        label.hasPrefix("Your Mac")
    }

    private func isLocalPrivateOrLinkLocal(_ ip: String) -> Bool {
        ip.hasPrefix("192.168.") || ip.hasPrefix("10.") || ip.hasPrefix("fe80:")
    }

    private func isIPv4OrIPv6(_ value: String) -> Bool {
        let norm = LocalNetworkContext.normalize(value)
        let parts = norm.split(separator: ".")
        if parts.count == 4, parts.allSatisfy({ Int($0) != nil }) {
            return true
        }
        return norm.contains(":")
    }

    static func cleanVendorName(_ ethResolved: String) -> String? {
        // Wireshark outputs e.g. `HuaweiTechno_78:76:e0` or `Apple_12:34:56`
        let base = ethResolved.split(separator: "_").first.map(String.init) ?? ""
        guard !base.isEmpty else { return nil }
        let lower = base.lowercased()
        // Skip raw hex MAC addresses (e.g. `30:c5:0f:...`)
        if base.contains(":") { return nil }
        if lower.contains("huawei") { return "Huawei" }
        if lower.contains("apple") { return "Apple" }
        if lower.contains("cisco") { return "Cisco" }
        if lower.contains("netgear") { return "Netgear" }
        if lower.contains("tp-link") || lower.contains("tplink") { return "TP-Link" }
        if lower.contains("ubiquiti") { return "Ubiquiti" }
        if lower.contains("intel") { return "Intel" }
        if lower.contains("samsung") { return "Samsung" }
        if lower.contains("google") { return "Google" }
        if lower.contains("amazon") { return "Amazon" }
        if lower.contains("sony") { return "Sony" }
        if lower.contains("asus") { return "ASUS" }
        if lower.contains("xiaomi") { return "Xiaomi" }
        if lower.contains("broadcom") || lower.contains("broadcast") || lower.contains("ipv4mcast") || lower.contains("ipv6mcast") {
            return nil
        }
        return base
    }

    private func extractTargetLabel(from title: String) -> String? {
        if let range = title.range(of: " → ") {
            return String(title[range.upperBound...])
        }
        if let range = title.range(of: " ↔ ") {
            return String(title[range.upperBound...])
        }
        return nil
    }
}
