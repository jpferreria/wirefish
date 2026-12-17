import Foundation

/// Enriches raw IP addresses using DNS answers, TLS SNI, and HTTP Host headers,
/// and groups individual packets into beginner-friendly `ActivityStory` cards.
public struct FlowGrouper: Sendable {
    public init() {}

    public func buildHostnameMap(from packets: [PacketSummary]) -> [String: String] {
        var hostnames: [String: String] = [:]

        // 1. Learn IP -> domain mappings from DNS responses
        for packet in packets {
            if let query = packet.dnsQuery, !query.isEmpty,
               let answer = packet.dnsAnswer, !answer.isEmpty {
                for ip in answer.split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces) }) {
                    if isIPv4OrIPv6(ip) {
                        hostnames[ip] = query
                    }
                }
            }
        }

        // 2. Learn server IP -> hostname from TLS SNI and HTTP Host headers
        for packet in packets {
            if let sni = packet.tlsSNI, !sni.isEmpty, isIPv4OrIPv6(packet.destination) {
                hostnames[packet.destination] = hostnames[packet.destination] ?? sni
            }
            if let host = packet.httpHost, !host.isEmpty, isIPv4OrIPv6(packet.destination) {
                let cleanHost = host.split(separator: ":").first.map(String.init) ?? host
                hostnames[packet.destination] = hostnames[packet.destination] ?? cleanHost
            }
        }

        return hostnames
    }

    public func enrich(
        packets: [PacketSummary],
        processByPort: [Int: String] = [:]
    ) -> [PacketSummary] {
        let hostnames = buildHostnameMap(from: packets)
        return packets.map { packet in
            let src = friendlyHost(packet.source, map: hostnames)
            let dst = friendlyHost(packet.destination, map: hostnames)
            let proc = packet.processName
                ?? packet.sourcePort.flatMap { processByPort[$0] }
                ?? packet.destinationPort.flatMap { processByPort[$0] }
            return packet.withHostnames(
                resolvedSource: src,
                resolvedDestination: dst,
                processName: proc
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
            let pair = [packet.source, packet.destination].sorted().joined(separator: "<->")
            return "icmp:\(pair)"
        }
        if let streamId = packet.streamId {
            return streamId
        }
        let pair = [packet.source, packet.destination].sorted().joined(separator: "<->")
        return "\(proto):\(pair)"
    }

    private func makeStory(key: String, packets: [PacketSummary]) -> ActivityStory {
        let first = packets[0]
        let last = packets[packets.count - 1]
        let totalBytes = packets.reduce(0) { $0 + $1.length }
        let packetNumbers = packets.map(\.number)
        let worstHealth = packets.map(\.severity).max() ?? .normal
        let processName = packets.compactMap(\.processName).first

        let protocols = Set(packets.map { $0.protocolName.uppercased() })
        let hasTLS = protocols.contains(where: { $0.contains("TLS") || $0 == "QUIC" }) ||
            packets.contains(where: { $0.tlsSNI != nil || $0.destinationPort == 443 || $0.sourcePort == 443 })
        let hasHTTP = protocols.contains("HTTP")
        let hasRetrans = packets.contains(where: \.isRetransmission)
        let hasReset = packets.contains(where: { ($0.tcpFlags ?? "").uppercased().contains("R") })
        let dnsError = packets.first(where: { ($0.dnsRcode ?? 0) != 0 })

        let targetHost = packets.compactMap(\.tlsSNI).first
            ?? packets.compactMap(\.httpHost).first
            ?? packets.compactMap(\.dnsQuery).first
            ?? first.resolvedDestination

        let sourceHost = friendlyDeviceLabel(first.resolvedSource)

        let protocolBadge: String
        if protocols.contains("DNS") {
            protocolBadge = "DNS"
        } else if hasTLS {
            protocolBadge = "HTTPS"
        } else if hasHTTP {
            protocolBadge = "HTTP"
        } else if protocols.contains("ARP") {
            protocolBadge = "ARP"
        } else if protocols.contains("ICMP") || protocols.contains("ICMPV6") {
            protocolBadge = "Ping"
        } else {
            protocolBadge = first.protocolName
        }

        let title: String
        let subtitle: String
        let narrative: String
        let healthSummary: String
        let displayFilter: String

        if key.hasPrefix("dns:") {
            let domain = packets.compactMap(\.dnsQuery).first ?? targetHost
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
            displayFilter = "dns.qry.name == \"\(domain)\""
        } else if key == "arp:lan" {
            title = "Local Network Discovery (ARP)"
            subtitle = "\(packets.count) packet(s) · Local Wi-Fi / LAN"
            healthSummary = "Normal Chatter"
            narrative = "Devices on your local network exchanged hardware (MAC) addresses so packets reach your router."
            displayFilter = "arp"
        } else if key.hasPrefix("icmp:") {
            title = "Ping Check → \(targetHost)"
            subtitle = "\(packets.count) packet(s) · ICMP"
            healthSummary = worstHealth == .normal ? "Reachable" : worstHealth.badgeLabel
            narrative = "Sent a Ping check to \(targetHost) and measured whether it responded."
            displayFilter = "icmp || icmpv6"
        } else {
            title = "\(sourceHost) → \(targetHost)"
            if let proc = processName {
                subtitle = "\(proc) · \(protocolBadge) · \(packets.count) packets"
            } else {
                subtitle = "\(protocolBadge) · \(packets.count) packets"
            }

            if hasReset {
                healthSummary = "Connection Reset"
                narrative = "Started talking to \(targetHost), \(hasRetrans ? "hit packet retries, and " : "")then the connection was abruptly reset (`RST`)."
            } else if hasRetrans {
                healthSummary = "Slow / Retries"
                narrative = "Exchanged data with \(targetHost), but had to resend lost packets along the way."
            } else if hasHTTP {
                let req = packets.compactMap { p -> String? in
                    guard let m = p.httpMethod else { return nil }
                    return "\(m) \(p.httpURI ?? "/")"
                }.first
                healthSummary = "Unencrypted"
                narrative = "Sent an unencrypted HTTP request\(req.map { " (`\($0)`)" } ?? "") to \(targetHost)."
            } else if hasTLS {
                healthSummary = "Encrypted & Healthy"
                narrative = "Opened a private, encrypted HTTPS session with \(targetHost) and transferred data cleanly."
            } else {
                healthSummary = worstHealth.badgeLabel
                narrative = "Exchanged \(packets.count) \(protocolBadge) packet(s) with \(targetHost)."
            }

            if let stream = first.streamId {
                let parts = stream.split(separator: ":")
                if parts.count == 2 {
                    displayFilter = "\(parts[0]).stream eq \(parts[1])"
                } else {
                    displayFilter = "frame.number in {\(packetNumbers.map(String.init).joined(separator: " "))}"
                }
            } else {
                displayFilter = "ip.addr == \(first.destination)"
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
            processName: processName
        )
    }

    private func friendlyHost(_ raw: String, map: [String: String]) -> String {
        if let mapped = map[raw] {
            return mapped
        }
        return raw
    }

    private func friendlyDeviceLabel(_ host: String) -> String {
        if host.hasPrefix("192.168.") || host.hasPrefix("10.") {
            if host.hasSuffix(".1") {
                return "Router (\(host))"
            }
            return "Your Mac (\(host))"
        }
        return host
    }

    private func isIPv4OrIPv6(_ value: String) -> Bool {
        let parts = value.split(separator: ".")
        if parts.count == 4, parts.allSatisfy({ Int($0) != nil }) {
            return true
        }
        return value.contains(":")
    }
}
