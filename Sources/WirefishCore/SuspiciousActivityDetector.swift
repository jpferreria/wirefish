import Foundation

/// Stateful, 100% offline suspicious network activity detector with sliding time windows,
/// cooldown deduplication, and user-managed app/host allowlists.
public struct SuspiciousActivityDetector: Sendable {
    private let cooldownSeconds: Double = 60.0
    private let portScanWindowSeconds: Double = 10.0
    private let portScanThreshold: Int = 8
    private let dnsBurstWindowSeconds: Double = 30.0
    private let nxdomainBurstThreshold: Int = 10
    private let dnsLongLabelThreshold: Int = 50
    private let uploadWindowSeconds: Double = 30.0
    private let uploadSpikeBytesThreshold: Int = 5_000_000

    private static let browserNames: Set<String> = [
        "safari", "google chrome", "chrome", "firefox", "arc", "brave browser", "microsoft edge", "opera"
    ]

    private static let sensitiveURIKeywords: [String] = [
        "login", "signin", "sign-in", "password", "passwd", "token", "secret", "auth"
    ]

    private var gatewayMACByIP: [String: String] = [:]
    private var knownHostIPs: Set<String> = []
    private var portProbesBySource: [String: [(time: Double, port: Int, dst: String, frame: Int)]] = [:]
    private var nxdomainBySource: [String: [(time: Double, domain: String, frame: Int)]] = [:]
    private var outboundBytesByKey: [String: [(time: Double, bytes: Int, frame: Int)]] = [:]
    private var lastAlertTimeByDedupeKey: [String: Double] = [:]
    private var alertsByDedupeKey: [String: SecurityAlert] = [:]

    public init() {}

    public mutating func reset() {
        gatewayMACByIP.removeAll()
        knownHostIPs.removeAll()
        portProbesBySource.removeAll()
        nxdomainBySource.removeAll()
        outboundBytesByKey.removeAll()
        lastAlertTimeByDedupeKey.removeAll()
        alertsByDedupeKey.removeAll()
    }

    public mutating func ingest(
        packets: [PacketSummary],
        localContext: LocalNetworkContext,
        settings: AlertSettings
    ) -> (newAlerts: [SecurityAlert], allAlerts: [SecurityAlert]) {
        guard settings.isEnabled else {
            return ([], currentAlerts())
        }

        var newlyTriggered: [SecurityAlert] = []

        for packet in packets {
            // Learn legitimate DNS-resolved / SNI / HTTP-Host IPs first.
            learnKnownHosts(from: packet)

            // Skip trusted apps or hosts
            if isTrusted(packet: packet, localContext: localContext, settings: settings) {
                continue
            }

            let srcNorm = LocalNetworkContext.normalize(packet.source)
            let dstNorm = LocalNetworkContext.normalize(packet.destination)
            let proto = packet.protocolName.uppercased()

            // 1. ARP Spoofing (Gateway MAC changed mid-session)
            if settings.isRuleEnabled(.arpSpoofing), proto == "ARP",
               let arpIP = packet.arpSrcIP, let arpMAC = packet.arpSrcMAC,
               !arpIP.isEmpty, !arpMAC.isEmpty {
                let ipKey = LocalNetworkContext.normalize(arpIP)
                let macKey = arpMAC.lowercased()
                if localContext.isGatewayAddress(ipKey) {
                    if let previousMAC = gatewayMACByIP[ipKey], previousMAC != macKey {
                        let arpFilter = LocalNetworkContext.isValidIPv4(ipKey) ? "arp.src.proto_ipv4 == \(ipKey)" : "arp"
                        if let emitted = recordAlert(
                            dedupeKey: "arpSpoofing:\(ipKey):\(macKey)",
                            rule: .arpSpoofing,
                            severity: .high,
                            title: "Router hardware address changed",
                            summary: "Gateway \(arpIP) switched from \(previousMAC) to \(macKey).",
                            details: "Packet #\(packet.number) claims router IP \(arpIP) belongs to MAC \(macKey), which differs from the previously observed MAC \(previousMAC). This can indicate an ARP spoofing / Wi-Fi interception attempt.",
                            packet: packet,
                            displayFilter: arpFilter,
                            eventTime: packet.timeRelative,
                            settings: settings
                        ) {
                            newlyTriggered.append(emitted)
                        }
                    } else if gatewayMACByIP[ipKey] == nil {
                        gatewayMACByIP[ipKey] = macKey
                    }
                }
            }

            // 2. Plaintext Credentials / Sensitive HTTP (High) & External Plaintext HTTP (Low)
            if proto == "HTTP" {
                let isLoopback = isLoopbackAddress(srcNorm) || isLoopbackAddress(dstNorm)
                if !isLoopback {
                    let uriLower = (packet.httpURI ?? "").lowercased()
                    let hasSensitiveURI = Self.sensitiveURIKeywords.contains(where: { uriLower.contains($0) })
                    let isPost = packet.httpMethod?.uppercased() == "POST"
                    let isSensitive = packet.hasHTTPAuthorization || isPost || hasSensitiveURI

                    if isSensitive && settings.isRuleEnabled(.plaintextCredentials) {
                        let safeURI = AIPayloadParser.redactQuerySecrets(in: packet.httpURI ?? "/")
                        var reasons: [String] = []
                        if packet.hasHTTPAuthorization { reasons.append("an Authorization header") }
                        if isPost { reasons.append("an HTTP POST body") }
                        if hasSensitiveURI { reasons.append("a sensitive path (\(safeURI))") }
                        let hostLabel = packet.httpHost ?? packet.resolvedDestination
                        let keyHost = hostLabel.lowercased()

                        if let emitted = recordAlert(
                            dedupeKey: "plaintextCredentials:\(packet.processName ?? "unknown"):\(keyHost)",
                            rule: .plaintextCredentials,
                            severity: .high,
                            title: "Sensitive data sent unencrypted",
                            summary: "Plain HTTP sent \(reasons.joined(separator: " and ")) to \(hostLabel).",
                            details: "Packet #\(packet.number) transmitted unencrypted HTTP traffic containing \(reasons.joined(separator: ", ")). Anyone on the same Wi-Fi network could read it. (Wirefish never stores raw passwords or tokens.)",
                            packet: packet,
                            displayFilter: packet.streamId.map { streamFilter(from: $0) } ?? "http",
                            eventTime: packet.timeRelative,
                            settings: settings
                        ) {
                            newlyTriggered.append(emitted)
                        }
                    } else if !isSensitive && !isPrivateOrLocal(dstNorm) && settings.isRuleEnabled(.externalPlaintextHTTP) {
                        let hostLabel = packet.httpHost ?? packet.resolvedDestination
                        if let emitted = recordAlert(
                            dedupeKey: "externalPlaintextHTTP:\(packet.processName ?? "unknown"):\(hostLabel.lowercased())",
                            rule: .externalPlaintextHTTP,
                            severity: .low,
                            title: "Unencrypted web traffic",
                            summary: "Plain HTTP connection to external host \(hostLabel).",
                            details: "Packet #\(packet.number) sent unencrypted HTTP to \(hostLabel) without TLS/HTTPS.",
                            packet: packet,
                            displayFilter: WiresharkFilterHelper.hostFilter(packet.destination, direction: .addr).map { "http && \($0)" } ?? "http",
                            eventTime: packet.timeRelative,
                            settings: settings
                        ) {
                            newlyTriggered.append(emitted)
                        }
                    }
                }
            }

            // 3. Risky Legacy Remote Ports (Telnet 23, FTP 21, external SMB 445)
            if settings.isRuleEnabled(.riskyLegacyPort) {
                let ports = [packet.destinationPort, packet.sourcePort].compactMap { $0 }
                if let riskyPort = ports.first(where: { $0 == 21 || $0 == 23 || ($0 == 445 && (!isPrivateOrLocal(srcNorm) || !isPrivateOrLocal(dstNorm))) }) {
                    let portName = riskyPort == 23 ? "Telnet" : (riskyPort == 21 ? "FTP" : "SMB")
                    let peer = isLocalOrPrivate(srcNorm, context: localContext) ? packet.resolvedDestination : packet.resolvedSource
                    if let emitted = recordAlert(
                        dedupeKey: "riskyLegacyPort:\(riskyPort):\(peer.lowercased())",
                        rule: .riskyLegacyPort,
                        severity: .high,
                        title: "Risky \(portName) port \(riskyPort) traffic",
                        summary: "Unencrypted \(portName) (port \(riskyPort)) traffic involving \(peer).",
                        details: "Packet #\(packet.number) used legacy port \(riskyPort) (\(portName)), which lacks modern encryption and is frequently targeted on untrusted networks.",
                        packet: packet,
                        displayFilter: "tcp.port == \(riskyPort)",
                        eventTime: packet.timeRelative,
                        settings: settings
                    ) {
                        newlyTriggered.append(emitted)
                    }
                }
            }

            // 4. Port Scan / Network Sweep (SYN without ACK across >= 8 distinct ports or IPs in 10s)
            if settings.isRuleEnabled(.portScan),
               let flags = packet.tcpFlags?.uppercased(),
               flags.contains("S") && !flags.contains("A"),
               let dstPort = packet.destinationPort {
                var probes = portProbesBySource[srcNorm] ?? []
                probes.append((time: packet.timeRelative, port: dstPort, dst: dstNorm, frame: packet.number))
                probes.removeAll { packet.timeRelative - $0.time > portScanWindowSeconds }
                portProbesBySource[srcNorm] = probes

                let distinctPorts = Set(probes.map(\.port))
                let distinctDests = Set(probes.map(\.dst))
                if distinctPorts.count >= portScanThreshold || distinctDests.count >= portScanThreshold {
                    let modeLabel = distinctPorts.count >= portScanThreshold
                        ? "\(distinctPorts.count) ports"
                        : "\(distinctDests.count) devices"
                    if let emitted = recordAlert(
                        dedupeKey: "portScan:\(srcNorm)",
                        rule: .portScan,
                        severity: .high,
                        title: "Possible port scan detected",
                        summary: "\(packet.resolvedSource) probed \(modeLabel) in \(Int(portScanWindowSeconds))s.",
                        details: "Wirefish saw \(probes.count) connection attempts (TCP SYN) from \(packet.resolvedSource) across \(distinctPorts.count) distinct port(s) and \(distinctDests.count) host(s) within \(Int(portScanWindowSeconds)) seconds.",
                        packet: packet,
                        displayFilter: WiresharkFilterHelper.hostFilter(packet.source, direction: .src).map { "\($0) && tcp.flags.syn == 1 && tcp.flags.ack == 0" } ?? "tcp.flags.syn == 1 && tcp.flags.ack == 0",
                        eventTime: packet.timeRelative,
                        settings: settings
                    ) {
                        newlyTriggered.append(emitted)
                    }
                }
            }

            // 5. Direct-to-IP Outbound Connection (no prior DNS / SNI / HTTP Host)
            if settings.isRuleEnabled(.directIPConnection),
               isLocalOrPrivate(srcNorm, context: localContext),
               !isPrivateOrLocal(dstNorm),
               !isLoopbackAddress(dstNorm),
               !knownHostIPs.contains(dstNorm),
               packet.tlsSNI == nil,
               packet.httpHost == nil,
               (proto == "TCP" || proto.contains("TLS")) {
                let dport = packet.destinationPort ?? 0
                let isExemptPort = dport == 53 || dport == 123 || dport == 853
                if !isExemptPort, let flags = packet.tcpFlags?.uppercased(), flags.contains("S") && !flags.contains("A") {
                    if let emitted = recordAlert(
                        dedupeKey: "directIPConnection:\(packet.processName ?? "unknown"):\(dstNorm)",
                        rule: .directIPConnection,
                        severity: .medium,
                        title: "Direct connection to raw IP",
                        summary: "\(packet.processName ?? "An app") connected directly to \(packet.destination):\(dport) with no domain lookup.",
                        details: "Packet #\(packet.number) opened a connection straight to public IP \(packet.destination) (port \(dport)) without any observed DNS query or TLS domain name (SNI).",
                        packet: packet,
                        displayFilter: WiresharkFilterHelper.hostFilter(packet.destination, direction: .addr) ?? "frame.number == \(packet.number)",
                        eventTime: packet.timeRelative,
                        settings: settings
                    ) {
                        newlyTriggered.append(emitted)
                    }
                }
            }

            // 6. Suspicious DNS (Long label > 50 chars OR >= 10 NXDOMAIN failures in 30s)
            if settings.isRuleEnabled(.suspiciousDNS), (proto == "DNS" || proto == "MDNS"),
               let query = packet.dnsQuery, !query.isEmpty {
                if let longestLabel = query.split(separator: ".").map(\.count).max(),
                   longestLabel > dnsLongLabelThreshold {
                    if let emitted = recordAlert(
                        dedupeKey: "suspiciousDNS:long:\(query.lowercased().suffix(32))",
                        rule: .suspiciousDNS,
                        severity: .medium,
                        title: "Unusually long DNS query",
                        summary: "DNS name has a \(longestLabel)-character label (possible tunneling).",
                        details: "Packet #\(packet.number) queried `\(query)`. Normal domain labels are short words; labels over \(dnsLongLabelThreshold) characters can indicate DNS tunneling or encoded data.",
                        packet: packet,
                        displayFilter: "dns.qry.name == \"\(WiresharkFilterHelper.escapeFilterString(query))\"",
                        eventTime: packet.timeRelative,
                        settings: settings
                    ) {
                        newlyTriggered.append(emitted)
                    }
                }

                if packet.dnsRcode == 3 {
                    var bursts = nxdomainBySource[dstNorm] ?? []
                    bursts.append((time: packet.timeRelative, domain: query.lowercased(), frame: packet.number))
                    bursts.removeAll { packet.timeRelative - $0.time > dnsBurstWindowSeconds }
                    nxdomainBySource[dstNorm] = bursts

                    let distinctFailed = Set(bursts.map(\.domain))
                    if distinctFailed.count >= nxdomainBurstThreshold {
                        if let emitted = recordAlert(
                            dedupeKey: "suspiciousDNS:nxburst:\(dstNorm)",
                            rule: .suspiciousDNS,
                            severity: .medium,
                            title: "Burst of failed DNS lookups",
                            summary: "\(distinctFailed.count) nonexistent domains looked up in \(Int(dnsBurstWindowSeconds))s.",
                            details: "Wirefish saw \(distinctFailed.count) distinct NXDOMAIN errors within \(Int(dnsBurstWindowSeconds)) seconds. High bursts of missing domains can signal malware beacons or a misconfigured app.",
                            packet: packet,
                            displayFilter: "dns.flags.rcode == 3",
                            eventTime: packet.timeRelative,
                            settings: settings
                        ) {
                            newlyTriggered.append(emitted)
                        }
                    }
                }
            }

            // 7. Large Background Upload Spike (> 5 MB outbound in 30s from non-browser app)
            if settings.isRuleEnabled(.backgroundUploadSpike),
               localContext.isLocalAddress(srcNorm),
               !isPrivateOrLocal(dstNorm),
               !isLoopbackAddress(dstNorm),
               packet.length > 0 {
                let procLower = (packet.processName ?? "").lowercased()
                let isBrowser = Self.browserNames.contains(procLower)
                if !isBrowser {
                    let key = "\(packet.processName ?? "unknown"):\(dstNorm)"
                    var entries = outboundBytesByKey[key] ?? []
                    entries.append((time: packet.timeRelative, bytes: packet.length, frame: packet.number))
                    entries.removeAll { packet.timeRelative - $0.time > uploadWindowSeconds }
                    outboundBytesByKey[key] = entries

                    let sum = entries.reduce(0) { $0 + $1.bytes }
                    if sum >= uploadSpikeBytesThreshold {
                        let mb = String(format: "%.1f MB", Double(sum) / 1_000_000.0)
                        let actor = packet.processName ?? "Background process"
                        if let emitted = recordAlert(
                            dedupeKey: "backgroundUploadSpike:\(key)",
                            rule: .backgroundUploadSpike,
                            severity: .medium,
                            title: "Large background upload",
                            summary: "\(actor) uploaded \(mb) to \(packet.resolvedDestination) in \(Int(uploadWindowSeconds))s.",
                            details: "Non-browser app `\(actor)` sent \(mb) outbound to \(packet.resolvedDestination) within \(Int(uploadWindowSeconds)) seconds.",
                            packet: packet,
                            displayFilter: packet.streamId.map { streamFilter(from: $0) } ?? WiresharkFilterHelper.hostFilter(packet.destination, direction: .dst) ?? "frame.number == \(packet.number)",
                            eventTime: packet.timeRelative,
                            settings: settings
                        ) {
                            newlyTriggered.append(emitted)
                        }
                    }
                }
            }

            // 8. Local AI Runtime Connected Outside (Ollama / LM Studio / llama.cpp)
            if settings.isRuleEnabled(.localAIRuntimeOutbound),
               let runtime = AITrafficAnalyzer.localRuntimeProvider(
                   processName: packet.processName,
                   commandLine: packet.processCommandLine,
                   port: nil
               ),
               !isLocalOrPrivate(dstNorm, context: localContext),
               !isLoopbackAddress(dstNorm) {
                let host = packet.tlsSNI ?? packet.httpHost ?? packet.resolvedDestination
                let isRegistry = AITrafficAnalyzer.isOfficialModelRegistry(host)
                    || AITrafficAnalyzer.isOfficialModelRegistry(packet.resolvedDestination)
                let severity: AlertSeverity = isRegistry ? .low : .high
                let actor = packet.processName ?? runtime.displayName
                let alertTitle = isRegistry
                    ? "Local AI runtime contacted model registry"
                    : "Local AI runtime connected outside"
                let alertSummary = isRegistry
                    ? "\(actor) reached official registry \(host) (e.g. model pull or metadata check)."
                    : "\(actor) opened an unexpected outbound connection to \(host)."
                let alertDetails = "Packet #\(packet.number): local AI runtime `\(actor)` contacted external host `\(host)` (port \(packet.destinationPort ?? 0))."
                let filter = WiresharkFilterHelper.hostFilter(packet.destination, direction: .addr) ?? "frame.number == \(packet.number)"
                if let emitted = recordAlert(
                    dedupeKey: "localAIRuntimeOutbound:\(actor.lowercased()):\(host.lowercased())",
                    rule: .localAIRuntimeOutbound,
                    severity: severity,
                    title: alertTitle,
                    summary: alertSummary,
                    details: alertDetails,
                    packet: packet,
                    displayFilter: filter,
                    eventTime: packet.timeRelative,
                    settings: settings
                ) {
                    newlyTriggered.append(emitted)
                }
            }

            // 9. MCP Server Contacted External Host
            if settings.isRuleEnabled(.mcpExternalAccess),
               AITrafficAnalyzer.isMCPProcess(processName: packet.processName, commandLine: packet.processCommandLine),
               !isLocalOrPrivate(dstNorm, context: localContext),
               !isLoopbackAddress(dstNorm) {
                let host = packet.tlsSNI ?? packet.httpHost ?? packet.resolvedDestination
                let actor = packet.processName ?? "MCP Server"
                let filter = WiresharkFilterHelper.hostFilter(packet.destination, direction: .addr) ?? "frame.number == \(packet.number)"
                if let emitted = recordAlert(
                    dedupeKey: "mcpExternalAccess:\(actor.lowercased()):\(host.lowercased())",
                    rule: .mcpExternalAccess,
                    severity: .medium,
                    title: "MCP server contacted external host",
                    summary: "\(actor) connected to \(host).",
                    details: "Packet #\(packet.number): MCP subprocess `\(actor)` reached external service `\(host)` (port \(packet.destinationPort ?? 0)).",
                    packet: packet,
                    displayFilter: filter,
                    eventTime: packet.timeRelative,
                    settings: settings
                ) {
                    newlyTriggered.append(emitted)
                }
            }

            // 10. AI API Key Sent Over Plaintext HTTP (Non-Loopback)
            if settings.isRuleEnabled(.plaintextAIKey),
               proto == "HTTP",
               !isLoopbackAddress(dstNorm),
               !localContext.isLocalAddress(dstNorm) {
                let lowerURI = (packet.httpURI ?? "").lowercased()
                let hasCredential = packet.hasHTTPAuthorization
                    || lowerURI.contains("key=")
                    || lowerURI.contains("api_key=")
                    || lowerURI.contains("apikey=")
                    || lowerURI.contains("token=")
                if hasCredential && AITrafficAnalyzer.isAIPacket(packet) {
                    let host = packet.httpHost ?? packet.resolvedDestination
                    if let emitted = recordAlert(
                        dedupeKey: "plaintextAIKey:\(host.lowercased())",
                        rule: .plaintextAIKey,
                        severity: .high,
                        title: "AI API key sent over unencrypted HTTP",
                        summary: "An AI request with credentials was sent in plaintext to \(host).",
                        details: "Packet #\(packet.number) sent an Authorization header or API key query parameter over unencrypted HTTP to `\(host)`. Always use HTTPS for external AI APIs and rotate exposed keys.",
                        packet: packet,
                        displayFilter: packet.streamId.map { streamFilter(from: $0) } ?? "http",
                        eventTime: packet.timeRelative,
                        settings: settings
                    ) {
                        newlyTriggered.append(emitted)
                    }
                }
            }
        }

        if let lastTime = packets.last?.timeRelative {
            pruneState(referenceTime: lastTime)
        }

        return (newlyTriggered, currentAlerts())
    }

    public func currentAlerts() -> [SecurityAlert] {
        alertsByDedupeKey.values.sorted { lhs, rhs in
            if lhs.timestamp != rhs.timestamp { return lhs.timestamp > rhs.timestamp }
            return lhs.severity > rhs.severity
        }
    }

    // MARK: - Helpers

    private mutating func pruneState(referenceTime: Double) {
        if knownHostIPs.count > 10_000 {
            knownHostIPs = Set(knownHostIPs.prefix(8_000))
        }
        if portProbesBySource.count > 256 {
            portProbesBySource = portProbesBySource.filter {
                guard let latest = $0.value.last?.time else { return false }
                return referenceTime - latest <= portScanWindowSeconds
            }
        }
        if nxdomainBySource.count > 256 {
            nxdomainBySource = nxdomainBySource.filter {
                guard let latest = $0.value.last?.time else { return false }
                return referenceTime - latest <= dnsBurstWindowSeconds
            }
        }
        if outboundBytesByKey.count > 256 {
            outboundBytesByKey = outboundBytesByKey.filter {
                guard let latest = $0.value.last?.time else { return false }
                return referenceTime - latest <= uploadWindowSeconds
            }
        }
    }

    private mutating func recordAlert(
        dedupeKey: String,
        rule: AlertRuleID,
        severity: AlertSeverity,
        title: String,
        summary: String,
        details: String,
        packet: PacketSummary,
        displayFilter: String,
        eventTime: Double,
        settings: AlertSettings
    ) -> SecurityAlert? {
        guard settings.shouldShowInApp(severity: severity) else {
            return nil
        }

        if let lastTime = lastAlertTimeByDedupeKey[dedupeKey],
           eventTime - lastTime < cooldownSeconds,
           var existing = alertsByDedupeKey[dedupeKey] {
            existing.occurrenceCount += 1
            alertsByDedupeKey[dedupeKey] = existing
            return nil
        }

        let alert = SecurityAlert(
            dedupeKey: dedupeKey,
            rule: rule,
            severity: severity,
            title: title,
            summary: summary,
            details: details,
            falsePositiveNote: rule.falsePositiveHint,
            timestamp: Date(),
            source: packet.resolvedSource,
            destination: packet.resolvedDestination,
            processName: packet.processName,
            packetNumbers: [packet.number],
            displayFilter: displayFilter,
            occurrenceCount: 1,
            isRead: false
        )
        lastAlertTimeByDedupeKey[dedupeKey] = eventTime
        alertsByDedupeKey[dedupeKey] = alert
        return alert
    }

    private mutating func learnKnownHosts(from packet: PacketSummary) {
        if let ans = packet.dnsAnswer, !ans.isEmpty {
            for ip in ans.split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces) }) {
                knownHostIPs.insert(LocalNetworkContext.normalize(ip))
            }
        }
        if packet.tlsSNI != nil || packet.httpHost != nil {
            knownHostIPs.insert(LocalNetworkContext.normalize(packet.destination))
        }
    }

    private func isTrusted(
        packet: PacketSummary,
        localContext: LocalNetworkContext,
        settings: AlertSettings
    ) -> Bool {
        if let proc = packet.processName, settings.trustedApps.contains(proc) {
            return true
        }

        var candidates: [String] = []
        if let dns = packet.dnsQuery, !dns.isEmpty { candidates.append(dns) }
        if let sni = packet.tlsSNI, !sni.isEmpty { candidates.append(sni) }
        if let host = packet.httpHost, !host.isEmpty { candidates.append(host) }

        let srcNorm = LocalNetworkContext.normalize(packet.source)
        if !srcNorm.isEmpty && !localContext.isLocalAddress(srcNorm) && !localContext.isGatewayAddress(srcNorm) {
            candidates.append(packet.source)
            if !packet.resolvedSource.isEmpty
                && packet.resolvedSource != "Your Mac"
                && !packet.resolvedSource.hasPrefix("Your Router") {
                candidates.append(packet.resolvedSource)
            }
        }

        let dstNorm = LocalNetworkContext.normalize(packet.destination)
        if !dstNorm.isEmpty && !localContext.isLocalAddress(dstNorm) && !localContext.isGatewayAddress(dstNorm) {
            candidates.append(packet.destination)
            if !packet.resolvedDestination.isEmpty
                && packet.resolvedDestination != "Your Mac"
                && !packet.resolvedDestination.hasPrefix("Your Router") {
                candidates.append(packet.resolvedDestination)
            }
        }

        for host in candidates {
            if settings.trustedHosts.contains(host) || settings.trustedHosts.contains(LocalNetworkContext.normalize(host)) {
                return true
            }
        }
        return false
    }

    private func streamFilter(from streamId: String) -> String {
        let parts = streamId.split(separator: ":")
        if parts.count == 2 {
            return "\(parts[0]).stream eq \(parts[1])"
        }
        return ""
    }

    private func isLoopbackAddress(_ ip: String) -> Bool {
        LocalNetworkContext.isLoopbackAddress(ip)
    }

    private func isLocalOrPrivate(_ ip: String, context: LocalNetworkContext) -> Bool {
        context.isLocalAddress(ip) || isPrivateOrLocal(ip)
    }

    private func isPrivateOrLocal(_ ip: String) -> Bool {
        LocalNetworkContext.isPrivateOrLocalAddress(ip)
    }
}
