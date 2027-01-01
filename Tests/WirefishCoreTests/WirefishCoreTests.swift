import Foundation
import Testing
@testable import WirefishCore

@Suite("WirefishCore Verification Suite")
struct WirefishCoreTests {

    @Test("Toolchain detects local Wireshark binaries and interfaces")
    func testToolchainDetection() throws {
        let binaries = WiresharkToolchain.detect()
        #expect(binaries.tsharkURL != nil)
        #expect(binaries.sharkdURL != nil)
        #expect(binaries.dumpcapURL != nil)
        #expect(binaries.isInspectionReady)

        let interfaces = WiresharkToolchain.listInterfaces(binaries: binaries)
        #expect(!interfaces.isEmpty)
        #expect(interfaces.contains(where: { $0.deviceName == "en0" }))
    }

    @Test("DemoPcapGenerator writes a valid multi-protocol capture parsed cleanly by tshark")
    func testDemoPcapAndTsharkExtraction() async throws {
        let binaries = WiresharkToolchain.detect()
        let tsharkURL = try #require(binaries.tsharkURL)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-test-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        try DemoPcapGenerator.generateDemoCapture(at: tempURL)

        // Ensure zero malformed packets reported by tshark itself
        let malformedCheck = WiresharkToolchain.runSync(
            executable: tsharkURL,
            arguments: ["-r", tempURL.path, "-Y", "_ws.malformed"]
        ) ?? ""
        #expect(malformedCheck.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

        let packets = try await TsharkFieldExtractor.extractFile(tsharkURL: tsharkURL, fileURL: tempURL)
        #expect(packets.count == 23)

        let hasARP = packets.contains { $0.protocolName == "ARP" }
        let hasGithubDNS = packets.contains { $0.dnsQuery == "api.github.com" && $0.dnsAnswer == "140.82.114.6" }
        let hasGithubSNI = packets.contains { $0.tlsSNI == "api.github.com" }
        let hasLoginHTTP = packets.contains { $0.httpMethod == "GET" && ($0.httpURI?.contains("/login") ?? false) }
        let nxPacket = packets.first { $0.dnsQuery == "typo-domain.invalid" && $0.dnsRcode != nil }
        let hasRetrans = packets.contains { $0.isRetransmission }
        let resetPacket = packets.first { ($0.tcpFlags ?? "").contains("R") }
        let hasICMP = packets.contains { $0.protocolName == "ICMP" }

        #expect(hasARP)
        #expect(hasGithubDNS)
        #expect(hasGithubSNI)
        #expect(hasLoginHTTP)
        #expect(nxPacket?.dnsRcode == 3)
        #expect(nxPacket?.severity == .error)
        #expect(hasRetrans)
        #expect(resetPacket?.severity == .error)
        #expect(hasICMP)
    }

    @Test("SharkdClient loads demo capture, dissects frame trees, follows HTTP stream, and validates filters")
    func testSharkdClientIntegration() async throws {
        let binaries = WiresharkToolchain.detect()
        let sharkdURL = try #require(binaries.sharkdURL)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-sharkd-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        try DemoPcapGenerator.generateDemoCapture(at: tempURL)

        let client = SharkdClient(binaryURL: sharkdURL)
        try await client.start()

        try await client.load(fileURL: tempURL)

        let status = try await client.status()
        #expect(status.frames == 23)

        let analysis = try await client.analyse()
        #expect(analysis.frames == 23)
        #expect(analysis.protocols.contains("http"))
        #expect(analysis.protocols.contains("dns"))
        #expect(analysis.protocols.contains("tls"))

        let httpFrames = try await client.frames(filter: "http", skip: 0, limit: 50)
        #expect(httpFrames.count == 2)

        let firstHTTPFrameNum = try #require(httpFrames.first?.number)
        let detail = try await client.frameDetail(number: firstHTTPFrameNum)
        #expect(!detail.tree.isEmpty)
        #expect(detail.rawBytes != nil)
        #expect(detail.followOptions.contains(where: { $0.protocolName == "HTTP" }))

        let httpFollow = try #require(detail.followOptions.first(where: { $0.protocolName == "HTTP" }))
        let stream = try await client.follow(protocolName: httpFollow.protocolName, filter: httpFollow.filter)
        let combinedText = stream.chunks.map(\.text).joined(separator: "\n")
        #expect(combinedText.contains("GET /login?user=alex"))
        #expect(combinedText.contains("Welcome back!"))

        let validErr = try await client.checkFilter("tcp.port == 443")
        #expect(validErr == nil)

        let invalidErr = try await client.checkFilter("tcp..invalid")
        #expect(invalidErr != nil)

        let completions = try await client.completeField("tcp.flags.")
        #expect(completions.contains(where: { $0.field == "tcp.flags.reset" }))

        await client.stop()
    }

    @Test("FlowGrouper enriches hostnames and builds beginner-friendly Activity Stories")
    func testFlowGrouper() async throws {
        let binaries = WiresharkToolchain.detect()
        let tsharkURL = try #require(binaries.tsharkURL)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-stories-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        try DemoPcapGenerator.generateDemoCapture(at: tempURL)
        let raw = try await TsharkFieldExtractor.extractFile(tsharkURL: tsharkURL, fileURL: tempURL)

        let grouper = FlowGrouper()
        let enriched = grouper.enrich(packets: raw)
        let stories = grouper.groupStories(from: enriched)

        #expect(stories.count >= 6)
        let hasGithubDest = enriched.contains { $0.resolvedDestination == "api.github.com" }
        let hasHealthyHTTPS = stories.contains { $0.protocolBadge == "HTTPS" && $0.isEncrypted && $0.health == .normal }
        let hasCautionHTTP = stories.contains { $0.protocolBadge == "HTTP" && $0.isPlaintextRisk && $0.health == .caution }
        let hasDNSError = stories.contains { $0.health == .error && $0.healthSummary == "Domain Not Found" }
        let hasTCPReset = stories.contains { $0.health == .error && $0.healthSummary == "Connection Reset" }

        #expect(hasGithubDest)
        #expect(hasHealthyHTTPS)
        #expect(hasCautionHTTP)
        #expect(hasDNSError)
        #expect(hasTCPReset)
    }

    @Test("OfflineExplanationEngine produces rich plain-English explanations for packets, tree nodes, and ports")
    func testExplanationEngine() {
        let engine = OfflineExplanationEngine()

        let resetPacket = PacketSummary(
            number: 21,
            timeRelative: 0.615,
            source: "198.51.100.42",
            destination: "192.168.1.24",
            protocolName: "TCP",
            length: 54,
            info: "8443 -> 54124 [RST, ACK]",
            sourcePort: 8443,
            destinationPort: 54124,
            tcpFlags: "······A··R··",
            severity: .error,
            category: .error,
            humanSummary: "Connection abruptly closed (TCP Reset)"
        )
        let packetExp = engine.explain(packet: resetPacket)
        #expect(packetExp.health == .error)
        #expect(packetExp.tldr.contains("abruptly hung up"))
        #expect(packetExp.wiresharkTerm == "tcp.flags.reset == 1")

        let resetNode = ProtocolTreeNode(
            id: "n1",
            label: "Reset: Set",
            filterExpression: "tcp.flags.reset == 1",
            fieldKey: "tcp.flags.reset"
        )
        let nodeExp = engine.explain(treeNode: resetNode, in: resetPacket)
        #expect(nodeExp.title.contains("Reset"))
        #expect(!nodeExp.tldr.isEmpty)

        let unknownNode = ProtocolTreeNode(
            id: "n2",
            label: "Some Custom Vendor Tag: 42",
            filterExpression: "custom.vendor.tag == 42",
            fieldKey: "custom.vendor.tag"
        )
        let fallbackExp = engine.explain(treeNode: unknownNode, in: resetPacket)
        #expect(!fallbackExp.tldr.isEmpty)
        #expect(fallbackExp.wiresharkTerm == "custom.vendor.tag == 42")

        let httpsPortExp = engine.explain(port: 443)
        #expect(httpsPortExp.title.contains("443"))
        #expect(httpsPortExp.title.contains("HTTPS"))
    }

    @Test("FlowGrouper names local IPv6 as Your Mac, gateway as Your Router, and fixes ICMPv6 Ping badge")
    func testLocalNetworkContextAndIPv6Naming() {
        let context = LocalNetworkContext(
            localAddresses: ["2001:4450:4f26:f000:d0af:1a9d:cd:578d", "192.168.1.73"],
            gatewayAddresses: ["fe80::1%en0", "192.168.1.1"]
        )
        let grouper = FlowGrouper(localContext: context)

        let raw: [PacketSummary] = [
            PacketSummary(
                number: 1,
                timeRelative: 0.0,
                source: "2001:4450:4f26:f000:d0af:1a9d:cd:578d",
                destination: "fe80::1",
                protocolName: "ICMPv6",
                length: 86,
                info: "Echo (ping) request",
                ethDestinationResolved: "HuaweiTechno_78:76:e0",
                severity: .normal,
                category: .local,
                humanSummary: "Ping request"
            ),
            PacketSummary(
                number: 2,
                timeRelative: 0.01,
                source: "fe80::1",
                destination: "2001:4450:4f26:f000:d0af:1a9d:cd:578d",
                protocolName: "ICMPv6",
                length: 86,
                info: "Echo (ping) reply",
                ethSourceResolved: "HuaweiTechno_78:76:e0",
                severity: .normal,
                category: .local,
                humanSummary: "Ping reply"
            )
        ]

        let enriched = grouper.enrich(packets: raw, processInfoByPort: [:])
        #expect(enriched[0].resolvedSource == "Your Mac")
        #expect(enriched[0].resolvedDestination == "Your Router (Huawei)")

        let stories = grouper.groupStories(from: enriched)
        #expect(stories.count == 1)
        let pingStory = stories[0]
        #expect(pingStory.protocolBadge == "Ping")
        #expect(pingStory.protocolBadge != "HTTPS")
        #expect(pingStory.title.contains("Your Router (Huawei)"))
    }

    @Test("ExplanationEngine produces deeper retry loss percentage and reset root-cause diagnoses")
    func testDeeperRetryAndResetExplanations() {
        let engine = OfflineExplanationEngine()

        let retryStory = ActivityStory(
            id: "tcp:9",
            title: "Your Mac → api.example.com",
            subtitle: "Safari · HTTPS · 50 packets",
            protocolBadge: "HTTPS",
            packetNumbers: Array(1...50),
            totalBytes: 42_000,
            startTime: 0.0,
            endTime: 1.5,
            health: .warning,
            healthSummary: "Slow / Retries",
            plainEnglishNarrative: "Exchanged data with api.example.com, but 4 of 50 packets (8.0%) had to be resent along the way.",
            isEncrypted: true,
            isPlaintextRisk: false,
            explainTopicKey: "HTTPS",
            displayFilter: "tcp.stream eq 9",
            processName: "Safari",
            retransmissionCount: 4,
            duplicateAckCount: 2
        )

        let retryExp = engine.explain(story: retryStory)
        #expect(retryExp.contextualDetails.contains("8.0%"))
        #expect(retryExp.contextualDetails.contains("heavy packet loss"))
        #expect(retryExp.contextualDetails.contains("2 duplicate ACK"))
        #expect(retryExp.suggestedFilter == "(tcp.stream eq 9) && tcp.analysis.retransmission")

        let resetStory = ActivityStory(
            id: "tcp:10",
            title: "Your Mac → broken.example.com",
            subtitle: "curl · TCP · 5 packets",
            protocolBadge: "TCP",
            packetNumbers: Array(1...5),
            totalBytes: 500,
            startTime: 0.0,
            endTime: 0.2,
            health: .error,
            healthSummary: "Connection Reset",
            plainEnglishNarrative: "Connection reset.",
            isEncrypted: false,
            isPlaintextRisk: false,
            explainTopicKey: "TCP",
            displayFilter: "tcp.stream eq 10",
            retransmissionCount: 1,
            resetCount: 2
        )

        let resetExp = engine.explain(story: resetStory)
        #expect(resetExp.health == .error)
        #expect(resetExp.contextualDetails.contains("2 abrupt TCP Reset"))
        #expect(resetExp.contextualDetails.contains("1 packet(s) also had to be retried"))
        #expect(resetExp.suggestedFilter == "(tcp.stream eq 10) && tcp.flags.reset == 1")
    }

    @Test("FlowGrouper.groupByApp aggregates traffic per app and prioritizes apps with problems")
    func testAppGrouping() {
        let grouper = FlowGrouper()
        let stories: [ActivityStory] = [
            ActivityStory(
                id: "s1", title: "Your Mac → cdn.example.com", subtitle: "Safari · HTTPS",
                protocolBadge: "HTTPS", packetNumbers: [1, 2, 3], totalBytes: 50_000,
                startTime: 0, endTime: 1, health: .normal, healthSummary: "Encrypted & Healthy",
                plainEnglishNarrative: "Healthy", isEncrypted: true, isPlaintextRisk: false,
                explainTopicKey: "HTTPS", displayFilter: "tcp.stream eq 0",
                processName: "Safari", processPID: 100, appBundlePath: "/Applications/Safari.app"
            ),
            ActivityStory(
                id: "s2", title: "Your Mac → api.chat.com", subtitle: "Slack · HTTPS",
                protocolBadge: "HTTPS", packetNumbers: [4, 5], totalBytes: 1_200,
                startTime: 0, endTime: 1, health: .warning, healthSummary: "Slow / Retries",
                plainEnglishNarrative: "Slow", isEncrypted: true, isPlaintextRisk: false,
                explainTopicKey: "HTTPS", displayFilter: "tcp.stream eq 1",
                processName: "Slack", processPID: 200, appBundlePath: "/Applications/Slack.app",
                retransmissionCount: 1
            ),
            ActivityStory(
                id: "s3", title: "DNS Lookup → example.com", subtitle: "DNS",
                protocolBadge: "DNS", packetNumbers: [6, 7], totalBytes: 200,
                startTime: 0, endTime: 1, health: .normal, healthSummary: "Resolved",
                plainEnglishNarrative: "OK", isEncrypted: false, isPlaintextRisk: false,
                explainTopicKey: "DNS", displayFilter: "dns"
            )
        ]

        let apps = grouper.groupByApp(from: stories)
        #expect(apps.count == 3)
        #expect(apps[0].appName == "Slack")
        #expect(apps[0].problemCount == 1)
        #expect(apps[1].appName == "Safari")
        #expect(apps[2].appName == "System / Background")
        #expect(apps[2].isSystemFallback)
    }

    @Test("FilterCompletionHelper extracts and replaces trailing Wireshark field tokens")
    func testFilterCompletionTokenExtraction() {
        let match1 = FilterCompletionHelper.extractTrailingToken(from: "tcp.flags.")
        #expect(match1?.token == "tcp.flags.")

        let match2 = FilterCompletionHelper.extractTrailingToken(from: "http && tcp.fl")
        #expect(match2?.token == "tcp.fl")

        let replaced = FilterCompletionHelper.replacingTrailingToken(in: "http && tcp.fl", with: "tcp.flags.reset")
        #expect(replaced == "http && tcp.flags.reset")

        #expect(FilterCompletionHelper.extractTrailingToken(from: "tcp.port == ") == nil)
        #expect(FilterCompletionHelper.extractTrailingToken(from: "a") == nil)
        #expect(FilterCompletionHelper.extractTrailingToken(from: "123") == nil)
    }

    @Test("ReportExporter generates anonymized Markdown reports and exports filtered pcapng via tshark")
    func testIncidentReportAndFilteredExport() async throws {
        let binaries = WiresharkToolchain.detect()
        let tsharkURL = try #require(binaries.tsharkURL)

        let srcURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-export-src-\(UUID().uuidString).pcap")
        let dstURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-export-dst-\(UUID().uuidString).pcapng")
        defer {
            try? FileManager.default.removeItem(at: srcURL)
            try? FileManager.default.removeItem(at: dstURL)
        }

        try DemoPcapGenerator.generateDemoCapture(at: srcURL)
        try await ReportExporter.exportCapture(
            tsharkURL: tsharkURL,
            sourceURL: srcURL,
            destinationURL: dstURL,
            displayFilter: "http"
        )

        let exportedPackets = try await TsharkFieldExtractor.extractFile(tsharkURL: tsharkURL, fileURL: dstURL)
        #expect(exportedPackets.count == 2)

        let engine = OfflineExplanationEngine()
        let story = ActivityStory(
            id: "tcp:1", title: "192.168.1.24 → 2001:4450:4f26:f000::1", subtitle: "HTTP · 2 packets",
            protocolBadge: "HTTP", packetNumbers: [exportedPackets[0].number, exportedPackets[1].number],
            totalBytes: 300, startTime: 0.1, endTime: 0.2,
            health: .caution, healthSummary: "Unencrypted",
            plainEnglishNarrative: "Sent plaintext request from 192.168.1.24 to 2001:4450:4f26:f000::1.",
            isEncrypted: false, isPlaintextRisk: true, explainTopicKey: "HTTP",
            displayFilter: "http"
        )
        let report = ReportExporter.generateIncidentReport(
            story: story,
            packets: exportedPackets,
            explanation: engine.explain(story: story),
            anonymizeIPs: true
        )

        #expect(report.contains("# Wirefish Incident Report:"))
        #expect(!report.contains("192.168.1.24"))
        #expect(!report.contains("2001:4450:4f26:f000::1"))
        #expect(report.contains("192.0.2."))
        #expect(report.contains("2001:db8::"))
    }

    @Test("SuspiciousActivityDetector detects plaintext credentials without leaking secrets")
    func testPlaintextCredentialsAlert() {
        var detector = SuspiciousActivityDetector()
        let settings = AlertSettings(isEnabled: true, sensitivity: .quiet, playSound: true)
        let pkt = PacketSummary(
            number: 1,
            timeRelative: 1.0,
            source: "192.168.1.10",
            destination: "203.0.113.20",
            protocolName: "HTTP",
            length: 250,
            info: "POST /login HTTP/1.1",
            sourcePort: 54000,
            destinationPort: 80,
            httpMethod: "POST",
            httpHost: "legacy.example.com",
            httpURI: "/login",
            hasHTTPAuthorization: true,
            severity: .caution,
            category: .web,
            humanSummary: "Unencrypted web request: POST legacy.example.com/login"
        )

        let (newAlerts, allAlerts) = detector.ingest(packets: [pkt], localContext: .empty, settings: settings)
        #expect(newAlerts.count == 1)
        #expect(allAlerts.count == 1)
        #expect(newAlerts[0].rule == .plaintextCredentials)
        #expect(newAlerts[0].severity == .high)
        #expect(settings.playSound == true)

        let engine = OfflineExplanationEngine()
        let exp = engine.explain(alert: newAlerts[0])
        #expect(exp.contextualDetails.contains("Common benign cause:"))
    }

    @Test("SuspiciousActivityDetector detects ARP spoofing when gateway MAC changes")
    func testARPSpoofingGatewayMACChange() {
        var detector = SuspiciousActivityDetector()
        let context = LocalNetworkContext(localAddresses: ["192.168.1.10"], gatewayAddresses: ["192.168.1.1"])
        let settings = AlertSettings()

        let legit = PacketSummary(
            number: 1, timeRelative: 0.1, source: "aa:bb:cc:dd:ee:01", destination: "Broadcast",
            protocolName: "ARP", length: 42, info: "192.168.1.1 is at aa:bb:cc:dd:ee:01",
            arpSrcIP: "192.168.1.1", arpSrcMAC: "aa:bb:cc:dd:ee:01",
            severity: .normal, category: .local, humanSummary: "ARP reply"
        )
        let spoof = PacketSummary(
            number: 2, timeRelative: 1.5, source: "de:ad:be:ef:00:02", destination: "Broadcast",
            protocolName: "ARP", length: 42, info: "192.168.1.1 is at de:ad:be:ef:00:02",
            arpSrcIP: "192.168.1.1", arpSrcMAC: "de:ad:be:ef:00:02",
            severity: .normal, category: .local, humanSummary: "ARP reply"
        )

        let (first, _) = detector.ingest(packets: [legit], localContext: context, settings: settings)
        #expect(first.isEmpty)

        let (second, _) = detector.ingest(packets: [spoof], localContext: context, settings: settings)
        #expect(second.count == 1)
        #expect(second[0].rule == .arpSpoofing)
        #expect(second[0].severity == .high)
    }

    @Test("SuspiciousActivityDetector detects port scans and applies cooldown deduplication")
    func testPortScanDetectionAndCooldown() {
        var detector = SuspiciousActivityDetector()
        let settings = AlertSettings()

        let burst1 = (1...8).map { i in
            PacketSummary(
                number: i, timeRelative: Double(i) * 0.5,
                source: "192.168.1.99", destination: "192.168.1.10",
                protocolName: "TCP", length: 54, info: "SYN",
                sourcePort: 40000 + i, destinationPort: 1000 + i,
                tcpFlags: "··········S·", severity: .normal, category: .other, humanSummary: "SYN"
            )
        }
        let (new1, all1) = detector.ingest(packets: burst1, localContext: .empty, settings: settings)
        #expect(new1.count == 1)
        #expect(new1[0].rule == .portScan)
        #expect(all1[0].occurrenceCount == 1)

        // Repeat scan within 60s cooldown should deduplicate and bump occurrenceCount.
        let burst2 = PacketSummary(
            number: 9, timeRelative: 5.0,
            source: "192.168.1.99", destination: "192.168.1.10",
            protocolName: "TCP", length: 54, info: "SYN",
            sourcePort: 40099, destinationPort: 1099,
            tcpFlags: "··········S·", severity: .normal, category: .other, humanSummary: "SYN"
        )
        let (new2, all2) = detector.ingest(packets: [burst2], localContext: .empty, settings: settings)
        #expect(new2.isEmpty)
        #expect(all2[0].occurrenceCount == 2)
    }

    @Test("SuspiciousActivityDetector detects suspicious DNS and direct-to-IP connections")
    func testSuspiciousDNSAndDirectIPAlerts() {
        var detector = SuspiciousActivityDetector()
        let context = LocalNetworkContext(localAddresses: ["192.168.1.10"], gatewayAddresses: ["192.168.1.1"])
        let settings = AlertSettings(isEnabled: true, sensitivity: .balanced)

        let longLabel = String(repeating: "a", count: 55) + ".example.com"
        let longDNSPkt = PacketSummary(
            number: 1, timeRelative: 1.0, source: "192.168.1.10", destination: "192.168.1.1",
            protocolName: "DNS", length: 120, info: "Standard query",
            dnsQuery: longLabel, severity: .normal, category: .dns, humanSummary: "DNS query"
        )

        let nxPackets = (1...10).map { i in
            PacketSummary(
                number: 10 + i, timeRelative: 2.0 + Double(i) * 0.2,
                source: "192.168.1.1", destination: "192.168.1.10",
                protocolName: "DNS", length: 90, info: "NXDOMAIN",
                dnsQuery: "missing-\(i).invalid", dnsRcode: 3,
                severity: .error, category: .dns, humanSummary: "NXDOMAIN"
            )
        }

        let directIPPkt = PacketSummary(
            number: 30, timeRelative: 3.0, source: "192.168.1.10", destination: "198.51.100.77",
            protocolName: "TCP", length: 60, info: "SYN",
            sourcePort: 51000, destinationPort: 4444, tcpFlags: "··········S·",
            severity: .normal, category: .other, humanSummary: "SYN", processName: "mystery"
        )

        let (alerts, _) = detector.ingest(
            packets: [longDNSPkt] + nxPackets + [directIPPkt],
            localContext: context,
            settings: settings
        )
        let hasLongDNS = alerts.contains { $0.rule == .suspiciousDNS && $0.title.contains("long DNS") }
        let hasNXBurst = alerts.contains { $0.rule == .suspiciousDNS && $0.title.contains("failed DNS") }
        let hasDirectIP = alerts.contains { $0.rule == .directIPConnection }

        #expect(hasLongDNS)
        #expect(hasNXBurst)
        #expect(hasDirectIP)
    }

    @Test("Alert allowlist and sensitivity presets suppress unwanted notifications")
    func testAlertAllowlistAndSensitivity() {
        var detector = SuspiciousActivityDetector()
        let trustedSettings = AlertSettings(
            isEnabled: true,
            sensitivity: .quiet,
            playSound: false,
            trustedApps: ["MyTrustedTool"]
        )

        let pkt = PacketSummary(
            number: 1, timeRelative: 1.0, source: "192.168.1.10", destination: "203.0.113.5",
            protocolName: "HTTP", length: 200, info: "POST /login",
            sourcePort: 50000, destinationPort: 80,
            httpMethod: "POST", httpHost: "dev.local", httpURI: "/login",
            severity: .caution, category: .web, humanSummary: "POST",
            processName: "MyTrustedTool"
        )
        let (newAlerts, _) = detector.ingest(packets: [pkt], localContext: .empty, settings: trustedSettings)
        #expect(newAlerts.isEmpty)

        #expect(AlertSensitivity.quiet.shouldNotifySystem(severity: .high) == true)
        #expect(AlertSensitivity.quiet.shouldNotifySystem(severity: .medium) == false)
        #expect(AlertSensitivity.balanced.shouldNotifySystem(severity: .medium) == true)
        #expect(AlertSensitivity.balanced.shouldNotifySystem(severity: .low) == false)
        #expect(AlertSensitivity.strict.shouldNotifySystem(severity: .low) == true)
    }

    @Test("TrafficTimelineBuilder buckets packets and problem spikes safely")
    func testTrafficTimelineBuilder() {
        #expect(TrafficTimelineBuilder.build(from: []).buckets.isEmpty)

        let single = [
            PacketSummary(
                number: 1, timeRelative: 5.0, source: "192.168.1.10", destination: "1.1.1.1",
                protocolName: "ICMP", length: 64, info: "Ping",
                severity: .normal, category: .local, humanSummary: "Ping"
            )
        ]
        let singleTL = TrafficTimelineBuilder.build(from: single, targetBucketCount: 10)
        #expect(singleTL.buckets.count == 10)
        #expect(singleTL.maxPacketCount == 1)

        let multi = [
            PacketSummary(
                number: 1, timeRelative: 0.0, source: "192.168.1.10", destination: "1.1.1.1",
                protocolName: "TCP", length: 60, info: "SYN",
                severity: .normal, category: .other, humanSummary: "SYN"
            ),
            PacketSummary(
                number: 2, timeRelative: 1.0, source: "1.1.1.1", destination: "192.168.1.10",
                protocolName: "TCP", length: 60, info: "RST",
                severity: .error, category: .error, humanSummary: "RST"
            )
        ]
        let tl = TrafficTimelineBuilder.build(from: multi, targetBucketCount: 4)
        let totalPackets = tl.buckets.reduce(0) { $0 + $1.packetCount }
        let totalProblems = tl.buckets.reduce(0) { $0 + $1.problemCount }
        #expect(totalPackets == 2)
        #expect(totalProblems == 1)
    }

    @Test("LatencyAnalyzer extracts DNS, TCP, TLS, and HTTP timing phases from demo capture")
    func testLatencyAnalyzerOnDemoCapture() async throws {
        let binaries = WiresharkToolchain.detect()
        let tsharkURL = try #require(binaries.tsharkURL)

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-latency-\(UUID().uuidString).pcap")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        try DemoPcapGenerator.generateDemoCapture(at: tempURL)
        let raw = try await TsharkFieldExtractor.extractFile(tsharkURL: tsharkURL, fileURL: tempURL)
        let grouper = FlowGrouper(localContext: LocalNetworkContext(localAddresses: ["192.168.1.24"], gatewayAddresses: ["192.168.1.1"]))
        let enriched = grouper.enrich(packets: raw, processInfoByPort: [:])
        let stories = grouper.groupStories(from: enriched)

        let httpsStory = try #require(stories.first { $0.protocolBadge == "HTTPS" })
        let httpsLatency = try #require(LatencyAnalyzer.analyze(story: httpsStory, allPackets: enriched))
        let httpsKinds = Set(httpsLatency.phases.map(\.kind))
        #expect(httpsKinds.contains(.dnsLookup))
        #expect(httpsKinds.contains(.tcpConnect))
        #expect(httpsKinds.contains(.tlsHandshake))

        let httpStory = try #require(stories.first { $0.protocolBadge == "HTTP" })
        let httpLatency = try #require(LatencyAnalyzer.analyze(story: httpStory, allPackets: enriched))
        let httpKinds = Set(httpLatency.phases.map(\.kind))
        #expect(httpKinds.contains(.tcpConnect))
        #expect(httpKinds.contains(.firstResponse))

        let engine = OfflineExplanationEngine()
        let firstPhase = try #require(httpsLatency.phases.first)
        let phaseExp = engine.explain(latencyPhase: firstPhase)
        #expect(!phaseExp.tldr.isEmpty)
    }

    @Test("DiagnosticPlaybook and LANDiscoveryBuilder identify local Mac, router, and problem traffic")
    func testDiagnosticPlaybooksAndLANDiscovery() {
        let context = LocalNetworkContext(
            localAddresses: ["192.168.1.24", "fe80::100"],
            gatewayAddresses: ["192.168.1.1", "fe80::1"]
        )
        let packets: [PacketSummary] = [
            PacketSummary(
                number: 1, timeRelative: 0.1, source: "192.168.1.24", destination: "fe80::1",
                resolvedSource: "Your Mac", resolvedDestination: "Your Router (Huawei)",
                protocolName: "ICMPv6", length: 86, info: "Ping",
                ethSource: "aa:bb:cc:dd:ee:01", ethDestinationResolved: "HuaweiTechno_78:76:e0",
                severity: .normal, category: .local, humanSummary: "Ping"
            ),
            PacketSummary(
                number: 2, timeRelative: 0.2, source: "192.168.1.50", destination: "192.168.1.24",
                resolvedSource: "192.168.1.50", resolvedDestination: "Your Mac",
                protocolName: "HTTP", length: 200, info: "GET /",
                ethSource: "11:22:33:44:55:66", ethSourceResolved: "Apple_44:55:66",
                severity: .caution, category: .web, humanSummary: "HTTP GET"
            )
        ]

        let devices = LANDiscoveryBuilder.discoverDevices(from: packets, localContext: context)
        #expect(devices.count == 3)
        #expect(devices[0].role == .thisMac)
        #expect(devices[1].role == .router)
        #expect(devices[2].displayName == "Apple Device")

        #expect(DiagnosticPlaybook.unencryptedLeaks.matches(packets[1]))
        #expect(DiagnosticPlaybook.localDevices.matches(packets[0]))
    }

    @Test("AIRedactionBuilder scrubs query values, headers, and anonymizes IPv4/IPv6")
    func testAIRedactionBuilderScrubsSecretsAndIPs() {
        let stream = FollowStreamResult(
            protocolName: "HTTP",
            filter: "tcp.stream eq 0",
            clientLabel: "192.168.1.24:54000",
            serverLabel: "2001:4450:4f26:f000::1:80",
            clientBytes: 120,
            serverBytes: 80,
            chunks: [
                FollowChunk(
                    id: 0, frameNumber: 3, isFromClient: true,
                    rawData: Data(),
                    text: "GET /login?user=alex&token=supersecret HTTP/1.1\r\nHost: legacy.local\r\nAuthorization: Bearer topsecret123\r\nCookie: sid=xyz\r\n\r\npassword=12345"
                )
            ]
        )

        let payload = AIRedactionBuilder.buildPayload(forFollowStream: stream, anonymizeIPs: true)
        let preview = payload.jsonPreview
        #expect(!preview.contains("supersecret"))
        #expect(!preview.contains("topsecret123"))
        #expect(!preview.contains("sid=xyz"))
        #expect(!preview.contains("password=12345"))
        #expect(!preview.contains("192.168.1.24"))
        #expect(!preview.contains("2001:4450:4f26:f000::1"))
        #expect(preview.contains("<redacted>"))
        #expect(preview.contains("192.0.2."))
        #expect(preview.contains("2001:db8::"))
    }

    @Test("AIExplanationService builds valid requests and parses responses for Ollama, Gemini, and OpenAI")
    func testAIExplanationServiceRequestAndResponseParsing() throws {
        let samplePayload = SanitizedDiagnosisPayload(
            title: "Test Story",
            jsonPreview: "{\"kind\":\"story\"}",
            redactionsApplied: [],
            suggestedQuestions: []
        )

        // Ollama
        let ollamaSettings = AISettings(provider: .ollama)
        let ollamaReq = try AIExplanationService.buildURLRequest(
            settings: ollamaSettings, apiKey: nil, payload: samplePayload, question: "Why slow?"
        )
        #expect(ollamaReq.url?.absoluteString == "http://localhost:11434/api/chat")
        let ollamaData = Data(#"{"message":{"content":"Looks like Wi-Fi retries."}}"#.utf8)
        let ollamaText = try AIExplanationService.parseResponseText(data: ollamaData, provider: .ollama)
        #expect(ollamaText == "Looks like Wi-Fi retries.")

        // Gemini
        let geminiSettings = AISettings(
            provider: .gemini,
            endpointURL: AIProviderKind.gemini.defaultEndpoint,
            modelName: AIProviderKind.gemini.defaultModel
        )
        let geminiReq = try AIExplanationService.buildURLRequest(
            settings: geminiSettings, apiKey: "test-key", payload: samplePayload, question: "Why fail?"
        )
        #expect(geminiReq.url?.query == nil)
        #expect(geminiReq.url?.absoluteString.hasSuffix("/gemini-2.5-flash:generateContent") == true)
        #expect(geminiReq.value(forHTTPHeaderField: "x-goog-api-key") == "test-key")
        let geminiData = Data(#"{"candidates":[{"content":{"parts":[{"text":"Server returned TCP RST."}]}}]}"#.utf8)
        let geminiText = try AIExplanationService.parseResponseText(data: geminiData, provider: .gemini)
        #expect(geminiText == "Server returned TCP RST.")

        // OpenAI-Compatible
        let openaiSettings = AISettings(
            provider: .openAICompatible,
            endpointURL: AIProviderKind.openAICompatible.defaultEndpoint,
            modelName: AIProviderKind.openAICompatible.defaultModel
        )
        let openaiReq = try AIExplanationService.buildURLRequest(
            settings: openaiSettings, apiKey: "sk-test", payload: samplePayload, question: "Safe?"
        )
        #expect(openaiReq.value(forHTTPHeaderField: "Authorization") == "Bearer sk-test")
        let openaiData = Data(#"{"choices":[{"message":{"content":"Traffic appears normal."}}]}"#.utf8)
        let openaiText = try AIExplanationService.parseResponseText(data: openaiData, provider: .openAICompatible)
        #expect(openaiText == "Traffic appears normal.")
    }

    @Test("HTTPSInspectionHelper manages keylog files and sharkd accepts tls.keylog_file")
    func testHTTPSInspectionHelperAndSharkdKeylogConf() async throws {
        let binaries = WiresharkToolchain.detect()
        let sharkdURL = try #require(binaries.sharkdURL)

        let tempKeylog = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-keylog-\(UUID().uuidString)/sslkeylog.log")
        defer { try? FileManager.default.removeItem(at: tempKeylog.deletingLastPathComponent()) }

        _ = try HTTPSInspectionHelper.ensureKeylogFileExists(at: tempKeylog.path)
        #expect(FileManager.default.fileExists(atPath: tempKeylog.path))
        #expect(HTTPSInspectionHelper.keyEntryCount(at: tempKeylog.path) == 0)

        let sample = "# Comment\nCLIENT_RANDOM abcdef 012345\nCLIENT_HANDSHAKE_TRAFFIC_SECRET 111 222\n"
        try Data(sample.utf8).write(to: tempKeylog)
        #expect(HTTPSInspectionHelper.keyEntryCount(at: tempKeylog.path) == 2)

        let curlCmd = HTTPSInspectionHelper.curlSnippet(keylogPath: tempKeylog.path)
        #expect(curlCmd.contains("SSLKEYLOGFILE="))

        let client = SharkdClient(binaryURL: sharkdURL)
        try await client.start()
        try await client.setTLSKeylogFile(tempKeylog.path)
        await client.stop()

        try HTTPSInspectionHelper.clearKeylogFile(at: tempKeylog.path)
        #expect(HTTPSInspectionHelper.keyEntryCount(at: tempKeylog.path) == 0)
    }

    @Test("CaptureAutoStopEvaluator triggers on RST, HTTP 5xx, High Alert, and packet cap")
    func testCaptureAutoStopEvaluator() {
        let rstPkt = PacketSummary(
            number: 5, timeRelative: 1.0, source: "1.1.1.1", destination: "192.168.1.24",
            protocolName: "TCP", length: 54, info: "RST", tcpFlags: "······A··R··",
            severity: .error, category: .error, humanSummary: "RST"
        )
        let http500 = PacketSummary(
            number: 6, timeRelative: 1.1, source: "1.1.1.1", destination: "192.168.1.24",
            protocolName: "HTTP", length: 120, info: "500 Internal Error", httpStatusCode: 500,
            severity: .error, category: .error, humanSummary: "500"
        )
        let highAlert = SecurityAlert(
            dedupeKey: "k", rule: .portScan, severity: .high, title: "Port scan",
            summary: "Scan", details: "Details", falsePositiveNote: "Note",
            source: "192.168.1.99", destination: "192.168.1.24", packetNumbers: [7], displayFilter: "tcp"
        )

        #expect(CaptureAutoStopEvaluator.evaluate(newPackets: [rstPkt], newAlerts: [], totalCapturedCount: 1, limits: CaptureLimits()) == nil)

        let rstMatch = CaptureAutoStopEvaluator.evaluate(
            newPackets: [rstPkt], newAlerts: [], totalCapturedCount: 1,
            limits: CaptureLimits(autoStopOnTCPReset: true)
        )
        #expect(rstMatch?.frameNumber == 5)

        let httpMatch = CaptureAutoStopEvaluator.evaluate(
            newPackets: [http500], newAlerts: [], totalCapturedCount: 1,
            limits: CaptureLimits(autoStopOnHTTP5xx: true)
        )
        #expect(httpMatch?.frameNumber == 6)

        let alertMatch = CaptureAutoStopEvaluator.evaluate(
            newPackets: [], newAlerts: [highAlert], totalCapturedCount: 1,
            limits: CaptureLimits(autoStopOnHighSecurityAlert: true)
        )
        #expect(alertMatch?.frameNumber == 7)

        let countMatch = CaptureAutoStopEvaluator.evaluate(
            newPackets: [rstPkt], newAlerts: [], totalCapturedCount: 500,
            limits: CaptureLimits(autoStopAfterPackets: 500)
        )
        #expect(countMatch != nil)
    }

    @Test("Packet comments round-trip through sharkd setcomment and editcap pcapng export")
    func testPacketCommentsRoundTripWithSharkdAndEditcap() async throws {
        let binaries = WiresharkToolchain.detect()
        let tsharkURL = try #require(binaries.tsharkURL)
        let sharkdURL = try #require(binaries.sharkdURL)
        let editcapURL = try #require(binaries.editcapURL)

        let srcURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-comment-src-\(UUID().uuidString).pcap")
        let dstURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-comment-dst-\(UUID().uuidString).pcapng")
        defer {
            try? FileManager.default.removeItem(at: srcURL)
            try? FileManager.default.removeItem(at: dstURL)
        }

        try DemoPcapGenerator.generateScenario(.allInOne, at: srcURL)

        // Export with embedded pcapng comment using editcap
        try await ReportExporter.exportCapture(
            tsharkURL: tsharkURL,
            sourceURL: srcURL,
            destinationURL: dstURL,
            displayFilter: nil,
            comments: [1: "Router ARP check"],
            editcapURL: editcapURL
        )

        let extracted = try await TsharkFieldExtractor.extractFile(tsharkURL: tsharkURL, fileURL: dstURL)
        let frame1 = try #require(extracted.first { $0.number == 1 })
        #expect(frame1.comment == "Router ARP check")

        // Verify sharkd reads and updates comments
        let client = SharkdClient(binaryURL: sharkdURL)
        try await client.start()
        try await client.load(fileURL: dstURL)
        let detail1 = try await client.frameDetail(number: 1)
        #expect(detail1.comment == "Router ARP check")
        try await client.setComment(frame: 2, comment: "Router replied")
        let detail2 = try await client.frameDetail(number: 2)
        #expect(detail2.comment == "Router replied")
        await client.stop()
    }

    @Test("All 5 DemoScenario learning captures are valid and emit expected diagnostic signals")
    func testAllLearningScenariosGenerateValidPcaps() async throws {
        let binaries = WiresharkToolchain.detect()
        let tsharkURL = try #require(binaries.tsharkURL)

        for scenario in DemoScenario.allCases {
            let tempURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("wirefish-scenario-\(scenario.rawValue)-\(UUID().uuidString).pcap")
            defer { try? FileManager.default.removeItem(at: tempURL) }

            try DemoPcapGenerator.generateScenario(scenario, at: tempURL)

            let malformed = WiresharkToolchain.runSync(
                executable: tsharkURL,
                arguments: ["-r", tempURL.path, "-Y", "_ws.malformed"]
            ) ?? ""
            #expect(malformed.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

            let packets = try await TsharkFieldExtractor.extractFile(tsharkURL: tsharkURL, fileURL: tempURL)
            #expect(!packets.isEmpty)

            switch scenario {
            case .allInOne:
                #expect(packets.count == 23)
            case .flakyWiFi:
                let hasRetrans = packets.contains { $0.isRetransmission }
                let hasDupAck = packets.contains { $0.isDuplicateAck }
                #expect(hasRetrans)
                #expect(hasDupAck)
            case .firewallBlocked:
                let hasNX = packets.contains { $0.dnsRcode == 3 }
                let hasRST = packets.contains { ($0.tcpFlags ?? "").contains("R") }
                var detector = SuspiciousActivityDetector()
                let (alerts, _) = detector.ingest(packets: packets, localContext: .empty, settings: AlertSettings(sensitivity: .strict))
                let hasScan = alerts.contains { $0.rule == .portScan }
                #expect(hasNX)
                #expect(hasRST)
                #expect(hasScan)
            case .unencryptedLogin:
                let hasAuth = packets.contains { $0.hasHTTPAuthorization }
                let hasTelnet = packets.contains { $0.destinationPort == 23 || $0.sourcePort == 23 }
                #expect(hasAuth)
                #expect(hasTelnet)
            case .aiAndMCP:
                let hasOllamaModel = packets.contains { $0.aiModelName == "llama3.2" }
                let hasMCPTool = packets.contains { $0.mcpMethod == "tools/call" && $0.aiToolNames.contains("search_issues") }
                let hasGeminiSNI = packets.contains { $0.tlsSNI == "generativelanguage.googleapis.com" }
                #expect(hasOllamaModel)
                #expect(hasMCPTool)
                #expect(hasGeminiSNI)
            }
        }
    }

    @Test("ActivityDiagramBuilder builds sequence diagrams with collapsing, bookmarks, and Mermaid output")
    func testActivityDiagramSequenceCollapsingBookmarksAndMermaid() async throws {
        let packets: [PacketSummary] = [
            PacketSummary(
                number: 1, timeRelative: 0.00, source: "192.168.1.24", destination: "140.82.114.6",
                resolvedSource: "Your Mac", resolvedDestination: "api.github.com",
                protocolName: "TLSv1.3", length: 200, info: "Client Hello",
                sourcePort: 54000, destinationPort: 443, tlsSNI: "api.github.com",
                severity: .normal, category: .web, humanSummary: "TLS handshake"
            ),
            PacketSummary(
                number: 2, timeRelative: 0.05, source: "192.168.1.24", destination: "140.82.114.6",
                resolvedSource: "Your Mac", resolvedDestination: "api.github.com",
                protocolName: "TLSv1.3", length: 1200, info: "Application Data",
                sourcePort: 54000, destinationPort: 443,
                severity: .normal, category: .web, humanSummary: "Encrypted data"
            ),
            PacketSummary(
                number: 3, timeRelative: 0.06, source: "192.168.1.24", destination: "140.82.114.6",
                resolvedSource: "Your Mac", resolvedDestination: "api.github.com",
                protocolName: "TLSv1.3", length: 1400, info: "Application Data",
                sourcePort: 54000, destinationPort: 443,
                severity: .normal, category: .web, humanSummary: "Encrypted data"
            ),
            PacketSummary(
                number: 4, timeRelative: 0.07, source: "192.168.1.24", destination: "140.82.114.6",
                resolvedSource: "Your Mac", resolvedDestination: "api.github.com",
                protocolName: "TLSv1.3", length: 1400, info: "Application Data",
                sourcePort: 54000, destinationPort: 443,
                severity: .normal, category: .web, humanSummary: "Encrypted data"
            ),
            PacketSummary(
                number: 5, timeRelative: 0.15, source: "192.168.1.24", destination: "140.82.114.6",
                resolvedSource: "Your Mac", resolvedDestination: "api.github.com",
                protocolName: "TCP", length: 1400, info: "Retransmission",
                sourcePort: 54000, destinationPort: 443, isRetransmission: true,
                severity: .warning, category: .error, humanSummary: "Retransmission"
            ),
            PacketSummary(
                number: 6, timeRelative: 0.20, source: "140.82.114.6", destination: "192.168.1.24",
                resolvedSource: "api.github.com", resolvedDestination: "Your Mac",
                protocolName: "TCP", length: 54, info: "RST",
                sourcePort: 443, destinationPort: 54000, tcpFlags: "······A··R··",
                severity: .error, category: .error, humanSummary: "Reset"
            )
        ]

        let story = ActivityStory(
            id: "tcp:0", title: "Your Mac → api.github.com", subtitle: "HTTPS · 6 packets",
            protocolBadge: "HTTPS", packetNumbers: [1, 2, 3, 4, 5, 6], totalBytes: 5654,
            startTime: 0.0, endTime: 0.2, health: .error, healthSummary: "Connection Reset",
            plainEnglishNarrative: "Talked to GitHub then reset.", isEncrypted: true,
            isPlaintextRisk: false, explainTopicKey: "HTTPS", displayFilter: "tcp.stream eq 0",
            retransmissionCount: 1, resetCount: 1
        )

        let doc = ActivityDiagramBuilder.buildForStory(
            story: story,
            allPackets: packets,
            bookmarks: [5: "Check Wi-Fi drop here"],
            localContext: LocalNetworkContext(localAddresses: ["192.168.1.24"], gatewayAddresses: []),
            options: DiagramOptions(kind: .sequence, collapseRepeatedData: true, includeBookmarks: true)
        )

        #expect(doc.participants.count == 2)
        // Expected 4 steps: TLS Hello, 3x collapsed Encrypted Data, Retransmission, RST
        #expect(doc.steps.count == 4)
        let hasCollapsed = doc.steps.contains { $0.collapsedCount == 3 && $0.label.contains("3×") }
        let hasRetrans = doc.steps.contains { $0.severity == .warning && $0.bookmarkNote == "Check Wi-Fi drop here" }
        let hasReset = doc.steps.contains { $0.severity == .error }
        #expect(hasCollapsed)
        #expect(hasRetrans)
        #expect(hasReset)

        let mermaid = MermaidDiagramRenderer.render(doc)
        let startsWithSeq = mermaid.hasPrefix("sequenceDiagram")
        let hasBookmarkNote = mermaid.contains("Note over") && mermaid.contains("Check Wi-Fi drop here")
        #expect(startsWithSeq)
        #expect(hasBookmarkNote)
    }

    @Test("ActivityDiagramBuilder aggregates topology and app-to-host flow with peer capping")
    func testActivityDiagramTopologyAndAppFlow() {
        let localContext = LocalNetworkContext(localAddresses: ["192.168.1.24"], gatewayAddresses: ["192.168.1.1"])
        var packets: [PacketSummary] = []
        var stories: [ActivityStory] = []

        for i in 1...6 {
            let host = "host-\(i).example.com"
            let ip = "198.51.100.\(i)"
            let isProblem = (i == 6)
            let pkt = PacketSummary(
                number: i, timeRelative: Double(i) * 0.1,
                source: "192.168.1.24", destination: ip,
                resolvedSource: "Your Mac", resolvedDestination: host,
                protocolName: "TLSv1.3", length: i * 100, info: "Data",
                sourcePort: 50000 + i, destinationPort: 443,
                severity: isProblem ? .error : .normal,
                category: isProblem ? .error : .web,
                humanSummary: "HTTPS",
                processName: i <= 3 ? "Safari" : "Slack"
            )
            packets.append(pkt)
            stories.append(ActivityStory(
                id: "s\(i)", title: "Your Mac → \(host)", subtitle: "HTTPS",
                protocolBadge: "HTTPS", packetNumbers: [i], totalBytes: i * 100,
                startTime: pkt.timeRelative, endTime: pkt.timeRelative,
                health: pkt.severity, healthSummary: isProblem ? "Connection Reset" : "Healthy",
                plainEnglishNarrative: "OK", isEncrypted: true, isPlaintextRisk: false,
                explainTopicKey: "HTTPS", displayFilter: "tcp.stream eq \(i)",
                processName: pkt.processName
            ))
        }

        let topo = ActivityDiagramBuilder.build(
            selectedStory: nil, stories: stories, packets: packets, allPackets: packets,
            localContext: localContext, sessionTitle: "Test Session",
            options: DiagramOptions(kind: .topology, scope: .filteredSession, maxPeers: 3)
        )
        #expect(topo.kind == .topology)
        #expect(topo.omittedCount == 3)
        let hasOverflowNode = topo.nodes.contains { $0.label == "+3 other hosts" }
        let keptErrorHost = topo.nodes.contains { $0.label == "host-6.example.com" }
        #expect(hasOverflowNode)
        #expect(keptErrorHost)

        let topoMermaid = MermaidDiagramRenderer.render(topo)
        #expect(topoMermaid.hasPrefix("flowchart LR"))

        let appFlow = ActivityDiagramBuilder.build(
            selectedStory: nil, stories: stories, packets: packets, allPackets: packets,
            localContext: localContext, sessionTitle: "Test Session",
            options: DiagramOptions(kind: .appFlow, scope: .filteredSession, maxPeers: 10)
        )
        let hasSafari = appFlow.nodes.contains { $0.label == "Safari" && $0.column == 0 }
        let hasSlack = appFlow.nodes.contains { $0.label == "Slack" && $0.column == 0 }
        #expect(hasSafari)
        #expect(hasSlack)
        #expect(appFlow.edges.count == 6)
    }

    @Test("ActivityDiagramBuilder anonymizes IPs consistently and Mermaid sanitizes special characters")
    func testActivityDiagramAnonymizationAndSanitization() {
        let pkt = PacketSummary(
            number: 1, timeRelative: 0.0,
            source: "192.168.1.24", destination: "2001:4450:4f26:f000::1",
            resolvedSource: "192.168.1.24", resolvedDestination: "2001:4450:4f26:f000::1",
            protocolName: "HTTP", length: 200, info: "GET /a?x=1",
            sourcePort: 54000, destinationPort: 80,
            httpMethod: "GET", httpHost: "legacy.local", httpURI: "/test\"path;line\n#tag|<>",
            severity: .caution, category: .web, humanSummary: "HTTP GET"
        )
        let story = ActivityStory(
            id: "http:1", title: "192.168.1.24 → 2001:4450:4f26:f000::1", subtitle: "HTTP",
            protocolBadge: "HTTP", packetNumbers: [1], totalBytes: 200,
            startTime: 0.0, endTime: 0.0, health: .caution, healthSummary: "Unencrypted",
            plainEnglishNarrative: "Plaintext", isEncrypted: false, isPlaintextRisk: true,
            explainTopicKey: "HTTP", displayFilter: "http"
        )

        let doc = ActivityDiagramBuilder.buildForStory(
            story: story,
            allPackets: [pkt],
            bookmarks: [1: "Check \"quote\";\nnext | <tag>"],
            options: DiagramOptions(kind: .sequence, anonymizeIPs: true, includeBookmarks: true)
        )

        let mermaid = MermaidDiagramRenderer.render(doc)
        let noRealV4 = !mermaid.contains("192.168.1.24")
        let noRealV6 = !mermaid.contains("2001:4450:4f26:f000::1")
        let hasAnonV4 = mermaid.contains("192.0.2.")
        let hasAnonV6 = mermaid.contains("2001:db8::")
        let noDoubleQuotesInMsg = !mermaid.contains("\"quote\"")
        let noAngleBrackets = !mermaid.contains("<tag>")
        let noSemicolon = !mermaid.contains(";")
        #expect(noRealV4)
        #expect(noRealV6)
        #expect(hasAnonV4)
        #expect(hasAnonV6)
        #expect(noDoubleQuotesInMsg)
        #expect(noAngleBrackets)
        #expect(noSemicolon)
    }

    @Test("ReportExporter embeds Mermaid Activity Diagram inside Markdown incident report")
    func testIncidentReportIncludesMermaidDiagram() {
        let pkt = PacketSummary(
            number: 1, timeRelative: 0.1,
            source: "192.168.1.24", destination: "198.51.100.5",
            resolvedSource: "Your Mac", resolvedDestination: "example.com",
            protocolName: "HTTP", length: 150, info: "GET /",
            sourcePort: 54000, destinationPort: 80,
            httpMethod: "GET", httpHost: "example.com", httpURI: "/",
            severity: .caution, category: .web, humanSummary: "Unencrypted GET"
        )
        let story = ActivityStory(
            id: "http:1", title: "Your Mac → example.com", subtitle: "HTTP",
            protocolBadge: "HTTP", packetNumbers: [1], totalBytes: 150,
            startTime: 0.1, endTime: 0.1, health: .caution, healthSummary: "Unencrypted",
            plainEnglishNarrative: "Sent plaintext request from 192.168.1.24 to 198.51.100.5.",
            isEncrypted: false, isPlaintextRisk: true, explainTopicKey: "HTTP", displayFilter: "http"
        )
        let engine = OfflineExplanationEngine()
        let report = ReportExporter.generateIncidentReport(
            story: story,
            packets: [pkt],
            explanation: engine.explain(story: story),
            anonymizeIPs: true,
            includeDiagram: true,
            bookmarks: [1: "Inspect header"]
        )

        let hasSection = report.contains("## Activity Diagram")
        let hasFence = report.contains("```mermaid")
        let hasSeq = report.contains("sequenceDiagram")
        let hasBookmark = report.contains("Inspect header")
        let strippedIP = !report.contains("192.168.1.24") && !report.contains("198.51.100.5")
        #expect(hasSection)
        #expect(hasFence)
        #expect(hasSeq)
        #expect(hasBookmark)
        #expect(strippedIP)
    }

    @Test("WiresharkFilterHelper and alert filters generate valid IPv4, IPv6, and MAC filters for sharkd")
    func testIPv4AndIPv6GeneratedFiltersValidateWithSharkd() async throws {
        #expect(WiresharkFilterHelper.hostFilter("198.51.100.77", direction: .addr) == "ip.addr == 198.51.100.77")
        #expect(WiresharkFilterHelper.hostFilter("2a03:2880:f35b:120:face:b00c:0:167", direction: .addr) == "ipv6.addr == 2a03:2880:f35b:120:face:b00c:0:167")
        #expect(WiresharkFilterHelper.hostFilter("fe80::1%en0", direction: .dst) == "ipv6.dst == fe80::1")
        #expect(WiresharkFilterHelper.hostFilter("aa:bb:cc:dd:ee:01", direction: .src) == "eth.src == aa:bb:cc:dd:ee:01")
        #expect(WiresharkFilterHelper.hostFilter("Broadcast", direction: .addr) == nil)

        var detector = SuspiciousActivityDetector()
        let context = LocalNetworkContext(
            localAddresses: ["192.168.1.10", "2001:db8::10"],
            gatewayAddresses: ["192.168.1.1"]
        )
        let settings = AlertSettings(isEnabled: true, sensitivity: .strict)

        // Direct-to-IP IPv6 + IPv4
        let v6Direct = PacketSummary(
            number: 1, timeRelative: 1.0,
            source: "2001:db8::10", destination: "2a03:2880:f35b:120:face:b00c:0:167",
            protocolName: "TCP", length: 86, info: "SYN",
            sourcePort: 51000, destinationPort: 443, tcpFlags: "··········S·",
            severity: .normal, category: .other, humanSummary: "SYN"
        )
        let v4Direct = PacketSummary(
            number: 2, timeRelative: 1.1,
            source: "192.168.1.10", destination: "198.51.100.77",
            protocolName: "TCP", length: 60, info: "SYN",
            sourcePort: 51001, destinationPort: 443, tcpFlags: "··········S·",
            severity: .normal, category: .other, humanSummary: "SYN"
        )
        // IPv6 port scan
        let v6Scan = (1...8).map { i in
            PacketSummary(
                number: 10 + i, timeRelative: 2.0 + Double(i) * 0.2,
                source: "2001:db8::99", destination: "2001:db8::10",
                protocolName: "TCP", length: 74, info: "SYN",
                sourcePort: 40000 + i, destinationPort: 1000 + i, tcpFlags: "··········S·",
                severity: .normal, category: .other, humanSummary: "SYN"
            )
        }

        let (alerts, _) = detector.ingest(
            packets: [v6Direct, v4Direct] + v6Scan,
            localContext: context,
            settings: settings
        )
        #expect(alerts.count >= 3)

        let binaries = WiresharkToolchain.detect()
        let sharkdURL = try #require(binaries.sharkdURL)
        let client = SharkdClient(binaryURL: sharkdURL)
        try await client.start()
        for alert in alerts {
            let err = try await client.checkFilter(alert.displayFilter)
            #expect(err == nil)
        }
        await client.stop()
    }

    @Test("CapturePermissionManager builds safe privileged shell commands and AppleScript prompts")
    func testCapturePermissionManagerCommandAndAppleScriptGeneration() throws {
        #expect(CapturePermissionManager.isValidUnixUsername("jerry"))
        #expect(CapturePermissionManager.isValidUnixUsername("john.doe-1_2"))
        #expect(!CapturePermissionManager.isValidUnixUsername(""))
        #expect(!CapturePermissionManager.isValidUnixUsername("-admin"))
        #expect(!CapturePermissionManager.isValidUnixUsername(".hidden"))
        #expect(!CapturePermissionManager.isValidUnixUsername("a; rm -rf /"))
        #expect(!CapturePermissionManager.isValidUnixUsername("user name"))
        #expect(!CapturePermissionManager.isValidUnixUsername("$(whoami)"))

        let chmodCmd = CapturePermissionManager.buildPrivilegedShellCommand(
            hasChmodBPF: true,
            hasLaunchDaemonPlist: true,
            currentUsername: "jerry"
        )
        let hasScript = chmodCmd.contains("ChmodBPF")
        let hasDsedit = chmodCmd.contains("/usr/sbin/dseditgroup") && chmodCmd.contains("'jerry'")
        let hasBootstrap = chmodCmd.contains("/bin/launchctl bootstrap system")
        #expect(hasScript)
        #expect(hasDsedit)
        #expect(hasBootstrap)

        let injectedCmd = CapturePermissionManager.buildPrivilegedShellCommand(
            hasChmodBPF: true,
            hasLaunchDaemonPlist: false,
            currentUsername: "bad;whoami"
        )
        #expect(!injectedCmd.contains("dseditgroup"))

        let fallbackCmd = CapturePermissionManager.buildPrivilegedShellCommand(
            hasChmodBPF: false,
            hasLaunchDaemonPlist: false,
            currentUsername: "jerry"
        )
        #expect(fallbackCmd == "/usr/sbin/chown 'jerry' /dev/bpf* && /bin/chmod 0600 /dev/bpf*")

        let fallbackNilCmd = CapturePermissionManager.buildPrivilegedShellCommand(
            hasChmodBPF: false,
            hasLaunchDaemonPlist: false,
            currentUsername: nil
        )
        #expect(fallbackNilCmd == "/usr/bin/chgrp admin /dev/bpf* && /bin/chmod 0640 /dev/bpf*")

        let script = CapturePermissionManager.buildAppleScript(
            shellCommand: "echo \"hello\"\nwhoami",
            prompt: "Allow \"Wirefish\"?\r\nNext"
        )
        let hasEscapedCmd = script.contains("echo \\\"hello\\\" whoami")
        let hasEscapedPrompt = script.contains("Allow \\\"Wirefish\\\"?  Next")
        let hasNoRawNewline = !script.contains("\n") && !script.contains("\r")
        let hasAdmin = script.contains("with administrator privileges")
        #expect(hasEscapedCmd)
        #expect(hasEscapedPrompt)
        #expect(hasNoRawNewline)
        #expect(hasAdmin)

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("wirefish-perm-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let tmpFile = tmpDir.appendingPathComponent("script.sh")
        FileManager.default.createFile(atPath: tmpFile.path, contents: Data("#!/bin/sh\n".utf8))
        let tmpLink = tmpDir.appendingPathComponent("link.sh")
        try FileManager.default.createSymbolicLink(at: tmpLink, withDestinationURL: tmpFile)
        #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: tmpLink.path))
        #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: "relative/path"))
        if NSUserName() != "root" {
            #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: tmpFile.path))
        }

        #expect(CapturePermissionManager.isCancellationError(exitCode: 1, stderr: "execution error: User canceled. (-128)"))
        #expect(!CapturePermissionManager.isCancellationError(exitCode: 1, stderr: "Permission denied"))
        #expect(!CapturePermissionManager.isCancellationError(exitCode: 0, stderr: "User canceled"))
    }

    @Test("AIPayloadParser extracts Gemini/OpenAI/Anthropic/MCP metadata and ProcessAttribution labels MCP servers")
    func testAIPayloadParserAndProcessMCPAttribution() {
        let geminiJSON = Data(#"{"candidates":[{"content":{"parts":[{"functionCall":{"name":"lookup_ticket"}}]}}]}"#.utf8)
        let geminiMeta = AIPayloadParser.extractMetadata(
            from: geminiJSON,
            uri: "/v1beta/models/gemini-2.5-flash:generateContent?key=secret123"
        )
        #expect(geminiMeta.model == "gemini-2.5-flash")
        #expect(geminiMeta.toolNames == ["lookup_ticket"])

        let redacted = AIPayloadParser.redactQuerySecrets(in: "/v1beta/models/gemini-2.5-flash:generateContent?key=secret123&alt=sse")
        #expect(!redacted.contains("secret123"))
        #expect(redacted.contains("key=<redacted>"))

        let anthropicJSON = Data(#"{"model":"claude-sonnet-4","content":[{"type":"tool_use","name":"read_file"}]}"#.utf8)
        let anthropicMeta = AIPayloadParser.extractMetadata(from: anthropicJSON)
        #expect(anthropicMeta.model == "claude-sonnet-4")
        #expect(anthropicMeta.toolNames == ["read_file"])

        let sseData = Data("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"run_sql\"}}]}}]}\n\ndata: [DONE]\n".utf8)
        let sseMeta = AIPayloadParser.extractMetadata(from: sseData)
        #expect(sseMeta.toolNames == ["run_sql"])

        let hex = "7b226d6f64656c223a226c6c616d61332e32227d"
        let decoded = AIPayloadParser.decodeTsharkHexBytes(hex)
        #expect(decoded != nil)
        let decodedMeta = AIPayloadParser.extractMetadata(from: decoded ?? Data())
        #expect(decodedMeta.model == "llama3.2")

        let lsofSample = """
        p4242
        cnode
        n127.0.0.1:59001->127.0.0.1:3001
        """
        let psSample: [Int32: (ppid: Int32, args: String)] = [
            4242: (ppid: 1, args: "node /opt/mcp/@modelcontextprotocol/server-github/index.js")
        ]
        let parsed = ProcessAttribution.parseLsofOutput(lsofSample, psMap: psSample, resolveExecutablePath: { _ in "/opt/homebrew/bin/node" })
        let procName = parsed[59001]?.name ?? ""
        #expect(procName == "MCP: server-github (node)")
    }

    @Test("AI watchdog rules distinguish Ollama registry (Low) from unknown outbound (High), MCP external, and plaintext AI key")
    func testAIWatchdogAlertsOllamaOutboundAndMCPExternal() {
        var detector = SuspiciousActivityDetector()
        let context = LocalNetworkContext(localAddresses: ["192.168.1.24"], gatewayAddresses: ["192.168.1.1"])
        let settings = AlertSettings(isEnabled: true, sensitivity: .balanced)

        let ollamaRegistry = PacketSummary(
            number: 1, timeRelative: 1.0, source: "192.168.1.24", destination: "34.120.132.10",
            resolvedDestination: "registry.ollama.ai", protocolName: "TLSv1.3", length: 200, info: "Client Hello",
            sourcePort: 50000, destinationPort: 443, tlsSNI: "registry.ollama.ai",
            severity: .normal, category: .web, humanSummary: "TLS", processName: "ollama"
        )
        let ollamaUnknown = PacketSummary(
            number: 2, timeRelative: 2.0, source: "192.168.1.24", destination: "198.51.100.99",
            resolvedDestination: "unknown.badhost.example", protocolName: "TLSv1.3", length: 200, info: "Client Hello",
            sourcePort: 50001, destinationPort: 443, tlsSNI: "unknown.badhost.example",
            severity: .normal, category: .web, humanSummary: "TLS", processName: "ollama"
        )
        let mcpExternal = PacketSummary(
            number: 3, timeRelative: 3.0, source: "192.168.1.24", destination: "140.82.114.6",
            resolvedDestination: "api.github.com", protocolName: "TLSv1.3", length: 200, info: "Client Hello",
            sourcePort: 50002, destinationPort: 443, tlsSNI: "api.github.com",
            severity: .normal, category: .web, humanSummary: "TLS", processName: "MCP: server-github (node)"
        )
        let plaintextKey = PacketSummary(
            number: 4, timeRelative: 4.0, source: "192.168.1.24", destination: "203.0.113.55",
            resolvedDestination: "203.0.113.55", protocolName: "HTTP", length: 240, info: "POST /v1/chat/completions",
            sourcePort: 50003, destinationPort: 80, httpMethod: "POST", httpHost: "203.0.113.55", httpURI: "/v1/chat/completions",
            hasHTTPAuthorization: true, severity: .caution, category: .web, humanSummary: "HTTP POST"
        )

        let (alerts, _) = detector.ingest(
            packets: [ollamaRegistry, ollamaUnknown, mcpExternal, plaintextKey],
            localContext: context,
            settings: settings
        )

        let regAlert = alerts.first { $0.rule == .localAIRuntimeOutbound && $0.destination == "registry.ollama.ai" }
        let unknownAlert = alerts.first { $0.rule == .localAIRuntimeOutbound && $0.destination == "unknown.badhost.example" }
        let mcpAlert = alerts.first { $0.rule == .mcpExternalAccess }
        let keyAlert = alerts.first { $0.rule == .plaintextAIKey }

        #expect(regAlert?.severity == .low)
        #expect(unknownAlert?.severity == .high)
        #expect(mcpAlert?.severity == .medium)
        #expect(keyAlert?.severity == .high)

        // Confirm balanced sensitivity keeps Low silent in Alert Bell and notifies High
        #expect(settings.shouldNotifySystem(severity: .low) == false)
        #expect(settings.shouldNotifySystem(severity: .high) == true)
    }

    @Test("AITraceProxyServer resolves upstream prefixes and binds/stops cleanly on loopback")
    func testAITraceProxyRoutingAndLifecycle() async throws {
        let gemini = AITraceProxyServer.resolveUpstream(requestTarget: "/gemini/v1beta/models/gemini-2.5-flash:generateContent")
        #expect(gemini?.provider == .gemini)
        #expect(gemini?.upstreamURL.host == "generativelanguage.googleapis.com")

        let openai = AITraceProxyServer.resolveUpstream(requestTarget: "/openai/v1/chat/completions")
        #expect(openai?.provider == .openAI)
        #expect(openai?.upstreamURL.host == "api.openai.com")

        let anthropic = AITraceProxyServer.resolveUpstream(requestTarget: "/anthropic/v1/messages")
        #expect(anthropic?.provider == .anthropic)
        #expect(anthropic?.upstreamURL.host == "api.anthropic.com")

        let ollama = AITraceProxyServer.resolveUpstream(requestTarget: "/ollama/api/chat")
        #expect(ollama?.provider == .ollama)
        #expect(ollama?.upstreamURL.host == "127.0.0.1")

        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "/unknown/path") == nil)

        let proxy = AITraceProxyServer()
        let (port, _) = try await proxy.start(port: 0)
        #expect(port > 0)
        await proxy.stop()
        #expect(await proxy.currentPort() == 0)
    }

    @Test("AIRedactionBuilder omits non-HTTP/body chunks and AIExplanationService enforces HTTPS and model validation")
    func testAIRedactionAndEndpointHardening() {
        var redactions: [String] = []
        let bodyChunk = AIRedactionBuilder.scrubStreamChunk("password=supersecret\nusername=admin", redactions: &redactions)
        #expect(!bodyChunk.contains("supersecret"))
        #expect(bodyChunk.contains("body payload omitted"))

        let httpHeaders = "POST /v1/messages HTTP/1.1\r\nHost: api.example.com\r\nx-goog-api-key: gsec123\r\nx-auth-token: tok456\r\nX-Custom: ok\r\n\r\nsecretbody=1"
        let scrubbedHTTP = AIRedactionBuilder.scrubStreamChunk(httpHeaders, redactions: &redactions)
        #expect(!scrubbedHTTP.contains("gsec123"))
        #expect(!scrubbedHTTP.contains("tok456"))
        #expect(!scrubbedHTTP.contains("secretbody=1"))
        #expect(scrubbedHTTP.contains("X-Custom: ok"))

        let scrubbedText = AIRedactionBuilder.redactSensitiveText(
            "Bearer abcdef123456 https://alice:hunter2@example.com sk-1234567890abcdef AIzaSy1234567890abcdefghij",
            redactions: &redactions
        )
        #expect(!scrubbedText.contains("abcdef123456"))
        #expect(!scrubbedText.contains("hunter2"))
        #expect(!scrubbedText.contains("sk-1234567890abcdef"))
        #expect(!scrubbedText.contains("AIzaSy1234567890abcdefghij"))

        let samplePayload = SanitizedDiagnosisPayload(
            title: "Test", jsonPreview: "{}", redactionsApplied: [], suggestedQuestions: []
        )
        let insecureOpenAI = AISettings(
            provider: .openAICompatible,
            endpointURL: "http://api.example.com/v1/chat/completions",
            modelName: "gpt-4o-mini"
        )
        #expect(throws: AIError.self) {
            _ = try AIExplanationService.buildURLRequest(
                settings: insecureOpenAI, apiKey: "sk-test", payload: samplePayload, question: "Explain"
            )
        }

        let traversalGemini = AISettings(
            provider: .gemini,
            endpointURL: "https://generativelanguage.googleapis.com/v1beta/models",
            modelName: "../../evil"
        )
        #expect(throws: AIError.self) {
            _ = try AIExplanationService.buildURLRequest(
                settings: traversalGemini, apiKey: "key-test", payload: samplePayload, question: "Explain"
            )
        }
    }

    @Test("AITrafficAnalyzer catches fc/fd external hostnames and rejects spoofed AI domains")
    func testWatchdogFcFdAndSpoofedDomains() {
        #expect(!LocalNetworkContext.isPrivateOrLocalAddress("fd-exfil.attacker.com"))
        #expect(!LocalNetworkContext.isPrivateOrLocalAddress("fc2.com"))
        #expect(LocalNetworkContext.isPrivateOrLocalAddress("fd00::1"))
        #expect(LocalNetworkContext.isPrivateOrLocalAddress("fe80::1%en0"))
        #expect(LocalNetworkContext.isLoopbackAddress("::ffff:127.0.0.1"))

        #expect(AITrafficAnalyzer.cloudProvider(forHost: "api.openai.com.evil.com") == nil)
        #expect(AITrafficAnalyzer.cloudProvider(forHost: "evilollama.com") == nil)
        #expect(AITrafficAnalyzer.cloudProvider(forHost: "api.openai.com") == .openAI)
        #expect(AITrafficAnalyzer.cloudProvider(forHost: "registry.ollama.ai.") == .ollama)
        #expect(!AITrafficAnalyzer.isOfficialModelRegistry("evilollama.com"))

        let context = LocalNetworkContext(localAddresses: ["192.168.1.24"], gatewayAddresses: ["192.168.1.1"])
        let pkt = PacketSummary(
            number: 1, timeRelative: 1.0,
            source: "192.168.1.24", destination: "198.51.100.42",
            resolvedSource: "Your Mac", resolvedDestination: "fd-exfil.attacker.com",
            protocolName: "TLSv1.3", length: 200, info: "Client Hello",
            sourcePort: 50000, destinationPort: 443, tlsSNI: "fd-exfil.attacker.com",
            severity: .normal, category: .web, humanSummary: "TLS", processName: "ollama"
        )
        let story = ActivityStory(
            id: "tcp:0", title: "Your Mac → fd-exfil.attacker.com", subtitle: "ollama · HTTPS",
            protocolBadge: "HTTPS", packetNumbers: [1], totalBytes: 200,
            startTime: 1.0, endTime: 1.0, health: .normal, healthSummary: "Healthy",
            plainEnglishNarrative: "Outbound", isEncrypted: true, isPlaintextRisk: false,
            explainTopicKey: "HTTPS", displayFilter: "tcp.stream eq 0", processName: "ollama"
        )
        let report = AITrafficAnalyzer.analyze(packets: [pkt], stories: [story], localContext: context)
        #expect(report.unexpectedLocalEgressCount == 1)
    }

    @Test("Alerts redact URI secrets, ignore local hosts in trustedHosts, and anonymize compressed IPv6")
    func testAlertSecretRedactionTrustGuardAndIPv6Anonymization() {
        var detector = SuspiciousActivityDetector()
        let context = LocalNetworkContext(localAddresses: ["192.168.1.10"], gatewayAddresses: ["192.168.1.1"])
        let settings = AlertSettings(isEnabled: true, sensitivity: .strict, trustedHosts: ["192.168.1.10", "Your Mac"])

        let pkt = PacketSummary(
            number: 1, timeRelative: 1.0,
            source: "192.168.1.10", destination: "203.0.113.20",
            resolvedSource: "Your Mac", resolvedDestination: "legacy.example.com",
            protocolName: "HTTP", length: 200, info: "GET /login?token=mysecretvalue",
            sourcePort: 54000, destinationPort: 80,
            httpMethod: "GET", httpHost: "legacy.example.com", httpURI: "/login?token=mysecretvalue",
            severity: .caution, category: .web, humanSummary: "Unencrypted web request"
        )
        let (alerts, _) = detector.ingest(packets: [pkt], localContext: context, settings: settings)
        #expect(alerts.count == 1)
        #expect(!alerts[0].summary.contains("mysecretvalue"))
        #expect(!alerts[0].details.contains("mysecretvalue"))
        #expect(alerts[0].summary.contains("token=<redacted>"))

        let anon = ReportExporter.anonymizeAddresses(
            in: "src=::1 dst=fe80::1 peer=2606:4700:: mapped=::ffff:10.0.0.1 mac=aa:bb:cc:dd:ee:01 time=12:34:56"
        )
        #expect(!anon.contains("fe80::1"))
        #expect(!anon.contains("2606:4700::"))
        #expect(!anon.contains("::ffff:10.0.0.1"))
        #expect(anon.contains("2001:db8::1"))
        #expect(anon.contains("mac=aa:bb:cc:dd:ee:01"))
        #expect(anon.contains("time=12:34:56"))
    }

    @Test("AITraceProxyServer blocks DNS rebinding, rejects bad Content-Length, and decodes chunked bodies")
    func testAITraceProxyHardeningAndChunkedDecoding() {
        #expect(AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "127.0.0.1:8899")], boundPort: 8899))
        #expect(AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "localhost:8899")], boundPort: 8899))
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([], boundPort: 8899))
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "evil.example.com:8899")], boundPort: 8899))
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "127.0.0.1:8899"), ("Host", "evil.com")], boundPort: 8899))
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "127.0.0.1:8899"), ("Origin", "https://evil.com")], boundPort: 8899))
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "127.0.0.1:8899"), ("Sec-Fetch-Site", "cross-site")], boundPort: 8899))

        let overflow = AITraceProxyServer.parseContentLength(
            fromHeaderText: "POST /ollama/api/chat HTTP/1.1\r\nContent-Length: 9223372036854775807",
            headerEndOffset: 100,
            maxTotalBytes: 4096
        )
        #expect(overflow == .tooLarge)

        let negative = AITraceProxyServer.parseContentLength(
            fromHeaderText: "POST /ollama/api/chat HTTP/1.1\r\nContent-Length: -5",
            headerEndOffset: 100,
            maxTotalBytes: 4096
        )
        #expect(negative == .invalid)

        let smuggling = AITraceProxyServer.parseContentLength(
            fromHeaderText: "POST /ollama/api/chat HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 10",
            headerEndOffset: 100,
            maxTotalBytes: 4096
        )
        #expect(smuggling == .invalid)

        let chunkedHeader = AITraceProxyServer.parseContentLength(
            fromHeaderText: "POST /ollama/api/chat HTTP/1.1\r\nTransfer-Encoding: chunked",
            headerEndOffset: 100,
            maxTotalBytes: 4096
        )
        #expect(chunkedHeader == .chunked)

        let decoded = AITraceProxyServer.decodeChunkedBody(
            Data("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".utf8),
            maxBytes: 1024
        )
        #expect(decoded == Data("hello world".utf8))
        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "/gemini/v1\r\nX-Injected: 1") == nil)
    }

    @Test("HTTPSInspectionHelper shell-quotes curl snippets and WiresharkFilterHelper validates/escapes filters")
    func testShellQuotingAndFilterEscaping() {
        let snippet = HTTPSInspectionHelper.curlSnippet(
            keylogPath: "/tmp/a'b\"$(whoami).log",
            url: "https://example.com/`id`"
        )
        #expect(snippet.contains("SSLKEYLOGFILE='/tmp/a'\\''b\"$(whoami).log'"))
        #expect(snippet.contains("curl -i 'https://example.com/`id`'"))

        #expect(WiresharkFilterHelper.hostFilter("foo:bar", direction: .addr) == nil)
        #expect(WiresharkFilterHelper.hostFilter("2001:db8::1", direction: .addr) == "ipv6.addr == 2001:db8::1")
        #expect(WiresharkFilterHelper.escapeFilterString("a\"b\\c\nd") == "a\\\"b\\\\c d")
    }
}
