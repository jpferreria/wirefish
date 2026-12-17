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
}
