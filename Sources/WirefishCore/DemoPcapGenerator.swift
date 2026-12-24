import Foundation

/// Selectable built-in learning scenarios so beginners can explore real-world
/// network problems safely with zero privileges.
public enum DemoScenario: String, Sendable, Hashable, CaseIterable, Identifiable {
    case allInOne
    case flakyWiFi
    case firewallBlocked
    case unencryptedLogin
    case aiAndMCP

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .allInOne: return "All-in-One Guided Tour"
        case .flakyWiFi: return "Flaky Wi-Fi & Packet Loss"
        case .firewallBlocked: return "Blocked Port & Port Scan"
        case .unencryptedLogin: return "Unencrypted Login Risk"
        case .aiAndMCP: return "AI & MCP Agent Trace"
        }
    }

    public var subtitle: String {
        switch self {
        case .allInOne: return "ARP, DNS, HTTPS, HTTP, NXDOMAIN, Retry, RST, and Ping"
        case .flakyWiFi: return "Slow 220ms handshake with TCP retransmissions and duplicate ACKs"
        case .firewallBlocked: return "NXDOMAIN error, RST rejection, and an 8-port scan sweep"
        case .unencryptedLogin: return "Plaintext HTTP POST login, Authorization header, and Telnet (23)"
        case .aiAndMCP: return "Ollama chat + tool call, MCP tools/call, Gemini API, registry & key leak"
        }
    }

    public var symbolName: String {
        switch self {
        case .allInOne: return "sparkles"
        case .flakyWiFi: return "wifi.exclamationmark"
        case .firewallBlocked: return "shield.slash"
        case .unencryptedLogin: return "lock.open.trianglebadge.exclamationmark"
        case .aiAndMCP: return "brain"
        }
    }
}

/// Pure-Swift binary `.pcap` generator producing valid multi-protocol captures
/// so beginners can explore Wirefish immediately with zero privileges or network side effects.
public enum DemoPcapGenerator {
    public static func generateDemoCapture(at fileURL: URL) throws {
        try generateScenario(.allInOne, at: fileURL)
    }

    public static func generateScenario(_ scenario: DemoScenario, at fileURL: URL) throws {
        switch scenario {
        case .allInOne:
            try writeAllInOneCapture(at: fileURL)
        case .flakyWiFi:
            try writeFlakyWiFiCapture(at: fileURL)
        case .firewallBlocked:
            try writeFirewallBlockedCapture(at: fileURL)
        case .unencryptedLogin:
            try writeUnencryptedLoginCapture(at: fileURL)
        case .aiAndMCP:
            try writeAIAndMCPCapture(at: fileURL)
        }
    }

    private static func writeAllInOneCapture(at fileURL: URL) throws {
        var builder = PcapWriter()

        let macClient: [UInt8] = [0x2C, 0xCA, 0x16, 0x43, 0x88, 0xE0]
        let macRouter: [UInt8] = [0xA4, 0x2B, 0xB0, 0x11, 0x22, 0x33]
        let macBroadcast: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]

        let ipClient: [UInt8] = [192, 168, 1, 24]
        let ipRouter: [UInt8] = [192, 168, 1, 1]
        let ipGithub: [UInt8] = [140, 82, 114, 6]
        let ipLegacy: [UInt8] = [192, 168, 1, 50]
        let ipBroken: [UInt8] = [198, 51, 100, 42]
        let ipCloudflare: [UInt8] = [1, 1, 1, 1]

        // 1-2. ARP discovery: Your Mac <-> Router
        builder.append(
            timestampOffsetUs: 0,
            frame: arpFrame(
                srcMac: macClient,
                dstMac: macBroadcast,
                opcode: 1,
                senderMac: macClient,
                senderIP: ipClient,
                targetMac: [0, 0, 0, 0, 0, 0],
                targetIP: ipRouter
            )
        )
        builder.append(
            timestampOffsetUs: 1_800,
            frame: arpFrame(
                srcMac: macRouter,
                dstMac: macClient,
                opcode: 2,
                senderMac: macRouter,
                senderIP: ipRouter,
                targetMac: macClient,
                targetIP: ipClient
            )
        )

        // 3-4. DNS lookup for api.github.com -> 140.82.114.6 (Healthy)
        builder.append(
            timestampOffsetUs: 12_000,
            frame: udpFrame(
                srcMac: macClient, dstMac: macRouter,
                srcIP: ipClient, dstIP: ipRouter,
                srcPort: 54120, dstPort: 53,
                payload: dnsQuery(txId: 0x4A11, domain: "api.github.com")
            )
        )
        builder.append(
            timestampOffsetUs: 29_000,
            frame: udpFrame(
                srcMac: macRouter, dstMac: macClient,
                srcIP: ipRouter, dstIP: ipClient,
                srcPort: 53, dstPort: 54120,
                payload: dnsResponseA(txId: 0x4A11, domain: "api.github.com", answerIP: ipGithub)
            )
        )

        // 5-10. Healthy HTTPS/TLS 1.3 connection to api.github.com:443
        let ghClientPort: UInt16 = 54121
        let tlsHello = tlsClientHello(serverName: "api.github.com")
        let tlsAppData = tlsApplicationData(length: 48)
        let ghSeqStart: UInt32 = 100_000
        let ghSrvStart: UInt32 = 200_000

        builder.append(timestampOffsetUs: 32_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipGithub,
            srcPort: ghClientPort, dstPort: 443, seq: ghSeqStart, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 54_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipGithub, dstIP: ipClient,
            srcPort: 443, dstPort: ghClientPort, seq: ghSrvStart, ack: ghSeqStart + 1, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 55_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipGithub,
            srcPort: ghClientPort, dstPort: 443, seq: ghSeqStart + 1, ack: ghSrvStart + 1, flags: 0x10
        ))
        builder.append(timestampOffsetUs: 58_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipGithub,
            srcPort: ghClientPort, dstPort: 443, seq: ghSeqStart + 1, ack: ghSrvStart + 1, flags: 0x18,
            payload: tlsHello
        ))
        builder.append(timestampOffsetUs: 86_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipGithub, dstIP: ipClient,
            srcPort: 443, dstPort: ghClientPort, seq: ghSrvStart + 1, ack: ghSeqStart + 1 + UInt32(tlsHello.count), flags: 0x18,
            payload: tlsAppData
        ))
        builder.append(timestampOffsetUs: 120_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipGithub,
            srcPort: ghClientPort, dstPort: 443, seq: ghSeqStart + 1 + UInt32(tlsHello.count), ack: ghSrvStart + 1 + UInt32(tlsAppData.count), flags: 0x11
        ))

        // 11-14. Unencrypted HTTP traffic to legacy-portal.local:80 (Caution)
        let httpPort: UInt16 = 54122
        let httpReq = Array("GET /login?user=alex HTTP/1.1\r\nHost: legacy-portal.local\r\nUser-Agent: WirefishDemo/1.0\r\n\r\n".utf8)
        let httpResp = Array("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 16\r\n\r\nWelcome back!\r\n!".utf8)

        builder.append(timestampOffsetUs: 180_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipLegacy,
            srcPort: httpPort, dstPort: 80, seq: 300_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 182_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipLegacy, dstIP: ipClient,
            srcPort: 80, dstPort: httpPort, seq: 400_000, ack: 300_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 184_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipLegacy,
            srcPort: httpPort, dstPort: 80, seq: 300_001, ack: 400_001, flags: 0x18,
            payload: httpReq
        ))
        builder.append(timestampOffsetUs: 192_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipLegacy, dstIP: ipClient,
            srcPort: 80, dstPort: httpPort, seq: 400_001, ack: 300_001 + UInt32(httpReq.count), flags: 0x18,
            payload: httpResp
        ))

        // 15-16. Failed DNS lookup (NXDOMAIN) for typo-domain.invalid (Error)
        builder.append(timestampOffsetUs: 240_000, frame: udpFrame(
            srcMac: macClient, dstMac: macRouter,
            srcIP: ipClient, dstIP: ipRouter,
            srcPort: 54123, dstPort: 53,
            payload: dnsQuery(txId: 0x7B22, domain: "typo-domain.invalid")
        ))
        builder.append(timestampOffsetUs: 265_000, frame: udpFrame(
            srcMac: macRouter, dstMac: macClient,
            srcIP: ipRouter, dstIP: ipClient,
            srcPort: 53, dstPort: 54123,
            payload: dnsResponseNXDomain(txId: 0x7B22, domain: "typo-domain.invalid")
        ))

        // 17-21. Troubled TCP connection to 198.51.100.42:8443 (Retransmission + RST)
        let badPort: UInt16 = 54124
        let probeData = Array("HELLO".utf8)
        builder.append(timestampOffsetUs: 310_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipBroken,
            srcPort: badPort, dstPort: 8443, seq: 500_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 345_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipBroken, dstIP: ipClient,
            srcPort: 8443, dstPort: badPort, seq: 600_000, ack: 500_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 346_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipBroken,
            srcPort: badPort, dstPort: 8443, seq: 500_001, ack: 600_001, flags: 0x18,
            payload: probeData
        ))
        // Retransmission (identical seq & payload)
        builder.append(timestampOffsetUs: 580_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipBroken,
            srcPort: badPort, dstPort: 8443, seq: 500_001, ack: 600_001, flags: 0x18,
            payload: probeData
        ))
        // Server resets connection
        builder.append(timestampOffsetUs: 615_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipBroken, dstIP: ipClient,
            srcPort: 8443, dstPort: badPort, seq: 600_001, ack: 500_006, flags: 0x14
        ))

        // 22-23. ICMP Ping to 1.1.1.1
        builder.append(timestampOffsetUs: 700_000, frame: icmpEchoFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipCloudflare,
            isReply: false, identifier: 0x1234, sequence: 1
        ))
        builder.append(timestampOffsetUs: 714_000, frame: icmpEchoFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipCloudflare, dstIP: ipClient,
            isReply: true, identifier: 0x1234, sequence: 1
        ))

        let parentDir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        try builder.data.write(to: fileURL)
    }

    private static func writeFlakyWiFiCapture(at fileURL: URL) throws {
        var builder = PcapWriter()
        let macClient: [UInt8] = [0x2C, 0xCA, 0x16, 0x43, 0x88, 0xE0]
        let macRouter: [UInt8] = [0xA4, 0x2B, 0xB0, 0x11, 0x22, 0x33]
        let ipClient: [UInt8] = [192, 168, 1, 24]
        let ipRouter: [UInt8] = [192, 168, 1, 1]
        let ipStream: [UInt8] = [203, 0, 113, 88]
        let cPort: UInt16 = 55100

        // DNS lookup for stream.example.net (45ms)
        builder.append(timestampOffsetUs: 0, frame: udpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipRouter,
            srcPort: 55099, dstPort: 53, payload: dnsQuery(txId: 0x3101, domain: "stream.example.net")
        ))
        builder.append(timestampOffsetUs: 45_000, frame: udpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipRouter, dstIP: ipClient,
            srcPort: 53, dstPort: 55099, payload: dnsResponseA(txId: 0x3101, domain: "stream.example.net", answerIP: ipStream)
        ))

        // Slow 220ms TCP handshake
        builder.append(timestampOffsetUs: 50_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipStream,
            srcPort: cPort, dstPort: 443, seq: 10_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 270_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipStream, dstIP: ipClient,
            srcPort: 443, dstPort: cPort, seq: 20_000, ack: 10_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 272_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipStream,
            srcPort: cPort, dstPort: 443, seq: 10_001, ack: 20_001, flags: 0x10
        ))

        // TLS ClientHello
        let hello = tlsClientHello(serverName: "stream.example.net")
        builder.append(timestampOffsetUs: 275_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipStream,
            srcPort: cPort, dstPort: 443, seq: 10_001, ack: 20_001, flags: 0x18, payload: hello
        ))
        // Repeated retransmissions of the same segment
        let cNextSeq = 10_001 + UInt32(hello.count)
        let chunk = Array(repeating: UInt8(0x42), count: 24)
        builder.append(timestampOffsetUs: 320_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipStream,
            srcPort: cPort, dstPort: 443, seq: cNextSeq, ack: 20_001, flags: 0x18, payload: chunk
        ))
        builder.append(timestampOffsetUs: 540_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipStream,
            srcPort: cPort, dstPort: 443, seq: cNextSeq, ack: 20_001, flags: 0x18, payload: chunk
        ))
        builder.append(timestampOffsetUs: 760_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipStream,
            srcPort: cPort, dstPort: 443, seq: cNextSeq, ack: 20_001, flags: 0x18, payload: chunk
        ))
        // Duplicate ACKs from server signaling a gap
        let dupAck = tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipStream, dstIP: ipClient,
            srcPort: 443, dstPort: cPort, seq: 20_001, ack: cNextSeq, flags: 0x10
        )
        builder.append(timestampOffsetUs: 800_000, frame: dupAck)
        builder.append(timestampOffsetUs: 810_000, frame: dupAck)
        builder.append(timestampOffsetUs: 820_000, frame: dupAck)
        // Finally recovers with TLS app data
        builder.append(timestampOffsetUs: 860_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipStream, dstIP: ipClient,
            srcPort: 443, dstPort: cPort, seq: 20_001, ack: cNextSeq + UInt32(chunk.count), flags: 0x18,
            payload: tlsApplicationData(length: 40)
        ))

        let parentDir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        try builder.data.write(to: fileURL)
    }

    private static func writeFirewallBlockedCapture(at fileURL: URL) throws {
        var builder = PcapWriter()
        let macClient: [UInt8] = [0x2C, 0xCA, 0x16, 0x43, 0x88, 0xE0]
        let macScanner: [UInt8] = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]
        let macRouter: [UInt8] = [0xA4, 0x2B, 0xB0, 0x11, 0x22, 0x33]
        let ipClient: [UInt8] = [192, 168, 1, 24]
        let ipScanner: [UInt8] = [192, 168, 1, 99]
        let ipRouter: [UInt8] = [192, 168, 1, 1]
        let ipBlocked: [UInt8] = [198, 51, 100, 77]

        // 1-2. NXDOMAIN lookup
        builder.append(timestampOffsetUs: 0, frame: udpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipRouter,
            srcPort: 56001, dstPort: 53, payload: dnsQuery(txId: 0x8821, domain: "blocked-service.invalid")
        ))
        builder.append(timestampOffsetUs: 18_000, frame: udpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipRouter, dstIP: ipClient,
            srcPort: 53, dstPort: 56001, payload: dnsResponseNXDomain(txId: 0x8821, domain: "blocked-service.invalid")
        ))

        // 3-4. Firewall immediate TCP RST rejection
        builder.append(timestampOffsetUs: 60_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipBlocked,
            srcPort: 56010, dstPort: 8443, seq: 1_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 75_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipBlocked, dstIP: ipClient,
            srcPort: 8443, dstPort: 56010, seq: 0, ack: 1_001, flags: 0x14
        ))

        // 5-13. Simulated 9-port LAN scan from 192.168.1.99
        let targetPorts: [UInt16] = [22, 80, 139, 443, 445, 3306, 5432, 6379, 8080]
        for (i, port) in targetPorts.enumerated() {
            let offset = UInt32(150_000 + i * 25_000)
            builder.append(timestampOffsetUs: offset, frame: tcpFrame(
                srcMac: macScanner, dstMac: macClient, srcIP: ipScanner, dstIP: ipClient,
                srcPort: 45_000 + UInt16(i), dstPort: port, seq: 90_000 + UInt32(i), ack: 0, flags: 0x02
            ))
            builder.append(timestampOffsetUs: offset + 2_000, frame: tcpFrame(
                srcMac: macClient, dstMac: macScanner, srcIP: ipClient, dstIP: ipScanner,
                srcPort: port, dstPort: 45_000 + UInt16(i), seq: 0, ack: 90_001 + UInt32(i), flags: 0x14
            ))
        }

        let parentDir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        try builder.data.write(to: fileURL)
    }

    private static func writeUnencryptedLoginCapture(at fileURL: URL) throws {
        var builder = PcapWriter()
        let macClient: [UInt8] = [0x2C, 0xCA, 0x16, 0x43, 0x88, 0xE0]
        let macRouter: [UInt8] = [0xA4, 0x2B, 0xB0, 0x11, 0x22, 0x33]
        let ipClient: [UInt8] = [192, 168, 1, 24]
        let ipPortal: [UInt8] = [203, 0, 113, 25]
        let cPort: UInt16 = 57200

        let postBody = "username=demo&password=not-a-real-password"
        let httpPost = Array("POST /login HTTP/1.1\r\nHost: legacy-admin.example.com\r\nAuthorization: Basic ZGVtbzpwYXNz\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: \(postBody.utf8.count)\r\n\r\n\(postBody)".utf8)
        let httpOK = Array("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nLogged in".utf8)

        builder.append(timestampOffsetUs: 0, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipPortal,
            srcPort: cPort, dstPort: 80, seq: 70_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 15_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipPortal, dstIP: ipClient,
            srcPort: 80, dstPort: cPort, seq: 80_000, ack: 70_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 18_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipPortal,
            srcPort: cPort, dstPort: 80, seq: 70_001, ack: 80_001, flags: 0x18, payload: httpPost
        ))
        builder.append(timestampOffsetUs: 38_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipPortal, dstIP: ipClient,
            srcPort: 80, dstPort: cPort, seq: 80_001, ack: 70_001 + UInt32(httpPost.count), flags: 0x18, payload: httpOK
        ))

        // Risky legacy Telnet (port 23) attempt
        builder.append(timestampOffsetUs: 100_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipPortal,
            srcPort: 57201, dstPort: 23, seq: 90_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 118_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipPortal, dstIP: ipClient,
            srcPort: 23, dstPort: 57201, seq: 0, ack: 90_001, flags: 0x14
        ))

        let parentDir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        try builder.data.write(to: fileURL)
    }

    private static func writeAIAndMCPCapture(at fileURL: URL) throws {
        var builder = PcapWriter()
        let macClient: [UInt8] = [0x2C, 0xCA, 0x16, 0x43, 0x88, 0xE0]
        let macRouter: [UInt8] = [0xA4, 0x2B, 0xB0, 0x11, 0x22, 0x33]
        let macLoop: [UInt8] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01]

        let ipLoop: [UInt8] = [127, 0, 0, 1]
        let ipClient: [UInt8] = [192, 168, 1, 24]
        let ipRouter: [UInt8] = [192, 168, 1, 1]
        let ipGemini: [UInt8] = [142, 250, 190, 42]
        let ipOllamaReg: [UInt8] = [34, 120, 132, 10]
        let ipInsecureAI: [UInt8] = [203, 0, 113, 55]

        // 1. Local Ollama /api/chat (port 11434) with model llama3.2 & tool_calls response
        let ollamaReqBody = #"{"model":"llama3.2","messages":[{"role":"user","content":"Check weather"}]}"#
        let ollamaRespBody = #"{"model":"llama3.2","message":{"role":"assistant","tool_calls":[{"function":{"name":"get_weather","arguments":{"city":"SF"}}}]}}"#
        let ollamaReq = Array("POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\nContent-Length: \(ollamaReqBody.utf8.count)\r\n\r\n\(ollamaReqBody)".utf8)
        let ollamaResp = Array("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(ollamaRespBody.utf8.count)\r\n\r\n\(ollamaRespBody)".utf8)

        builder.append(timestampOffsetUs: 0, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 58100, dstPort: 11434, seq: 1_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 1_000, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 11434, dstPort: 58100, seq: 2_000, ack: 1_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 2_000, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 58100, dstPort: 11434, seq: 1_001, ack: 2_001, flags: 0x18, payload: ollamaReq
        ))
        builder.append(timestampOffsetUs: 42_000, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 11434, dstPort: 58100, seq: 2_001, ack: 1_001 + UInt32(ollamaReq.count), flags: 0x18, payload: ollamaResp
        ))

        // 2. Local MCP /mcp JSON-RPC 2.0 tools/call (search_issues)
        let mcpReqBody = #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_issues","arguments":{"q":"timeout"}}}"#
        let mcpRespBody = #"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Found 2 issues"}]}}"#
        let mcpReq = Array("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:3001\r\nContent-Type: application/json\r\nContent-Length: \(mcpReqBody.utf8.count)\r\n\r\n\(mcpReqBody)".utf8)
        let mcpResp = Array("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(mcpRespBody.utf8.count)\r\n\r\n\(mcpRespBody)".utf8)

        builder.append(timestampOffsetUs: 60_000, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 58101, dstPort: 3001, seq: 5_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 61_000, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 3001, dstPort: 58101, seq: 6_000, ack: 5_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 62_000, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 58101, dstPort: 3001, seq: 5_001, ack: 6_001, flags: 0x18, payload: mcpReq
        ))
        builder.append(timestampOffsetUs: 88_000, frame: tcpFrame(
            srcMac: macLoop, dstMac: macLoop, srcIP: ipLoop, dstIP: ipLoop,
            srcPort: 3001, dstPort: 58101, seq: 6_001, ack: 5_001 + UInt32(mcpReq.count), flags: 0x18, payload: mcpResp
        ))

        // 3. Google Gemini DNS + TLS Client Hello
        builder.append(timestampOffsetUs: 110_000, frame: udpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipRouter,
            srcPort: 58110, dstPort: 53,
            payload: dnsQuery(txId: 0x5101, domain: "generativelanguage.googleapis.com")
        ))
        builder.append(timestampOffsetUs: 122_000, frame: udpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipRouter, dstIP: ipClient,
            srcPort: 53, dstPort: 58110,
            payload: dnsResponseA(txId: 0x5101, domain: "generativelanguage.googleapis.com", answerIP: ipGemini)
        ))
        builder.append(timestampOffsetUs: 125_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipGemini,
            srcPort: 58120, dstPort: 443, seq: 10_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 140_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipGemini, dstIP: ipClient,
            srcPort: 443, dstPort: 58120, seq: 20_000, ack: 10_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 145_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipGemini,
            srcPort: 58120, dstPort: 443, seq: 10_001, ack: 20_001, flags: 0x18,
            payload: tlsClientHello(serverName: "generativelanguage.googleapis.com")
        ))

        // 4. Ollama Registry DNS + TLS Client Hello
        builder.append(timestampOffsetUs: 200_000, frame: udpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipRouter,
            srcPort: 58130, dstPort: 53,
            payload: dnsQuery(txId: 0x5102, domain: "registry.ollama.ai")
        ))
        builder.append(timestampOffsetUs: 215_000, frame: udpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipRouter, dstIP: ipClient,
            srcPort: 53, dstPort: 58130,
            payload: dnsResponseA(txId: 0x5102, domain: "registry.ollama.ai", answerIP: ipOllamaReg)
        ))
        builder.append(timestampOffsetUs: 220_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipOllamaReg,
            srcPort: 58140, dstPort: 443, seq: 30_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 235_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipOllamaReg, dstIP: ipClient,
            srcPort: 443, dstPort: 58140, seq: 40_000, ack: 30_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 240_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipOllamaReg,
            srcPort: 58140, dstPort: 443, seq: 30_001, ack: 40_001, flags: 0x18,
            payload: tlsClientHello(serverName: "registry.ollama.ai")
        ))

        // 5. Plaintext external AI API key risk (HTTP + Authorization)
        let badBody = #"{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}"#
        let badReq = Array("POST /v1/chat/completions HTTP/1.1\r\nHost: 203.0.113.55\r\nAuthorization: Bearer demo-redacted\r\nContent-Type: application/json\r\nContent-Length: \(badBody.utf8.count)\r\n\r\n\(badBody)".utf8)
        let badResp = Array("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".utf8)

        builder.append(timestampOffsetUs: 300_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipInsecureAI,
            srcPort: 58150, dstPort: 80, seq: 50_000, ack: 0, flags: 0x02
        ))
        builder.append(timestampOffsetUs: 315_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipInsecureAI, dstIP: ipClient,
            srcPort: 80, dstPort: 58150, seq: 60_000, ack: 50_001, flags: 0x12
        ))
        builder.append(timestampOffsetUs: 318_000, frame: tcpFrame(
            srcMac: macClient, dstMac: macRouter, srcIP: ipClient, dstIP: ipInsecureAI,
            srcPort: 58150, dstPort: 80, seq: 50_001, ack: 60_001, flags: 0x18, payload: badReq
        ))
        builder.append(timestampOffsetUs: 345_000, frame: tcpFrame(
            srcMac: macRouter, dstMac: macClient, srcIP: ipInsecureAI, dstIP: ipClient,
            srcPort: 80, dstPort: 58150, seq: 60_001, ack: 50_001 + UInt32(badReq.count), flags: 0x18, payload: badResp
        ))

        let parentDir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        try builder.data.write(to: fileURL)
    }

    // MARK: - Low-Level Binary Packet Builders

    private struct PcapWriter {
        var data = Data()
        private let baseSeconds: UInt32 = 1_765_900_000

        init() {
            appendLE32(0xA1B2C3D4) // magic
            appendLE16(2)          // major version
            appendLE16(4)          // minor version
            appendLE32(0)          // thiszone
            appendLE32(0)          // sigfigs
            appendLE32(65535)      // snaplen
            appendLE32(1)          // LINKTYPE_ETHERNET
        }

        mutating func append(timestampOffsetUs: UInt32, frame: [UInt8]) {
            let sec = baseSeconds + timestampOffsetUs / 1_000_000
            let usec = timestampOffsetUs % 1_000_000
            let len = UInt32(frame.count)
            appendLE32(sec)
            appendLE32(usec)
            appendLE32(len)
            appendLE32(len)
            data.append(contentsOf: frame)
        }

        private mutating func appendLE32(_ v: UInt32) {
            var le = v.littleEndian
            data.append(Data(bytes: &le, count: 4))
        }

        private mutating func appendLE16(_ v: UInt16) {
            var le = v.littleEndian
            data.append(Data(bytes: &le, count: 2))
        }
    }

    private static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var idx = 0
        while idx + 1 < bytes.count {
            sum += UInt32(bytes[idx]) << 8 | UInt32(bytes[idx + 1])
            idx += 2
        }
        if idx < bytes.count {
            sum += UInt32(bytes[idx]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }

    private static func ethernetHeader(src: [UInt8], dst: [UInt8], etherType: UInt16) -> [UInt8] {
        dst + src + [UInt8(etherType >> 8), UInt8(etherType & 0xFF)]
    }

    private static func ipv4Frame(
        srcMac: [UInt8],
        dstMac: [UInt8],
        srcIP: [UInt8],
        dstIP: [UInt8],
        protocolNum: UInt8,
        payload: [UInt8]
    ) -> [UInt8] {
        let totalLen = UInt16(20 + payload.count)
        var hdr: [UInt8] = [
            0x45, 0x00,
            UInt8(totalLen >> 8), UInt8(totalLen & 0xFF),
            0x12, 0x34, 0x40, 0x00,
            64, protocolNum,
            0x00, 0x00
        ] + srcIP + dstIP
        let ck = checksum(hdr)
        hdr[10] = UInt8(ck >> 8)
        hdr[11] = UInt8(ck & 0xFF)
        return ethernetHeader(src: srcMac, dst: dstMac, etherType: 0x0800) + hdr + payload
    }

    private static func arpFrame(
        srcMac: [UInt8],
        dstMac: [UInt8],
        opcode: UInt16,
        senderMac: [UInt8],
        senderIP: [UInt8],
        targetMac: [UInt8],
        targetIP: [UInt8]
    ) -> [UInt8] {
        let arpPayload: [UInt8] = [
            0x00, 0x01, // Ethernet
            0x08, 0x00, // IPv4
            6, 4,       // Hardware len, proto len
            UInt8(opcode >> 8), UInt8(opcode & 0xFF)
        ] + senderMac + senderIP + targetMac + targetIP
        return ethernetHeader(src: srcMac, dst: dstMac, etherType: 0x0806) + arpPayload
    }

    private static func udpFrame(
        srcMac: [UInt8],
        dstMac: [UInt8],
        srcIP: [UInt8],
        dstIP: [UInt8],
        srcPort: UInt16,
        dstPort: UInt16,
        payload: [UInt8]
    ) -> [UInt8] {
        let udpLen = UInt16(8 + payload.count)
        var udp: [UInt8] = [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
            UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            UInt8(udpLen >> 8), UInt8(udpLen & 0xFF),
            0x00, 0x00
        ]
        let pseudo: [UInt8] = srcIP + dstIP + [0x00, 17, UInt8(udpLen >> 8), UInt8(udpLen & 0xFF)]
        let ck = checksum(pseudo + udp + payload)
        udp[6] = UInt8(ck >> 8)
        udp[7] = UInt8(ck & 0xFF)
        return ipv4Frame(srcMac: srcMac, dstMac: dstMac, srcIP: srcIP, dstIP: dstIP, protocolNum: 17, payload: udp + payload)
    }

    private static func tcpFrame(
        srcMac: [UInt8],
        dstMac: [UInt8],
        srcIP: [UInt8],
        dstIP: [UInt8],
        srcPort: UInt16,
        dstPort: UInt16,
        seq: UInt32,
        ack: UInt32,
        flags: UInt8,
        payload: [UInt8] = []
    ) -> [UInt8] {
        var tcp: [UInt8] = [
            UInt8(srcPort >> 8), UInt8(srcPort & 0xFF),
            UInt8(dstPort >> 8), UInt8(dstPort & 0xFF),
            UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF), UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
            UInt8((ack >> 24) & 0xFF), UInt8((ack >> 16) & 0xFF), UInt8((ack >> 8) & 0xFF), UInt8(ack & 0xFF),
            0x50, flags,
            0xFF, 0xFF,
            0x00, 0x00,
            0x00, 0x00
        ]
        let tcpLen = UInt16(tcp.count + payload.count)
        let pseudo: [UInt8] = srcIP + dstIP + [0x00, 6, UInt8(tcpLen >> 8), UInt8(tcpLen & 0xFF)]
        let ck = checksum(pseudo + tcp + payload)
        tcp[16] = UInt8(ck >> 8)
        tcp[17] = UInt8(ck & 0xFF)
        return ipv4Frame(srcMac: srcMac, dstMac: dstMac, srcIP: srcIP, dstIP: dstIP, protocolNum: 6, payload: tcp + payload)
    }

    private static func icmpEchoFrame(
        srcMac: [UInt8],
        dstMac: [UInt8],
        srcIP: [UInt8],
        dstIP: [UInt8],
        isReply: Bool,
        identifier: UInt16,
        sequence: UInt16
    ) -> [UInt8] {
        let typeByte: UInt8 = isReply ? 0 : 8
        let payload = Array("WirefishPing".utf8)
        var icmp: [UInt8] = [
            typeByte, 0x00,
            0x00, 0x00,
            UInt8(identifier >> 8), UInt8(identifier & 0xFF),
            UInt8(sequence >> 8), UInt8(sequence & 0xFF)
        ] + payload
        let ck = checksum(icmp)
        icmp[2] = UInt8(ck >> 8)
        icmp[3] = UInt8(ck & 0xFF)
        return ipv4Frame(srcMac: srcMac, dstMac: dstMac, srcIP: srcIP, dstIP: dstIP, protocolNum: 1, payload: icmp)
    }

    private static func encodeDNSName(_ domain: String) -> [UInt8] {
        var out: [UInt8] = []
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            out.append(UInt8(bytes.count))
            out.append(contentsOf: bytes)
        }
        out.append(0)
        return out
    }

    private static func dnsQuery(txId: UInt16, domain: String) -> [UInt8] {
        let qname = encodeDNSName(domain)
        return [
            UInt8(txId >> 8), UInt8(txId & 0xFF),
            0x01, 0x00, // standard query, recursion desired
            0x00, 0x01, // 1 question
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        ] + qname + [0x00, 0x01, 0x00, 0x01] // QTYPE A, QCLASS IN
    }

    private static func dnsResponseA(txId: UInt16, domain: String, answerIP: [UInt8]) -> [UInt8] {
        let qname = encodeDNSName(domain)
        return [
            UInt8(txId >> 8), UInt8(txId & 0xFF),
            0x81, 0x80, // response, no error
            0x00, 0x01, // 1 question
            0x00, 0x01, // 1 answer
            0x00, 0x00,
            0x00, 0x00
        ] + qname + [0x00, 0x01, 0x00, 0x01] + [
            0xC0, 0x0C, // pointer to query name
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x01, 0x2C, // TTL 300s
            0x00, 0x04
        ] + answerIP
    }

    private static func dnsResponseNXDomain(txId: UInt16, domain: String) -> [UInt8] {
        let qname = encodeDNSName(domain)
        return [
            UInt8(txId >> 8), UInt8(txId & 0xFF),
            0x81, 0x83, // response, rcode 3 = NXDOMAIN
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00
        ] + qname + [0x00, 0x01, 0x00, 0x01]
    }

    private static func tlsClientHello(serverName: String) -> [UInt8] {
        let sniBytes = Array(serverName.utf8)
        let sniListLen = UInt16(3 + sniBytes.count)
        let sniExtDataLen = UInt16(2 + Int(sniListLen))
        let sniExtension: [UInt8] = [
            0x00, 0x00, // extension: server_name
            UInt8(sniExtDataLen >> 8), UInt8(sniExtDataLen & 0xFF),
            UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF),
            0x00, // host_name
            UInt8(sniBytes.count >> 8), UInt8(sniBytes.count & 0xFF)
        ] + sniBytes

        // supported_versions extension advertising TLS 1.3 (0x0304)
        let supportedVersionsExt: [UInt8] = [
            0x00, 0x2B,
            0x00, 0x03,
            0x02,
            0x03, 0x04
        ]

        let extensions = sniExtension + supportedVersionsExt
        let extLen = UInt16(extensions.count)

        let randomBytes = [UInt8](repeating: 0xAA, count: 32)
        let cipherSuites: [UInt8] = [
            0x00, 0x04,
            0x13, 0x01, // TLS_AES_128_GCM_SHA256
            0x13, 0x02  // TLS_AES_256_GCM_SHA384
        ]

        let clientHelloBody: [UInt8] = [
            0x03, 0x03 // legacy version TLS 1.2
        ] + randomBytes + [
            0x00 // session id length 0
        ] + cipherSuites + [
            0x01, 0x00, // compression methods: null
            UInt8(extLen >> 8), UInt8(extLen & 0xFF)
        ] + extensions

        let hsLen = clientHelloBody.count
        let handshake: [UInt8] = [
            0x01, // Client Hello
            UInt8((hsLen >> 16) & 0xFF), UInt8((hsLen >> 8) & 0xFF), UInt8(hsLen & 0xFF)
        ] + clientHelloBody

        let recLen = UInt16(handshake.count)
        return [
            0x16,       // TLS Handshake record
            0x03, 0x01, // TLS 1.0 record layer version
            UInt8(recLen >> 8), UInt8(recLen & 0xFF)
        ] + handshake
    }

    private static func tlsApplicationData(length: Int) -> [UInt8] {
        let len = UInt16(length)
        return [
            0x17,       // Application Data
            0x03, 0x03, // TLS 1.2 record header
            UInt8(len >> 8), UInt8(len & 0xFF)
        ] + [UInt8](repeating: 0x5A, count: length)
    }
}
