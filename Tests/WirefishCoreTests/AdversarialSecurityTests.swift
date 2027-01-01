import Darwin
import Foundation
import Network
import Testing
@testable import WirefishCore

@Suite("Adversarial Security & Quality Suite")
struct AdversarialSecurityTests {

    @Test("AITraceProxyServer rejects adversarial HTTP requests over live loopback socket")
    func testProxyLiveSocketAdversarialRequests() async throws {
        let proxy = AITraceProxyServer()
        let (port, _) = try await proxy.start(port: 0)
        defer { Task { await proxy.stop() } }

        let cases: [(name: String, raw: String, expectedPrefix: String)] = [
            ("Missing Host header", "GET /gemini/v1 HTTP/1.1\r\n\r\n", "HTTP/1.1 403"),
            ("DNS rebinding Host", "GET /ollama/api/tags HTTP/1.1\r\nHost: evil.attacker.com:\(port)\r\n\r\n", "HTTP/1.1 403"),
            ("Duplicate Host header", "GET /ollama/api/tags HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nHost: evil.com\r\n\r\n", "HTTP/1.1 403"),
            ("Cross-site Origin", "GET /ollama/api/tags HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nOrigin: https://evil.com\r\n\r\n", "HTTP/1.1 403"),
            ("Null Origin", "GET /ollama/api/tags HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nOrigin: null\r\n\r\n", "HTTP/1.1 403"),
            ("Cross-site Sec-Fetch-Site", "GET /ollama/api/tags HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nSec-Fetch-Site: cross-site\r\n\r\n", "HTTP/1.1 403"),
            ("Unknown prefix traversal", "GET /etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n", "HTTP/1.1 404"),
            ("Oversized Content-Length", "POST /ollama/api/chat HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nContent-Length: 99999999\r\n\r\n", "HTTP/1.1 413"),
            ("TE + CL smuggling", "POST /ollama/api/chat HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello", "HTTP/1.1 400")
        ]

        for testCase in cases {
            let response = try await sendRawHTTP(port: port, payload: Data(testCase.raw.utf8))
            let matched = response.hasPrefix(testCase.expectedPrefix)
            #expect(matched, "Case '\(testCase.name)' expected '\(testCase.expectedPrefix)', got '\(response.prefix(40))'")
        }
    }

    @Test("AITraceProxyServer resists URL authority confusion, header injection, and malformed chunked encodings")
    func testProxyParserAndChunkedDecoderAdversarialInputs() {
        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "/gemini@evil.com") == nil)
        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "/openai\r\nHost: evil.com") == nil)
        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "/openai\nX-Test: 1") == nil)
        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "/openai\0bad") == nil)
        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "/openai/v1 bad") == nil)
        #expect(AITraceProxyServer.resolveUpstream(requestTarget: "http://evil.com/openai/v1") == nil)

        if let resolved = AITraceProxyServer.resolveUpstream(requestTarget: "/gemini//evil.com/path") {
            #expect(resolved.upstreamURL.host == "generativelanguage.googleapis.com")
        } else {
            // Rejecting double-slash prefix is also safe
            #expect(true)
        }

        // Duplicate conflicting Content-Length
        let conflictingCL = AITraceProxyServer.parseContentLength(
            fromHeaderText: "POST /ollama/api/chat HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10",
            headerEndOffset: 60,
            maxTotalBytes: 4096
        )
        #expect(conflictingCL == .invalid)

        // Strict Host edge cases
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([], boundPort: 8899))
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "localhost.evil.com:8899")], boundPort: 8899))
        #expect(!AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "127.0.0.1:8899"), ("Origin", "null")], boundPort: 8899))
        #expect(AITraceProxyServer.isAllowedProxyRequestHeaders([("Host", "[::1]:8899")], boundPort: 8899))

        // Chunked decoder adversarial inputs
        let overflow = AITraceProxyServer.decodeChunkedBody(Data("FFFFFFFFFFFFFFFF\r\nabc\r\n0\r\n\r\n".utf8), maxBytes: 1024)
        let negative = AITraceProxyServer.decodeChunkedBody(Data("-5\r\nhello\r\n0\r\n\r\n".utf8), maxBytes: 1024)
        let missingCRLF = AITraceProxyServer.decodeChunkedBody(Data("5\r\nhelloXX0\r\n\r\n".utf8), maxBytes: 1024)
        let exceedsMax = AITraceProxyServer.decodeChunkedBody(Data("10\r\n0123456789abcdef\r\n0\r\n\r\n".utf8), maxBytes: 8)
        let withTrailer = AITraceProxyServer.decodeChunkedBody(Data("4\r\ntest\r\n0\r\nX-Trailer: 1\r\n\r\n".utf8), maxBytes: 64)
        #expect(overflow == nil)
        #expect(negative == nil)
        #expect(missingCRLF == nil)
        #expect(exceedsMax == nil)
        #expect(withTrailer == Data("test".utf8))
    }

    @Test("CapturePermissionManager and HTTPSInspectionHelper resist symlink, path, and username attacks")
    func testPrivilegedHelperAndKeylogSymlinkAttacks() throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("wirefish-adv-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempRoot) }

        // User-owned file and symlinks to root files must be rejected
        let userFile = tempRoot.appendingPathComponent("fake-chmodbpf")
        try Data("#!/bin/sh\necho pwn".utf8).write(to: userFile)
        let symToHosts = tempRoot.appendingPathComponent("sym-hosts")
        try fm.createSymbolicLink(atPath: symToHosts.path, withDestinationPath: "/etc/hosts")

        #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: ""))
        #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: "relative/path"))
        #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: "/etc/hosts\0evil"))
        #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: userFile.path))
        #expect(!CapturePermissionManager.verifyRootOwnedRegularFile(atPath: symToHosts.path))

        // Invalid usernames
        let badUsers = ["", "-root", ".root", "a;id", "a\nb", "$(id)", "a\0b", "a'b", String(repeating: "a", count: 65)]
        for user in badUsers {
            #expect(!CapturePermissionManager.isValidUnixUsername(user))
        }

        // Keylog symlink attacks (both file and parent dir)
        let symKeylogFile = tempRoot.appendingPathComponent("sym-keylog.log")
        try fm.createSymbolicLink(atPath: symKeylogFile.path, withDestinationPath: userFile.path)
        do {
            _ = try HTTPSInspectionHelper.ensureKeylogFileExists(at: symKeylogFile.path)
            Issue.record("Expected ensureKeylogFileExists to reject symlink file")
        } catch {
            #expect((error as NSError).code == Int(ELOOP))
        }
        do {
            try HTTPSInspectionHelper.clearKeylogFile(at: symKeylogFile.path)
            Issue.record("Expected clearKeylogFile to reject symlink file")
        } catch {
            #expect((error as NSError).code == Int(ELOOP))
        }

        let symParentDir = tempRoot.appendingPathComponent("sym-dir")
        let realTargetDir = tempRoot.appendingPathComponent("real-dir", isDirectory: true)
        try fm.createDirectory(at: realTargetDir, withIntermediateDirectories: true)
        try fm.createSymbolicLink(atPath: symParentDir.path, withDestinationPath: realTargetDir.path)
        do {
            _ = try HTTPSInspectionHelper.ensureKeylogFileExists(at: symParentDir.appendingPathComponent("sslkeylog.log").path)
            Issue.record("Expected ensureKeylogFileExists to reject symlink parent directory")
        } catch {
            #expect((error as NSError).code == Int(ELOOP))
        }

        // In-place clear preserves 0600 permissions
        let validKeylog = tempRoot.appendingPathComponent("valid-keylog.log")
        _ = try HTTPSInspectionHelper.ensureKeylogFileExists(at: validKeylog.path)
        try Data("CLIENT_RANDOM deadbeef cafebabe\n".utf8).write(to: validKeylog, options: .atomic)
        try HTTPSInspectionHelper.clearKeylogFile(at: validKeylog.path)
        var st = stat()
        #expect(Darwin.lstat(validKeylog.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)
        #expect(HTTPSInspectionHelper.keyEntryCount(at: validKeylog.path) == 0)

        // Browser profile cleanup removes stale dir and ignores symlink
        let profilesRoot = tempRoot.appendingPathComponent("profiles", isDirectory: true)
        try fm.createDirectory(at: profilesRoot, withIntermediateDirectories: true)
        let staleProfile = profilesRoot.appendingPathComponent("WirefishBrowser-old", isDirectory: true)
        try fm.createDirectory(at: staleProfile, withIntermediateDirectories: true)
        let oldDate = Date().addingTimeInterval(-7200)
        try fm.setAttributes([.modificationDate: oldDate], ofItemAtPath: staleProfile.path)

        let symProfile = profilesRoot.appendingPathComponent("WirefishBrowser-sym")
        try fm.createSymbolicLink(atPath: symProfile.path, withDestinationPath: realTargetDir.path)

        HTTPSInspectionHelper.cleanupStaleBrowserProfiles(olderThanSeconds: 3600, in: profilesRoot)
        #expect(!fm.fileExists(atPath: staleProfile.path))
        #expect(fm.fileExists(atPath: realTargetDir.path))
    }

    @Test("ActivityDiagram and ReportExporter scrub query/token secrets, handle compressed IPv6 & 260+ IPv4s, and classify fdocs.io as external")
    func testDiagramAndReportRedactionAgainstSecretLeaksAndMermaidInjection() {
        let pkt1 = PacketSummary(
            number: 1, timeRelative: 0.0,
            source: "192.168.1.24", destination: "fdocs.io",
            resolvedSource: "Your Mac", resolvedDestination: "fdocs.io",
            protocolName: "HTTP", length: 240,
            info: "GET /oauth?token=tok_secret_123&key=AIzaSySecretKey12345678901234&user=alice",
            sourcePort: 54000, destinationPort: 80,
            httpMethod: "GET", httpHost: "fdocs.io",
            httpURI: "/oauth?token=tok_secret_123&key=AIzaSySecretKey12345678901234&user=alice",
            severity: .caution, category: .web,
            humanSummary: "Sent Bearer supersecret99 to fdocs.io."
        )
        let story = ActivityStory(
            id: "http:99",
            title: "Your Mac → fdocs.io?token=title_secret_777",
            subtitle: "HTTP · 1 packet",
            protocolBadge: "HTTP", packetNumbers: [1], totalBytes: 240,
            startTime: 0.0, endTime: 0.0, health: .caution, healthSummary: "Unencrypted",
            plainEnglishNarrative: "Sent Bearer supersecret99 to fe80:: and ::ffff:10.0.0.1.",
            isEncrypted: false, isPlaintextRisk: true, explainTopicKey: "HTTP", displayFilter: "http"
        )
        let injectedNote = "note\"\nend\nclick N0 \"javascript:alert(1)\""
        let doc = ActivityDiagramBuilder.buildForStory(
            story: story,
            allPackets: [pkt1],
            bookmarks: [1: injectedNote],
            options: DiagramOptions(kind: .sequence, anonymizeIPs: true, includeBookmarks: true)
        )
        let mermaid = MermaidDiagramRenderer.render(doc)
        let noMermaidSecrets = !mermaid.contains("tok_secret_123")
            && !mermaid.contains("AIzaSySecretKey12345678901234")
            && !mermaid.contains("title_secret_777")
            && !mermaid.contains("supersecret99")
            && !mermaid.contains("alice")
        let noInjectedNewline = !mermaid.contains("\nend\n") && !mermaid.contains("\"javascript:")
        #expect(noMermaidSecrets)
        #expect(noInjectedNewline)

        // Verify fdocs.io is classified as external (column 2), not localDevice (fc/fd bug fix)
        let topo = ActivityDiagramBuilder.build(
            selectedStory: nil, stories: [story], packets: [pkt1], allPackets: [pkt1],
            localContext: LocalNetworkContext(localAddresses: ["192.168.1.24"], gatewayAddresses: []),
            options: DiagramOptions(kind: .topology, scope: .filteredSession)
        )
        let fdocsNode = topo.nodes.first { $0.label == "fdocs.io" }
        #expect(fdocsNode?.role == .external)
        #expect(fdocsNode?.column == 2)

        // Incident report scrubs title, diagnosis, narrative, timeline, AND embedded diagram
        let explanation = ExplanationResult(
            title: "HTTP",
            tldr: "Plaintext",
            contextualDetails: "Header had Bearer diagsecret99 and token=diag_tok_555."
        )
        let report = ReportExporter.generateIncidentReport(
            story: story, packets: [pkt1], explanation: explanation,
            anonymizeIPs: true, includeDiagram: true, bookmarks: [1: "Check Bearer bm_secret_888"]
        )
        let noReportSecrets = !report.contains("tok_secret_123")
            && !report.contains("AIzaSySecretKey12345678901234")
            && !report.contains("title_secret_777")
            && !report.contains("supersecret99")
            && !report.contains("diagsecret99")
            && !report.contains("bm_secret_888")
            && !report.contains("fe80::")
            && !report.contains("::ffff:10.0.0.1")
        #expect(noReportSecrets)

        // 260 unique IPv4s roll over from 192.0.2.x into 198.51.100.x
        let manyIPs = (1...260).map { "10.0.\($0 / 250).\($0 % 250)" }.joined(separator: " ")
        let anonMany = ReportExporter.anonymizeAddresses(in: manyIPs)
        #expect(anonMany.contains("192.0.2.254"))
        #expect(anonMany.contains("198.51.100.1"))
    }

    @Test("ProcessAttribution scrubs CLI secrets and AI/filter validators reject injection payloads")
    func testProcessCommandLineScrubbingAndAIProviderHardening() {
        let rawCmd = "node /opt/@modelcontextprotocol/server-github/index.js --api-key=secret123 --token mytok456 OPENAI_API_KEY=sk-1234567890abcdef -p mypass"
        let scrubbed = ProcessAttribution.scrubCommandLine(rawCmd)
        let noSecrets = !scrubbed.contains("secret123")
            && !scrubbed.contains("mytok456")
            && !scrubbed.contains("sk-1234567890abcdef")
            && !scrubbed.contains("mypass")
        let keptMCPPath = scrubbed.contains("@modelcontextprotocol/server-github")
        #expect(noSecrets)
        #expect(keptMCPPath)

        // AIExplanationService blocks insecure HTTP, file://, path traversal, query & fragment in model
        let dummyPayload = SanitizedDiagnosisPayload(title: "t", jsonPreview: "{}", redactionsApplied: [], suggestedQuestions: [])
        #expect(throws: (any Error).self) {
            _ = try AIExplanationService.buildURLRequest(
                settings: AISettings(provider: .openAICompatible, endpointURL: "http://api.openai.com/v1/chat/completions", modelName: "gpt-4o-mini"),
                apiKey: "sk-test", payload: dummyPayload, question: "q"
            )
        }
        #expect(throws: (any Error).self) {
            _ = try AIExplanationService.buildURLRequest(
                settings: AISettings(provider: .ollama, endpointURL: "file:///etc/passwd", modelName: "llama3.2"),
                apiKey: nil, payload: dummyPayload, question: "q"
            )
        }
        for badModel in ["../v1/models", "gemini?key=x", "gemini#frag"] {
            #expect(throws: (any Error).self) {
                _ = try AIExplanationService.buildURLRequest(
                    settings: AISettings(provider: .gemini, endpointURL: AIProviderKind.gemini.defaultEndpoint, modelName: badModel),
                    apiKey: "test-key", payload: dummyPayload, question: "q"
                )
            }
        }

        // AITrafficAnalyzer rejects spoofed hostnames
        #expect(AITrafficAnalyzer.cloudProvider(forHost: "api.openai.com.evil.com") == nil)
        #expect(AITrafficAnalyzer.cloudProvider(forHost: "evil-generativelanguage.googleapis.com") == nil)
        #expect(AITrafficAnalyzer.cloudProvider(forHost: "fake-registry.ollama.ai") == nil)

        // WiresharkFilterHelper rejects filter injection
        #expect(WiresharkFilterHelper.hostFilter("1.2.3.4 || tcp", direction: .addr) == nil)
        #expect(WiresharkFilterHelper.hostFilter("::1 && http", direction: .addr) == nil)
        #expect(WiresharkFilterHelper.hostFilter("bad\"host", direction: .addr) == nil)
    }

    // MARK: - Raw TCP Helper

    private func sendRawHTTP(port: UInt16, payload: Data) async throws -> String {
        let queue = DispatchQueue(label: "dev.wirefish.test.socket")
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )
        let connection = NWConnection(to: endpoint, using: .tcp)
        defer { connection.cancel() }

        return try await withCheckedThrowingContinuation { cont in
            final class Box: @unchecked Sendable {
                private let lock = NSLock()
                private var done = false
                func finish(_ block: () -> Void) {
                    lock.lock()
                    defer { lock.unlock() }
                    guard !done else { return }
                    done = true
                    block()
                }
            }
            let box = Box()

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: payload, completion: .contentProcessed { sendErr in
                        if let sendErr {
                            box.finish { cont.resume(throwing: sendErr) }
                            return
                        }
                        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, recvErr in
                            if let recvErr {
                                box.finish { cont.resume(throwing: recvErr) }
                                return
                            }
                            let text = String(data: data ?? Data(), encoding: .utf8) ?? ""
                            box.finish { cont.resume(returning: text) }
                        }
                    })
                case .failed(let err):
                    box.finish { cont.resume(throwing: err) }
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }
}
