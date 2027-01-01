import Foundation

// MARK: - AI & MCP Trace Models

public enum AIProvider: String, Sendable, Hashable, CaseIterable, Identifiable {
    case gemini
    case openAI
    case anthropic
    case ollama
    case lmStudio
    case llamaCpp
    case huggingFace
    case groq
    case mistral
    case openRouter
    case deepSeek
    case mcp
    case otherAI

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .gemini: return "Google Gemini"
        case .openAI: return "OpenAI"
        case .anthropic: return "Anthropic"
        case .ollama: return "Ollama (Local)"
        case .lmStudio: return "LM Studio (Local)"
        case .llamaCpp: return "llama.cpp (Local)"
        case .huggingFace: return "Hugging Face"
        case .groq: return "Groq"
        case .mistral: return "Mistral"
        case .openRouter: return "OpenRouter"
        case .deepSeek: return "DeepSeek"
        case .mcp: return "MCP Server"
        case .otherAI: return "AI Service"
        }
    }

    public var isLocalRuntime: Bool {
        switch self {
        case .ollama, .lmStudio, .llamaCpp: return true
        default: return false
        }
    }

    public var symbolName: String {
        switch self {
        case .gemini: return "sparkles"
        case .openAI: return "cpu"
        case .anthropic: return "text.bubble"
        case .ollama, .lmStudio, .llamaCpp: return "desktopcomputer"
        case .huggingFace: return "cube.box"
        case .mcp: return "puzzlepiece.extension"
        default: return "brain"
        }
    }
}

public enum AITrafficRole: String, Sendable, Hashable {
    case localRuntime
    case cloudLLM
    case mcpServer
    case modelRegistry
    case externalToolCall

    public var badgeLabel: String {
        switch self {
        case .localRuntime: return "Local Runtime"
        case .cloudLLM: return "Cloud LLM"
        case .mcpServer: return "MCP Server"
        case .modelRegistry: return "Model Registry"
        case .externalToolCall: return "Tool / External API"
        }
    }
}

public enum AIVisibilityLevel: String, Sendable, Hashable {
    case payloadInspected
    case proxyInspected
    case encryptedMetadataOnly

    public var badgeLabel: String {
        switch self {
        case .payloadInspected: return "Payload Inspected"
        case .proxyInspected: return "Proxy Inspected"
        case .encryptedMetadataOnly: return "Encrypted Metadata"
        }
    }
}

public struct AITraceEvent: Sendable, Hashable, Identifiable {
    public let id: String
    public let timestamp: Date
    public let relativeTime: Double
    public let actorName: String
    public let provider: AIProvider
    public let role: AITrafficRole
    public let endpointHost: String
    public let endpointPath: String?
    public let modelName: String?
    public let mcpMethod: String?
    public let toolNames: [String]
    public let bytesSent: Int
    public let bytesReceived: Int
    public let durationMs: Int
    public let httpStatusCode: Int?
    public let isOutboundExternal: Bool
    public let isUnexpectedLocalEgress: Bool
    public let visibility: AIVisibilityLevel
    public let health: PacketSeverity
    public let packetNumbers: [Int]
    public let displayFilter: String
    public let summary: String

    public init(
        id: String,
        timestamp: Date = Date(),
        relativeTime: Double,
        actorName: String,
        provider: AIProvider,
        role: AITrafficRole,
        endpointHost: String,
        endpointPath: String? = nil,
        modelName: String? = nil,
        mcpMethod: String? = nil,
        toolNames: [String] = [],
        bytesSent: Int,
        bytesReceived: Int,
        durationMs: Int = 0,
        httpStatusCode: Int? = nil,
        isOutboundExternal: Bool,
        isUnexpectedLocalEgress: Bool,
        visibility: AIVisibilityLevel,
        health: PacketSeverity,
        packetNumbers: [Int] = [],
        displayFilter: String = "",
        summary: String
    ) {
        self.id = id
        self.timestamp = timestamp
        self.relativeTime = relativeTime
        self.actorName = actorName
        self.provider = provider
        self.role = role
        self.endpointHost = endpointHost
        self.endpointPath = endpointPath
        self.modelName = modelName
        self.mcpMethod = mcpMethod
        self.toolNames = toolNames
        self.bytesSent = bytesSent
        self.bytesReceived = bytesReceived
        self.durationMs = durationMs
        self.httpStatusCode = httpStatusCode
        self.isOutboundExternal = isOutboundExternal
        self.isUnexpectedLocalEgress = isUnexpectedLocalEgress
        self.visibility = visibility
        self.health = health
        self.packetNumbers = packetNumbers
        self.displayFilter = displayFilter
        self.summary = summary
    }

    public var totalBytes: Int { bytesSent + bytesReceived }
}

public struct AITraceReport: Sendable, Hashable {
    public let events: [AITraceEvent]
    public let localRuntimeOutboundCount: Int
    public let unexpectedLocalEgressCount: Int
    public let cloudProvidersSeen: [AIProvider]
    public let mcpToolsInvoked: [String]
    public let totalCloudBytes: Int
    public let totalLocalBytes: Int

    public init(
        events: [AITraceEvent],
        localRuntimeOutboundCount: Int,
        unexpectedLocalEgressCount: Int,
        cloudProvidersSeen: [AIProvider],
        mcpToolsInvoked: [String],
        totalCloudBytes: Int,
        totalLocalBytes: Int
    ) {
        self.events = events
        self.localRuntimeOutboundCount = localRuntimeOutboundCount
        self.unexpectedLocalEgressCount = unexpectedLocalEgressCount
        self.cloudProvidersSeen = cloudProvidersSeen
        self.mcpToolsInvoked = mcpToolsInvoked
        self.totalCloudBytes = totalCloudBytes
        self.totalLocalBytes = totalLocalBytes
    }
}

// MARK: - Payload Parser (Safe Structural Metadata Only)

public enum AIPayloadParser {
    /// Decodes colon-separated or contiguous hex strings emitted by `tshark -e http.file_data`.
    public static func decodeTsharkHexBytes(_ hex: String, maxBytes: Int = 8192) -> Data? {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(min(maxBytes, hex.count / 2))

        var highNibble: UInt8?
        for scalar in hex.unicodeScalars {
            let nibble: UInt8?
            switch scalar.value {
            case 0x30...0x39: nibble = UInt8(scalar.value - 0x30)
            case 0x41...0x46: nibble = UInt8(scalar.value - 0x41 + 10)
            case 0x61...0x66: nibble = UInt8(scalar.value - 0x61 + 10)
            default: nibble = nil
            }
            guard let n = nibble else { continue }
            if let hi = highNibble {
                bytes.append((hi << 4) | n)
                highNibble = nil
                if bytes.count >= maxBytes { break }
            } else {
                highNibble = n
            }
        }
        return bytes.isEmpty ? nil : Data(bytes)
    }

    /// Replaces sensitive query parameter values (`key`, `api_key`, `token`, `access_token`) with `<redacted>`.
    public static func redactQuerySecrets(in uri: String) -> String {
        guard let qIndex = uri.firstIndex(of: "?") else { return uri }
        let base = String(uri[..<qIndex])
        let query = String(uri[uri.index(after: qIndex)...])
        let sensitiveKeys: Set<String> = [
            "key", "api_key", "apikey", "token", "access_token", "refresh_token", "auth", "secret", "password",
            "passwd", "pass", "pwd", "user", "username", "email", "code", "sid",
            "access_key", "client_secret", "session", "session_id", "jwt", "bearer",
            "credential", "sig", "signature", "x-api-key", "x-goog-api-key"
        ]
        let pairs = query.split(separator: "&", omittingEmptySubsequences: false).map { pair -> String in
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { return String(pair) }
            let key = String(parts[0])
            if sensitiveKeys.contains(key.lowercased()) {
                return "\(key)=<redacted>"
            }
            return String(pair)
        }
        return "\(base)?\(pairs.joined(separator: "&"))"
    }

    /// Extracts ONLY non-secret structural metadata (model name, MCP JSON-RPC method, tool names)
    /// from JSON or SSE (`data: {...}`) AI/MCP HTTP payloads.
    public static func extractMetadata(
        from data: Data,
        uri: String? = nil
    ) -> (model: String?, mcpMethod: String?, toolNames: [String]) {
        var model = extractGeminiModelFromURI(uri)
        var mcpMethod: String?
        var tools: [String] = []
        var toolSet = Set<String>()

        func addTool(_ raw: String?) {
            guard let name = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !name.isEmpty,
                  toolSet.insert(name).inserted else { return }
            tools.append(name)
        }

        func inspectObject(_ obj: [String: Any]) {
            if model == nil, let m = obj["model"] as? String, !m.isEmpty {
                model = m
            }

            // MCP / JSON-RPC 2.0
            if let method = obj["method"] as? String, !method.isEmpty {
                if method.contains("/") || method == "initialize" || method == "ping" {
                    mcpMethod = mcpMethod ?? method
                }
                if method == "tools/call",
                   let params = obj["params"] as? [String: Any],
                   let name = params["name"] as? String {
                    addTool(name)
                }
            }

            // OpenAI / Ollama tool_calls in top-level or message object
            inspectToolCallsArray(obj["tool_calls"], addTool: addTool)
            if let message = obj["message"] as? [String: Any] {
                inspectToolCallsArray(message["tool_calls"], addTool: addTool)
            }
            if let choices = obj["choices"] as? [[String: Any]] {
                for choice in choices {
                    if let msg = choice["message"] as? [String: Any] {
                        inspectToolCallsArray(msg["tool_calls"], addTool: addTool)
                    }
                    if let delta = choice["delta"] as? [String: Any] {
                        inspectToolCallsArray(delta["tool_calls"], addTool: addTool)
                    }
                }
            }

            // Tool declarations (OpenAI / Ollama / Gemini)
            if let declaredTools = obj["tools"] as? [[String: Any]] {
                for tool in declaredTools {
                    if let fn = tool["function"] as? [String: Any], let name = fn["name"] as? String {
                        addTool(name)
                    } else if let decls = tool["functionDeclarations"] as? [[String: Any]] {
                        for decl in decls {
                            addTool(decl["name"] as? String)
                        }
                    } else if let name = tool["name"] as? String {
                        addTool(name)
                    }
                }
            }

            // Gemini candidates -> content -> parts -> functionCall / functionResponse
            if let candidates = obj["candidates"] as? [[String: Any]] {
                for cand in candidates {
                    if let content = cand["content"] as? [String: Any],
                       let parts = content["parts"] as? [[String: Any]] {
                        for part in parts {
                            if let fc = part["functionCall"] as? [String: Any] {
                                addTool(fc["name"] as? String)
                            }
                            if let fr = part["functionResponse"] as? [String: Any] {
                                addTool(fr["name"] as? String)
                            }
                        }
                    }
                }
            }

            // Anthropic content[*].type == "tool_use"
            if let content = obj["content"] as? [[String: Any]] {
                for block in content {
                    if let type = block["type"] as? String,
                       (type == "tool_use" || type == "tool_result"),
                       let name = block["name"] as? String {
                        addTool(name)
                    }
                }
            }

            // MCP tools/list response result.tools[*]
            if let result = obj["result"] as? [String: Any],
               let listedTools = result["tools"] as? [[String: Any]] {
                for tool in listedTools {
                    addTool(tool["name"] as? String)
                }
            }
        }

        if !data.isEmpty {
            if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                inspectObject(obj)
            } else if let text = String(data: data, encoding: .utf8), text.contains("data:") {
                for line in text.split(whereSeparator: \.isNewline) {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    guard trimmed.hasPrefix("data:") else { continue }
                    let jsonText = trimmed.dropFirst("data:".count).trimmingCharacters(in: .whitespaces)
                    if jsonText == "[DONE]" || jsonText.isEmpty { continue }
                    if let lineData = jsonText.data(using: .utf8),
                       let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any] {
                        inspectObject(obj)
                    }
                }
            }
        }

        return (model, mcpMethod, tools)
    }

    private static func inspectToolCallsArray(_ raw: Any?, addTool: (String?) -> Void) {
        guard let arr = raw as? [[String: Any]] else { return }
        for item in arr {
            if let fn = item["function"] as? [String: Any], let name = fn["name"] as? String {
                addTool(name)
            } else if let name = item["name"] as? String {
                addTool(name)
            }
        }
    }

    private static func extractGeminiModelFromURI(_ uri: String?) -> String? {
        guard let uri, let range = uri.range(of: "/models/") else { return nil }
        let rest = uri[range.upperBound...]
        let end = rest.firstIndex(where: { $0 == ":" || $0 == "?" || $0 == "/" }) ?? rest.endIndex
        let candidate = String(rest[..<end]).trimmingCharacters(in: .whitespacesAndNewlines)
        return candidate.isEmpty ? nil : candidate
    }
}

// MARK: - AI & MCP Traffic Analyzer

public enum AITrafficAnalyzer {
    private static let officialRegistries: [String] = [
        "registry.ollama.ai",
        "ollama.com",
        "huggingface.co",
        "hf.co"
    ]

    private static func normalizeHost(_ rawHost: String) -> String {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        return host
    }

    private static func hostMatchesDomain(_ host: String, domain: String) -> Bool {
        host == domain || host.hasSuffix("." + domain)
    }

    public static func cloudProvider(forHost rawHost: String) -> AIProvider? {
        let host = normalizeHost(rawHost)
        guard !host.isEmpty else { return nil }
        if hostMatchesDomain(host, domain: "generativelanguage.googleapis.com")
            || hostMatchesDomain(host, domain: "aiplatform.googleapis.com")
            || hostMatchesDomain(host, domain: "cloudcode-pa.googleapis.com") {
            return .gemini
        }
        if hostMatchesDomain(host, domain: "api.openai.com")
            || hostMatchesDomain(host, domain: "chatgpt.com")
            || hostMatchesDomain(host, domain: "openai.azure.com") {
            return .openAI
        }
        if hostMatchesDomain(host, domain: "api.anthropic.com")
            || hostMatchesDomain(host, domain: "claude.ai") {
            return .anthropic
        }
        if hostMatchesDomain(host, domain: "registry.ollama.ai")
            || hostMatchesDomain(host, domain: "ollama.com") {
            return .ollama
        }
        if hostMatchesDomain(host, domain: "huggingface.co")
            || hostMatchesDomain(host, domain: "hf.co") {
            return .huggingFace
        }
        if hostMatchesDomain(host, domain: "api.groq.com") {
            return .groq
        }
        if hostMatchesDomain(host, domain: "api.mistral.ai") {
            return .mistral
        }
        if hostMatchesDomain(host, domain: "openrouter.ai") {
            return .openRouter
        }
        if hostMatchesDomain(host, domain: "api.deepseek.com") {
            return .deepSeek
        }
        return nil
    }

    public static func isOfficialModelRegistry(_ rawHost: String) -> Bool {
        let host = normalizeHost(rawHost)
        guard !host.isEmpty else { return false }
        return officialRegistries.contains { suffix in
            hostMatchesDomain(host, domain: suffix)
        }
    }

    public static func localRuntimeProvider(
        processName: String?,
        commandLine: String?,
        port: Int?
    ) -> AIProvider? {
        let proc = (processName ?? "").lowercased()
        let cmd = (commandLine ?? "").lowercased()

        if proc.contains("ollama") || cmd.contains("ollama_llama_server") || port == 11434 {
            return .ollama
        }
        if proc.contains("lm studio") || proc == "lms" || cmd.contains("lm studio") || port == 1234 {
            return .lmStudio
        }
        if proc.contains("llama-server") || proc.contains("llama.cpp") || cmd.contains("llama-server")
            || proc.contains("mlx_lm") || cmd.contains("mlx_lm") || proc == "vllm" {
            return .llamaCpp
        }
        return nil
    }

    public static func isMCPProcess(processName: String?, commandLine: String?) -> Bool {
        let proc = (processName ?? "").lowercased()
        let cmd = (commandLine ?? "").lowercased()
        return proc.hasPrefix("mcp:")
            || proc.contains("mcp server")
            || cmd.contains("@modelcontextprotocol/")
            || cmd.contains("mcp-server")
            || cmd.contains("mcp_server")
    }

    public static func isMCPEndpoint(uri: String?, contentType: String?, mcpMethod: String?) -> Bool {
        if mcpMethod != nil { return true }
        let lowerURI = (uri ?? "").lowercased()
        if lowerURI.contains("/mcp") || lowerURI.contains("/sse") || lowerURI.contains("/messages") {
            return true
        }
        if let ct = contentType?.lowercased(), ct.contains("text/event-stream"), !lowerURI.isEmpty {
            return true
        }
        return false
    }

    public static func isAIPacket(_ packet: PacketSummary) -> Bool {
        let ports = [packet.sourcePort, packet.destinationPort].compactMap { $0 }
        if ports.contains(11434) || ports.contains(1234) || ports.contains(8899) {
            return true
        }
        if packet.aiModelName != nil || packet.mcpMethod != nil || !packet.aiToolNames.isEmpty {
            return true
        }
        if isMCPEndpoint(uri: packet.httpURI, contentType: packet.httpContentType, mcpMethod: packet.mcpMethod) {
            return true
        }
        if isMCPProcess(processName: packet.processName, commandLine: packet.processCommandLine) {
            return true
        }
        if localRuntimeProvider(processName: packet.processName, commandLine: packet.processCommandLine, port: nil) != nil {
            return true
        }
        let hosts = [packet.tlsSNI, packet.httpHost, packet.dnsQuery, packet.resolvedDestination, packet.resolvedSource]
            .compactMap { $0 }
        if hosts.contains(where: { cloudProvider(forHost: $0) != nil }) {
            return true
        }
        if let uri = packet.httpURI?.lowercased(),
           uri.contains("/v1/chat/completions") || uri.contains("/v1/messages") || uri.contains("/api/chat")
            || uri.contains("/api/generate") || uri.contains("generatecontent") {
            return true
        }
        return false
    }

    public static func analyze(
        packets: [PacketSummary],
        stories: [ActivityStory],
        proxyEvents: [AITraceEvent] = [],
        localContext: LocalNetworkContext = .empty
    ) -> AITraceReport {
        var events: [AITraceEvent] = proxyEvents
        var coveredPackets = Set<Int>()
        let packetByNumber = Dictionary(uniqueKeysWithValues: packets.map { ($0.number, $0) })

        for story in stories {
            let storyPackets = story.packetNumbers.compactMap { packetByNumber[$0] }
            guard storyPackets.contains(where: { isAIPacket($0) }) else { continue }
            for num in story.packetNumbers { coveredPackets.insert(num) }

            if let event = buildEvent(fromStory: story, packets: storyPackets, localContext: localContext) {
                events.append(event)
            }
        }

        // Catch any standalone AI packets not in a story (e.g. partial capture)
        for pkt in packets where !coveredPackets.contains(pkt.number) && isAIPacket(pkt) {
            if let event = buildEvent(fromPacket: pkt, localContext: localContext) {
                events.append(event)
            }
        }

        events.sort { lhs, rhs in
            if lhs.relativeTime != rhs.relativeTime { return lhs.relativeTime > rhs.relativeTime }
            return lhs.id < rhs.id
        }

        let localOutbound = events.count(where: { $0.provider.isLocalRuntime && $0.isOutboundExternal })
        let unexpectedEgress = events.count(where: \.isUnexpectedLocalEgress)

        var cloudSet = Set<AIProvider>()
        var cloudOrder: [AIProvider] = []
        var toolSet = Set<String>()
        var toolOrder: [String] = []
        var cloudBytes = 0
        var localBytes = 0

        for ev in events {
            if ev.role == .cloudLLM || ev.role == .modelRegistry {
                cloudBytes += ev.totalBytes
                if cloudSet.insert(ev.provider).inserted {
                    cloudOrder.append(ev.provider)
                }
            } else {
                localBytes += ev.totalBytes
            }
            for tool in ev.toolNames where toolSet.insert(tool).inserted {
                toolOrder.append(tool)
            }
        }

        return AITraceReport(
            events: events,
            localRuntimeOutboundCount: localOutbound,
            unexpectedLocalEgressCount: unexpectedEgress,
            cloudProvidersSeen: cloudOrder,
            mcpToolsInvoked: toolOrder,
            totalCloudBytes: cloudBytes,
            totalLocalBytes: localBytes
        )
    }

    private static func buildEvent(
        fromStory story: ActivityStory,
        packets: [PacketSummary],
        localContext: LocalNetworkContext
    ) -> AITraceEvent? {
        guard let first = packets.first else { return nil }
        let host = bestHost(for: packets)
        let hostNorm = LocalNetworkContext.normalize(host)
        let isLocalDest = isLoopbackOrPrivate(hostNorm, context: localContext)
            || isLoopbackOrPrivate(LocalNetworkContext.normalize(first.destination), context: localContext)

        let procProvider = localRuntimeProvider(
            processName: story.processName,
            commandLine: first.processCommandLine,
            port: nil
        )
        let portProvider = localRuntimeProvider(
            processName: nil,
            commandLine: nil,
            port: packets.compactMap(\.destinationPort).first(where: { $0 == 11434 || $0 == 1234 })
                ?? packets.compactMap(\.sourcePort).first(where: { $0 == 11434 || $0 == 1234 })
        )
        let hostProvider = cloudProvider(forHost: host)
        let isMCP = packets.contains { isMCPEndpoint(uri: $0.httpURI, contentType: $0.httpContentType, mcpMethod: $0.mcpMethod) }
            || isMCPProcess(processName: story.processName, commandLine: first.processCommandLine)

        let provider: AIProvider
        let role: AITrafficRole
        var isOutboundExternal = !isLocalDest
        var isUnexpectedLocalEgress = false

        if let procProvider, !isLocalDest {
            provider = procProvider
            if isOfficialModelRegistry(host) {
                role = .modelRegistry
            } else {
                role = .externalToolCall
                isUnexpectedLocalEgress = true
            }
        } else if isMCP {
            provider = .mcp
            role = isLocalDest ? .mcpServer : .externalToolCall
            isOutboundExternal = !isLocalDest
        } else if let hostProvider {
            provider = hostProvider
            role = isOfficialModelRegistry(host) ? .modelRegistry : .cloudLLM
        } else if let portProvider {
            provider = portProvider
            role = .localRuntime
            isOutboundExternal = false
        } else {
            provider = .otherAI
            role = isLocalDest ? .localRuntime : .cloudLLM
        }

        let modelName = packets.compactMap(\.aiModelName).first
        let mcpMethod = packets.compactMap(\.mcpMethod).first
        var toolNames: [String] = []
        var toolSet = Set<String>()
        for pkt in packets {
            for tool in pkt.aiToolNames where toolSet.insert(tool).inserted {
                toolNames.append(tool)
            }
        }
        let rawURI = packets.compactMap(\.httpURI).first
        let safePath = rawURI.map { AIPayloadParser.redactQuerySecrets(in: $0) }
        let statusCode = packets.compactMap(\.httpStatusCode).last

        let bytesSent = packets
            .filter { isLoopbackOrPrivate(LocalNetworkContext.normalize($0.source), context: localContext) }
            .reduce(0) { $0 + $1.length }
        let bytesReceived = max(0, story.totalBytes - bytesSent)

        let hasPayload = modelName != nil || mcpMethod != nil || !toolNames.isEmpty
            || packets.contains { $0.httpMethod != nil || $0.httpStatusCode != nil }
        let visibility: AIVisibilityLevel = hasPayload ? .payloadInspected : .encryptedMetadataOnly

        let actorName = story.processName?.isEmpty == false ? story.processName! : (isMCP ? "MCP Client" : "Local App")
        let health: PacketSeverity = isUnexpectedLocalEgress ? .error : story.health

        let summary = buildEventSummary(
            actor: actorName,
            provider: provider,
            role: role,
            host: host,
            modelName: modelName,
            mcpMethod: mcpMethod,
            toolNames: toolNames,
            isUnexpectedEgress: isUnexpectedLocalEgress
        )

        return AITraceEvent(
            id: "story:\(story.id)",
            relativeTime: first.timeRelative,
            actorName: actorName,
            provider: provider,
            role: role,
            endpointHost: host,
            endpointPath: safePath,
            modelName: modelName,
            mcpMethod: mcpMethod,
            toolNames: toolNames,
            bytesSent: bytesSent,
            bytesReceived: bytesReceived,
            durationMs: story.durationMilliseconds,
            httpStatusCode: statusCode,
            isOutboundExternal: isOutboundExternal,
            isUnexpectedLocalEgress: isUnexpectedLocalEgress,
            visibility: visibility,
            health: health,
            packetNumbers: story.packetNumbers,
            displayFilter: story.displayFilter,
            summary: summary
        )
    }

    private static func buildEvent(
        fromPacket pkt: PacketSummary,
        localContext: LocalNetworkContext
    ) -> AITraceEvent? {
        let host = bestHost(for: [pkt])
        let isLocalDest = isLoopbackOrPrivate(LocalNetworkContext.normalize(pkt.destination), context: localContext)
        let provider = localRuntimeProvider(processName: pkt.processName, commandLine: pkt.processCommandLine, port: pkt.destinationPort)
            ?? cloudProvider(forHost: host)
            ?? (isMCPEndpoint(uri: pkt.httpURI, contentType: pkt.httpContentType, mcpMethod: pkt.mcpMethod) ? .mcp : .otherAI)
        let isUnexpected = provider.isLocalRuntime && !isLocalDest && !isOfficialModelRegistry(host)
        let role: AITrafficRole = isUnexpected ? .externalToolCall
            : (isOfficialModelRegistry(host) ? .modelRegistry
               : (provider == .mcp ? .mcpServer : (isLocalDest ? .localRuntime : .cloudLLM)))
        let actor = pkt.processName ?? "Local App"
        let hasPayload = pkt.aiModelName != nil || pkt.mcpMethod != nil || !pkt.aiToolNames.isEmpty || pkt.httpMethod != nil
        let filter = pkt.streamId.map {
            let parts = $0.split(separator: ":")
            return parts.count == 2 ? "\(parts[0]).stream eq \(parts[1])" : "frame.number == \(pkt.number)"
        } ?? "frame.number == \(pkt.number)"

        return AITraceEvent(
            id: "pkt:\(pkt.number)",
            relativeTime: pkt.timeRelative,
            actorName: actor,
            provider: provider,
            role: role,
            endpointHost: host,
            endpointPath: pkt.httpURI.map { AIPayloadParser.redactQuerySecrets(in: $0) },
            modelName: pkt.aiModelName,
            mcpMethod: pkt.mcpMethod,
            toolNames: pkt.aiToolNames,
            bytesSent: pkt.length,
            bytesReceived: 0,
            httpStatusCode: pkt.httpStatusCode,
            isOutboundExternal: !isLocalDest,
            isUnexpectedLocalEgress: isUnexpected,
            visibility: hasPayload ? .payloadInspected : .encryptedMetadataOnly,
            health: isUnexpected ? .error : pkt.severity,
            packetNumbers: [pkt.number],
            displayFilter: filter,
            summary: buildEventSummary(
                actor: actor,
                provider: provider,
                role: role,
                host: host,
                modelName: pkt.aiModelName,
                mcpMethod: pkt.mcpMethod,
                toolNames: pkt.aiToolNames,
                isUnexpectedEgress: isUnexpected
            )
        )
    }

    private static func buildEventSummary(
        actor: String,
        provider: AIProvider,
        role: AITrafficRole,
        host: String,
        modelName: String?,
        mcpMethod: String?,
        toolNames: [String],
        isUnexpectedEgress: Bool
    ) -> String {
        if isUnexpectedEgress {
            return "\(actor) made an unexpected outbound connection to \(host)."
        }
        if role == .modelRegistry {
            return "\(actor) contacted official model registry \(host)."
        }
        if let method = mcpMethod {
            if !toolNames.isEmpty {
                return "MCP \(method) invoked tool(s): \(toolNames.joined(separator: ", "))."
            }
            return "MCP JSON-RPC call: \(method)."
        }
        if let model = modelName {
            if !toolNames.isEmpty {
                return "\(provider.displayName) (\(model)) called \(toolNames.joined(separator: ", "))."
            }
            return "\(provider.displayName) request using model \(model)."
        }
        if !toolNames.isEmpty {
            return "\(provider.displayName) tool activity: \(toolNames.joined(separator: ", "))."
        }
        return "\(actor) communicated with \(provider.displayName) (\(host))."
    }

    private static func bestHost(for packets: [PacketSummary]) -> String {
        if let sni = packets.compactMap(\.tlsSNI).first, !sni.isEmpty { return sni }
        if let httpHost = packets.compactMap(\.httpHost).first, !httpHost.isEmpty {
            return httpHost.split(separator: ":").first.map(String.init) ?? httpHost
        }
        if let q = packets.compactMap(\.dnsQuery).first, !q.isEmpty { return q }
        return packets.first?.resolvedDestination ?? packets.first?.destination ?? "unknown"
    }

    private static func isLoopbackOrPrivate(_ ip: String, context: LocalNetworkContext) -> Bool {
        let norm = LocalNetworkContext.normalize(ip)
        guard !norm.isEmpty else { return false }
        return context.isLocalAddress(norm) || LocalNetworkContext.isPrivateOrLocalAddress(norm)
    }
}
