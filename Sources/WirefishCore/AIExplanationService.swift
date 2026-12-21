import Foundation

public enum AIProviderKind: String, Sendable, Hashable, Codable, CaseIterable, Identifiable {
    case ollama
    case gemini
    case openAICompatible

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .ollama: return "Ollama (Local)"
        case .gemini: return "Gemini API"
        case .openAICompatible: return "OpenAI-Compatible"
        }
    }

    public var requiresAPIKey: Bool {
        self != .ollama
    }

    public var defaultEndpoint: String {
        switch self {
        case .ollama: return "http://localhost:11434/api/chat"
        case .gemini: return "https://generativelanguage.googleapis.com/v1beta/models"
        case .openAICompatible: return "https://api.openai.com/v1/chat/completions"
        }
    }

    public var defaultModel: String {
        switch self {
        case .ollama: return "llama3.2"
        case .gemini: return "gemini-2.5-flash"
        case .openAICompatible: return "gpt-4o-mini"
        }
    }

    public var privacyBadge: String {
        switch self {
        case .ollama: return "Stays on your Mac"
        case .gemini: return "Cloud API (Redacted Preview)"
        case .openAICompatible: return "External Endpoint (Redacted Preview)"
        }
    }
}

public struct AISettings: Sendable, Hashable, Codable {
    public var provider: AIProviderKind
    public var endpointURL: String
    public var modelName: String
    public var anonymizeIPs: Bool

    public init(
        provider: AIProviderKind = .ollama,
        endpointURL: String = AIProviderKind.ollama.defaultEndpoint,
        modelName: String = AIProviderKind.ollama.defaultModel,
        anonymizeIPs: Bool = true
    ) {
        self.provider = provider
        self.endpointURL = endpointURL
        self.modelName = modelName
        self.anonymizeIPs = anonymizeIPs
    }
}

/// Exact sanitized metadata preview shown to the user before anything is sent to an AI model.
public struct SanitizedDiagnosisPayload: Sendable, Hashable {
    public let title: String
    public let jsonPreview: String
    public let redactionsApplied: [String]
    public let suggestedQuestions: [String]

    public init(title: String, jsonPreview: String, redactionsApplied: [String], suggestedQuestions: [String]) {
        self.title = title
        self.jsonPreview = jsonPreview
        self.redactionsApplied = redactionsApplied
        self.suggestedQuestions = suggestedQuestions
    }
}

public enum AIError: Error, LocalizedError, Sendable {
    case invalidEndpoint
    case missingAPIKey(String)
    case httpError(Int, String)
    case invalidResponse(String)

    public var errorDescription: String? {
        switch self {
        case .invalidEndpoint:
            return "The AI endpoint URL is invalid."
        case .missingAPIKey(let provider):
            return "Enter a \(provider) API key first (stored securely in macOS Keychain)."
        case .httpError(let code, let body):
            return "AI provider returned HTTP \(code): \(body.prefix(180))"
        case .invalidResponse(let detail):
            return "Could not parse AI response: \(detail)"
        }
    }
}

/// Builds privacy-safe, payload-stripped metadata summaries for optional AI diagnosis.
public enum AIRedactionBuilder {
    public static func buildPayload(
        forStory story: ActivityStory,
        packets: [PacketSummary],
        latency: LatencyBreakdown?,
        anonymizeIPs: Bool
    ) -> SanitizedDiagnosisPayload {
        let storyPackets = packets
            .filter { story.packetNumbers.contains($0.number) }
            .sorted { $0.number < $1.number }

        var redactions: [String] = ["Raw packet payloads stripped"]
        let packetRows: [[String: Any]] = storyPackets.prefix(20).map { pkt in
            var row: [String: Any] = [
                "frame": pkt.number,
                "time_s": (pkt.timeRelative * 1000).rounded() / 1000,
                "src": pkt.resolvedSource,
                "dst": pkt.resolvedDestination,
                "protocol": pkt.protocolName,
                "bytes": pkt.length,
                "summary": redactSensitiveText(pkt.humanSummary, redactions: &redactions)
            ]
            if let flags = pkt.tcpFlags { row["tcp_flags"] = flags }
            if let sni = pkt.tlsSNI { row["tls_sni"] = sni }
            if let dns = pkt.dnsQuery { row["dns_query"] = dns }
            if let uri = pkt.httpURI { row["http_uri"] = redactQueryValues(in: uri, redactions: &redactions) }
            if let code = pkt.httpStatusCode { row["http_status"] = code }
            if pkt.isRetransmission { row["retransmission"] = true }
            if pkt.hasHTTPAuthorization {
                row["http_authorization_present"] = true
                appendUnique("Authorization header value stripped", to: &redactions)
            }
            return row
        }

        var obj: [String: Any] = [
            "kind": "activity_story",
            "title": story.title,
            "protocol": story.protocolBadge,
            "health": story.healthSummary,
            "packet_count": story.packetNumbers.count,
            "total_bytes": story.totalBytes,
            "duration_ms": story.durationMilliseconds,
            "retransmissions": story.retransmissionCount,
            "duplicate_acks": story.duplicateAckCount,
            "tcp_resets": story.resetCount,
            "dns_errors": story.dnsErrorCount,
            "http_errors": story.httpErrorCount,
            "encrypted": story.isEncrypted,
            "plaintext_risk": story.isPlaintextRisk,
            "wireshark_filter": story.displayFilter,
            "packets": packetRows
        ]
        if let proc = story.processName { obj["app"] = proc }
        if let latency {
            obj["latency_verdict"] = latency.plainEnglishVerdict
            obj["latency_phases"] = latency.phases.map { [
                "phase": $0.title,
                "duration_ms": Int($0.durationMs.rounded()),
                "slow": $0.isSlow
            ] }
        }

        let json = renderJSON(obj, anonymizeIPs: anonymizeIPs, redactions: &redactions)
        return SanitizedDiagnosisPayload(
            title: story.title,
            jsonPreview: json,
            redactionsApplied: redactions,
            suggestedQuestions: [
                "Why did this happen and should I be worried?",
                "What is causing the slowness or retries?",
                "Is this background traffic normal on macOS?"
            ]
        )
    }

    public static func buildPayload(
        forPacket packet: PacketSummary,
        anonymizeIPs: Bool
    ) -> SanitizedDiagnosisPayload {
        var redactions: [String] = ["Raw packet payloads stripped"]
        var obj: [String: Any] = [
            "kind": "packet",
            "frame": packet.number,
            "time_s": packet.timeRelative,
            "src": packet.resolvedSource,
            "dst": packet.resolvedDestination,
            "protocol": packet.protocolName,
            "bytes": packet.length,
            "summary": redactSensitiveText(packet.humanSummary, redactions: &redactions),
            "severity": packet.severity.badgeLabel
        ]
        if let sp = packet.sourcePort { obj["src_port"] = sp }
        if let dp = packet.destinationPort { obj["dst_port"] = dp }
        if let flags = packet.tcpFlags { obj["tcp_flags"] = flags }
        if let uri = packet.httpURI { obj["http_uri"] = redactQueryValues(in: uri, redactions: &redactions) }
        if let code = packet.httpStatusCode { obj["http_status"] = code }
        if let sni = packet.tlsSNI { obj["tls_sni"] = sni }
        if let dns = packet.dnsQuery { obj["dns_query"] = dns }
        if packet.hasHTTPAuthorization {
            obj["http_authorization_present"] = true
            appendUnique("Authorization header value stripped", to: &redactions)
        }

        let json = renderJSON(obj, anonymizeIPs: anonymizeIPs, redactions: &redactions)
        return SanitizedDiagnosisPayload(
            title: "Packet #\(packet.number) (\(packet.protocolName))",
            jsonPreview: json,
            redactionsApplied: redactions,
            suggestedQuestions: [
                "Explain this packet in simple terms.",
                "Is this normal or a sign of a problem?",
                "What packet should I look for next?"
            ]
        )
    }

    public static func buildPayload(
        forAlert alert: SecurityAlert,
        anonymizeIPs: Bool
    ) -> SanitizedDiagnosisPayload {
        var redactions: [String] = ["Raw packet payloads stripped"]
        let obj: [String: Any] = [
            "kind": "security_alert",
            "rule": alert.rule.rawValue,
            "severity": alert.severity.badgeLabel,
            "title": alert.title,
            "summary": redactSensitiveText(alert.summary, redactions: &redactions),
            "src": alert.source,
            "dst": alert.destination,
            "app": alert.processName ?? "unknown",
            "occurrences": alert.occurrenceCount,
            "wireshark_filter": alert.displayFilter
        ]
        let json = renderJSON(obj, anonymizeIPs: anonymizeIPs, redactions: &redactions)
        return SanitizedDiagnosisPayload(
            title: "Alert: \(alert.title)",
            jsonPreview: json,
            redactionsApplied: redactions,
            suggestedQuestions: [
                "Is this alert likely a real threat or a false positive?",
                "What safe steps should I take right now?",
                "Should I trust this app or block it?"
            ]
        )
    }

    public static func buildPayload(
        forFollowStream stream: FollowStreamResult,
        anonymizeIPs: Bool
    ) -> SanitizedDiagnosisPayload {
        var redactions: [String] = ["Raw body payloads omitted", "Cookies & Authorization headers scrubbed"]
        let excerpt: [[String: Any]] = stream.chunks.prefix(12).map { chunk in
            let headerLines = scrubStreamChunk(chunk.text, redactions: &redactions)
            return [
                "frame": chunk.frameNumber,
                "direction": chunk.isFromClient ? "client_to_server" : "server_to_client",
                "byte_count": chunk.rawData.count,
                "sanitized_preview": headerLines
            ]
        }
        let obj: [String: Any] = [
            "kind": "follow_stream",
            "protocol": stream.protocolName,
            "client": stream.clientLabel,
            "server": stream.serverLabel,
            "client_bytes": stream.clientBytes,
            "server_bytes": stream.serverBytes,
            "filter": stream.filter,
            "messages": excerpt
        ]
        let json = renderJSON(obj, anonymizeIPs: anonymizeIPs, redactions: &redactions)
        return SanitizedDiagnosisPayload(
            title: "\(stream.protocolName) Conversation",
            jsonPreview: json,
            redactionsApplied: redactions,
            suggestedQuestions: [
                "Summarize what this conversation accomplished.",
                "Did anything fail or leak sensitive data here?",
                "Why did the server respond this way?"
            ]
        )
    }

    static func redactQueryValues(in uri: String, redactions: inout [String]) -> String {
        guard let qIndex = uri.firstIndex(of: "?") else { return uri }
        let path = String(uri[..<qIndex])
        let query = String(uri[uri.index(after: qIndex)...])
        let pairs = query.split(separator: "&").map { pair -> String in
            if let eq = pair.firstIndex(of: "=") {
                return "\(pair[..<eq])=<redacted>"
            }
            return String(pair)
        }
        appendUnique("URL query values scrubbed", to: &redactions)
        return "\(path)?\(pairs.joined(separator: "&"))"
    }

    static func redactSensitiveText(_ text: String, redactions: inout [String]) -> String {
        var result = text
        if let regex = try? NSRegularExpression(pattern: #"\?([^\s]+)"#) {
            let matches = regex.matches(in: result, range: NSRange(result.startIndex..., in: result))
            for match in matches.reversed() {
                guard let r = Range(match.range, in: result) else { continue }
                let orig = String(result[r])
                result.replaceSubrange(r, with: redactQueryValues(in: orig, redactions: &redactions))
            }
        }
        return result
    }

    static func scrubStreamChunk(_ text: String, redactions: inout [String]) -> String {
        let headerSection = text.components(separatedBy: "\r\n\r\n").first
            ?? text.components(separatedBy: "\n\n").first
            ?? text
        let sensitivePrefixes = ["authorization:", "cookie:", "set-cookie:", "x-api-key:", "proxy-authorization:"]
        var out: [String] = []
        for rawLine in headerSection.split(whereSeparator: \.isNewline).prefix(10) {
            let line = String(rawLine)
            let lower = line.lowercased()
            if let matchedPrefix = sensitivePrefixes.first(where: { lower.hasPrefix($0) }) {
                let headerName = String(line.prefix(matchedPrefix.count))
                out.append("\(headerName) <redacted>")
                appendUnique("Sensitive HTTP header values stripped", to: &redactions)
            } else {
                out.append(redactSensitiveText(line, redactions: &redactions))
            }
        }
        return out.joined(separator: "\n")
    }

    private static func renderJSON(_ obj: [String: Any], anonymizeIPs: Bool, redactions: inout [String]) -> String {
        let data = (try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys])) ?? Data("{}".utf8)
        let raw = String(data: data, encoding: .utf8) ?? "{}"
        if anonymizeIPs {
            appendUnique("IPv4 & IPv6 addresses anonymized", to: &redactions)
            return ReportExporter.anonymizeAddresses(in: raw)
        }
        return raw
    }

    private static func appendUnique(_ value: String, to list: inout [String]) {
        if !list.contains(value) {
            list.append(value)
        }
    }
}

/// Optional AI provider client (Ollama local, Gemini API, or OpenAI-compatible endpoints).
public enum AIExplanationService {
    private static let systemPrompt = """
    You are Wirefish's friendly networking tutor ('Wireshark for Dummies').
    Explain the sanitized packet/activity metadata clearly in plain English:
    1. Start with a 1-sentence TL;DR.
    2. Highlight whether anything looks slow, broken, or suspicious.
    3. Give 1-2 practical next steps without jargon.
    Keep your response concise (under 180 words).
    """

    public static func buildURLRequest(
        settings: AISettings,
        apiKey: String?,
        payload: SanitizedDiagnosisPayload,
        question: String
    ) throws -> URLRequest {
        let trimmedEndpoint = settings.endpointURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedModel = settings.modelName.trimmingCharacters(in: .whitespacesAndNewlines)
        let userContent = """
        Question: \(question)

        Sanitized Network Metadata (JSON):
        \(payload.jsonPreview)
        """

        switch settings.provider {
        case .ollama:
            guard let url = URL(string: trimmedEndpoint) else { throw AIError.invalidEndpoint }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let body: [String: Any] = [
                "model": trimmedModel,
                "stream": false,
                "messages": [
                    ["role": "system", "content": systemPrompt],
                    ["role": "user", "content": userContent]
                ]
            ]
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            return req

        case .gemini:
            let key = (apiKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { throw AIError.missingAPIKey(settings.provider.displayName) }
            let base = trimmedEndpoint.hasSuffix("/") ? String(trimmedEndpoint.dropLast()) : trimmedEndpoint
            let fullURLString = "\(base)/\(trimmedModel):generateContent?key=\(key)"
            guard let url = URL(string: fullURLString) else { throw AIError.invalidEndpoint }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let body: [String: Any] = [
                "systemInstruction": ["parts": [["text": systemPrompt]]],
                "contents": [["parts": [["text": userContent]]]]
            ]
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            return req

        case .openAICompatible:
            let key = (apiKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { throw AIError.missingAPIKey(settings.provider.displayName) }
            guard let url = URL(string: trimmedEndpoint) else { throw AIError.invalidEndpoint }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization")
            let body: [String: Any] = [
                "model": trimmedModel,
                "messages": [
                    ["role": "system", "content": systemPrompt],
                    ["role": "user", "content": userContent]
                ]
            ]
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            return req
        }
    }

    public static func parseResponseText(data: Data, provider: AIProviderKind) throws -> String {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AIError.invalidResponse("Expected JSON object.")
        }

        switch provider {
        case .ollama:
            if let message = json["message"] as? [String: Any],
               let content = message["content"] as? String {
                return content.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if let resp = json["response"] as? String {
                return resp.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            throw AIError.invalidResponse("Missing `message.content` in Ollama response.")

        case .gemini:
            if let candidates = json["candidates"] as? [[String: Any]],
               let content = candidates.first?["content"] as? [String: Any],
               let parts = content["parts"] as? [[String: Any]],
               let text = parts.first?["text"] as? String {
                return text.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            throw AIError.invalidResponse("Missing candidate text in Gemini response.")

        case .openAICompatible:
            if let choices = json["choices"] as? [[String: Any]],
               let message = choices.first?["message"] as? [String: Any],
               let content = message["content"] as? String {
                return content.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            throw AIError.invalidResponse("Missing `choices[0].message.content` in response.")
        }
    }

    public static func diagnose(
        settings: AISettings,
        apiKey: String?,
        payload: SanitizedDiagnosisPayload,
        question: String
    ) async throws -> String {
        let request = try buildURLRequest(settings: settings, apiKey: apiKey, payload: payload, question: question)
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            let body = String(data: data, encoding: .utf8) ?? ""
            throw AIError.httpError(http.statusCode, body)
        }
        return try parseResponseText(data: data, provider: settings.provider)
    }
}
