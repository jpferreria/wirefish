import Foundation
import Network

/// Optional loopback-only (`127.0.0.1`) reverse proxy that lets developers inspect
/// Gemini, OpenAI, Anthropic, and Ollama request/response metadata (model, tool calls,
/// status, latency) without TLS certificates or storing any API keys.
public actor AITraceProxyServer {
    private var listener: NWListener?
    private var continuation: AsyncStream<AITraceEvent>.Continuation?
    private let queue = DispatchQueue(label: "dev.wirefish.ai-proxy")
    private var activePort: UInt16 = 0
    private var startTime = Date()
    private var eventCounter = 0

    public init() {}

    public static func resolveUpstream(requestTarget: String) -> (provider: AIProvider, upstreamURL: URL, cleanPath: String)? {
        let trimmed = requestTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("/") else { return nil }

        let routes: [(prefix: String, provider: AIProvider, base: String)] = [
            ("/gemini", .gemini, "https://generativelanguage.googleapis.com"),
            ("/openai", .openAI, "https://api.openai.com"),
            ("/anthropic", .anthropic, "https://api.anthropic.com"),
            ("/ollama", .ollama, "http://127.0.0.1:11434")
        ]

        for route in routes {
            if trimmed == route.prefix || trimmed.hasPrefix(route.prefix + "/") || trimmed.hasPrefix(route.prefix + "?") {
                let suffix = String(trimmed.dropFirst(route.prefix.count))
                let path = suffix.isEmpty ? "/" : suffix
                guard let url = URL(string: route.base + path) else { return nil }
                return (route.provider, url, path)
            }
        }
        return nil
    }

    public static func envSnippets(port: UInt16) -> [(title: String, command: String)] {
        [
            ("Google Gemini", "export GEMINI_API_BASE=\"http://127.0.0.1:\(port)/gemini\""),
            ("OpenAI / Compatible", "export OPENAI_BASE_URL=\"http://127.0.0.1:\(port)/openai/v1\""),
            ("Anthropic Claude", "export ANTHROPIC_BASE_URL=\"http://127.0.0.1:\(port)/anthropic\""),
            ("Ollama", "export OLLAMA_HOST=\"http://127.0.0.1:\(port)/ollama\"")
        ]
    }

    public func start(port: UInt16 = 8899) async throws -> (port: UInt16, events: AsyncStream<AITraceEvent>) {
        stop()

        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: port == 0 ? .any : (NWEndpoint.Port(rawValue: port) ?? .any)
        )

        let listener = try NWListener(using: params)
        self.listener = listener
        self.startTime = Date()
        self.eventCounter = 0

        let stream = AsyncStream<AITraceEvent> { cont in
            self.continuation = cont
        }

        listener.newConnectionHandler = { [weak self] connection in
            Task {
                await self?.accept(connection)
            }
        }

        let boundPort: UInt16 = try await withCheckedThrowingContinuation { cont in
            final class ResumeBox: @unchecked Sendable {
                var resumed = false
                let lock = NSLock()
                func once(_ block: () -> Void) {
                    lock.lock()
                    defer { lock.unlock() }
                    if !resumed {
                        resumed = true
                        block()
                    }
                }
            }
            let box = ResumeBox()

            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let actual = listener.port?.rawValue ?? port
                    box.once { cont.resume(returning: actual) }
                case .failed(let err):
                    box.once { cont.resume(throwing: err) }
                default:
                    break
                }
            }
            listener.start(queue: queue)
        }

        self.activePort = boundPort
        return (boundPort, stream)
    }

    public func stop() {
        listener?.cancel()
        listener = nil
        continuation?.finish()
        continuation = nil
        activePort = 0
    }

    public func currentPort() -> UInt16 {
        activePort
    }

    private func accept(_ connection: NWConnection) {
        connection.start(queue: queue)
        Task {
            await self.handleHTTPConnection(connection)
        }
    }

    private func handleHTTPConnection(_ connection: NWConnection) async {
        guard let requestData = await receiveHTTPRequest(from: connection, maxBytes: 4 * 1024 * 1024) else {
            connection.cancel()
            return
        }
        guard let parsed = Self.parseHTTPRequest(requestData) else {
            await sendSimpleResponse(connection: connection, status: "400 Bad Request", body: "Malformed HTTP request")
            return
        }
        guard let route = Self.resolveUpstream(requestTarget: parsed.target) else {
            await sendSimpleResponse(
                connection: connection,
                status: "404 Not Found",
                body: "Unknown Wirefish AI proxy prefix. Use /gemini, /openai, /anthropic, or /ollama."
            )
            return
        }

        var urlRequest = URLRequest(url: route.upstreamURL)
        urlRequest.httpMethod = parsed.method
        urlRequest.httpBody = parsed.body.isEmpty ? nil : parsed.body
        urlRequest.timeoutInterval = 120

        let skipHeaders: Set<String> = ["host", "content-length", "connection", "accept-encoding", "transfer-encoding"]
        for (name, value) in parsed.headers where !skipHeaders.contains(name.lowercased()) {
            urlRequest.setValue(value, forHTTPHeaderField: name)
        }

        let reqStart = Date()
        do {
            let (respData, response) = try await URLSession.shared.data(for: urlRequest)
            let httpResp = response as? HTTPURLResponse
            let statusCode = httpResp?.statusCode ?? 200
            let durationMs = max(0, Int((Date().timeIntervalSince(reqStart) * 1000).rounded()))

            let reqMeta = AIPayloadParser.extractMetadata(from: parsed.body, uri: route.cleanPath)
            let respMeta = AIPayloadParser.extractMetadata(from: respData, uri: route.cleanPath)

            let model = reqMeta.model ?? respMeta.model
            let mcpMethod = reqMeta.mcpMethod ?? respMeta.mcpMethod
            var toolSet = Set<String>()
            var tools: [String] = []
            for name in reqMeta.toolNames + respMeta.toolNames where toolSet.insert(name).inserted {
                tools.append(name)
            }

            let safePath = AIPayloadParser.redactQuerySecrets(in: route.cleanPath)
            eventCounter += 1
            let summary: String
            if let model, !tools.isEmpty {
                summary = "\(route.provider.displayName) (\(model)) invoked \(tools.joined(separator: ", "))."
            } else if let model {
                summary = "\(route.provider.displayName) \(parsed.method) using model \(model)."
            } else {
                summary = "\(route.provider.displayName) \(parsed.method) \(safePath) (\(statusCode))."
            }

            let event = AITraceEvent(
                id: "proxy:\(eventCounter)",
                timestamp: Date(),
                relativeTime: Date().timeIntervalSince(startTime),
                actorName: "AI Proxy (127.0.0.1:\(activePort))",
                provider: route.provider,
                role: route.provider.isLocalRuntime ? .localRuntime : .cloudLLM,
                endpointHost: route.upstreamURL.host ?? route.provider.displayName,
                endpointPath: safePath,
                modelName: model,
                mcpMethod: mcpMethod,
                toolNames: tools,
                bytesSent: parsed.body.count,
                bytesReceived: respData.count,
                durationMs: durationMs,
                httpStatusCode: statusCode,
                isOutboundExternal: !route.provider.isLocalRuntime,
                isUnexpectedLocalEgress: false,
                visibility: .proxyInspected,
                health: statusCode >= 500 ? .error : (statusCode >= 400 ? .warning : .normal),
                summary: summary
            )
            continuation?.yield(event)

            var headerLines = ["HTTP/1.1 \(statusCode) \(HTTPURLResponse.localizedString(forStatusCode: statusCode).capitalized)"]
            let contentType = httpResp?.value(forHTTPHeaderField: "Content-Type") ?? "application/json"
            headerLines.append("Content-Type: \(contentType)")
            headerLines.append("Content-Length: \(respData.count)")
            headerLines.append("Connection: close")
            let headerData = Data((headerLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
            var out = Data()
            out.append(headerData)
            out.append(respData)

            connection.send(content: out, completion: .contentProcessed { _ in
                connection.cancel()
            })
        } catch {
            await sendSimpleResponse(connection: connection, status: "502 Bad Gateway", body: "Upstream error: \(error.localizedDescription)")
        }
    }

    private func sendSimpleResponse(connection: NWConnection, status: String, body: String) async {
        let bodyData = Data(body.utf8)
        let response = "HTTP/1.1 \(status)\r\nContent-Type: text/plain\r\nContent-Length: \(bodyData.count)\r\nConnection: close\r\n\r\n"
        var out = Data(response.utf8)
        out.append(bodyData)
        connection.send(content: out, completion: .contentProcessed { _ in
            connection.cancel()
        })
    }

    private func receiveHTTPRequest(from connection: NWConnection, maxBytes: Int) async -> Data? {
        var buffer = Data()
        var expectedTotalLength: Int?

        while buffer.count < maxBytes {
            let chunk: Data? = await withCheckedContinuation { cont in
                connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                    if let error = error {
                        _ = error
                        cont.resume(returning: nil)
                        return
                    }
                    if let data, !data.isEmpty {
                        cont.resume(returning: data)
                    } else if isComplete {
                        cont.resume(returning: Data())
                    } else {
                        cont.resume(returning: Data())
                    }
                }
            }
            guard let chunk else { return nil }
            if chunk.isEmpty { break }
            buffer.append(chunk)

            if expectedTotalLength == nil, let sep = buffer.range(of: Data("\r\n\r\n".utf8)) {
                let headerText = String(data: buffer[..<sep.lowerBound], encoding: .utf8) ?? ""
                var contentLength = 0
                for line in headerText.split(whereSeparator: \.isNewline) {
                    if line.lowercased().hasPrefix("content-length:") {
                        let val = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                        contentLength = Int(val) ?? 0
                    }
                }
                expectedTotalLength = sep.upperBound + contentLength
            }
            if let expected = expectedTotalLength, buffer.count >= expected {
                break
            }
        }
        return buffer.isEmpty ? nil : buffer
    }

    private static func parseHTTPRequest(_ data: Data) -> (method: String, target: String, headers: [(String, String)], body: Data)? {
        guard let sep = data.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        guard let headerText = String(data: data[..<sep.lowerBound], encoding: .utf8) else { return nil }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let parts = requestLine.split(separator: " ", maxSplits: 2)
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0])
        let target = String(parts[1])

        var headers: [(String, String)] = []
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers.append((name, value))
        }
        let body = Data(data[sep.upperBound...])
        return (method, target, headers, body)
    }
}
