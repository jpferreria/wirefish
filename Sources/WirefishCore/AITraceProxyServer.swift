import Foundation
import Network

private final class OnceBox: @unchecked Sendable {
    private var fired = false
    private let lock = NSLock()

    func once(_ block: () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        if !fired {
            fired = true
            block()
        }
    }
}

private final class ReceiveGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false
    private var timer: DispatchSourceTimer?

    func start(queue: DispatchQueue, timeoutSeconds: Int, onTimeout: @escaping @Sendable () -> Void) {
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now() + .seconds(timeoutSeconds))
        source.setEventHandler { [weak self] in
            guard let self, self.claim() else { return }
            onTimeout()
        }
        lock.lock()
        if !resumed {
            self.timer = source
            source.resume()
            lock.unlock()
        } else {
            lock.unlock()
            source.cancel()
            source.resume()
        }
    }

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !resumed else { return false }
        resumed = true
        timer?.cancel()
        timer = nil
        return true
    }
}

private enum ProxyResponseError: Error, LocalizedError, Sendable {
    case responseTooLarge

    var errorDescription: String? {
        "Upstream response exceeded proxy size limit."
    }
}

/// Shared ephemeral URLSession that reads upstream responses in buffered chunks,
/// enforces a strict byte cap with immediate task cancellation, and blocks redirects.
private final class BoundedProxySession: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private final class TaskState {
        let maxBytes: Int
        let continuation: CheckedContinuation<(Data, URLResponse), Error>
        var response: URLResponse?
        var buffer = Data()
        var finished = false

        init(maxBytes: Int, continuation: CheckedContinuation<(Data, URLResponse), Error>) {
            self.maxBytes = maxBytes
            self.continuation = continuation
        }
    }

    private let lock = NSLock()
    private var states: [Int: TaskState] = [:]
    private lazy var session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.timeoutIntervalForRequest = 120
        return URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }()

    func load(request: URLRequest, maxBytes: Int) async throws -> (Data, URLResponse) {
        try await withCheckedThrowingContinuation { cont in
            let task = session.dataTask(with: request)
            let state = TaskState(maxBytes: maxBytes, continuation: cont)
            lock.lock()
            states[task.taskIdentifier] = state
            lock.unlock()
            task.resume()
        }
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        lock.lock()
        guard let state = states[dataTask.taskIdentifier] else {
            lock.unlock()
            completionHandler(.cancel)
            return
        }
        if response.expectedContentLength > Int64(state.maxBytes) {
            states.removeValue(forKey: dataTask.taskIdentifier)
            state.finished = true
            lock.unlock()
            completionHandler(.cancel)
            state.continuation.resume(throwing: ProxyResponseError.responseTooLarge)
            return
        }
        state.response = response
        if response.expectedContentLength > 0 {
            state.buffer.reserveCapacity(Int(min(response.expectedContentLength, Int64(state.maxBytes))))
        }
        lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        guard let state = states[dataTask.taskIdentifier], !state.finished else {
            lock.unlock()
            dataTask.cancel()
            return
        }
        let (newCount, overflow) = state.buffer.count.addingReportingOverflow(data.count)
        if overflow || newCount > state.maxBytes {
            states.removeValue(forKey: dataTask.taskIdentifier)
            state.finished = true
            lock.unlock()
            dataTask.cancel()
            state.continuation.resume(throwing: ProxyResponseError.responseTooLarge)
            return
        }
        state.buffer.append(data)
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        guard let state = states.removeValue(forKey: task.taskIdentifier), !state.finished else {
            lock.unlock()
            return
        }
        state.finished = true
        let data = state.buffer
        let response = state.response ?? task.response
        lock.unlock()

        if let error {
            state.continuation.resume(throwing: error)
        } else if let response {
            state.continuation.resume(returning: (data, response))
        } else {
            state.continuation.resume(throwing: URLError(.badServerResponse))
        }
    }
}

/// Optional loopback-only (`127.0.0.1`) reverse proxy that lets developers inspect
/// Gemini, OpenAI, Anthropic, and Ollama request/response metadata (model, tool calls,
/// status, latency) without TLS certificates or storing any API keys.
public actor AITraceProxyServer {
    enum ContentLengthParseResult: Equatable, Sendable {
        case fixed(Int)
        case chunked
        case invalid
        case tooLarge
    }

    private enum ReceiveOutcome {
        case complete(Data)
        case tooLarge
        case malformed
        case closed
    }

    private static let maxRequestBytes = 4 * 1024 * 1024
    private static let maxResponseBytes = 8 * 1024 * 1024
    private static let maxActiveConnections = 64
    private static let receiveTimeoutSeconds = 30
    private static let responseLoader = BoundedProxySession()

    private var listener: NWListener?
    private var continuation: AsyncStream<AITraceEvent>.Continuation?
    private let queue = DispatchQueue(label: "dev.wirefish.ai-proxy")
    private var activePort: UInt16 = 0
    private var activeConnections = 0
    private var startTime = Date()
    private var eventCounter = 0

    public init() {}

    public static func resolveUpstream(requestTarget: String) -> (provider: AIProvider, upstreamURL: URL, cleanPath: String)? {
        let trimmed = requestTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("/"),
              !requestTarget.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }),
              !trimmed.unicodeScalars.contains(where: { $0.value == 0x20 }) else {
            return nil
        }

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
                guard let baseURL = URL(string: route.base),
                      let url = URL(string: route.base + path),
                      url.scheme?.lowercased() == baseURL.scheme?.lowercased(),
                      url.host?.lowercased() == baseURL.host?.lowercased(),
                      url.port == baseURL.port else {
                    return nil
                }
                return (route.provider, url, path)
            }
        }
        return nil
    }

    /// Guards against DNS-rebinding and cross-origin browser requests targeting local runtimes (e.g. Ollama).
    public static func isAllowedProxyRequestHeaders(_ headers: [(String, String)], boundPort: UInt16) -> Bool {
        let allowedHosts: Set<String> = [
            "127.0.0.1",
            "127.0.0.1:\(boundPort)",
            "localhost",
            "localhost:\(boundPort)",
            "[::1]",
            "[::1]:\(boundPort)"
        ]

        var hostValues: [String] = []
        for (rawName, rawValue) in headers {
            let name = rawName.lowercased()
            let value = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)

            if name == "host" {
                hostValues.append(value.lowercased())
            } else if name == "origin", !value.isEmpty {
                guard let originURL = URL(string: value),
                      let scheme = originURL.scheme?.lowercased(),
                      (scheme == "http" || scheme == "https"),
                      let host = originURL.host,
                      LocalNetworkContext.isLoopbackAddress(host) else {
                    return false
                }
            } else if name == "sec-fetch-site" {
                if value.lowercased() == "cross-site" {
                    return false
                }
            }
        }

        guard hostValues.count == 1, let host = hostValues.first, allowedHosts.contains(host) else {
            return false
        }
        return true
    }

    static func parseContentLength(
        fromHeaderText headerText: String,
        headerEndOffset: Int,
        maxTotalBytes: Int
    ) -> ContentLengthParseResult {
        let lines = headerText.components(separatedBy: "\r\n")
        var isChunked = false
        var parsedContentLength: Int?

        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)

            if name == "transfer-encoding" {
                if value.lowercased().contains("chunked") {
                    isChunked = true
                }
            } else if name == "content-length" {
                guard !value.isEmpty,
                      value.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }) else {
                    return .invalid
                }
                guard let length = Int(value) else {
                    return .tooLarge
                }
                if let existing = parsedContentLength, existing != length {
                    return .invalid
                }
                parsedContentLength = length
            }
        }

        if isChunked && parsedContentLength != nil {
            return .invalid
        }
        if isChunked {
            return .chunked
        }

        let contentLength = parsedContentLength ?? 0
        let (total, overflow) = headerEndOffset.addingReportingOverflow(contentLength)
        if overflow || total > maxTotalBytes {
            return .tooLarge
        }
        return .fixed(total)
    }

    static func decodeChunkedBody(_ data: Data, maxBytes: Int) -> Data? {
        let crlf = Data("\r\n".utf8)
        let doubleCRLF = Data("\r\n\r\n".utf8)
        var decoded = Data()
        var offset = data.startIndex

        while offset < data.endIndex {
            guard let lineEnd = data[offset...].range(of: crlf),
                  let sizeLine = String(data: data[offset..<lineEnd.lowerBound], encoding: .ascii) else {
                return nil
            }
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1)
                .first
                .map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
            guard !hexPart.isEmpty,
                  hexPart.unicodeScalars.allSatisfy({
                      ($0.value >= 0x30 && $0.value <= 0x39)
                          || ($0.value >= 0x41 && $0.value <= 0x46)
                          || ($0.value >= 0x61 && $0.value <= 0x66)
                  }),
                  let chunkSize = Int(hexPart, radix: 16),
                  chunkSize >= 0 else {
                return nil
            }

            offset = lineEnd.upperBound
            if chunkSize == 0 {
                // Terminating chunk may have an immediate CRLF or trailer headers ending with CRLFCRLF.
                let remaining = data[offset...]
                if remaining.starts(with: crlf) || remaining.range(of: doubleCRLF) != nil {
                    return decoded
                }
                return nil
            }

            let (newTotal, totalOverflow) = decoded.count.addingReportingOverflow(chunkSize)
            if totalOverflow || newTotal > maxBytes {
                return nil
            }
            guard chunkSize <= data.distance(from: offset, to: data.endIndex) else {
                return nil
            }
            let chunkEnd = data.index(offset, offsetBy: chunkSize)
            decoded.append(data[offset..<chunkEnd])
            guard data[chunkEnd...].starts(with: crlf) else {
                return nil
            }
            offset = data.index(chunkEnd, offsetBy: 2)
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
            let box = OnceBox()

            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let actual = listener.port?.rawValue ?? port
                    box.once { cont.resume(returning: actual) }
                case .failed(let err):
                    box.once { cont.resume(throwing: err) }
                case .cancelled:
                    box.once { cont.resume(throwing: CancellationError()) }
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
        guard activeConnections < Self.maxActiveConnections else {
            connection.start(queue: queue)
            let body = Data("Too many connections.".utf8)
            let header = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            var out = Data(header.utf8)
            out.append(body)
            connection.send(content: out, completion: .contentProcessed { _ in
                connection.cancel()
            })
            return
        }
        activeConnections += 1
        connection.start(queue: queue)
        Task {
            await self.handleHTTPConnection(connection)
        }
    }

    private func handleHTTPConnection(_ connection: NWConnection) async {
        defer { activeConnections = max(0, activeConnections - 1) }

        let received = await receiveHTTPRequest(from: connection, maxBytes: Self.maxRequestBytes)
        let requestData: Data
        switch received {
        case .complete(let data):
            requestData = data
        case .tooLarge:
            await sendSimpleResponse(connection: connection, status: "413 Payload Too Large", body: "Request exceeded proxy size limit.")
            return
        case .malformed:
            await sendSimpleResponse(connection: connection, status: "400 Bad Request", body: "Malformed HTTP request")
            return
        case .closed:
            connection.cancel()
            return
        }

        guard let parsed = Self.parseHTTPRequest(requestData) else {
            await sendSimpleResponse(connection: connection, status: "400 Bad Request", body: "Malformed HTTP request")
            return
        }
        guard Self.isAllowedProxyRequestHeaders(parsed.headers, boundPort: activePort) else {
            await sendSimpleResponse(connection: connection, status: "403 Forbidden", body: "Blocked non-loopback proxy request headers.")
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
        urlRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        urlRequest.timeoutInterval = 120

        let skipHeaders: Set<String> = [
            "host", "content-length", "connection", "accept-encoding", "transfer-encoding",
            "keep-alive", "proxy-connection", "te", "trailer", "upgrade"
        ]
        for (name, value) in parsed.headers where !skipHeaders.contains(name.lowercased()) {
            urlRequest.addValue(value, forHTTPHeaderField: name)
        }

        let reqStart = Date()
        do {
            let (respData, response) = try await Self.responseLoader.load(
                request: urlRequest,
                maxBytes: Self.maxResponseBytes
            )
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

            let reasonPhrase = Self.sanitizeHeaderValue(HTTPURLResponse.localizedString(forStatusCode: statusCode).capitalized)
            let contentType = Self.sanitizeHeaderValue(httpResp?.value(forHTTPHeaderField: "Content-Type") ?? "application/json")
            var headerLines = ["HTTP/1.1 \(statusCode) \(reasonPhrase)"]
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

    private static func sanitizeHeaderValue(_ raw: String) -> String {
        String(raw.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F })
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

    private func receiveChunkWithTimeout(from connection: NWConnection) async -> Data? {
        await withCheckedContinuation { cont in
            let guardBox = ReceiveGuard()
            guardBox.start(queue: queue, timeoutSeconds: Self.receiveTimeoutSeconds) {
                connection.cancel()
                cont.resume(returning: nil)
            }

            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, error in
                guard guardBox.claim() else { return }
                if error != nil {
                    cont.resume(returning: nil)
                    return
                }
                if let data, !data.isEmpty {
                    cont.resume(returning: data)
                } else {
                    cont.resume(returning: Data())
                }
            }
        }
    }

    private func receiveHTTPRequest(from connection: NWConnection, maxBytes: Int) async -> ReceiveOutcome {
        let headerSep = Data("\r\n\r\n".utf8)
        var buffer = Data()
        var headerEndOffset: Int?
        var expectedFixedTotal: Int?
        var isChunked = false

        while buffer.count <= maxBytes {
            guard let chunk = await receiveChunkWithTimeout(from: connection) else {
                return .closed
            }
            if chunk.isEmpty { break }

            let (newCount, overflow) = buffer.count.addingReportingOverflow(chunk.count)
            if overflow || newCount > maxBytes {
                return .tooLarge
            }
            buffer.append(chunk)

            if headerEndOffset == nil, let sep = buffer.range(of: headerSep) {
                guard let headerText = String(data: buffer[..<sep.lowerBound], encoding: .utf8) else {
                    return .malformed
                }
                let parsedLen = Self.parseContentLength(
                    fromHeaderText: headerText,
                    headerEndOffset: sep.upperBound,
                    maxTotalBytes: maxBytes
                )
                headerEndOffset = sep.upperBound

                switch parsedLen {
                case .fixed(let total):
                    expectedFixedTotal = total
                case .chunked:
                    isChunked = true
                case .invalid:
                    return .malformed
                case .tooLarge:
                    return .tooLarge
                }
            }

            if let expected = expectedFixedTotal, buffer.count >= expected {
                return .complete(Data(buffer.prefix(expected)))
            }
            if isChunked, let bodyStart = headerEndOffset, buffer.suffix(4) == headerSep {
                let rawBody = Data(buffer[bodyStart...])
                if let decodedBody = Self.decodeChunkedBody(rawBody, maxBytes: maxBytes) {
                    var normalized = Data(buffer[..<bodyStart])
                    normalized.append(decodedBody)
                    return .complete(normalized)
                }
            }
        }

        if buffer.isEmpty {
            return .closed
        }
        if isChunked {
            guard let bodyStart = headerEndOffset,
                  let decodedBody = Self.decodeChunkedBody(Data(buffer[bodyStart...]), maxBytes: maxBytes) else {
                return .malformed
            }
            var normalized = Data(buffer[..<bodyStart])
            normalized.append(decodedBody)
            return .complete(normalized)
        }
        if let expected = expectedFixedTotal, buffer.count < expected {
            return .malformed
        }
        return .complete(buffer)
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
