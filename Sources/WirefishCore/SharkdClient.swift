import Foundation

public enum SharkdError: Error, LocalizedError, Sendable {
    case binaryNotFound
    case notRunning
    case processExited(Int32)
    case invalidResponse(String)
    case rpcError(code: Int, message: String)

    public var errorDescription: String? {
        switch self {
        case .binaryNotFound:
            return "Could not find the `sharkd` binary."
        case .notRunning:
            return "`sharkd` background daemon is not running."
        case .processExited(let code):
            return "`sharkd` exited unexpectedly with status \(code)."
        case .invalidResponse(let detail):
            return "Unexpected response from `sharkd`: \(detail)"
        case .rpcError(_, let message):
            return message
        }
    }
}

public struct SharkdStatus: Sendable, Hashable {
    public let frames: Int
    public let duration: Double
    public let filename: String?
    public let filesize: Int?
}

public struct SharkdAnalysis: Sendable, Hashable {
    public let frames: Int
    public let protocols: [String]
    public let firstTimestamp: Double?
    public let lastTimestamp: Double?
}

public struct SharkdFrameRow: Sendable, Hashable {
    public let number: Int
    public let columns: [String]
}

public struct SharkdCompletionField: Sendable, Hashable {
    public let field: String
    public let name: String
}

private final class SharkdManagedProcess: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?

    deinit {
        terminateAndClear()
    }

    func set(_ proc: Process) {
        lock.lock()
        let previous = process
        process = proc
        lock.unlock()
        if let previous, previous.isRunning {
            previous.terminate()
        }
    }

    func isRunning() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return process?.isRunning == true
    }

    func exitStatusIfStopped() -> Int32? {
        lock.lock()
        defer { lock.unlock() }
        guard let process, !process.isRunning else { return nil }
        return process.terminationStatus
    }

    func terminateAndClear() {
        lock.lock()
        let proc = process
        process = nil
        lock.unlock()
        if let proc, proc.isRunning {
            proc.terminate()
        }
    }
}

/// Async JSON-RPC 2.0 client wrapping `sharkd -` over stdio pipes.
public actor SharkdClient {
    private let binaryURL: URL
    private let managedProcess = SharkdManagedProcess()
    private let ioQueue = DispatchQueue(label: "dev.wirefish.sharkd.io", qos: .userInitiated, attributes: .concurrent)
    private var stdinHandle: FileHandle?
    private var stdoutTask: Task<Void, Never>?
    private var nextRequestId: Int = 1
    private var pending: [Int: CheckedContinuation<[String: Any], Error>] = [:]

    public init(binaryURL: URL) {
        self.binaryURL = binaryURL
    }

    /// Synchronously terminates the child `sharkd` process (safe to call during app termination).
    public nonisolated func terminateImmediately() {
        managedProcess.terminateAndClear()
    }

    public func start() throws {
        if managedProcess.isRunning() {
            return
        }

        let proc = Process()
        proc.executableURL = binaryURL
        proc.arguments = ["-"]

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()

        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        try proc.run()
        managedProcess.set(proc)
        self.stdinHandle = stdinPipe.fileHandleForWriting

        // Drain stderr on a dedicated DispatchQueue so blocking reads never pin Swift's cooperative pool.
        let errHandle = stderrPipe.fileHandleForReading
        ioQueue.async {
            while true {
                let chunk = errHandle.availableData
                if chunk.isEmpty { break }
            }
        }

        // Read newline-delimited JSON-RPC responses on a dedicated DispatchQueue and bridge via AsyncStream.
        let outHandle = stdoutPipe.fileHandleForReading
        let lineStream = AsyncStream<String> { continuation in
            ioQueue.async {
                var buffer = Data()
                while true {
                    let chunk = outHandle.availableData
                    if chunk.isEmpty {
                        break
                    }
                    buffer.append(chunk)
                    while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                        let lineData = buffer[..<newlineIndex]
                        buffer.removeSubrange(...newlineIndex)
                        if let line = String(data: lineData, encoding: .utf8) {
                            continuation.yield(line)
                        }
                    }
                }
                if !buffer.isEmpty, let line = String(data: buffer, encoding: .utf8) {
                    continuation.yield(line)
                }
                continuation.finish()
            }
        }

        stdoutTask?.cancel()
        stdoutTask = Task { [weak self] in
            for await line in lineStream {
                if Task.isCancelled { break }
                await self?.handleStdoutLine(line)
            }
            if !Task.isCancelled {
                await self?.handleStreamEnded()
            }
        }
    }

    public func stop() {
        stdoutTask?.cancel()
        stdoutTask = nil

        if let stdinHandle {
            try? stdinHandle.close()
            self.stdinHandle = nil
        }

        managedProcess.terminateAndClear()

        let error = SharkdError.notRunning
        let continuations = pending.values
        pending.removeAll()
        for continuation in continuations {
            continuation.resume(throwing: error)
        }
    }

    public func load(fileURL: URL) async throws {
        if !managedProcess.isRunning() {
            try start()
        }
        _ = try await call(method: "load", params: ["file": fileURL.path])
    }

    public func status() async throws -> SharkdStatus {
        let result = try await call(method: "status")
        return SharkdStatus(
            frames: result["frames"] as? Int ?? 0,
            duration: result["duration"] as? Double ?? 0,
            filename: result["filename"] as? String,
            filesize: result["filesize"] as? Int
        )
    }

    public func analyse() async throws -> SharkdAnalysis {
        let result = try await call(method: "analyse")
        return SharkdAnalysis(
            frames: result["frames"] as? Int ?? 0,
            protocols: result["protocols"] as? [String] ?? [],
            firstTimestamp: result["first"] as? Double,
            lastTimestamp: result["last"] as? Double
        )
    }

    public func frames(filter: String = "", skip: Int = 0, limit: Int = 500) async throws -> [SharkdFrameRow] {
        var params: [String: Any] = ["limit": max(1, limit)]
        if !filter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            params["filter"] = filter
        }
        if skip > 0 {
            params["skip"] = skip
        }

        let response = try await callRaw(method: "frames", params: params)
        guard let rows = response["result"] as? [[String: Any]] else {
            return []
        }

        return rows.compactMap { row in
            guard let num = row["num"] as? Int else { return nil }
            let columns = row["c"] as? [String] ?? []
            return SharkdFrameRow(number: num, columns: columns)
        }
    }

    public func frameDetail(number: Int) async throws -> PacketDetail {
        let result = try await call(
            method: "frame",
            params: [
                "frame": number,
                "proto": true,
                "bytes": true
            ]
        )

        let rawTree = result["tree"] as? [[String: Any]] ?? []
        let tree = Self.parseTreeNodes(rawTree, prefix: "f\(number)")

        var rawBytes: Data?
        if let base64 = result["bytes"] as? String {
            rawBytes = Data(base64Encoded: base64)
        }

        var followOptions: [FollowOption] = []
        if let fol = result["fol"] as? [[String]] {
            for entry in fol where entry.count >= 2 {
                followOptions.append(FollowOption(protocolName: entry[0], filter: entry[1]))
            }
        }

        let comment: String?
        if let commentArray = result["comment"] as? [String], let first = commentArray.first, !first.isEmpty {
            comment = first
        } else if let commentStr = result["comment"] as? String, !commentStr.isEmpty {
            comment = commentStr
        } else {
            comment = Self.findCommentNode(in: tree)
        }

        return PacketDetail(
            frameNumber: number,
            tree: tree,
            rawBytes: rawBytes,
            followOptions: followOptions,
            comment: comment
        )
    }

    public func setTLSKeylogFile(_ path: String?) async throws {
        _ = try await call(
            method: "setconf",
            params: [
                "name": "tls.keylog_file",
                "value": path ?? ""
            ]
        )
    }

    public func setComment(frame: Int, comment: String) async throws {
        _ = try await call(
            method: "setcomment",
            params: [
                "frame": frame,
                "comment": comment
            ]
        )
    }

    public func follow(protocolName: String, filter: String) async throws -> FollowStreamResult {
        let result = try await call(
            method: "follow",
            params: [
                "follow": protocolName,
                "filter": filter
            ]
        )

        let shost = result["shost"] as? String ?? "Server"
        let sport = result["sport"] as? String ?? ""
        let chost = result["chost"] as? String ?? "Client"
        let cport = result["cport"] as? String ?? ""
        let sbytes = result["sbytes"] as? Int ?? 0
        let cbytes = result["cbytes"] as? Int ?? 0

        let clientLabel = cport.isEmpty ? chost : "\(chost):\(cport)"
        let serverLabel = sport.isEmpty ? shost : "\(shost):\(sport)"

        let rawPayloads = result["payloads"] as? [[String: Any]] ?? []
        let chunks: [FollowChunk] = rawPayloads.enumerated().compactMap { idx, item in
            guard let b64 = item["d"] as? String,
                  let data = Data(base64Encoded: b64) else {
                return nil
            }
            let frameNum = item["n"] as? Int ?? 0
            let isServer = (item["s"] as? Int ?? 0) == 1
            let text = String(data: data, encoding: .utf8)
                ?? String(data: data, encoding: .isoLatin1)
                ?? data.map { String(format: "%02x", $0) }.joined(separator: " ")
            return FollowChunk(
                id: idx,
                frameNumber: frameNum,
                isFromClient: !isServer,
                rawData: data,
                text: text
            )
        }

        return FollowStreamResult(
            protocolName: protocolName,
            filter: filter,
            clientLabel: clientLabel,
            serverLabel: serverLabel,
            clientBytes: cbytes,
            serverBytes: sbytes,
            chunks: chunks
        )
    }

    /// Validates a Wireshark display filter. Returns `nil` when valid, or an error message when invalid.
    public func checkFilter(_ filter: String) async throws -> String? {
        let trimmed = filter.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        do {
            _ = try await call(method: "check", params: ["filter": trimmed])
            return nil
        } catch let SharkdError.rpcError(_, message) {
            return message
        }
    }

    public func completeField(_ prefix: String) async throws -> [SharkdCompletionField] {
        let result = try await call(method: "complete", params: ["field": prefix])
        let items = result["field"] as? [[String: Any]] ?? []
        return items.compactMap { item in
            guard let field = item["f"] as? String else { return nil }
            let name = item["n"] as? String ?? field
            return SharkdCompletionField(field: field, name: name)
        }
    }

    // MARK: - Private JSON-RPC Mechanics

    private func call(method: String, params: [String: Any]? = nil) async throws -> [String: Any] {
        let envelope = try await callRaw(method: method, params: params)
        guard let result = envelope["result"] as? [String: Any] else {
            throw SharkdError.invalidResponse("Missing `result` object for method `\(method)`.")
        }
        return result
    }

    private func callRaw(method: String, params: [String: Any]? = nil) async throws -> [String: Any] {
        if !managedProcess.isRunning() {
            try start()
        }
        guard let stdinHandle else {
            throw SharkdError.notRunning
        }

        let requestId = nextRequestId
        nextRequestId += 1

        var payload: [String: Any] = [
            "jsonrpc": "2.0",
            "id": requestId,
            "method": method
        ]
        if let params {
            payload["params"] = params
        }

        let jsonData = try JSONSerialization.data(withJSONObject: payload, options: [])
        var lineData = jsonData
        lineData.append(0x0A) // newline

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                pending[requestId] = continuation
                do {
                    try stdinHandle.write(contentsOf: lineData)
                } catch {
                    if let removed = pending.removeValue(forKey: requestId) {
                        removed.resume(throwing: error)
                    }
                }
            }
        } onCancel: {
            Task {
                await self.cancelPendingRequest(id: requestId)
            }
        }
    }

    private func cancelPendingRequest(id: Int) {
        if let continuation = pending.removeValue(forKey: id) {
            continuation.resume(throwing: CancellationError())
        }
    }

    private func handleStdoutLine(_ line: String) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let data = trimmed.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = json["id"] as? Int,
              let continuation = pending.removeValue(forKey: id) else {
            return
        }

        if let errorObj = json["error"] as? [String: Any] {
            let code = errorObj["code"] as? Int ?? -1
            let message = errorObj["message"] as? String ?? "Unknown sharkd error"
            continuation.resume(throwing: SharkdError.rpcError(code: code, message: message))
            return
        }

        continuation.resume(returning: json)
    }

    private func handleStreamEnded() {
        let status = managedProcess.exitStatusIfStopped() ?? -1
        managedProcess.terminateAndClear()
        let continuations = pending.values
        pending.removeAll()
        for continuation in continuations {
            continuation.resume(throwing: SharkdError.processExited(status))
        }
        stdinHandle = nil
    }

    private static func parseTreeNodes(_ rawNodes: [[String: Any]], prefix: String) -> [ProtocolTreeNode] {
        rawNodes.enumerated().map { idx, node in
            let id = "\(prefix).\(idx)"
            let label = node["l"] as? String ?? ""
            let nodeType = node["t"] as? String
            let filterExpr = node["f"] as? String
            let explicitFieldName = node["fn"] as? String
            let fieldKey = explicitFieldName ?? filterExpr.flatMap { Self.extractFieldKey(from: $0) }
            let severity = node["s"] as? String

            var byteRange: Range<Int>?
            if let h = node["h"] as? [Int], h.count >= 2, h[0] >= 0, h[1] > 0 {
                byteRange = h[0]..<(h[0] + h[1])
            }

            let rawChildren = node["n"] as? [[String: Any]] ?? []
            let children = parseTreeNodes(rawChildren, prefix: id)

            return ProtocolTreeNode(
                id: id,
                label: label,
                nodeType: nodeType,
                filterExpression: filterExpr,
                fieldKey: fieldKey,
                severity: severity,
                byteRange: byteRange,
                children: children
            )
        }
    }

    private static func findCommentNode(in nodes: [ProtocolTreeNode]) -> String? {
        for node in nodes {
            if node.fieldKey == "frame.comment" && !node.label.isEmpty {
                return node.label
            }
            if let nested = findCommentNode(in: node.children) {
                return nested
            }
        }
        return nil
    }

    private static func extractFieldKey(from filterExpression: String) -> String? {
        let trimmed = filterExpression.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let token = trimmed.split(whereSeparator: { $0.isWhitespace || $0 == "=" || $0 == "!" || $0 == "<" || $0 == ">" }).first
        return token.map(String.init)
    }
}
