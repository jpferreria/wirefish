import Foundation

public enum CaptureError: Error, LocalizedError, Sendable {
    case missingBinaries
    case permissionDenied
    case failedToStart(String)

    public var errorDescription: String? {
        switch self {
        case .missingBinaries:
            return "Wireshark CLI tools (`dumpcap` and `tshark`) were not found."
        case .permissionDenied:
            return "macOS denied capture access on `/dev/bpf0`. Install or enable Wireshark's ChmodBPF helper first."
        case .failedToStart(let reason):
            return "Failed to start capture: \(reason)"
        }
    }
}

/// Manages live captures (`dumpcap` -> temp `.pcapng` + `tshark` live stream)
/// and offline `.pcap`/`.pcapng` loading.
public actor LiveCaptureManager {
    private var dumpcapProcess: Process?
    private var tsharkProcess: Process?
    private var feedTask: Task<Void, Never>?
    private var readTask: Task<Void, Never>?
    private var currentCaptureURL: URL?

    public init() {}

    public func isCapturing() -> Bool {
        dumpcapProcess?.isRunning == true
    }

    public func currentFileURL() -> URL? {
        currentCaptureURL
    }

    /// Starts live capture on `interface` using `dumpcap`, teeing packets simultaneously
    /// to a temporary `.pcapng` file and into `tshark -r -` for real-time `PacketSummary` batches.
    public func startLiveCapture(
        interface: NetworkInterface,
        binaries: WiresharkBinaries,
        tlsKeylogPath: String? = nil,
        maxCaptureFileMB: Int = 0
    ) throws -> (fileURL: URL, stream: AsyncThrowingStream<[PacketSummary], Error>) {
        try startLiveCapture(
            interfaces: [interface],
            binaries: binaries,
            tlsKeylogPath: tlsKeylogPath,
            maxCaptureFileMB: maxCaptureFileMB
        )
    }

    /// Starts live capture across one or more interfaces (e.g. `en0` + `lo0` for AI/MCP tracing),
    /// deduplicating interface device names automatically.
    public func startLiveCapture(
        interfaces: [NetworkInterface],
        binaries: WiresharkBinaries,
        tlsKeylogPath: String? = nil,
        maxCaptureFileMB: Int = 0
    ) throws -> (fileURL: URL, stream: AsyncThrowingStream<[PacketSummary], Error>) {
        guard let dumpcapURL = binaries.dumpcapURL, let tsharkURL = binaries.tsharkURL else {
            throw CaptureError.missingBinaries
        }
        guard binaries.hasCapturePermission else {
            throw CaptureError.permissionDenied
        }
        var seenDevices = Set<String>()
        let uniqueInterfaces = interfaces.filter { seenDevices.insert($0.deviceName).inserted }
        guard !uniqueInterfaces.isEmpty else {
            throw CaptureError.failedToStart("No network interface selected.")
        }

        stopCurrentProcessesOnly()

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("WirefishCaptures", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        let captureURL = tempDir.appendingPathComponent("capture-\(Int(Date().timeIntervalSince1970)).pcapng")
        FileManager.default.createFile(atPath: captureURL.path, contents: nil)
        self.currentCaptureURL = captureURL

        let fileHandle = try FileHandle(forWritingTo: captureURL)

        let dumpcap = Process()
        dumpcap.executableURL = dumpcapURL
        var dumpcapArgs: [String] = []
        for iface in uniqueInterfaces {
            dumpcapArgs.append("-i")
            dumpcapArgs.append(iface.deviceName)
        }
        dumpcapArgs.append(contentsOf: ["-q", "-w", "-"])
        dumpcap.arguments = dumpcapArgs
        let dumpcapOut = Pipe()
        let dumpcapErr = Pipe()
        dumpcap.standardOutput = dumpcapOut
        dumpcap.standardError = dumpcapErr

        let tshark = Process()
        tshark.executableURL = tsharkURL
        tshark.arguments = TsharkFieldExtractor.baseArguments(inputPath: "-", tlsKeylogPath: tlsKeylogPath)
        let tsharkIn = Pipe()
        let tsharkOut = Pipe()
        let tsharkErr = Pipe()
        tshark.standardInput = tsharkIn
        tshark.standardOutput = tsharkOut
        tshark.standardError = tsharkErr

        do {
            try tshark.run()
            try dumpcap.run()
        } catch {
            try? fileHandle.close()
            if tshark.isRunning { tshark.terminate() }
            if dumpcap.isRunning { dumpcap.terminate() }
            throw CaptureError.failedToStart(error.localizedDescription)
        }

        self.dumpcapProcess = dumpcap
        self.tsharkProcess = tshark

        // Drain stderr pipes asynchronously to prevent blocking.
        Task.detached(priority: .utility) {
            _ = dumpcapErr.fileHandleForReading.readDataToEndOfFile()
        }
        Task.detached(priority: .utility) {
            _ = tsharkErr.fileHandleForReading.readDataToEndOfFile()
        }

        // Tee dumpcap stdout -> temp capture file (respecting disk cap) + tshark stdin.
        let dumpRead = dumpcapOut.fileHandleForReading
        let tsharkWrite = tsharkIn.fileHandleForWriting
        let maxBytes: Int64 = maxCaptureFileMB > 0 ? Int64(maxCaptureFileMB) * 1_048_576 : 0
        feedTask = Task.detached(priority: .userInitiated) {
            var writtenBytes: Int64 = 0
            while !Task.isCancelled {
                let chunk = dumpRead.availableData
                if chunk.isEmpty {
                    break
                }
                if maxBytes == 0 || writtenBytes < maxBytes {
                    try? fileHandle.write(contentsOf: chunk)
                    writtenBytes += Int64(chunk.count)
                }
                try? tsharkWrite.write(contentsOf: chunk)
            }
            try? fileHandle.synchronize()
            try? fileHandle.close()
            try? tsharkWrite.close()
        }

        let stream = AsyncThrowingStream<[PacketSummary], Error> { continuation in
            let readTask = Task.detached(priority: .userInitiated) {
                var batch: [PacketSummary] = []
                var lastFlush = Date()
                var buffer = Data()
                let outHandle = tsharkOut.fileHandleForReading

                while !Task.isCancelled {
                    let chunk = outHandle.availableData
                    if chunk.isEmpty {
                        break
                    }
                    buffer.append(chunk)
                    while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                        let lineData = buffer[..<newlineIndex]
                        buffer.removeSubrange(...newlineIndex)
                        if let line = String(data: lineData, encoding: .utf8),
                           let packet = TsharkFieldExtractor.parseFieldLine(line) {
                            batch.append(packet)
                        }
                    }
                    let now = Date()
                    if batch.count >= 25 || now.timeIntervalSince(lastFlush) >= 0.12 {
                        if !batch.isEmpty {
                            continuation.yield(batch)
                            batch.removeAll(keepingCapacity: true)
                        }
                        lastFlush = now
                    }
                }
                if !buffer.isEmpty,
                   let line = String(data: buffer, encoding: .utf8),
                   let packet = TsharkFieldExtractor.parseFieldLine(line) {
                    batch.append(packet)
                }
                if !batch.isEmpty {
                    continuation.yield(batch)
                }
                continuation.finish()
            }
            Task { self.setReadTask(readTask) }
        }

        return (captureURL, stream)
    }

    public func stopLiveCapture() async -> URL? {
        stopCurrentProcessesOnly()
        // Wait briefly for the tee task to flush remaining buffered packets.
        try? await Task.sleep(for: .milliseconds(150))
        return currentCaptureURL
    }

    private func setReadTask(_ task: Task<Void, Never>) {
        self.readTask = task
    }

    private func stopCurrentProcessesOnly() {
        if let dumpcapProcess, dumpcapProcess.isRunning {
            dumpcapProcess.terminate()
        }
        dumpcapProcess = nil

        if let tsharkProcess, tsharkProcess.isRunning {
            tsharkProcess.terminate()
        }
        tsharkProcess = nil

        feedTask?.cancel()
        feedTask = nil
        readTask?.cancel()
        readTask = nil
    }
}
