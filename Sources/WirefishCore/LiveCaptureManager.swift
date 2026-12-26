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

private final class CaptureManagedProcess: @unchecked Sendable {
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

private final class AtomicFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Bool

    init(_ initial: Bool = false) {
        self.value = initial
    }

    func get() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ newValue: Bool) {
        lock.lock()
        value = newValue
        lock.unlock()
    }
}

private final class StderrTailBox: @unchecked Sendable {
    private let lock = NSLock()
    private let maxBytes = 2048
    private var buffer = Data()

    func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        lock.lock()
        buffer.append(chunk)
        if buffer.count > maxBytes {
            buffer.removeFirst(buffer.count - maxBytes)
        }
        lock.unlock()
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return buffer
    }
}

private final class FlushSignal: @unchecked Sendable {
    private let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var signaled = false

    func signal() {
        lock.lock()
        let shouldSignal = !signaled
        signaled = true
        lock.unlock()
        if shouldSignal {
            semaphore.signal()
        }
    }

    func wait(timeoutMs: Int) {
        _ = semaphore.wait(timeout: .now() + .milliseconds(timeoutMs))
    }
}

/// Manages live captures (`dumpcap` -> temp `.pcapng` + `tshark` live stream)
/// and offline `.pcap`/`.pcapng` loading.
public actor LiveCaptureManager {
    private let dumpcapManaged = CaptureManagedProcess()
    private let tsharkManaged = CaptureManagedProcess()
    private let ioQueue = DispatchQueue(label: "dev.wirefish.capture.io", qos: .userInitiated, attributes: .concurrent)
    private var stoppingFlag = AtomicFlag(false)
    private var feedFlushSignal: FlushSignal?
    private var currentCaptureURL: URL?

    public init() {}

    /// Synchronously terminates active capture child processes (safe to call during app termination).
    public nonisolated func terminateImmediately() {
        dumpcapManaged.terminateAndClear()
        tsharkManaged.terminateAndClear()
    }

    public func isCapturing() -> Bool {
        dumpcapManaged.isRunning()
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

        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("WirefishCaptures", isDirectory: true)
        try fm.createDirectory(
            at: tempDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tempDir.path)

        let captureURL = tempDir.appendingPathComponent("capture-\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString.prefix(8)).pcapng")
        fm.createFile(atPath: captureURL.path, contents: nil, attributes: [.posixPermissions: 0o600])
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

        let stopFlag = AtomicFlag(false)
        self.stoppingFlag = stopFlag
        dumpcapManaged.set(dumpcap)
        tsharkManaged.set(tshark)

        let dumpcapErrBox = StderrTailBox()
        let dumpcapErrDone = FlushSignal()
        let dumpcapErrHandle = dumpcapErr.fileHandleForReading
        ioQueue.async {
            defer { dumpcapErrDone.signal() }
            while true {
                let chunk = dumpcapErrHandle.availableData
                if chunk.isEmpty { break }
                dumpcapErrBox.append(chunk)
            }
        }

        let tsharkErrHandle = tsharkErr.fileHandleForReading
        ioQueue.async {
            while true {
                let chunk = tsharkErrHandle.availableData
                if chunk.isEmpty { break }
            }
        }

        // Tee dumpcap stdout -> temp capture file (respecting disk cap) + tshark stdin on DispatchQueue.
        let dumpRead = dumpcapOut.fileHandleForReading
        let tsharkWrite = tsharkIn.fileHandleForWriting
        let maxBytes: Int64 = maxCaptureFileMB > 0 ? Int64(maxCaptureFileMB) * 1_048_576 : 0
        let flushSignal = FlushSignal()
        self.feedFlushSignal = flushSignal

        ioQueue.async {
            defer {
                try? fileHandle.synchronize()
                try? fileHandle.close()
                try? tsharkWrite.close()
                flushSignal.signal()
            }
            var writtenBytes: Int64 = 0
            while !stopFlag.get() {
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
        }

        let dumpcapRef = dumpcapManaged
        let queue = ioQueue
        let stream = AsyncThrowingStream<[PacketSummary], Error> { continuation in
            continuation.onTermination = { _ in
                stopFlag.set(true)
            }
            queue.async {
                var batch: [PacketSummary] = []
                var lastFlush = Date()
                var buffer = Data()
                var emittedAny = false
                let outHandle = tsharkOut.fileHandleForReading

                while !stopFlag.get() {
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
                            emittedAny = true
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
                    emittedAny = true
                    continuation.yield(batch)
                }
                if !stopFlag.get() && !emittedAny,
                   let exitStatus = dumpcapRef.exitStatusIfStopped(),
                   exitStatus != 0 {
                    dumpcapErrDone.wait(timeoutMs: 50)
                    let errText = String(data: dumpcapErrBox.get(), encoding: .utf8)?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    let reason = errText.isEmpty ? "dumpcap exited with status \(exitStatus)." : errText
                    continuation.finish(throwing: CaptureError.failedToStart(reason))
                    return
                }
                continuation.finish()
            }
        }

        return (captureURL, stream)
    }

    public func stopLiveCapture() async -> URL? {
        let signal = feedFlushSignal
        feedFlushSignal = nil
        stopCurrentProcessesOnly()
        if let signal {
            let queue = ioQueue
            await withCheckedContinuation { cont in
                queue.async {
                    signal.wait(timeoutMs: 500)
                    cont.resume()
                }
            }
        }
        return currentCaptureURL
    }

    private func stopCurrentProcessesOnly() {
        stoppingFlag.set(true)
        dumpcapManaged.terminateAndClear()
        tsharkManaged.terminateAndClear()
    }
}
