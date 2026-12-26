import Darwin
import Foundation

/// Discovers locally installed Wireshark CLI binaries and macOS network interfaces.
public enum WiresharkToolchain {
    private static let candidateDirs = [
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/Applications/Wireshark.app/Contents/MacOS"
    ]

    public static func detect() -> WiresharkBinaries {
        let dumpcap = findBinary(named: "dumpcap")
        let tshark = findBinary(named: "tshark")
        let sharkd = findBinary(named: "sharkd")
        let editcap = findBinary(named: "editcap")

        let version = (tshark ?? sharkd ?? dumpcap).flatMap { readVersion(binaryURL: $0) }
        let hasPermission = FileManager.default.isReadableFile(atPath: "/dev/bpf0")
        let hasChmodBPF = FileManager.default.isExecutableFile(atPath: CapturePermissionManager.chmodBPFScriptPath)

        return WiresharkBinaries(
            dumpcapURL: dumpcap,
            tsharkURL: tshark,
            sharkdURL: sharkd,
            editcapURL: editcap,
            version: version,
            hasCapturePermission: hasPermission,
            hasChmodBPFInstalled: hasChmodBPF
        )
    }

    public static func findBinary(named name: String) -> URL? {
        let fm = FileManager.default
        var dirs = candidateDirs
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for rawDir in pathEnv.split(separator: ":") {
                let dir = String(rawDir)
                guard !dir.isEmpty, dir.hasPrefix("/"), !isWorldWritableDirectory(dir) else {
                    continue
                }
                dirs.append(dir)
            }
        }

        var seen = Set<String>()
        for dir in dirs where seen.insert(dir).inserted {
            let candidate = URL(fileURLWithPath: dir).appendingPathComponent(name)
            if fm.isExecutableFile(atPath: candidate.path) {
                return candidate
            }
        }
        return nil
    }

    private static func isWorldWritableDirectory(_ path: String) -> Bool {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else { return true }
        let mode = UInt32(st.st_mode)
        return (mode & UInt32(S_IWOTH)) != 0
    }

    public static func listInterfaces(binaries: WiresharkBinaries) -> [NetworkInterface] {
        let hardwarePorts = fetchHardwarePorts()
        let defaultDevice = fetchDefaultRouteInterface()
        let ipByDevice = fetchIPv4Addresses()

        if let dumpcapURL = binaries.dumpcapURL,
           let output = runSync(executable: dumpcapURL, arguments: ["-D"]),
           !output.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let parsed = parseDumpcapInterfaces(
                output,
                hardwarePorts: hardwarePorts,
                defaultDevice: defaultDevice,
                ipByDevice: ipByDevice
            )
            if !parsed.isEmpty {
                return parsed.sorted(by: interfaceSort)
            }
        }

        // Fallback using hardware ports if dumpcap -D cannot enumerate
        var fallback: [NetworkInterface] = []
        for (idx, entry) in hardwarePorts.enumerated() {
            let device = entry.key
            let label = entry.value
            fallback.append(
                NetworkInterface(
                    index: idx + 1,
                    deviceName: device,
                    displayName: friendlyName(for: device, dumpcapNote: nil, hardwareLabel: label),
                    hardwareLabel: label,
                    ipAddress: ipByDevice[device],
                    isDefault: device == defaultDevice,
                    isCommon: isCommonInterface(device: device, hardwareLabel: label, ipAddress: ipByDevice[device])
                )
            )
        }
        return fallback.sorted(by: interfaceSort)
    }

    static func parseDumpcapInterfaces(
        _ output: String,
        hardwarePorts: [String: String],
        defaultDevice: String?,
        ipByDevice: [String: String]
    ) -> [NetworkInterface] {
        var results: [NetworkInterface] = []
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard let dotRange = line.range(of: ". "),
                  let index = Int(line[..<dotRange.lowerBound]) else {
                continue
            }
            let remainder = String(line[dotRange.upperBound...])
            let deviceName: String
            let note: String?
            if let parenRange = remainder.range(of: " ("),
               remainder.hasSuffix(")") {
                deviceName = String(remainder[..<parenRange.lowerBound])
                let innerStart = parenRange.upperBound
                let innerEnd = remainder.index(before: remainder.endIndex)
                note = String(remainder[innerStart..<innerEnd])
            } else if let spaceIdx = remainder.firstIndex(of: " ") {
                deviceName = String(remainder[..<spaceIdx])
                note = String(remainder[remainder.index(after: spaceIdx)...])
            } else {
                deviceName = remainder
                note = nil
            }

            let hwLabel = hardwarePorts[deviceName]
            let ip = ipByDevice[deviceName]
            let display = friendlyName(for: deviceName, dumpcapNote: note, hardwareLabel: hwLabel)
            let isCommon = isCommonInterface(device: deviceName, hardwareLabel: hwLabel ?? note, ipAddress: ip)

            results.append(
                NetworkInterface(
                    index: index,
                    deviceName: deviceName,
                    displayName: display,
                    hardwareLabel: hwLabel ?? note,
                    ipAddress: ip,
                    isDefault: deviceName == defaultDevice,
                    isCommon: isCommon
                )
            )
        }
        return results
    }

    private static func interfaceSort(_ lhs: NetworkInterface, _ rhs: NetworkInterface) -> Bool {
        if lhs.isDefault != rhs.isDefault { return lhs.isDefault }
        if lhs.isCommon != rhs.isCommon { return lhs.isCommon }
        if (lhs.ipAddress != nil) != (rhs.ipAddress != nil) { return lhs.ipAddress != nil }
        return lhs.index < rhs.index
    }

    private static func friendlyName(for device: String, dumpcapNote: String?, hardwareLabel: String?) -> String {
        if let hw = hardwareLabel, !hw.isEmpty {
            return hw
        }
        if let note = dumpcapNote, !note.isEmpty {
            return note
        }
        if device == "lo0" {
            return "Loopback (This Mac)"
        }
        if device.hasPrefix("utun") {
            return "VPN / Tunnel (\(device))"
        }
        return device
    }

    private static func isCommonInterface(device: String, hardwareLabel: String?, ipAddress: String?) -> Bool {
        if device == "lo0" { return true }
        if device.hasPrefix("en"), let label = hardwareLabel?.lowercased() {
            if label.contains("wi-fi") || label.contains("ethernet") || label.contains("usb") {
                return true
            }
        }
        if device == "en0" { return true }
        if device.hasPrefix("utun"), ipAddress != nil { return true }
        return false
    }

    private static func readVersion(binaryURL: URL) -> String? {
        guard let output = runSync(executable: binaryURL, arguments: ["-v"]) else { return nil }
        let firstLine = output.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        if let range = firstLine.range(of: #"\d+\.\d+\.\d+"#, options: .regularExpression) {
            return String(firstLine[range])
        }
        return firstLine.isEmpty ? nil : firstLine
    }

    private static func fetchHardwarePorts() -> [String: String] {
        let url = URL(fileURLWithPath: "/usr/sbin/networksetup")
        guard let output = runSync(executable: url, arguments: ["-listallhardwareports"]) else {
            return [:]
        }
        var map: [String: String] = [:]
        var currentPort: String?
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Hardware Port: ") {
                currentPort = String(line.dropFirst("Hardware Port: ".count))
            } else if line.hasPrefix("Device: "), let port = currentPort {
                let device = String(line.dropFirst("Device: ".count))
                map[device] = port
                currentPort = nil
            }
        }
        return map
    }

    private static func fetchDefaultRouteInterface() -> String? {
        let url = URL(fileURLWithPath: "/sbin/route")
        guard let output = runSync(executable: url, arguments: ["-n", "get", "default"]) else {
            return nil
        }
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("interface:") {
                return line.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    public static func detectLocalNetworkContext() -> LocalNetworkContext {
        let localIPs = fetchAllLocalIPAddresses()
        var gateways = Set<String>()
        if let v4gw = fetchDefaultGateway(ipv6: false) {
            gateways.insert(normalizeAddress(v4gw))
        }
        if let v6gw = fetchDefaultGateway(ipv6: true) {
            gateways.insert(normalizeAddress(v6gw))
        }
        return LocalNetworkContext(localAddresses: localIPs, gatewayAddresses: gateways)
    }

    static func normalizeAddress(_ raw: String) -> String {
        LocalNetworkContext.normalize(raw)
    }

    private static func fetchDefaultGateway(ipv6: Bool) -> String? {
        let url = URL(fileURLWithPath: "/sbin/route")
        let args = ipv6 ? ["-n", "get", "-inet6", "default"] : ["-n", "get", "default"]
        guard let output = runSync(executable: url, arguments: args) else {
            return nil
        }
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("gateway:") {
                let gw = line.dropFirst("gateway:".count).trimmingCharacters(in: .whitespaces)
                if !gw.isEmpty && !gw.hasPrefix("link#") {
                    return gw
                }
            }
        }
        return nil
    }

    private static func fetchAllLocalIPAddresses() -> Set<String> {
        let url = URL(fileURLWithPath: "/sbin/ifconfig")
        guard let output = runSync(executable: url, arguments: ["-a"]) else {
            return []
        }
        var result = Set<String>()
        for rawLine in output.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("inet ") || trimmed.hasPrefix("inet6 ") {
                let parts = trimmed.split(separator: " ")
                if parts.count >= 2 {
                    let norm = normalizeAddress(String(parts[1]))
                    if !norm.isEmpty {
                        result.insert(norm)
                    }
                }
            }
        }
        return result
    }

    private static func fetchIPv4Addresses() -> [String: String] {
        let url = URL(fileURLWithPath: "/sbin/ifconfig")
        guard let output = runSync(executable: url, arguments: ["-a"]) else {
            return [:]
        }
        var map: [String: String] = [:]
        var currentDevice: String?
        for rawLine in output.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            if !rawLine.hasPrefix("\t") && !rawLine.hasPrefix(" "),
               let colon = rawLine.firstIndex(of: ":") {
                currentDevice = String(rawLine[..<colon])
            } else if let dev = currentDevice {
                let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("inet ") {
                    let parts = trimmed.split(separator: " ")
                    if parts.count >= 2, map[dev] == nil {
                        map[dev] = String(parts[1])
                    }
                }
            }
        }
        return map
    }

    private final class LockedDataBox: @unchecked Sendable {
        private let lock = NSLock()
        private var storage = Data()

        func set(_ data: Data) {
            lock.lock()
            storage = data
            lock.unlock()
        }

        func get() -> Data {
            lock.lock()
            defer { lock.unlock() }
            return storage
        }
    }

    /// Runs a subprocess while concurrently draining stdout and stderr pipes to prevent deadlocks.
    static func runProcess(executable: URL, arguments: [String]) throws -> (stdout: Data, stderr: Data, exitCode: Int32) {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments

        let stdout = Pipe()
        let stderr = Pipe()
        process.standardOutput = stdout
        process.standardError = stderr

        try process.run()

        let outBox = LockedDataBox()
        let errBox = LockedDataBox()
        let outHandle = stdout.fileHandleForReading
        let errHandle = stderr.fileHandleForReading
        let group = DispatchGroup()

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outBox.set(outHandle.readDataToEndOfFile())
            group.leave()
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errBox.set(errHandle.readDataToEndOfFile())
            group.leave()
        }

        group.wait()
        process.waitUntilExit()
        return (outBox.get(), errBox.get(), process.terminationStatus)
    }

    static func runSync(executable: URL, arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments

        let stdout = Pipe()
        process.standardOutput = stdout
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
            let data = stdout.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(data: data, encoding: .utf8)
        } catch {
            return nil
        }
    }
}
