import Darwin
import Foundation

/// Best-effort macOS socket-to-process resolver using `lsof` + `Darwin.proc_pidpath`.
public enum ProcessAttribution {
    public struct SocketEndpoint: Hashable, Sendable {
        public let isTCP: Bool
        public let localPort: Int
        public let remotePort: Int?

        public init(isTCP: Bool, localPort: Int, remotePort: Int?) {
            self.isTCP = isTCP
            self.localPort = localPort
            self.remotePort = remotePort
        }
    }

    public static func snapshotProcessByPort() async -> [Int: String] {
        let info = await snapshotProcessInfoByPort()
        return info.mapValues(\.name)
    }

    public static func snapshotProcessInfoByPort() async -> [Int: ProcessInfoRecord] {
        await Task.detached(priority: .utility) {
            let lsofURL = URL(fileURLWithPath: "/usr/sbin/lsof")
            guard FileManager.default.isExecutableFile(atPath: lsofURL.path),
                  let output = WiresharkToolchain.runSync(
                    executable: lsofURL,
                    arguments: ["-nP", "-iTCP", "-iUDP", "-F", "pcn"]
                  ) else {
                return [:]
            }
            return parseLsofOutput(output)
        }.value
    }

    static func parseLsofOutput(
        _ output: String,
        resolveExecutablePath: (Int32) -> String? = { pidPath(for: $0) }
    ) -> [Int: ProcessInfoRecord] {
        var result: [Int: ProcessInfoRecord] = [:]
        var pidCache: [Int32: ProcessInfoRecord] = [:]
        var currentPID: Int32 = 0
        var currentCommand: String?

        for rawLine in output.split(whereSeparator: \.isNewline) {
            guard let prefix = rawLine.first else { continue }
            let value = String(rawLine.dropFirst())
            if prefix == "p" {
                currentPID = Int32(value) ?? 0
                currentCommand = nil
            } else if prefix == "c" {
                currentCommand = unescapeLsofString(value)
            } else if prefix == "n", let cmd = currentCommand {
                // Formats like `192.168.1.10:54321->140.82.114.6:443`, `[2001:db8::1]:54321->[...]`, or `*:5353`
                let localPart = value.components(separatedBy: "->").first ?? value
                if let colon = localPart.lastIndex(of: ":"),
                   let port = Int(localPart[localPart.index(after: colon)...]) {
                    if result[port] == nil {
                        let record: ProcessInfoRecord
                        if currentPID > 0, let cached = pidCache[currentPID] {
                            record = cached
                        } else {
                            let execPath = currentPID > 0 ? resolveExecutablePath(currentPID) : nil
                            let bundlePath = execPath.flatMap { findAppBundlePath(for: $0) }
                            let displayName = bundlePath.map {
                                URL(fileURLWithPath: $0).deletingPathExtension().lastPathComponent
                            } ?? cmd
                            let created = ProcessInfoRecord(
                                pid: currentPID,
                                name: displayName,
                                executablePath: execPath,
                                appBundlePath: bundlePath
                            )
                            if currentPID > 0 {
                                pidCache[currentPID] = created
                            }
                            record = created
                        }
                        result[port] = record
                    }
                }
            }
        }
        return result
    }

    static func unescapeLsofString(_ value: String) -> String {
        value.replacingOccurrences(of: "\\x20", with: " ")
    }

    static func findAppBundlePath(for executablePath: String) -> String? {
        var url = URL(fileURLWithPath: executablePath)
        var outermostApp: String?
        while url.path != "/" && url.path != "." && !url.path.isEmpty {
            if url.pathExtension == "app" {
                outermostApp = url.path
            }
            let parent = url.deletingLastPathComponent()
            if parent.path == url.path { break }
            url = parent
        }
        return outermostApp
    }

    private static func pidPath(for pid: Int32) -> String? {
        let bufferSize = 4 * Int(MAXPATHLEN) // Matches PROC_PIDPATHINFO_MAXSIZE (4096)
        var buffer = [CChar](repeating: 0, count: bufferSize)
        let length = proc_pidpath(pid, &buffer, UInt32(bufferSize))
        guard length > 0 else { return nil }
        let bytes = buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}
