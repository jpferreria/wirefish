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
            let psMap = psSnapshot()
            return parseLsofOutput(output, psMap: psMap)
        }.value
    }

    static func psSnapshot() -> [Int32: (ppid: Int32, args: String)] {
        let psURL = URL(fileURLWithPath: "/bin/ps")
        guard FileManager.default.isExecutableFile(atPath: psURL.path),
              let output = WiresharkToolchain.runSync(
                executable: psURL,
                arguments: ["-eo", "pid=,ppid=,args="]
              ) else {
            return [:]
        }
        return parsePsOutput(output)
    }

    static func parsePsOutput(_ output: String) -> [Int32: (ppid: Int32, args: String)] {
        var map: [Int32: (ppid: Int32, args: String)] = [:]
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: { $0.isWhitespace })
            guard parts.count >= 3,
                  let pid = Int32(parts[0]),
                  let ppid = Int32(parts[1]) else {
                continue
            }
            map[pid] = (ppid: ppid, args: String(parts[2]))
        }
        return map
    }

    static func parseLsofOutput(
        _ output: String,
        psMap: [Int32: (ppid: Int32, args: String)] = [:],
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
                            let psEntry = currentPID > 0 ? psMap[currentPID] : nil
                            let parentName = psEntry.flatMap { entry -> String? in
                                guard let parentArgs = psMap[entry.ppid]?.args else { return nil }
                                let first = parentArgs.split(separator: " ", maxSplits: 1).first.map(String.init) ?? parentArgs
                                return URL(fileURLWithPath: first).lastPathComponent
                            }
                            let displayName = friendlyDisplayName(
                                command: cmd,
                                executablePath: execPath,
                                bundlePath: bundlePath,
                                commandLine: psEntry?.args
                            )
                            let safeCommandLine = psEntry.map { scrubCommandLine($0.args) }
                            let created = ProcessInfoRecord(
                                pid: currentPID,
                                name: displayName,
                                executablePath: execPath,
                                appBundlePath: bundlePath,
                                commandLine: safeCommandLine,
                                parentProcessName: parentName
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

    /// Scrubs secret-bearing CLI flags, env assignments, and token patterns before storing a command line.
    public static func scrubCommandLine(_ raw: String) -> String {
        let secretFlags: Set<String> = [
            "--api-key", "--apikey", "--token", "--access-token", "--auth-token",
            "--password", "--passwd", "--pass", "--secret", "--client-secret",
            "--auth", "--key", "-p"
        ]
        let secretEnvFragments = ["KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "AUTH", "CREDENTIAL"]

        let rawTokens = raw.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        var scrubbedTokens: [String] = []
        scrubbedTokens.reserveCapacity(rawTokens.count)

        var redactNextValue = false
        for token in rawTokens {
            if redactNextValue {
                scrubbedTokens.append("<redacted>")
                redactNextValue = false
                continue
            }
            let lower = token.lowercased()
            if secretFlags.contains(lower) {
                scrubbedTokens.append(token)
                redactNextValue = true
                continue
            }
            if let eq = token.firstIndex(of: "=") {
                let lhs = String(token[..<eq])
                let lhsLower = lhs.lowercased()
                let lhsUpper = lhs.uppercased()
                if secretFlags.contains(lhsLower)
                    || secretEnvFragments.contains(where: { lhsUpper.contains($0) }) {
                    scrubbedTokens.append("\(lhs)=<redacted>")
                    continue
                }
            }
            scrubbedTokens.append(token)
        }

        var redactions: [String] = []
        let joined = AIRedactionBuilder.redactSensitiveText(scrubbedTokens.joined(separator: " "), redactions: &redactions)
        if joined.count > 256 {
            let idx = joined.index(joined.startIndex, offsetBy: 256)
            return String(joined[..<idx])
        }
        return joined
    }

    static func friendlyDisplayName(
        command: String,
        executablePath: String?,
        bundlePath: String?,
        commandLine: String?
    ) -> String {
        if let bundlePath {
            return URL(fileURLWithPath: bundlePath).deletingPathExtension().lastPathComponent
        }
        let lowerCmd = command.lowercased()
        let isRuntime = ["node", "python", "python3", "uv", "uvx", "npx", "deno", "bun"].contains {
            lowerCmd == $0 || lowerCmd.hasPrefix($0)
        }
        if isRuntime, let args = commandLine {
            let lowerArgs = args.lowercased()
            if lowerArgs.contains("mcp") || lowerArgs.contains("@modelcontextprotocol/") {
                if let label = extractMCPServerLabel(from: args) {
                    return "MCP: \(label) (\(command))"
                }
                return "MCP Server (\(command))"
            }
        }
        return command
    }

    static func extractMCPServerLabel(from commandLine: String) -> String? {
        let tokens = commandLine.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        for token in tokens {
            let lower = token.lowercased()
            if let range = lower.range(of: "@modelcontextprotocol/") {
                let tail = String(token[range.upperBound...])
                    .split(whereSeparator: { $0 == "@" || $0 == "/" })
                    .first.map(String.init) ?? ""
                if !tail.isEmpty { return tail }
            }
            if lower.contains("mcp-") || lower.contains("mcp_") || lower.contains("server-") {
                let base = URL(fileURLWithPath: token).lastPathComponent
                let cleaned = base.split(separator: "@", maxSplits: 1).first.map(String.init) ?? base
                if !cleaned.isEmpty { return cleaned }
            }
        }
        for token in tokens.reversed() {
            if token.hasSuffix(".js") || token.hasSuffix(".mjs") || token.hasSuffix(".py") || token.hasSuffix(".ts") {
                return URL(fileURLWithPath: token).lastPathComponent
            }
        }
        return nil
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
