import Foundation

/// Best-effort macOS socket-to-process resolver using `lsof`.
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
        await Task.detached(priority: .utility) {
            let lsofURL = URL(fileURLWithPath: "/usr/sbin/lsof")
            guard FileManager.default.isExecutableFile(atPath: lsofURL.path),
                  let output = WiresharkToolchain.runSync(
                    executable: lsofURL,
                    arguments: ["-nP", "-iTCP", "-iUDP", "-F", "cn"]
                  ) else {
                return [:]
            }
            return parseLsofOutput(output)
        }.value
    }

    static func parseLsofOutput(_ output: String) -> [Int: String] {
        var result: [Int: String] = [:]
        var currentCommand: String?

        for rawLine in output.split(whereSeparator: \.isNewline) {
            guard let prefix = rawLine.first else { continue }
            let value = String(rawLine.dropFirst())
            if prefix == "c" {
                currentCommand = value
            } else if prefix == "n", let cmd = currentCommand {
                // Formats like `192.168.1.10:54321->140.82.114.6:443` or `*:5353`
                let localPart = value.components(separatedBy: "->").first ?? value
                if let colon = localPart.lastIndex(of: ":"),
                   let port = Int(localPart[localPart.index(after: colon)...]) {
                    if result[port] == nil {
                        result[port] = cmd
                    }
                }
            }
        }
        return result
    }
}
