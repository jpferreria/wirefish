import Foundation

/// Outcome of requesting administrator privileges to enable macOS BPF live capture.
public enum CapturePermissionResult: Sendable, Equatable {
    case enabled
    case enabledRequiresRelogin
    case cancelled
    case failed(String)
}

/// Runs Wireshark's `ChmodBPF` (or temporary `admin` group BPF access) via the native
/// macOS administrator authorization dialog (`osascript`), without opening Terminal
/// or handling user passwords inside Wirefish.
public enum CapturePermissionManager {
    public static let chmodBPFScriptPath = "/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF"
    public static let launchDaemonPlistPath = "/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist"

    /// Strictly validates a Unix username before interpolating it into a shell command.
    public static func isValidUnixUsername(_ username: String) -> Bool {
        guard !username.isEmpty, username.count <= 64 else { return false }
        return username.unicodeScalars.allSatisfy { scalar in
            let v = scalar.value
            return (v >= 0x30 && v <= 0x39) // 0-9
                || (v >= 0x41 && v <= 0x5A) // A-Z
                || (v >= 0x61 && v <= 0x7A) // a-z
                || v == 0x2E // .
                || v == 0x5F // _
                || v == 0x2D // -
        }
    }

    public static func buildPrivilegedShellCommand(
        hasChmodBPF: Bool,
        hasLaunchDaemonPlist: Bool,
        currentUsername: String?
    ) -> String {
        if hasChmodBPF {
            var cmd = "'\(chmodBPFScriptPath)'"
            if let user = currentUsername, isValidUnixUsername(user) {
                cmd += " && (dseditgroup -o checkmember -m '\(user)' access_bpf >/dev/null 2>&1 || dseditgroup -o edit -a '\(user)' -t user access_bpf)"
            }
            if hasLaunchDaemonPlist {
                cmd += " && (launchctl bootstrap system '\(launchDaemonPlistPath)' >/dev/null 2>&1 || true)"
            }
            return cmd
        }
        return "chgrp admin /dev/bpf* && chmod g+rw /dev/bpf*"
    }

    public static func buildAppleScript(
        shellCommand: String,
        prompt: String = "Wirefish needs administrator permission to enable live network capture."
    ) -> String {
        let escapedShell = escapeAppleScriptString(shellCommand)
        let escapedPrompt = escapeAppleScriptString(prompt)
        return "do shell script \"\(escapedShell)\" with prompt \"\(escapedPrompt)\" with administrator privileges"
    }

    public static func isCancellationError(exitCode: Int32, stderr: String) -> Bool {
        guard exitCode != 0 else { return false }
        let lower = stderr.lowercased()
        return lower.contains("-128") || lower.contains("user canceled") || lower.contains("user cancelled")
    }

    public static func enableLiveCapture(
        hasChmodBPF: Bool,
        currentUsername: String = NSUserName()
    ) async -> CapturePermissionResult {
        let hasLaunchDaemon = FileManager.default.fileExists(atPath: launchDaemonPlistPath)
        let shellCmd = buildPrivilegedShellCommand(
            hasChmodBPF: hasChmodBPF,
            hasLaunchDaemonPlist: hasLaunchDaemon,
            currentUsername: currentUsername
        )
        let script = buildAppleScript(shellCommand: shellCmd)

        return await Task.detached(priority: .userInitiated) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", script]

            let stdout = Pipe()
            let stderr = Pipe()
            process.standardOutput = stdout
            process.standardError = stderr

            do {
                try process.run()
                let errData = stderr.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()

                if process.terminationStatus == 0 {
                    let isReadable = FileManager.default.isReadableFile(atPath: "/dev/bpf0")
                    return isReadable ? .enabled : .enabledRequiresRelogin
                }

                let stderrText = String(data: errData, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                if isCancellationError(exitCode: process.terminationStatus, stderr: stderrText) {
                    return .cancelled
                }
                return .failed(stderrText.isEmpty ? "Authorization failed (exit code \(process.terminationStatus))." : stderrText)
            } catch {
                return .failed(error.localizedDescription)
            }
        }.value
    }

    private static func escapeAppleScriptString(_ input: String) -> String {
        input
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }
}
