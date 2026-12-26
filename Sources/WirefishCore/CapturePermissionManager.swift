import Darwin
import Foundation

/// Outcome of requesting administrator privileges to enable macOS BPF live capture.
public enum CapturePermissionResult: Sendable, Equatable {
    case enabled
    case enabledRequiresRelogin
    case cancelled
    case failed(String)
}

/// Runs Wireshark's `ChmodBPF` (or temporary current-user BPF access) via the native
/// macOS administrator authorization dialog (`osascript`), without opening Terminal
/// or handling user passwords inside Wirefish.
public enum CapturePermissionManager {
    public static let chmodBPFScriptPath = "/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF"
    public static let launchDaemonPlistPath = "/Library/LaunchDaemons/org.wireshark.ChmodBPF.plist"

    /// Verifies that `path` is an absolute path to a root-owned, non-group/world-writable regular
    /// file (not a symlink) whose parent directory is also root-owned and non-group/world-writable,
    /// and whose ancestor directories are root-owned and not world-writable.
    public static func verifyRootOwnedRegularFile(atPath path: String) -> Bool {
        guard !path.isEmpty,
              path.hasPrefix("/"),
              !path.contains("\0") else {
            return false
        }

        var fileStat = stat()
        guard Darwin.lstat(path, &fileStat) == 0 else { return false }
        let fileMode = UInt32(fileStat.st_mode)
        guard (fileMode & UInt32(S_IFMT)) == UInt32(S_IFREG),
              fileStat.st_uid == 0,
              (fileMode & (UInt32(S_IWGRP) | UInt32(S_IWOTH))) == 0 else {
            return false
        }

        var dirURL = URL(fileURLWithPath: path).deletingLastPathComponent()
        var isImmediateParent = true
        while true {
            let dirPath = dirURL.path
            var dirStat = stat()
            guard Darwin.lstat(dirPath, &dirStat) == 0 else { return false }
            let dirMode = UInt32(dirStat.st_mode)
            guard (dirMode & UInt32(S_IFMT)) == UInt32(S_IFDIR),
                  dirStat.st_uid == 0 else {
                return false
            }
            if isImmediateParent {
                // Immediate directory must not be group- or world-writable.
                guard (dirMode & (UInt32(S_IWGRP) | UInt32(S_IWOTH))) == 0 else {
                    return false
                }
                isImmediateParent = false
            } else {
                // Higher ancestors (e.g. /Library/Application Support is 0775 root:admin on macOS)
                // must not be symlinks or world-writable.
                guard (dirMode & UInt32(S_IWOTH)) == 0 else {
                    return false
                }
            }
            if dirPath == "/" { break }
            let parent = dirURL.deletingLastPathComponent()
            if parent.path == dirPath { break }
            dirURL = parent
        }
        return true
    }

    /// Strictly validates a Unix username before interpolating it into a shell command.
    public static func isValidUnixUsername(_ username: String) -> Bool {
        guard !username.isEmpty, username.count <= 64 else { return false }
        var scalars = username.unicodeScalars.makeIterator()
        guard let first = scalars.next() else { return false }
        let fv = first.value
        let isValidFirst = (fv >= 0x30 && fv <= 0x39) // 0-9
            || (fv >= 0x41 && fv <= 0x5A) // A-Z
            || (fv >= 0x61 && fv <= 0x7A) // a-z
            || fv == 0x5F // _
        guard isValidFirst else { return false }

        while let scalar = scalars.next() {
            let v = scalar.value
            let ok = (v >= 0x30 && v <= 0x39) // 0-9
                || (v >= 0x41 && v <= 0x5A) // A-Z
                || (v >= 0x61 && v <= 0x7A) // a-z
                || v == 0x2E // .
                || v == 0x5F // _
                || v == 0x2D // -
            if !ok { return false }
        }
        return true
    }

    public static func buildPrivilegedShellCommand(
        hasChmodBPF: Bool,
        hasLaunchDaemonPlist: Bool,
        currentUsername: String?
    ) -> String {
        if hasChmodBPF {
            var cmd = "'\(chmodBPFScriptPath)'"
            if let user = currentUsername, isValidUnixUsername(user) {
                cmd += " && (/usr/sbin/dseditgroup -o checkmember -m '\(user)' access_bpf >/dev/null 2>&1 || /usr/sbin/dseditgroup -o edit -a '\(user)' -t user access_bpf)"
            }
            if hasLaunchDaemonPlist {
                cmd += " && (/bin/launchctl bootstrap system '\(launchDaemonPlistPath)' >/dev/null 2>&1 || true)"
            }
            return cmd
        }
        if let user = currentUsername, isValidUnixUsername(user) {
            return "/usr/sbin/chown '\(user)' /dev/bpf* && /bin/chmod 0600 /dev/bpf*"
        }
        return "/usr/bin/chgrp admin /dev/bpf* && /bin/chmod 0640 /dev/bpf*"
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
        if hasChmodBPF && !verifyRootOwnedRegularFile(atPath: chmodBPFScriptPath) {
            return .failed("Refusing to execute ChmodBPF because it is not a root-owned, non-writable regular file.")
        }
        let hasLaunchDaemon = verifyRootOwnedRegularFile(atPath: launchDaemonPlistPath)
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

            let stderr = Pipe()
            process.standardOutput = FileHandle.nullDevice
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
        var sanitized = String()
        sanitized.reserveCapacity(input.count)
        for scalar in input.unicodeScalars {
            if scalar.value == 0 {
                continue
            } else if scalar.value < 0x20 || scalar.value == 0x7F {
                sanitized.append(" ")
            } else if scalar == "\\" {
                sanitized.append("\\\\")
            } else if scalar == "\"" {
                sanitized.append("\\\"")
            } else {
                sanitized.unicodeScalars.append(scalar)
            }
        }
        return sanitized
    }
}
