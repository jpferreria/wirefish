import Darwin
import Foundation

public struct HTTPSInspectionConfig: Sendable, Hashable, Codable {
    public var isEnabled: Bool
    public var keylogFilePath: String

    public static var defaultKeylogPath: String {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("WirefishKeylog", isDirectory: true)
            .appendingPathComponent("sslkeylog.log").path
    }

    public init(isEnabled: Bool = false, keylogFilePath: String = HTTPSInspectionConfig.defaultKeylogPath) {
        self.isEnabled = isEnabled
        self.keylogFilePath = keylogFilePath
    }
}

public struct InstalledBrowser: Sendable, Hashable, Identifiable {
    public var id: String { bundlePath }
    public let name: String
    public let bundlePath: String
    public let executablePath: String
    public let isChromiumBased: Bool

    public init(name: String, bundlePath: String, executablePath: String, isChromiumBased: Bool) {
        self.name = name
        self.bundlePath = bundlePath
        self.executablePath = executablePath
        self.isChromiumBased = isChromiumBased
    }
}

/// Safe developer helper for inspecting your *own* local HTTPS traffic via `SSLKEYLOGFILE`
/// without setting up a MITM proxy or installing custom root certificates.
public enum HTTPSInspectionHelper {
    private static let knownBrowsers: [(name: String, bundle: String, execRel: String, chromium: Bool)] = [
        ("Google Chrome", "/Applications/Google Chrome.app", "Contents/MacOS/Google Chrome", true),
        ("Brave Browser", "/Applications/Brave Browser.app", "Contents/MacOS/Brave Browser", true),
        ("Arc", "/Applications/Arc.app", "Contents/MacOS/Arc", true),
        ("Firefox", "/Applications/Firefox.app", "Contents/MacOS/firefox", false)
    ]

    private static func isSymlink(atPath path: String) -> Bool {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0 else { return false }
        return (UInt32(st.st_mode) & UInt32(S_IFMT)) == UInt32(S_IFLNK)
    }

    private static func symlinkError(path: String) -> NSError {
        NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ELOOP),
            userInfo: [NSLocalizedDescriptionKey: "Refusing to use symbolic link path: \(path)"]
        )
    }

    @discardableResult
    public static func ensureKeylogFileExists(at path: String) throws -> URL {
        let url = URL(fileURLWithPath: path)
        let dir = url.deletingLastPathComponent()
        let fm = FileManager.default
        if isSymlink(atPath: dir.path) {
            throw symlinkError(path: dir.path)
        }
        try fm.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        if isSymlink(atPath: url.path) {
            throw symlinkError(path: url.path)
        }
        if !fm.fileExists(atPath: url.path) {
            fm.createFile(
                atPath: url.path,
                contents: Data("# Wirefish SSLKEYLOGFILE — delete or clear when finished\n".utf8),
                attributes: [.posixPermissions: 0o600]
            )
        } else {
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
        return url
    }

    public static func clearKeylogFile(at path: String) throws {
        let url = URL(fileURLWithPath: path)
        let fm = FileManager.default
        if isSymlink(atPath: url.path) {
            throw symlinkError(path: url.path)
        }
        if fm.fileExists(atPath: url.path) {
            let handle = try FileHandle(forWritingTo: url)
            defer { try? handle.close() }
            try handle.truncate(atOffset: 0)
            try handle.write(contentsOf: Data("# Wirefish SSLKEYLOGFILE — cleared\n".utf8))
            try? handle.synchronize()
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
    }

    /// Removes stale temporary `WirefishBrowser-*` isolated profiles (never following symlinks).
    public static func cleanupStaleBrowserProfiles(
        olderThanSeconds: TimeInterval = 3600,
        in baseDir: URL = FileManager.default.temporaryDirectory
    ) {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: baseDir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return
        }
        let cutoff = Date().addingTimeInterval(-max(0, olderThanSeconds))
        for entry in entries {
            guard entry.lastPathComponent.hasPrefix("WirefishBrowser-") else { continue }
            guard !isSymlink(atPath: entry.path) else { continue }
            if let modDate = (try? entry.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate,
               modDate <= cutoff {
                try? fm.removeItem(at: entry)
            }
        }
    }

    public static func keyEntryCount(at path: String) -> Int {
        guard let content = try? String(contentsOfFile: path, encoding: .utf8) else {
            return 0
        }
        return content.split(whereSeparator: \.isNewline).count { line in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            return !trimmed.isEmpty && !trimmed.hasPrefix("#")
        }
    }

    public static func detectInstalledBrowsers() -> [InstalledBrowser] {
        let fm = FileManager.default
        return knownBrowsers.compactMap { entry in
            let execURL = URL(fileURLWithPath: entry.bundle).appendingPathComponent(entry.execRel)
            guard fm.isExecutableFile(atPath: execURL.path) else { return nil }
            return InstalledBrowser(
                name: entry.name,
                bundlePath: entry.bundle,
                executablePath: execURL.path,
                isChromiumBased: entry.chromium
            )
        }
    }

    private static func shellSingleQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public static func curlSnippet(keylogPath: String, url: String = "https://httpbin.org/get") -> String {
        "SSLKEYLOGFILE=\(shellSingleQuote(keylogPath)) curl -i \(shellSingleQuote(url))"
    }

    public static func launchBrowser(_ browser: InstalledBrowser, keylogPath: String) throws {
        cleanupStaleBrowserProfiles()
        try ensureKeylogFileExists(at: keylogPath)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: browser.executablePath)

        var env = ProcessInfo.processInfo.environment
        env["SSLKEYLOGFILE"] = keylogPath
        process.environment = env

        let profileDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("WirefishBrowser-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: profileDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        if browser.isChromiumBased {
            process.arguments = [
                "--user-data-dir=\(profileDir.path)",
                "--no-first-run",
                "--no-default-browser-check"
            ]
        } else {
            process.arguments = ["-no-remote", "-new-instance", "-profile", profileDir.path]
        }

        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }
}
