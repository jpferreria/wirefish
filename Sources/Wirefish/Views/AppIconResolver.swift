import AppKit

/// Resolves and caches native macOS app icons for the "By App" view.
@MainActor
final class AppIconResolver {
    static let shared = AppIconResolver()
    private var cache: [String: NSImage] = [:]

    private init() {}

    func icon(for appBundlePath: String?, pid: Int32?) -> NSImage? {
        let key = appBundlePath ?? pid.map { "pid:\($0)" }
        guard let key else { return nil }
        if let cached = cache[key] {
            return cached
        }

        if let pid, pid > 0,
           let running = NSRunningApplication(processIdentifier: pid),
           let icon = running.icon {
            cache[key] = icon
            return icon
        }

        if let appBundlePath, FileManager.default.fileExists(atPath: appBundlePath) {
            let icon = NSWorkspace.shared.icon(forFile: appBundlePath)
            cache[key] = icon
            return icon
        }

        return nil
    }
}
