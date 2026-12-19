import AppKit
import Foundation
import UserNotifications
import WirefishCore

/// Safe wrapper around `UNUserNotificationCenter` that automatically falls back
/// to in-app visual alerts (and optional sound / Dock bounce) when launched via
/// `swift run Wirefish` without a `.app` bundle identifier.
@MainActor
final class NotificationService {
    let hasBundleIdentifier: Bool
    var onSelectAlert: ((UUID) -> Void)?
    var playSoundForForeground: Bool = true

    private var delegateBridge: NotificationDelegateBridge?

    init() {
        self.hasBundleIdentifier = Bundle.main.bundleIdentifier != nil
        if hasBundleIdentifier {
            let bridge = NotificationDelegateBridge(
                shouldPlaySound: { [weak self] in
                    self?.playSoundForForeground ?? true
                },
                onSelectAlert: { [weak self] alertID in
                    self?.onSelectAlert?(alertID)
                }
            )
            self.delegateBridge = bridge
            UNUserNotificationCenter.current().delegate = bridge
        }
    }

    func requestAuthorizationIfNeeded() async -> Bool {
        guard hasBundleIdentifier else { return false }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional:
            return true
        case .notDetermined:
            do {
                return try await center.requestAuthorization(options: [.alert, .sound, .badge])
            } catch {
                return false
            }
        default:
            return false
        }
    }

    func sendNotification(for alert: SecurityAlert, playSound: Bool) {
        self.playSoundForForeground = playSound

        if hasBundleIdentifier {
            let content = UNMutableNotificationContent()
            content.title = "Wirefish · \(alert.severity.badgeLabel)"
            content.subtitle = alert.title
            content.body = alert.summary
            content.sound = playSound ? .default : nil
            content.userInfo = ["alertID": alert.id.uuidString]

            let request = UNNotificationRequest(
                identifier: "wirefish-alert-\(alert.id.uuidString)",
                content: content,
                trigger: nil
            )
            UNUserNotificationCenter.current().add(request)
        } else {
            if playSound {
                NSSound(named: "Glass")?.play()
            }
            if !NSApp.isActive {
                NSApp.requestUserAttention(.informationalRequest)
            }
        }
    }

    func sendTestNotification(playSound: Bool) {
        self.playSoundForForeground = playSound
        if hasBundleIdentifier {
            Task {
                _ = await requestAuthorizationIfNeeded()
                let content = UNMutableNotificationContent()
                content.title = "Wirefish · Test Alert"
                content.subtitle = "Suspicious Activity Notifications Ready"
                content.body = playSound
                    ? "You will receive banners with the default macOS sound during live captures."
                    : "You will receive silent visual banners during live captures."
                content.sound = playSound ? .default : nil

                let request = UNNotificationRequest(
                    identifier: "wirefish-test-\(UUID().uuidString)",
                    content: content,
                    trigger: nil
                )
                try? await UNUserNotificationCenter.current().add(request)
            }
        } else {
            if playSound {
                NSSound(named: "Glass")?.play()
            }
        }
    }
}

private final class NotificationDelegateBridge: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    private let shouldPlaySound: @MainActor () -> Bool
    private let onSelectAlert: @MainActor (UUID) -> Void

    init(
        shouldPlaySound: @escaping @MainActor () -> Bool,
        onSelectAlert: @escaping @MainActor (UUID) -> Void
    ) {
        self.shouldPlaySound = shouldPlaySound
        self.onSelectAlert = onSelectAlert
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        let playSound = await MainActor.run { shouldPlaySound() }
        return playSound ? [.banner, .list, .sound] : [.banner, .list]
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        let idString = response.notification.request.content.userInfo["alertID"] as? String
        let parsedID = idString.flatMap(UUID.init(uuidString:))
        await MainActor.run {
            NSApp.activate(ignoringOtherApps: true)
            if let parsedID {
                onSelectAlert(parsedID)
            }
        }
    }
}
