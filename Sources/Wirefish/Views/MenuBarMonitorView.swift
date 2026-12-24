import AppKit
import SwiftUI
import WirefishCore

/// Lightweight macOS menu bar mini-monitor powered by `MenuBarExtra`.
struct MenuBarMonitorView: View {
    @Bindable var state: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let health = state.networkHealthSummary

        Text(state.isCapturing
             ? "Capturing · \(state.packets.count) packets"
             : (state.hasSession ? "Paused · \(state.packets.count) packets" : "Wirefish Idle"))
        Text("\(health.healthy) healthy · \(health.problems) problem(s) · \(state.unreadAlertCount) unread alert(s)")

        Divider()

        Button(state.isCapturing ? "Stop Live Capture" : "Start Live Capture") {
            Task { await state.toggleLiveCapture() }
        }

        Button("Open Wirefish Window") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }

        let unreadAlerts = state.alerts.filter { !$0.isRead }.prefix(3)
        if !unreadAlerts.isEmpty {
            Divider()
            Text("Recent Alerts")
            ForEach(Array(unreadAlerts)) { alert in
                Button("\(alert.severity.badgeLabel): \(alert.title)") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                    state.inspectAlert(alert)
                }
            }
        }

        Divider()

        Menu("Learning Scenarios") {
            ForEach(DemoScenario.allCases) { scenario in
                Button(scenario.title) {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                    Task { await state.loadInteractiveDemo(scenario: scenario) }
                }
            }
        }

        Button("Security Alerts & Sound…") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
            state.showAlertSettingsSheet = true
        }

        Button("Guided HTTPS Inspection…") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
            state.showHTTPSInspectionSheet = true
        }

        Button("Ring Buffer & Auto-Stop…") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
            state.showCaptureOptionsSheet = true
        }

        Divider()

        Button("Quit Wirefish") {
            NSApp.terminate(nil)
        }
        .keyboardShortcut("q")
    }
}
