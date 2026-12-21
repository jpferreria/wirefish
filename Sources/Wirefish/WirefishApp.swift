import AppKit
import SwiftUI
import WirefishCore

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        if let iconURL = Bundle.module.url(forResource: "AppIcon", withExtension: "png"),
           let iconImage = NSImage(contentsOf: iconURL) {
            NSApp.applicationIconImage = iconImage
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

@main
struct WirefishApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var appState = AppState()

    var body: some Scene {
        WindowGroup("Wirefish") {
            ContentView(state: appState)
                .frame(minWidth: 1020, minHeight: 660)
                .onAppear {
                    appState.bootstrap()
                }
        }
        .windowStyle(.titleBar)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Open Capture File…") {
                    appState.presentOpenFilePanel()
                }
                .keyboardShortcut("o", modifiers: [.command])

                Button("Open Interactive Demo") {
                    Task { await appState.loadInteractiveDemo() }
                }
                .keyboardShortcut("d", modifiers: [.command, .shift])

                Divider()

                Button("Save Capture As…") {
                    appState.presentSaveCapturePanel(filteredOnly: false)
                }
                .keyboardShortcut("s", modifiers: [.command])
                .disabled(!appState.hasSession || appState.activeFileURL == nil)

                Button("Export Filtered Capture…") {
                    appState.presentSaveCapturePanel(filteredOnly: true)
                }
                .keyboardShortcut("s", modifiers: [.command, .shift])
                .disabled(!appState.hasSession || appState.activeFileURL == nil)

                Divider()

                Button("Close Capture") {
                    Task { await appState.returnToStart() }
                }
                .disabled(!appState.hasSession)
            }

            CommandMenu("Capture") {
                Button(appState.isCapturing ? "Stop Live Capture" : "Start Live Capture") {
                    Task { await appState.toggleLiveCapture() }
                }
                .keyboardShortcut("k", modifiers: [.command])

                Divider()

                Button("Check Permissions & Setup…") {
                    appState.showSetupSheet = true
                }

                Button("Security Alerts & Notifications…") {
                    appState.showAlertSettingsSheet = true
                }

                Button("AI Deep Diagnosis Settings…") {
                    appState.openAISettings()
                }
            }

            CommandMenu("Playbooks") {
                ForEach(DiagnosticPlaybook.allCases) { playbook in
                    Button(playbook.title) {
                        appState.launchPlaybook(playbook)
                    }
                }
            }

            CommandMenu("View") {
                Button("Activity Stories") {
                    appState.viewMode = .stories
                }
                .keyboardShortcut("1", modifiers: [.command])

                Button("By App") {
                    appState.viewMode = .apps
                }
                .keyboardShortcut("2", modifiers: [.command])

                Button("LAN Devices") {
                    appState.viewMode = .devices
                }
                .keyboardShortcut("3", modifiers: [.command])

                Button("Packet List") {
                    appState.viewMode = .packets
                }
                .keyboardShortcut("4", modifiers: [.command])

                Divider()

                Button("Toggle Pro Wireshark Filter") {
                    appState.showProFilterBar.toggle()
                }
                .keyboardShortcut("f", modifiers: [.command, .shift])
            }
        }
    }
}
