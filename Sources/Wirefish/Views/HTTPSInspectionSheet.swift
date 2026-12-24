import AppKit
import SwiftUI
import WirefishCore

struct HTTPSInspectionSheet: View {
    @Bindable var state: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var keyCount = 0
    @State private var browsers: [InstalledBrowser] = []
    @State private var copiedCurl = false
    @State private var feedbackMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Label("Guided HTTPS Inspection", systemImage: "lock.open.desktopcomputer")
                        .font(.title2.bold())
                    Text("Inspect your own local HTTPS requests using SSLKEYLOGFILE — no MITM proxy or root certificates.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }

            Form {
                Section("TLS Keylog File") {
                    Toggle("Decrypt HTTPS traffic with SSLKEYLOGFILE", isOn: $state.httpsConfig.isEnabled)
                        .onChange(of: state.httpsConfig.isEnabled) { _, enabled in
                            if enabled {
                                _ = try? HTTPSInspectionHelper.ensureKeylogFileExists(at: state.httpsConfig.keylogFilePath)
                                refreshKeyStats()
                            }
                            state.saveHTTPSConfig()
                        }

                    HStack {
                        Text(state.httpsConfig.keylogFilePath)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .lineLimit(1)
                        Spacer()
                        Text("\(keyCount) key(s)")
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .foregroundStyle(keyCount > 0 ? Color.green : Color.secondary)
                    }

                    HStack(spacing: 8) {
                        Button("Refresh Count") {
                            refreshKeyStats()
                        }
                        .controlSize(.small)

                        Button("Clear Keys") {
                            try? HTTPSInspectionHelper.clearKeylogFile(at: state.httpsConfig.keylogFilePath)
                            refreshKeyStats()
                            feedbackMessage = "Cleared keylog file."
                        }
                        .controlSize(.small)

                        Spacer()

                        if state.hasSession && state.activeFileURL != nil {
                            Button("Reload Capture with Keys") {
                                Task { await state.reloadCurrentCaptureWithKeylog() }
                                feedbackMessage = "Reloading capture with TLS keys…"
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(!state.httpsConfig.isEnabled)
                        }
                    }
                }

                Section("1. Launch an Isolated Browser Session") {
                    if browsers.isEmpty {
                        Text("No Chrome, Brave, Arc, or Firefox installation found in /Applications.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(browsers) { browser in
                            HStack {
                                Label(browser.name, systemImage: "globe")
                                Spacer()
                                Button("Launch Isolated Session") {
                                    do {
                                        state.httpsConfig.isEnabled = true
                                        state.saveHTTPSConfig()
                                        try HTTPSInspectionHelper.launchBrowser(browser, keylogPath: state.httpsConfig.keylogFilePath)
                                        feedbackMessage = "Launched \(browser.name) with SSLKEYLOGFILE set."
                                        refreshKeyStats()
                                    } catch {
                                        feedbackMessage = "Failed to launch \(browser.name): \(error.localizedDescription)"
                                    }
                                }
                                .controlSize(.small)
                            }
                        }
                    }
                }

                Section("2. Or Test with curl in Terminal") {
                    let cmd = HTTPSInspectionHelper.curlSnippet(keylogPath: state.httpsConfig.keylogFilePath)
                    HStack {
                        Text(cmd)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                        Spacer()
                        Button(copiedCurl ? "Copied!" : "Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(cmd, forType: .string)
                            copiedCurl = true
                        }
                        .controlSize(.small)
                    }
                }
            }
            .formStyle(.grouped)

            if let feedbackMessage {
                Text(feedbackMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(18)
        .frame(width: 620, height: 500)
        .onAppear {
            browsers = HTTPSInspectionHelper.detectInstalledBrowsers()
            refreshKeyStats()
        }
    }

    private func refreshKeyStats() {
        keyCount = HTTPSInspectionHelper.keyEntryCount(at: state.httpsConfig.keylogFilePath)
    }
}
