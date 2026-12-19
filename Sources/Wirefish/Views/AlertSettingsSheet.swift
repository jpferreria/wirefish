import SwiftUI
import WirefishCore

struct AlertSettingsSheet: View {
    @Bindable var state: AppState
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Suspicious Activity Alerts", systemImage: "bell.badge.fill")
                    .font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }

            Form {
                Section("Notifications (Live Capture)") {
                    Toggle("Enable suspicious activity detection", isOn: $state.alertSettings.isEnabled)

                    Toggle("Play default macOS notification sound", isOn: $state.alertSettings.playSound)
                        .disabled(!state.alertSettings.isEnabled)

                    Text(state.alertSettings.playSound
                         ? "High-priority notifications play the default macOS sound."
                         : "Silent visual banners only.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Picker("Sensitivity", selection: $state.alertSettings.sensitivity) {
                        ForEach(AlertSensitivity.allCases) { level in
                            Text(level.title).tag(level)
                        }
                    }
                    .pickerStyle(.segmented)
                    .disabled(!state.alertSettings.isEnabled)

                    Text(state.alertSettings.sensitivity.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    HStack {
                        Button("Send Test Notification") {
                            state.sendTestAlertNotification()
                        }
                        .controlSize(.small)

                        Spacer()

                        Text(state.notificationService.hasBundleIdentifier
                             ? "Using macOS Notification Center"
                             : "Running via swift run (in-app fallback)")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Detection Rules") {
                    ForEach(AlertRuleID.allCases) { rule in
                        Toggle(isOn: Binding(
                            get: { !state.alertSettings.disabledRules.contains(rule) },
                            set: { enabled in
                                if enabled {
                                    state.alertSettings.disabledRules.remove(rule)
                                } else {
                                    state.alertSettings.disabledRules.insert(rule)
                                }
                                state.saveAlertSettings()
                            }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(rule.title)
                                        .font(.callout.weight(.medium))
                                    Text(rule.defaultSeverity.badgeLabel)
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(rule.defaultSeverity.color)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(rule.defaultSeverity.color.opacity(0.12), in: Capsule())
                                }
                                Text(rule.shortDescription)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .disabled(!state.alertSettings.isEnabled)
                    }
                }

                if !state.alertSettings.trustedApps.isEmpty || !state.alertSettings.trustedHosts.isEmpty {
                    Section("Trusted Allowlist") {
                        ForEach(Array(state.alertSettings.trustedApps).sorted(), id: \.self) { app in
                            HStack {
                                Label(app, systemImage: "app.fill")
                                Spacer()
                                Button("Remove") {
                                    state.alertSettings.trustedApps.remove(app)
                                    state.saveAlertSettings()
                                }
                                .controlSize(.small)
                            }
                        }
                        ForEach(Array(state.alertSettings.trustedHosts).sorted(), id: \.self) { host in
                            HStack {
                                Label(host, systemImage: "network")
                                Spacer()
                                Button("Remove") {
                                    state.alertSettings.trustedHosts.remove(host)
                                    state.saveAlertSettings()
                                }
                                .controlSize(.small)
                            }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .onChange(of: state.alertSettings) { _, _ in
                state.saveAlertSettings()
            }
        }
        .padding(18)
        .frame(width: 580, height: 600)
    }
}
