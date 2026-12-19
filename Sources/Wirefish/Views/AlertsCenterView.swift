import SwiftUI
import WirefishCore

struct AlertsCenterView: View {
    @Bindable var state: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Label("Suspicious Activity Alerts", systemImage: "bell.badge")
                    .font(.headline)

                Spacer()

                if !state.alerts.isEmpty {
                    Button("Mark Read") {
                        state.markAllAlertsRead()
                    }
                    .controlSize(.small)
                    .buttonStyle(.borderless)

                    Button("Clear") {
                        state.clearAlerts()
                    }
                    .controlSize(.small)
                    .buttonStyle(.borderless)
                }

                Button {
                    state.showAlertsPopover = false
                    state.showAlertSettingsSheet = true
                } label: {
                    Image(systemName: "gearshape")
                }
                .buttonStyle(.plain)
                .help("Configure alert rules, sensitivity, and sound")
            }
            .padding(12)

            Divider()

            if state.alerts.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 30))
                        .foregroundStyle(.green)
                    Text("No Suspicious Activity")
                        .font(.headline)
                    Text(state.isCapturing
                         ? "Wirefish is watching live traffic with \(state.alertSettings.sensitivity.title) sensitivity."
                         : "Start a live capture to receive real-time alerts and macOS notifications.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(28)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(state.alerts) { alert in
                            AlertRowCard(
                                alert: alert,
                                onInspect: {
                                    state.showAlertsPopover = false
                                    state.inspectAlert(alert)
                                },
                                onTrust: {
                                    state.trustAppOrHost(for: alert)
                                },
                                makeExplanation: {
                                    state.explain(alert: alert)
                                },
                                onApplyFilter: { filter in
                                    state.showAlertsPopover = false
                                    state.applySuggestedFilter(filter)
                                }
                            )
                        }
                    }
                    .padding(10)
                }
                .frame(maxHeight: 380)
            }
        }
        .frame(width: 420)
    }
}

private struct AlertRowCard: View {
    let alert: SecurityAlert
    let onInspect: () -> Void
    let onTrust: () -> Void
    let makeExplanation: () -> ExplanationResult
    let onApplyFilter: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: alert.severity.alertIconName)
                    .foregroundStyle(alert.severity.color)
                    .font(.callout)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        if !alert.isRead {
                            Circle()
                                .fill(alert.severity.color)
                                .frame(width: 6, height: 6)
                        }
                        Text(alert.title)
                            .font(.callout.weight(.semibold))
                            .lineLimit(1)

                        if alert.occurrenceCount > 1 {
                            Text("×\(alert.occurrenceCount)")
                                .font(.caption2.weight(.semibold).monospacedDigit())
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.secondary.opacity(0.14), in: Capsule())
                        }

                        Spacer()

                        Text(alert.timestamp, style: .time)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    Text(alert.summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            HStack(spacing: 8) {
                Text(alert.severity.badgeLabel)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(alert.severity.color)

                if let proc = alert.processName {
                    Text("· \(proc)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                ExplainButton(
                    makeExplanation: makeExplanation,
                    onApplyFilter: onApplyFilter,
                    compact: true
                )

                Button("Trust", action: onTrust)
                    .buttonStyle(.bordered)
                    .controlSize(.mini)

                Button("Inspect", action: onInspect)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.mini)
            }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(alert.isRead ? Color.secondary.opacity(0.16) : alert.severity.color.opacity(0.4), lineWidth: 1)
        )
    }
}
