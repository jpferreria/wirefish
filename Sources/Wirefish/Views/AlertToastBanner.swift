import SwiftUI
import WirefishCore

extension AlertSeverity {
    var color: Color {
        switch self {
        case .low: return .blue
        case .medium: return .orange
        case .high: return .red
        }
    }

    var symbolName: String {
        switch self {
        case .low: return "info.circle.fill"
        case .medium: return "exclamationmark.triangle.fill"
        case .high: return "shield.lefthalf.filled.badge.checkmark"
        }
    }

    var alertIconName: String {
        switch self {
        case .low: return "info.circle.fill"
        case .medium: return "exclamationmark.triangle.fill"
        case .high: return "exclamationmark.shield.fill"
        }
    }
}

struct AlertToastBanner: View {
    let alert: SecurityAlert
    let onInspect: () -> Void
    let onTrust: () -> Void
    let onDismiss: () -> Void
    let makeExplanation: () -> ExplanationResult
    let onApplyFilter: (String) -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: alert.severity.alertIconName)
                .font(.title2)
                .foregroundStyle(alert.severity.color)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(alert.severity.badgeLabel)
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(alert.severity.color)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(alert.severity.color.opacity(0.14), in: Capsule())

                    Text(alert.title)
                        .font(.callout.weight(.semibold))
                        .lineLimit(1)
                }

                Text(alert.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            ExplainButton(
                makeExplanation: makeExplanation,
                onApplyFilter: onApplyFilter,
                compact: true
            )

            Button("Inspect") {
                onInspect()
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)

            Button("Trust") {
                onTrust()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(alert.severity.color.opacity(0.10))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }
}
