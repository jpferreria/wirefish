import SwiftUI
import WirefishCore

/// Visual horizontal handshake & latency waterfall rendered inside `InspectorDrawerView`.
struct LatencyWaterfallView: View {
    let breakdown: LatencyBreakdown
    let explainPhase: (LatencyPhase) -> ExplanationResult
    let onApplyFilter: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("Handshake & Speed Breakdown", systemImage: "timer")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .textCase(.uppercase)

                Spacer()

                Text("Total \(Int(breakdown.totalMs.rounded())) ms")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(.secondary)
            }

            Text(breakdown.plainEnglishVerdict)
                .font(.caption.weight(.medium))
                .foregroundStyle(breakdown.bottleneck?.isSlow == true ? Color.orange : Color.primary)
                .fixedSize(horizontal: false, vertical: true)

            let maxMs = max(1.0, breakdown.phases.map { $0.offsetMs + $0.durationMs }.max() ?? breakdown.totalMs)

            VStack(spacing: 6) {
                ForEach(breakdown.phases) { phase in
                    HStack(spacing: 8) {
                        HStack(spacing: 4) {
                            Image(systemName: phase.kind.symbolName)
                                .font(.caption2)
                                .foregroundStyle(barColor(for: phase))
                            Text(phase.title)
                                .font(.caption2.weight(.medium))
                                .lineLimit(1)
                        }
                        .frame(width: 102, alignment: .leading)

                        GeometryReader { geo in
                            let w = max(1, geo.size.width)
                            let startFrac = max(0, min(0.95, phase.offsetMs / maxMs))
                            let lenFrac = max(0.06, min(1.0 - startFrac, phase.durationMs / maxMs))
                            ZStack(alignment: .leading) {
                                Capsule()
                                    .fill(Color.secondary.opacity(0.14))
                                    .frame(height: 10)
                                Capsule()
                                    .fill(barColor(for: phase))
                                    .frame(width: max(8, lenFrac * w), height: 10)
                                    .offset(x: startFrac * w)
                            }
                        }
                        .frame(height: 10)

                        Text("\(Int(phase.durationMs.rounded())) ms")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(phase.isSlow ? Color.orange : Color.secondary)
                            .frame(width: 44, alignment: .trailing)

                        ExplainButton(
                            makeExplanation: { explainPhase(phase) },
                            onApplyFilter: onApplyFilter,
                            compact: true
                        )
                    }
                }
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
    }

    private func barColor(for phase: LatencyPhase) -> Color {
        if phase.isSlow { return .orange }
        if phase.isBottleneck { return .accentColor }
        return .green
    }
}
