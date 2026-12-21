import SwiftUI
import WirefishCore

/// Interactive rolling traffic & problem spike sparkline bar supporting click/drag time scrubbing.
struct TimelineSparklineView: View {
    @Bindable var state: AppState
    @State private var dragStartX: CGFloat?
    @State private var dragCurrentX: CGFloat?

    var body: some View {
        let timeline = state.trafficTimeline
        if !timeline.buckets.isEmpty {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("Timeline")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text("\(timeline.buckets.count) bins")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
                .frame(width: 56, alignment: .leading)

                GeometryReader { geo in
                    let width = max(1, geo.size.width)
                    let height = max(1, geo.size.height)

                    ZStack(alignment: .leading) {
                        Canvas { context, size in
                            let count = max(1, timeline.buckets.count)
                            let barSpacing: CGFloat = 2
                            let barWidth = max(2, (size.width - CGFloat(count - 1) * barSpacing) / CGFloat(count))
                            let maxCount = max(1, timeline.maxPacketCount)

                            for (idx, bucket) in timeline.buckets.enumerated() {
                                let x = CGFloat(idx) * (barWidth + barSpacing)
                                let totalRatio = CGFloat(bucket.packetCount) / CGFloat(maxCount)
                                let barHeight = bucket.packetCount > 0 ? max(3, totalRatio * (size.height - 4)) : 1.5
                                let rect = CGRect(x: x, y: size.height - barHeight, width: barWidth, height: barHeight)
                                let color = bucket.packetCount == 0
                                    ? Color.secondary.opacity(0.18)
                                    : Color.accentColor.opacity(0.55)
                                context.fill(Path(roundedRect: rect, cornerRadius: 1.5), with: .color(color))

                                if bucket.problemCount > 0 {
                                    let probRatio = CGFloat(bucket.problemCount) / CGFloat(maxCount)
                                    let probHeight = max(3, probRatio * (size.height - 4))
                                    let probRect = CGRect(x: x, y: size.height - probHeight, width: barWidth, height: probHeight)
                                    context.fill(Path(roundedRect: probRect, cornerRadius: 1.5), with: .color(Color.red.opacity(0.88)))
                                }
                            }
                        }

                        // Active scrubbed time window highlight
                        if let range = state.selectedTimeRange {
                            let span = max(0.001, timeline.maxTime - timeline.minTime)
                            let startFrac = max(0, min(1, (range.lowerBound - timeline.minTime) / span))
                            let endFrac = max(0, min(1, (range.upperBound - timeline.minTime) / span))
                            Rectangle()
                                .fill(Color.accentColor.opacity(0.18))
                                .overlay(
                                    Rectangle()
                                        .stroke(Color.accentColor.opacity(0.7), lineWidth: 1)
                                )
                                .frame(width: max(4, (endFrac - startFrac) * width), height: height)
                                .offset(x: startFrac * width)
                        }

                        // Active live drag preview
                        if let startX = dragStartX, let currentX = dragCurrentX {
                            let lo = max(0, min(startX, currentX))
                            let hi = min(width, max(startX, currentX))
                            Rectangle()
                                .fill(Color.accentColor.opacity(0.24))
                                .frame(width: max(3, hi - lo), height: height)
                                .offset(x: lo)
                        }
                    }
                    .contentShape(Rectangle())
                    .gesture(
                        DragGesture(minimumDistance: 0)
                            .onChanged { value in
                                if dragStartX == nil {
                                    dragStartX = value.startLocation.x
                                }
                                dragCurrentX = value.location.x
                            }
                            .onEnded { value in
                                let span = max(0.001, timeline.maxTime - timeline.minTime)
                                let loX = max(0, min(width, min(value.startLocation.x, value.location.x)))
                                let hiX = max(0, min(width, max(value.startLocation.x, value.location.x)))
                                if hiX - loX < 6 {
                                    // Treat as single-bucket click
                                    let frac = loX / width
                                    let idx = min(timeline.buckets.count - 1, max(0, Int(frac * Double(timeline.buckets.count))))
                                    let bucket = timeline.buckets[idx]
                                    state.selectedTimeRange = bucket.startTime...bucket.endTime
                                } else {
                                    let t0 = timeline.minTime + Double(loX / width) * span
                                    let t1 = timeline.minTime + Double(hiX / width) * span
                                    state.selectedTimeRange = t0...t1
                                }
                                dragStartX = nil
                                dragCurrentX = nil
                            }
                    )
                }
                .frame(height: 36)

                if state.selectedTimeRange != nil {
                    Button("Reset Zoom") {
                        state.selectedTimeRange = nil
                    }
                    .controlSize(.mini)
                    .buttonStyle(.bordered)
                } else {
                    Text("Drag to zoom")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(Color(nsColor: .controlBackgroundColor).opacity(0.6))
            .overlay(alignment: .bottom) {
                Divider()
            }
        }
    }
}
