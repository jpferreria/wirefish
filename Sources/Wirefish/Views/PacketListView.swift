import SwiftUI
import WirefishCore

struct PacketListView: View {
    @Bindable var state: AppState

    var body: some View {
        let rows = state.filteredPackets
        if rows.isEmpty {
            ContentUnavailableView(
                "No Matching Packets",
                systemImage: "tray",
                description: Text("Try clearing your search or choosing All Traffic.")
            )
        } else {
            Table(rows, selection: Binding(
                get: { state.selectedPacketID },
                set: { newID in
                    if let newID, let pkt = rows.first(where: { $0.id == newID }) {
                        state.selectPacket(pkt)
                    }
                }
            )) {
                TableColumn("#") { packet in
                    HStack(spacing: 3) {
                        if state.bookmarks[packet.number] != nil {
                            Image(systemName: "bookmark.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(.orange)
                        }
                        Text("\(packet.number)")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                .width(min: 44, ideal: 52, max: 66)

                TableColumn("Time") { packet in
                    Text(String(format: "%.3fs", packet.timeRelative))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .width(min: 58, ideal: 68, max: 82)

                TableColumn("From → To") { packet in
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(packet.resolvedSource) → \(packet.resolvedDestination)")
                            .font(.callout)
                            .lineLimit(1)
                        if let app = packet.processName {
                            Text(app)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .width(min: 180, ideal: 230)

                TableColumn("Protocol") { packet in
                    Text(packet.protocolName)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.14), in: Capsule())
                }
                .width(min: 66, ideal: 80, max: 96)

                TableColumn("What Happened") { packet in
                    HStack(spacing: 6) {
                        Image(systemName: packet.severity.symbolName)
                            .font(.caption)
                            .foregroundStyle(packet.severity.color)
                        Text(packet.humanSummary)
                            .font(.callout)
                            .lineLimit(1)
                    }
                }
                .width(min: 220, ideal: 310)

                TableColumn("Explain") { packet in
                    ExplainButton(
                        makeExplanation: { state.explain(packet: packet) },
                        onApplyFilter: { state.applySuggestedFilter($0) },
                        compact: true
                    )
                }
                .width(54)
            }
        }
    }
}
