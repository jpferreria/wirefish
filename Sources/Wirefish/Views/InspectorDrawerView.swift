import SwiftUI
import WirefishCore

struct InspectorDrawerView: View {
    @Bindable var state: AppState
    @State private var showUnderTheHood = false
    @State private var bookmarkDraft = ""

    var body: some View {
        Group {
            if let packet = state.selectedPacket {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        summaryCard(for: packet)
                        if let breakdown = state.selectedStoryLatency {
                            LatencyWaterfallView(
                                breakdown: breakdown,
                                explainPhase: { state.explain(latencyPhase: $0) },
                                onApplyFilter: { state.applySuggestedFilter($0) }
                            )
                        }
                        humanFactsGrid(for: packet)
                        bookmarkCard(for: packet)
                        storyPacketStrip(for: packet)
                        underTheHoodSection(for: packet)
                    }
                    .padding(14)
                }
            } else {
                ContentUnavailableView(
                    "Pick an Activity or Packet",
                    systemImage: "cursorarrow.click",
                    description: Text("Click any item on the left for a plain-English explanation, conversation flow, and Wireshark details.")
                )
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    @ViewBuilder
    private func summaryCard(for packet: PacketSummary) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label(packet.severity.badgeLabel, systemImage: packet.severity.symbolName)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(packet.severity.color)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(packet.severity.color.opacity(0.12), in: Capsule())

                Text("Packet #\(packet.number)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)

                Spacer()

                ExplainButton(
                    makeExplanation: { state.explain(packet: packet) },
                    onApplyFilter: { state.applySuggestedFilter($0) },
                    onAskAI: {
                        if let story = state.selectedStory {
                            state.openAIDiagnosis(forStory: story)
                        } else {
                            state.openAIDiagnosis(forPacket: packet)
                        }
                    }
                )
            }

            Text(packet.humanSummary)
                .font(.title3.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true)

            // Visual direction bar
            HStack(spacing: 8) {
                EndpointPill(label: packet.resolvedSource, subtitle: packet.sourcePort.map { ":\($0)" })
                Image(systemName: "arrow.right")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
                EndpointPill(label: packet.resolvedDestination, subtitle: packet.destinationPort.map { ":\($0)" })
            }

            if let story = state.selectedStory,
               (story.retransmissionCount > 0 || story.resetCount > 0 || story.duplicateAckCount > 0) {
                HStack(spacing: 6) {
                    if story.retransmissionCount > 0 {
                        Label("\(story.retransmissionCount) retries", systemImage: "arrow.clockwise")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.orange.opacity(0.14), in: Capsule())
                    }
                    if story.duplicateAckCount > 0 {
                        Label("\(story.duplicateAckCount) dup ACKs", systemImage: "exclamationmark.circle")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.orange.opacity(0.14), in: Capsule())
                    }
                    if story.resetCount > 0 {
                        Label("\(story.resetCount) reset(s)", systemImage: "xmark.octagon")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.red)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.red.opacity(0.14), in: Capsule())
                    }
                }
            }

            HStack(spacing: 8) {
                if let detail = state.selectedPacketDetail, !detail.followOptions.isEmpty {
                    ForEach(detail.followOptions.prefix(2)) { opt in
                        Button {
                            state.openFollowStream(opt)
                        } label: {
                            Label("Read \(opt.protocolName) Conversation", systemImage: "bubble.left.and.bubble.right")
                                .font(.caption.weight(.semibold))
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                }

                if let story = state.selectedStory {
                    Button {
                        state.openDiagramSheet(scope: .selectedStory)
                    } label: {
                        Label("Diagram", systemImage: "point.3.connected.trianglepath.dotted")
                            .font(.caption.weight(.semibold))
                    }
                    .controlSize(.small)

                    Menu {
                        Button {
                            state.openDiagramSheet(scope: .selectedStory)
                        } label: {
                            Label("Create Activity Diagram…", systemImage: "point.3.connected.trianglepath.dotted")
                        }
                        Divider()
                        Button {
                            state.copyIncidentReport(for: story, anonymizeIPs: false)
                        } label: {
                            Label("Copy Plain-English Report", systemImage: "doc.on.doc")
                        }
                        Button {
                            state.copyIncidentReport(for: story, anonymizeIPs: true)
                        } label: {
                            Label("Copy Anonymized Report (Hide IPs)", systemImage: "eye.slash")
                        }
                        Divider()
                        Button {
                            state.exportStoryCapture(story)
                        } label: {
                            Label("Export Activity as .pcapng…", systemImage: "square.and.arrow.up")
                        }
                    } label: {
                        Label("Share / Export", systemImage: "square.and.arrow.up")
                            .font(.caption.weight(.semibold))
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }
            }
            .padding(.top, 2)
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
    }

    @ViewBuilder
    private func humanFactsGrid(for packet: PacketSummary) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Quick Facts")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .textCase(.uppercase)

            FactRow(
                title: "Protocol",
                value: packet.protocolName,
                explain: { state.explain(packet: packet) },
                onApplyFilter: { state.applySuggestedFilter($0) }
            )

            if let servicePort = relevantServicePort(for: packet) {
                FactRow(
                    title: "Service Port",
                    value: "Port \(servicePort)",
                    explain: { state.explain(port: servicePort) },
                    onApplyFilter: { state.applySuggestedFilter($0) }
                )
            }

            if let sni = packet.tlsSNI {
                FactRow(
                    title: "Website (SNI)",
                    value: sni,
                    explain: { state.explain(packet: packet) },
                    onApplyFilter: { state.applySuggestedFilter($0) }
                )
            }

            if let query = packet.dnsQuery {
                FactRow(
                    title: "Domain Lookup",
                    value: query,
                    explain: { state.explain(packet: packet) },
                    onApplyFilter: { state.applySuggestedFilter($0) }
                )
            }

            if let flags = packet.tcpFlags, !flags.isEmpty {
                FactRow(
                    title: "TCP Flags",
                    value: flags,
                    explain: { state.explain(packet: packet) },
                    onApplyFilter: { state.applySuggestedFilter($0) }
                )
            }

            HStack {
                Text("Size & Timing")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(packet.length) bytes · \(String(format: "%.3fs", packet.timeRelative))")
                    .font(.callout.monospacedDigit())
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
        }
    }

    @ViewBuilder
    private func bookmarkCard(for packet: PacketSummary) -> some View {
        let existing = state.bookmarks[packet.number]
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(existing == nil ? "Bookmark & Note" : "Bookmarked Packet", systemImage: existing == nil ? "bookmark" : "bookmark.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(existing == nil ? Color.secondary : Color.orange)
                    .textCase(.uppercase)
                Spacer()
                if existing != nil {
                    Button("Remove") {
                        bookmarkDraft = ""
                        state.removeBookmark(frame: packet.number)
                    }
                    .controlSize(.mini)
                    .buttonStyle(.borderless)
                }
            }

            HStack(spacing: 8) {
                TextField("Add a note (saved into .pcapng on export)…", text: $bookmarkDraft)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
                Button("Save") {
                    state.setBookmark(frame: packet.number, note: bookmarkDraft)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(bookmarkDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .onAppear {
            bookmarkDraft = state.bookmarks[packet.number] ?? ""
        }
        .onChange(of: packet.number) { _, newNum in
            bookmarkDraft = state.bookmarks[newNum] ?? ""
        }
    }

    @ViewBuilder
    private func storyPacketStrip(for packet: PacketSummary) -> some View {
        if let story = state.selectedStory, story.packetNumbers.count > 1 {
            VStack(alignment: .leading, spacing: 6) {
                Text("Packets in This Activity (\(story.packetNumbers.count))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .textCase(.uppercase)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(story.packetNumbers, id: \.self) { num in
                            if let pkt = state.packets.first(where: { $0.number == num }) {
                                let isCurrent = pkt.number == packet.number
                                Button {
                                    state.selectPacket(pkt, preserveStorySelection: true)
                                } label: {
                                    HStack(spacing: 4) {
                                        Circle()
                                            .fill(pkt.severity.color)
                                            .frame(width: 6, height: 6)
                                        Text("#\(pkt.number) \(pkt.protocolName)")
                                            .font(.caption2.weight(.medium))
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(
                                        isCurrent ? Color.accentColor.opacity(0.2) : Color(nsColor: .controlBackgroundColor),
                                        in: Capsule()
                                    )
                                    .overlay(
                                        Capsule()
                                            .stroke(isCurrent ? Color.accentColor : Color.secondary.opacity(0.2), lineWidth: 1)
                                    )
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func underTheHoodSection(for packet: PacketSummary) -> some View {
        DisclosureGroup("Under the Hood · Wireshark Protocol Tree & Hex", isExpanded: $showUnderTheHood) {
            VStack(alignment: .leading, spacing: 10) {
                if state.isLoadingDetail {
                    ProgressView("Dissecting packet with sharkd…")
                        .controlSize(.small)
                        .padding(.vertical, 8)
                } else if let detail = state.selectedPacketDetail {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(detail.tree) { node in
                            ProtocolNodeRow(
                                node: node,
                                depth: 0,
                                selectedByteRange: $state.selectedByteRange,
                                explainNode: { state.explain(treeNode: $0, in: packet) },
                                onApplyFilter: { state.applySuggestedFilter($0) }
                            )
                        }
                    }
                    .padding(8)
                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))

                    if let bytes = detail.rawBytes, !bytes.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Raw Packet Bytes (\(bytes.count) bytes)")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            ScrollView(.horizontal, showsIndicators: true) {
                                Text(HexFormatter.format(bytes, highlightRange: state.selectedByteRange))
                                    .textSelection(.enabled)
                                    .padding(8)
                            }
                            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                } else {
                    Text("Wireshark `sharkd` detail is unavailable for this packet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.top, 8)
        }
        .font(.callout.weight(.semibold))
    }

    private func relevantServicePort(for packet: PacketSummary) -> Int? {
        if let dst = packet.destinationPort, dst < 49152 { return dst }
        if let src = packet.sourcePort, src < 49152 { return src }
        return packet.destinationPort ?? packet.sourcePort
    }
}

private struct EndpointPill: View {
    let label: String
    let subtitle: String?

    var body: some View {
        HStack(spacing: 2) {
            Text(label)
                .font(.caption.weight(.medium))
                .lineLimit(1)
            if let subtitle {
                Text(subtitle)
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))
    }
}

private struct FactRow: View {
    let title: String
    let value: String
    let explain: () -> ExplanationResult
    let onApplyFilter: (String) -> Void

    var body: some View {
        HStack(spacing: 8) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.callout.weight(.medium))
                .lineLimit(1)
            ExplainButton(
                makeExplanation: explain,
                onApplyFilter: onApplyFilter,
                compact: true
            )
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct ProtocolNodeRow: View {
    let node: ProtocolTreeNode
    let depth: Int
    @Binding var selectedByteRange: Range<Int>?
    let explainNode: (ProtocolTreeNode) -> ExplanationResult
    let onApplyFilter: (String) -> Void

    @State private var isExpanded: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 6) {
                if !node.children.isEmpty {
                    Button {
                        isExpanded.toggle()
                    } label: {
                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .frame(width: 12)
                    }
                    .buttonStyle(.plain)
                } else {
                    Spacer().frame(width: 12)
                }

                Text(node.label)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(node.nodeType == "proto" ? .primary : .secondary)
                    .fontWeight(node.nodeType == "proto" ? .semibold : .regular)
                    .lineLimit(2)
                    .onTapGesture {
                        if let range = node.byteRange {
                            selectedByteRange = range
                        }
                        if !node.children.isEmpty {
                            isExpanded.toggle()
                        }
                    }

                Spacer()

                ExplainButton(
                    makeExplanation: { explainNode(node) },
                    onApplyFilter: onApplyFilter,
                    compact: true
                )
            }
            .padding(.leading, CGFloat(depth) * 14)
            .padding(.vertical, 2)

            if isExpanded {
                ForEach(node.children) { child in
                    ProtocolNodeRow(
                        node: child,
                        depth: depth + 1,
                        selectedByteRange: $selectedByteRange,
                        explainNode: explainNode,
                        onApplyFilter: onApplyFilter
                    )
                }
            }
        }
    }
}
