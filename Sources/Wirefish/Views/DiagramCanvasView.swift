import SwiftUI
import WirefishCore

enum DiagramExportTheme: String, CaseIterable, Identifiable {
    case light
    case dark

    var id: String { rawValue }

    var title: String {
        switch self {
        case .light: return "Light"
        case .dark: return "Dark"
        }
    }

    var palette: DiagramPalette {
        switch self {
        case .light:
            return DiagramPalette(
                background: Color(red: 0.985, green: 0.988, blue: 0.995),
                headerFill: Color.white,
                cardFill: Color.white,
                cardBorder: Color(red: 0.82, green: 0.85, blue: 0.90),
                primaryText: Color(red: 0.10, green: 0.12, blue: 0.16),
                secondaryText: Color(red: 0.39, green: 0.44, blue: 0.52),
                lifeline: Color(red: 0.72, green: 0.76, blue: 0.82),
                divider: Color(red: 0.87, green: 0.89, blue: 0.93),
                badgeFill: Color(red: 0.93, green: 0.95, blue: 0.98),
                noteFill: Color(red: 1.0, green: 0.97, blue: 0.88),
                noteBorder: Color(red: 0.91, green: 0.72, blue: 0.24),
                noteText: Color(red: 0.42, green: 0.30, blue: 0.05),
                normal: Color(red: 0.13, green: 0.62, blue: 0.33),
                caution: Color(red: 0.17, green: 0.48, blue: 0.88),
                warning: Color(red: 0.88, green: 0.49, blue: 0.10),
                error: Color(red: 0.83, green: 0.24, blue: 0.24)
            )
        case .dark:
            return DiagramPalette(
                background: Color(red: 0.09, green: 0.10, blue: 0.13),
                headerFill: Color(red: 0.13, green: 0.14, blue: 0.18),
                cardFill: Color(red: 0.14, green: 0.16, blue: 0.21),
                cardBorder: Color(red: 0.25, green: 0.29, blue: 0.36),
                primaryText: Color(red: 0.94, green: 0.95, blue: 0.98),
                secondaryText: Color(red: 0.63, green: 0.68, blue: 0.76),
                lifeline: Color(red: 0.30, green: 0.34, blue: 0.42),
                divider: Color(red: 0.22, green: 0.25, blue: 0.32),
                badgeFill: Color(red: 0.19, green: 0.22, blue: 0.28),
                noteFill: Color(red: 0.25, green: 0.21, blue: 0.12),
                noteBorder: Color(red: 0.78, green: 0.59, blue: 0.18),
                noteText: Color(red: 0.98, green: 0.88, blue: 0.62),
                normal: Color(red: 0.29, green: 0.80, blue: 0.48),
                caution: Color(red: 0.39, green: 0.67, blue: 0.98),
                warning: Color(red: 0.98, green: 0.64, blue: 0.24),
                error: Color(red: 0.96, green: 0.39, blue: 0.39)
            )
        }
    }
}

struct DiagramPalette {
    let background: Color
    let headerFill: Color
    let cardFill: Color
    let cardBorder: Color
    let primaryText: Color
    let secondaryText: Color
    let lifeline: Color
    let divider: Color
    let badgeFill: Color
    let noteFill: Color
    let noteBorder: Color
    let noteText: Color
    let normal: Color
    let caution: Color
    let warning: Color
    let error: Color

    func color(for severity: PacketSeverity) -> Color {
        switch severity {
        case .normal: return normal
        case .caution: return caution
        case .warning: return warning
        case .error: return error
        }
    }
}

/// Self-contained, non-scrolling vector SwiftUI canvas suitable for both on-screen
/// previewing and crisp PNG / vector PDF export via `ImageRenderer`.
struct DiagramCanvasView: View {
    let document: DiagramDocument
    let theme: DiagramExportTheme

    private var palette: DiagramPalette { theme.palette }

    // Layout constants
    private let outerPadding: CGFloat = 28
    private let headerHeight: CGFloat = 78
    private let footerHeight: CGFloat = 46

    // Sequence layout
    private let seqParticipantWidth: CGFloat = 152
    private let seqParticipantHeight: CGFloat = 56
    private let seqLaneSpacing: CGFloat = 210
    private let seqRowHeight: CGFloat = 50
    private let seqNoteExtraHeight: CGFloat = 30

    // Graph layout
    private let nodeWidth: CGFloat = 210
    private let nodeHeight: CGFloat = 62
    private let columnGap: CGFloat = 190
    private let rowGap: CGFloat = 26

    var intrinsicSize: CGSize {
        Self.computeSize(for: document)
    }

    static func computeSize(for document: DiagramDocument) -> CGSize {
        let outerPadding: CGFloat = 28
        let headerHeight: CGFloat = 78
        let footerHeight: CGFloat = 46

        switch document.kind {
        case .sequence:
            let pCount = max(2, document.participants.count)
            let laneSpacing: CGFloat = 210
            let participantWidth: CGFloat = 152
            let bodyWidth = max(680, CGFloat(pCount - 1) * laneSpacing + participantWidth + 60)

            let participantHeight: CGFloat = 56
            let rowHeight: CGFloat = 50
            let noteExtra: CGFloat = 30
            let stepsHeight: CGFloat
            if document.steps.isEmpty {
                stepsHeight = 140
            } else {
                stepsHeight = document.steps.reduce(CGFloat(24)) { acc, step in
                    acc + rowHeight + (step.bookmarkNote != nil ? noteExtra : 0)
                }
            }
            let bodyHeight = participantHeight + 28 + stepsHeight + 24
            return CGSize(
                width: bodyWidth + outerPadding * 2,
                height: headerHeight + bodyHeight + footerHeight + outerPadding * 2
            )

        case .topology, .appFlow:
            let nodeWidth: CGFloat = 210
            let nodeHeight: CGFloat = 62
            let columnGap: CGFloat = 190
            let rowGap: CGFloat = 26

            let grouped = Dictionary(grouping: document.nodes, by: { $0.column })
            let colCount = max(1, grouped.keys.count)
            let maxRows = max(1, grouped.values.map(\.count).max() ?? 1)

            let bodyWidth = max(
                740,
                CGFloat(colCount) * nodeWidth + CGFloat(max(0, colCount - 1)) * columnGap + 64
            )
            let columnLabelHeight: CGFloat = 34
            let bodyHeight = max(
                220,
                columnLabelHeight + CGFloat(maxRows) * nodeHeight + CGFloat(max(0, maxRows - 1)) * rowGap + 48
            )
            return CGSize(
                width: bodyWidth + outerPadding * 2,
                height: headerHeight + bodyHeight + footerHeight + outerPadding * 2
            )
        }
    }

    var body: some View {
        let size = intrinsicSize
        let bodyHeight = size.height - headerHeight - footerHeight - outerPadding * 2
        let bodyWidth = size.width - outerPadding * 2

        VStack(spacing: 0) {
            headerView
                .frame(height: headerHeight)

            Group {
                switch document.kind {
                case .sequence:
                    sequenceBody(width: bodyWidth, height: bodyHeight)
                case .topology, .appFlow:
                    graphBody(width: bodyWidth, height: bodyHeight)
                }
            }
            .frame(width: bodyWidth, height: bodyHeight)
            .clipped()

            footerView
                .frame(height: footerHeight)
        }
        .padding(outerPadding)
        .frame(width: size.width, height: size.height, alignment: .topLeading)
        .background(palette.background)
    }

    // MARK: - Header & Footer

    private var headerView: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10)
                        .fill(palette.color(for: document.overallHealth).opacity(0.14))
                        .frame(width: 40, height: 40)
                    Image(systemName: document.kind.symbolName)
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(palette.color(for: document.overallHealth))
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(document.title)
                        .font(.system(size: 18, weight: .bold))
                        .foregroundStyle(palette.primaryText)
                        .lineLimit(1)
                    Text("\(document.kind.title) · \(document.subtitle)")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.secondaryText)
                        .lineLimit(1)
                }

                Spacer()

                HStack(spacing: 8) {
                    if document.isAnonymized {
                        badgePill(text: "Anonymized IPs", color: palette.caution)
                    }
                    badgePill(text: document.summaryStats, color: palette.secondaryText, neutral: true)
                    badgePill(text: document.overallHealth.badgeLabel, color: palette.color(for: document.overallHealth))
                }
            }
            .padding(.bottom, 14)

            Rectangle()
                .fill(palette.divider)
                .frame(height: 1)
        }
    }

    private var footerView: some View {
        VStack(spacing: 0) {
            Rectangle()
                .fill(palette.divider)
                .frame(height: 1)
                .padding(.bottom, 10)

            HStack(spacing: 16) {
                legendDot(label: "Healthy", color: palette.normal)
                legendDot(label: "Unencrypted", color: palette.caution)
                legendDot(label: "Retry / Warning", color: palette.warning)
                legendDot(label: "Reset / Error", color: palette.error)

                if document.omittedCount > 0 {
                    Text("·  \(document.omittedCount) additional \(document.kind == .sequence ? "step(s)" : "host(s)") summarized")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(palette.secondaryText)
                }

                Spacer()

                Text("Generated by Wirefish")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(palette.secondaryText.opacity(0.85))
            }
        }
    }

    private func legendDot(label: String, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(palette.secondaryText)
        }
    }

    private func badgePill(text: String, color: Color, neutral: Bool = false) -> some View {
        Text(text)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                neutral ? palette.badgeFill : color.opacity(0.14),
                in: Capsule()
            )
            .lineLimit(1)
    }

    // MARK: - Sequence Diagram Body

    private func sequenceBody(width: CGFloat, height: CGFloat) -> some View {
        let participants = document.participants
        let count = participants.count

        guard count > 0, !document.steps.isEmpty else {
            return AnyView(
                VStack(spacing: 8) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.system(size: 28))
                        .foregroundStyle(palette.secondaryText)
                    Text("No matching packets to diagram.")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(palette.secondaryText)
                }
                .frame(width: width, height: height)
            )
        }

        let totalSpan = CGFloat(max(0, count - 1)) * seqLaneSpacing
        let startX = (width - totalSpan) / 2
        let centerXByID: [String: CGFloat] = Dictionary(
            uniqueKeysWithValues: participants.enumerated().map { idx, p in
                (p.id, startX + CGFloat(idx) * seqLaneSpacing)
            }
        )

        let topHeaderY = seqParticipantHeight / 2 + 12
        let lifelineStartY = seqParticipantHeight + 16
        let lifelineEndY = height - 12

        // Precompute Y center for each step
        var stepPositions: [(step: DiagramStep, y: CGFloat, index: Int)] = []
        var cursorY = lifelineStartY + 34
        for (idx, step) in document.steps.enumerated() {
            stepPositions.append((step, cursorY, idx + 1))
            cursorY += seqRowHeight + (step.bookmarkNote != nil ? seqNoteExtraHeight : 0)
        }

        return AnyView(
            ZStack(alignment: .topLeading) {
                // Lifelines
                Path { path in
                    for p in participants {
                        guard let x = centerXByID[p.id] else { continue }
                        path.move(to: CGPoint(x: x, y: lifelineStartY))
                        path.addLine(to: CGPoint(x: x, y: lifelineEndY))
                    }
                }
                .stroke(palette.lifeline, style: StrokeStyle(lineWidth: 1.5, dash: [5, 5]))

                // Arrows
                ForEach(stepPositions, id: \.step.id) { item in
                    let step = item.step
                    let fromX = centerXByID[step.fromID] ?? startX
                    let toX = centerXByID[step.toID] ?? startX
                    let arrowColor = palette.color(for: step.severity)
                    let y = item.y

                    if fromX == toX {
                        // Self-loop
                        Path { path in
                            path.move(to: CGPoint(x: fromX, y: y - 8))
                            path.addLine(to: CGPoint(x: fromX + 36, y: y - 8))
                            path.addLine(to: CGPoint(x: fromX + 36, y: y + 8))
                            path.addLine(to: CGPoint(x: fromX + 4, y: y + 8))
                        }
                        .stroke(arrowColor, style: StrokeStyle(lineWidth: 1.8, dash: step.isDashed ? [5, 4] : []))
                        arrowHead(at: CGPoint(x: fromX, y: y + 8), pointingRight: false, color: arrowColor)
                    } else {
                        let goingRight = toX > fromX
                        let endOffset: CGFloat = goingRight ? -5 : 5
                        Path { path in
                            path.move(to: CGPoint(x: fromX, y: y))
                            path.addLine(to: CGPoint(x: toX + endOffset, y: y))
                        }
                        .stroke(arrowColor, style: StrokeStyle(lineWidth: 1.8, dash: step.isDashed ? [5, 4] : []))
                        arrowHead(at: CGPoint(x: toX, y: y), pointingRight: goingRight, color: arrowColor)
                    }

                    // Step label pill positioned above arrow midpoint
                    let midX = fromX == toX ? (fromX + 95) : (fromX + toX) / 2
                    let sizeText = ByteCountFormatter.string(fromByteCount: Int64(step.byteCount), countStyle: .file)
                    HStack(spacing: 5) {
                        Text("\(item.index)")
                            .font(.system(size: 9, weight: .bold).monospacedDigit())
                            .foregroundStyle(.white)
                            .frame(minWidth: 15, minHeight: 15)
                            .background(arrowColor, in: Circle())

                        if step.collapsedCount > 1 {
                            Text("\(step.collapsedCount)×")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundStyle(arrowColor)
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .background(arrowColor.opacity(0.14), in: Capsule())
                        }

                        Text(step.label)
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(palette.primaryText)
                            .lineLimit(1)

                        Text("+\(step.relativeTimeMs)ms · \(sizeText)")
                            .font(.system(size: 9.5, weight: .medium).monospacedDigit())
                            .foregroundStyle(palette.secondaryText)
                            .lineLimit(1)
                    }
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(palette.cardFill, in: RoundedRectangle(cornerRadius: 6))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6)
                            .stroke(arrowColor.opacity(step.severity >= .warning ? 0.55 : 0.25), lineWidth: 1)
                    )
                    .position(x: midX, y: y - 16)

                    // Optional bookmark note pill
                    if let note = step.bookmarkNote, !note.isEmpty {
                        HStack(spacing: 4) {
                            Image(systemName: "bookmark.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(palette.noteBorder)
                            Text(note)
                                .font(.system(size: 10, weight: .medium))
                                .foregroundStyle(palette.noteText)
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(palette.noteFill, in: RoundedRectangle(cornerRadius: 6))
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(palette.noteBorder, lineWidth: 1)
                        )
                        .position(x: midX, y: y + 20)
                    }
                }

                // Participant header boxes drawn on top
                ForEach(participants) { p in
                    let x = centerXByID[p.id] ?? startX
                    HStack(spacing: 7) {
                        Image(systemName: p.role.symbolName)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(palette.caution)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(p.label)
                                .font(.system(size: 11.5, weight: .bold))
                                .foregroundStyle(palette.primaryText)
                                .lineLimit(1)
                            if let sub = p.subtitle {
                                Text(sub)
                                    .font(.system(size: 9.5))
                                    .foregroundStyle(palette.secondaryText)
                                    .lineLimit(1)
                            }
                        }
                    }
                    .padding(.horizontal, 10)
                    .frame(width: seqParticipantWidth, height: seqParticipantHeight)
                    .background(palette.cardFill, in: RoundedRectangle(cornerRadius: 10))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10)
                            .stroke(palette.cardBorder, lineWidth: 1.2)
                    )
                    .position(x: x, y: topHeaderY)
                }
            }
            .frame(width: width, height: height, alignment: .topLeading)
        )
    }

    private func arrowHead(at tip: CGPoint, pointingRight: Bool, color: Color) -> some View {
        let dir: CGFloat = pointingRight ? -1 : 1
        return Path { path in
            path.move(to: tip)
            path.addLine(to: CGPoint(x: tip.x + dir * 7, y: tip.y - 4.5))
            path.addLine(to: CGPoint(x: tip.x + dir * 7, y: tip.y + 4.5))
            path.closeSubpath()
        }
        .fill(color)
    }

    // MARK: - Topology / App-to-Host Graph Body

    private func graphBody(width: CGFloat, height: CGFloat) -> some View {
        guard !document.nodes.isEmpty else {
            return AnyView(
                VStack(spacing: 8) {
                    Image(systemName: "point.3.connected.trianglepath.dotted")
                        .font(.system(size: 28))
                        .foregroundStyle(palette.secondaryText)
                    Text("No network connections to diagram.")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(palette.secondaryText)
                }
                .frame(width: width, height: height)
            )
        }

        let groupedRaw = Dictionary(grouping: document.nodes, by: { $0.column })
        let sortedColKeys = groupedRaw.keys.sorted()
        let colCount = sortedColKeys.count

        let totalGridWidth = CGFloat(colCount) * nodeWidth + CGFloat(max(0, colCount - 1)) * columnGap
        let originX = (width - totalGridWidth) / 2
        let colHeaderHeight: CGFloat = 34
        let usableHeight = height - colHeaderHeight - 16

        var nodeCenterByID: [String: CGPoint] = [:]
        var nodeColumnTitle: [(title: String, x: CGFloat)] = []

        for (colIdx, rawColKey) in sortedColKeys.enumerated() {
            let colX = originX + CGFloat(colIdx) * (nodeWidth + columnGap) + nodeWidth / 2
            let colTitle: String
            switch rawColKey {
            case 0: colTitle = document.kind == .appFlow ? "MACOS APPS" : "THIS MAC"
            case 1: colTitle = "LOCAL NETWORK & DNS"
            default: colTitle = "EXTERNAL SERVICES"
            }
            nodeColumnTitle.append((colTitle, colX))

            let colNodes = (groupedRaw[rawColKey] ?? []).sorted { lhs, rhs in
                if lhs.worstHealth != rhs.worstHealth { return lhs.worstHealth > rhs.worstHealth }
                return lhs.byteCount > rhs.byteCount
            }
            let stackHeight = CGFloat(colNodes.count) * nodeHeight + CGFloat(max(0, colNodes.count - 1)) * rowGap
            let startY = colHeaderHeight + (usableHeight - stackHeight) / 2 + nodeHeight / 2

            for (rowIdx, node) in colNodes.enumerated() {
                let y = startY + CGFloat(rowIdx) * (nodeHeight + rowGap)
                nodeCenterByID[node.id] = CGPoint(x: colX, y: y)
            }
        }

        return AnyView(
            ZStack(alignment: .topLeading) {
                // Column headers
                ForEach(Array(nodeColumnTitle.enumerated()), id: \.offset) { _, info in
                    Text(info.title)
                        .font(.system(size: 10, weight: .bold))
                        .tracking(0.6)
                        .foregroundStyle(palette.secondaryText)
                        .position(x: info.x, y: 18)
                }

                // Curved Bézier edges
                ForEach(document.edges) { edge in
                    if let p1 = nodeCenterByID[edge.fromID], let p2 = nodeCenterByID[edge.toID] {
                        let edgeColor = palette.color(for: edge.health)
                        let goingRight = p2.x >= p1.x
                        let start = CGPoint(x: p1.x + (goingRight ? nodeWidth / 2 : -nodeWidth / 2), y: p1.y)
                        let end = CGPoint(x: p2.x + (goingRight ? -nodeWidth / 2 : nodeWidth / 2), y: p2.y)
                        let dx = abs(end.x - start.x) * 0.45
                        let cp1 = CGPoint(x: start.x + (goingRight ? dx : -dx), y: start.y)
                        let cp2 = CGPoint(x: end.x + (goingRight ? -dx : dx), y: end.y)

                        Path { path in
                            if abs(p1.x - p2.x) < 10 {
                                // Same-column arc
                                let loopX = p1.x + nodeWidth / 2 + 44
                                path.move(to: CGPoint(x: p1.x + nodeWidth / 2, y: p1.y))
                                path.addCurve(
                                    to: CGPoint(x: p2.x + nodeWidth / 2, y: p2.y),
                                    control1: CGPoint(x: loopX, y: p1.y),
                                    control2: CGPoint(x: loopX, y: p2.y)
                                )
                            } else {
                                path.move(to: start)
                                path.addCurve(to: end, control1: cp1, control2: cp2)
                            }
                        }
                        .stroke(
                            edgeColor.opacity(0.85),
                            style: StrokeStyle(
                                lineWidth: edge.health >= .warning ? 2.2 : 1.7,
                                dash: (edge.health == .caution || edge.health >= .warning) ? [6, 4] : []
                            )
                        )

                        // Midpoint label pill
                        let mid = abs(p1.x - p2.x) < 10
                            ? CGPoint(x: p1.x + nodeWidth / 2 + 44, y: (p1.y + p2.y) / 2)
                            : CGPoint(x: (start.x + end.x) / 2, y: (start.y + end.y) / 2)
                        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(edge.byteCount), countStyle: .file)

                        HStack(spacing: 4) {
                            Text(edge.protocolBadge)
                                .font(.system(size: 9.5, weight: .bold))
                                .foregroundStyle(edgeColor)
                            Text("· \(edge.packetCount) pkts · \(sizeText)")
                                .font(.system(size: 9.5, weight: .medium).monospacedDigit())
                                .foregroundStyle(palette.secondaryText)
                            if let issue = edge.issueSummary {
                                Text("· \(issue)")
                                    .font(.system(size: 9.5, weight: .bold))
                                    .foregroundStyle(edgeColor)
                            }
                        }
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(palette.cardFill, in: Capsule())
                        .overlay(Capsule().stroke(edgeColor.opacity(0.45), lineWidth: 1))
                        .position(mid)
                    }
                }

                // Node cards
                ForEach(document.nodes) { node in
                    if let center = nodeCenterByID[node.id] {
                        let accent = palette.color(for: node.worstHealth)
                        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(node.byteCount), countStyle: .file)

                        HStack(spacing: 9) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 8)
                                    .fill(accent.opacity(0.14))
                                    .frame(width: 34, height: 34)
                                Image(systemName: node.role.symbolName)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(accent)
                            }

                            VStack(alignment: .leading, spacing: 2) {
                                Text(node.label)
                                    .font(.system(size: 11.5, weight: .bold))
                                    .foregroundStyle(palette.primaryText)
                                    .lineLimit(1)
                                Text("\(node.packetCount) pkts · \(sizeText)")
                                    .font(.system(size: 9.5, weight: .medium).monospacedDigit())
                                    .foregroundStyle(palette.secondaryText)
                                    .lineLimit(1)
                                if let sub = node.subtitle {
                                    Text(sub)
                                        .font(.system(size: 9))
                                        .foregroundStyle(palette.secondaryText.opacity(0.85))
                                        .lineLimit(1)
                                }
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(.horizontal, 10)
                        .frame(width: nodeWidth, height: nodeHeight)
                        .background(palette.cardFill, in: RoundedRectangle(cornerRadius: 11))
                        .overlay(
                            RoundedRectangle(cornerRadius: 11)
                                .stroke(accent.opacity(node.worstHealth >= .warning ? 0.8 : 0.4), lineWidth: node.worstHealth >= .warning ? 1.8 : 1.2)
                        )
                        .position(center)
                    }
                }
            }
            .frame(width: width, height: height, alignment: .topLeading)
        )
    }
}
