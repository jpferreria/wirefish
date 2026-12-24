import SwiftUI
import WirefishCore

private enum AITraceFilter: String, CaseIterable, Identifiable {
    case all = "All AI"
    case local = "Local Runtimes"
    case cloud = "Cloud LLMs"
    case mcp = "MCP & Tools"
    case unexpected = "Unexpected Outbound"

    var id: String { rawValue }
}

struct AITraceView: View {
    @Bindable var state: AppState
    @State private var activeFilter: AITraceFilter = .all

    var body: some View {
        let report = state.aiTraceReport
        let filteredEvents = report.events.filter { event in
            switch activeFilter {
            case .all: return true
            case .local: return event.provider.isLocalRuntime
            case .cloud: return event.role == .cloudLLM || event.role == .modelRegistry
            case .mcp: return event.provider == .mcp || !event.toolNames.isEmpty || event.mcpMethod != nil
            case .unexpected: return event.isUnexpectedLocalEgress
            }
        }

        VStack(spacing: 0) {
            summaryHeader(report: report)
            Divider()
            filterStrip(report: report)
            Divider()

            if filteredEvents.isEmpty {
                ContentUnavailableView {
                    Label("No AI or MCP Connections Seen", systemImage: "brain")
                } description: {
                    Text("Start a dual Wi-Fi + Localhost capture (`en0 + lo0`) to watch Ollama, Gemini, OpenAI, Anthropic, and MCP tools — or explore the built-in AI & MCP Agent Trace demo.")
                } actions: {
                    HStack(spacing: 10) {
                        if state.binaries.isLiveCaptureReady {
                            Button("Trace AI (Wi-Fi + Localhost)") {
                                Task { await state.startAITraceCapture() }
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        Button("Try AI & MCP Demo") {
                            Task { await state.loadInteractiveDemo(scenario: .aiAndMCP) }
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 10) {
                        ForEach(filteredEvents) { event in
                            AIEventCard(
                                event: event,
                                onInspect: { state.inspectAIEvent(event) },
                                makeExplanation: { state.explain(aiEvent: event) },
                                onApplyFilter: { state.applySuggestedFilter($0) }
                            )
                        }
                    }
                    .padding(12)
                }
            }
        }
    }

    private func summaryHeader(report: AITraceReport) -> some View {
        HStack(spacing: 10) {
            // Card 1: Local AI Isolation
            auditCard(
                title: "Local AI Isolation",
                value: report.unexpectedLocalEgressCount == 0 ? "Local-only" : "\(report.unexpectedLocalEgressCount) external leak(s)",
                detail: report.localRuntimeOutboundCount > 0
                    ? "\(report.localRuntimeOutboundCount) total outbound from local runtime"
                    : "No unexpected outbound traffic",
                symbol: report.unexpectedLocalEgressCount == 0 ? "checkmark.shield.fill" : "exclamationmark.triangle.fill",
                color: report.unexpectedLocalEgressCount == 0 ? .green : .red
            )

            // Card 2: Cloud AI Providers
            auditCard(
                title: "Cloud AI Providers",
                value: report.cloudProvidersSeen.isEmpty
                    ? "None seen"
                    : report.cloudProvidersSeen.map(\.displayName).prefix(2).joined(separator: ", "),
                detail: ByteCountFormatter.string(fromByteCount: Int64(report.totalCloudBytes), countStyle: .file) + " transferred",
                symbol: "cloud.fill",
                color: .blue
            )

            // Card 3: MCP & Tool Calls
            auditCard(
                title: "MCP & Tool Calls",
                value: report.mcpToolsInvoked.isEmpty
                    ? "0 tools seen"
                    : "\(report.mcpToolsInvoked.count) tool(s)",
                detail: report.mcpToolsInvoked.isEmpty
                    ? "Start Local Proxy for encrypted cloud tools"
                    : report.mcpToolsInvoked.prefix(3).joined(separator: ", "),
                symbol: "puzzlepiece.extension.fill",
                color: .purple
            )
        }
        .padding(12)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private func auditCard(title: String, value: String, detail: String, symbol: String, color: Color) -> some View {
        HStack(spacing: 10) {
            Image(systemName: symbol)
                .font(.title3)
                .foregroundStyle(color)
                .frame(width: 26)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .textCase(.uppercase)
                Text(value)
                    .font(.callout.weight(.bold))
                    .lineLimit(1)
                Text(detail)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
        }
        .padding(10)
        .frame(maxWidth: .infinity)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(color.opacity(0.22), lineWidth: 1)
        )
    }

    private func filterStrip(report: AITraceReport) -> some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(AITraceFilter.allCases) { filter in
                        let isSelected = activeFilter == filter
                        Button {
                            activeFilter = filter
                        } label: {
                            Text(filter.rawValue)
                                .font(.caption.weight(.medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(
                                    isSelected ? Color.accentColor : Color(nsColor: .controlBackgroundColor),
                                    in: Capsule()
                                )
                                .foregroundStyle(isSelected ? .white : .primary)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            Spacer()

            Button {
                state.showAIProxySheet = true
            } label: {
                Label(
                    state.isAIProxyRunning ? "Proxy :\(state.aiProxyPort)" : "AI Proxy…",
                    systemImage: state.isAIProxyRunning ? "antenna.radiowaves.left.and.right" : "bolt.horizontal.circle"
                )
                .font(.caption.weight(.semibold))
            }
            .buttonStyle(.bordered)
            .tint(state.isAIProxyRunning ? .green : .secondary)
            .controlSize(.small)

            Button {
                state.openDiagramSheet(scope: .filteredSession)
            } label: {
                Label("Diagram", systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(report.events.isEmpty)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }
}

private struct AIEventCard: View {
    let event: AITraceEvent
    let onInspect: () -> Void
    let makeExplanation: () -> ExplanationResult
    let onApplyFilter: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: event.provider.symbolName)
                    .font(.title3)
                    .foregroundStyle(event.isUnexpectedLocalEgress ? .red : event.health.color)
                    .frame(width: 24)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text("\(event.actorName) → \(event.endpointHost)")
                            .font(.headline)
                            .lineLimit(1)

                        Text(event.role.badgeLabel)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())

                        if let model = event.modelName {
                            Text(model)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.purple)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.purple.opacity(0.12), in: Capsule())
                        }

                        Spacer()

                        let badgeColor: Color = event.visibility == .encryptedMetadataOnly ? .secondary : .green
                        Text(event.visibility.badgeLabel)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(badgeColor)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(badgeColor.opacity(0.12), in: Capsule())
                    }

                    Text(event.summary)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)

                    if let method = event.mcpMethod {
                        HStack(spacing: 6) {
                            Label(method, systemImage: "arrow.left.arrow.right")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.blue)
                            ForEach(event.toolNames, id: \.self) { tool in
                                Text(tool)
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.purple)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.purple.opacity(0.12), in: Capsule())
                            }
                        }
                    } else if !event.toolNames.isEmpty {
                        HStack(spacing: 5) {
                            ForEach(event.toolNames, id: \.self) { tool in
                                Label(tool, systemImage: "wrench")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.purple)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.purple.opacity(0.12), in: Capsule())
                            }
                        }
                    }
                }
            }

            HStack(spacing: 10) {
                if let path = event.endpointPath, !path.isEmpty {
                    Text(path)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Text(ByteCountFormatter.string(fromByteCount: Int64(event.totalBytes), countStyle: .file))
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if event.durationMs > 0 {
                    Text("· \(event.durationMs) ms")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if let status = event.httpStatusCode {
                    Text("· HTTP \(status)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(status >= 400 ? .orange : .secondary)
                }

                Spacer()

                if !event.packetNumbers.isEmpty {
                    Button("Inspect") {
                        onInspect()
                    }
                    .controlSize(.small)
                }

                ExplainButton(
                    makeExplanation: makeExplanation,
                    onApplyFilter: onApplyFilter
                )
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(
                    event.isUnexpectedLocalEgress ? Color.red.opacity(0.55) : Color.secondary.opacity(0.18),
                    lineWidth: event.isUnexpectedLocalEgress ? 1.5 : 1
                )
        )
    }
}
