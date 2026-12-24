import SwiftUI
import WirefishCore

struct ContentView: View {
    @Bindable var state: AppState

    var body: some View {
        Group {
            if !state.hasSession {
                StartView(state: state)
            } else {
                workspaceView
            }
        }
        .toolbar {
            toolbarContent
        }
        .sheet(isPresented: $state.showSetupSheet) {
            SetupSheetView(state: state)
        }
        .sheet(isPresented: $state.showAlertSettingsSheet) {
            AlertSettingsSheet(state: state)
        }
        .sheet(isPresented: $state.showHTTPSInspectionSheet) {
            HTTPSInspectionSheet(state: state)
        }
        .sheet(isPresented: $state.showCaptureOptionsSheet) {
            CaptureOptionsSheet(state: state)
        }
        .sheet(isPresented: $state.showDiagramSheet) {
            ActivityDiagramSheet(state: state)
        }
        .sheet(isPresented: $state.showAIProxySheet) {
            AITraceProxySheet(state: state)
        }
        .sheet(item: $state.aiDiagnosisRequest) { target in
            AIDiagnosisSheet(state: state, target: target)
        }
        .sheet(item: Binding(
            get: { state.followStreamResult.map { FollowStreamWrapper(result: $0) } },
            set: { if $0 == nil { state.followStreamResult = nil } }
        )) { wrapper in
            FollowStreamSheet(
                result: wrapper.result,
                onAskAI: { state.openAIDiagnosis(forStream: wrapper.result) }
            )
        }
    }

    private var workspaceView: some View {
        VStack(spacing: 0) {
            if let error = state.errorBanner {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(error)
                        .font(.callout)
                    Spacer()
                    Button("Dismiss") {
                        state.errorBanner = nil
                    }
                    .controlSize(.small)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(Color.orange.opacity(0.14))
            }

            if let notice = state.autoStopNotice {
                HStack(spacing: 8) {
                    Image(systemName: "pause.circle.fill")
                        .foregroundStyle(.blue)
                    Text(notice)
                        .font(.callout.weight(.medium))
                    Spacer()
                    Button("Dismiss") {
                        state.autoStopNotice = nil
                    }
                    .controlSize(.small)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(Color.blue.opacity(0.12))
            }

            if let toast = state.activeToastAlert {
                AlertToastBanner(
                    alert: toast,
                    onInspect: { state.inspectAlert(toast) },
                    onTrust: { state.trustAppOrHost(for: toast) },
                    onDismiss: { state.dismissActiveToast() },
                    makeExplanation: { state.explain(alert: toast) },
                    onApplyFilter: { state.applySuggestedFilter($0) }
                )
            }

            FilterBarView(state: state)
            TimelineSparklineView(state: state)
            Divider()

            HSplitView {
                Group {
                    if state.isLoading && state.packets.isEmpty {
                        ProgressView("Analyzing capture with Wireshark…")
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if state.viewMode == .stories {
                        ActivityStoriesView(state: state)
                    } else if state.viewMode == .apps {
                        AppsActivityView(state: state)
                    } else if state.viewMode == .devices {
                        LocalDevicesView(state: state)
                    } else if state.viewMode == .aiTrace {
                        AITraceView(state: state)
                    } else {
                        PacketListView(state: state)
                    }
                }
                .frame(minWidth: 460, idealWidth: 560)

                InspectorDrawerView(state: state)
                    .frame(minWidth: 360, idealWidth: 430)
            }

            Divider()
            statusBar
        }
    }

    private var statusBar: some View {
        let health = state.networkHealthSummary
        return HStack(spacing: 14) {
            if state.isCapturing {
                Label("Live Capture Active", systemImage: "record.circle")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.red)
            } else {
                Text(state.sessionTitle)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            HStack(spacing: 10) {
                Label("\(health.healthy) healthy", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                if health.caution > 0 {
                    Label("\(health.caution) unencrypted", systemImage: "lock.open.fill")
                        .foregroundStyle(.blue)
                }
                if health.problems > 0 {
                    Label("\(health.problems) problem(s)", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                }
            }
            .font(.caption)

            if let msg = state.statusMessage {
                Text("· \(msg)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(Color(nsColor: .windowBackgroundColor))
    }

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        ToolbarItemGroup(placement: .navigation) {
            if state.hasSession {
                Button {
                    Task { await state.returnToStart() }
                } label: {
                    Label("Home", systemImage: "chevron.left")
                }
                .help("Back to Start Screen")
            }

            Button {
                Task { await state.toggleLiveCapture() }
            } label: {
                Label(
                    state.isCapturing ? "Stop" : "Capture",
                    systemImage: state.isCapturing ? "stop.circle.fill" : "record.circle"
                )
            }
            .tint(state.isCapturing ? .red : .accentColor)
            .help(state.isCapturing ? "Stop live capture" : "Start live network capture")

            Button {
                state.presentOpenFilePanel()
            } label: {
                Label("Open", systemImage: "folder")
            }
            .help("Open a .pcap or .pcapng file")

            Menu {
                ForEach(DemoScenario.allCases) { scenario in
                    Button {
                        Task { await state.loadInteractiveDemo(scenario: scenario) }
                    } label: {
                        Label(scenario.title, systemImage: scenario.symbolName)
                    }
                }
            } label: {
                Label("Demo", systemImage: "sparkles")
            }
            .help("Open a built-in interactive learning scenario")
        }

        ToolbarItem(placement: .principal) {
            if state.hasSession {
                Picker("View Mode", selection: $state.viewMode) {
                    ForEach(WirefishViewMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 470)
            }
        }

        ToolbarItemGroup(placement: .primaryAction) {
            if state.hasSession {
                Menu {
                    ForEach(DiagnosticPlaybook.allCases) { playbook in
                        Button {
                            state.launchPlaybook(playbook)
                        } label: {
                            Label(playbook.title, systemImage: playbook.symbolName)
                        }
                    }
                    if state.activePlaybook != nil {
                        Divider()
                        Button("Clear Active Playbook") {
                            state.activePlaybook = nil
                        }
                    }
                } label: {
                    Label("Playbooks", systemImage: "stethoscope")
                }
                .help("Run 1-click troubleshooting playbooks")

                Menu {
                    Button {
                        state.presentSaveCapturePanel(filteredOnly: false)
                    } label: {
                        Label("Save Full Capture (.pcapng)…", systemImage: "externaldrive.badge.plus")
                    }
                    Button {
                        state.presentSaveCapturePanel(filteredOnly: true)
                    } label: {
                        Label("Export Filtered Capture (.pcapng)…", systemImage: "line.3.horizontal.decrease.circle")
                    }
                    Divider()
                    Button {
                        state.openDiagramSheet()
                    } label: {
                        Label("Create Activity Diagram (PNG / PDF / Mermaid)…", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                    if let story = state.selectedStory {
                        Divider()
                        Button {
                            state.copyIncidentReport(for: story, anonymizeIPs: false)
                        } label: {
                            Label("Copy Selected Incident Report", systemImage: "doc.on.doc")
                        }
                        Button {
                            state.copyIncidentReport(for: story, anonymizeIPs: true)
                        } label: {
                            Label("Copy Anonymized Report (Hide IPs)", systemImage: "eye.slash")
                        }
                    }
                } label: {
                    Label("Export", systemImage: "square.and.arrow.up")
                }
                .help("Save .pcapng capture or copy incident report")

                Button {
                    state.showProFilterBar.toggle()
                } label: {
                    Label("Pro Filter", systemImage: "terminal")
                }
                .help("Toggle raw Wireshark display filter bar")
            }

            Button {
                state.showAlertsPopover.toggle()
            } label: {
                ZStack(alignment: .topTrailing) {
                    Image(systemName: state.unreadAlertCount > 0 ? "bell.badge.fill" : "bell")
                        .foregroundStyle(state.highestUnreadAlertSeverity?.color ?? .primary)
                    if state.unreadAlertCount > 0 {
                        Text("\(min(99, state.unreadAlertCount))")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background((state.highestUnreadAlertSeverity ?? .high).color, in: Capsule())
                            .offset(x: 8, y: -6)
                    }
                }
            }
            .help("Suspicious activity alerts")
            .popover(isPresented: $state.showAlertsPopover, arrowEdge: .bottom) {
                AlertsCenterView(state: state)
            }

            Button {
                state.showSetupSheet = true
            } label: {
                Label(
                    "Setup",
                    systemImage: state.binaries.hasCapturePermission ? "checkmark.shield" : "wrench.and.screwdriver"
                )
            }
            .help("Check Wireshark tools and live capture permissions")
        }
    }
}

private struct FollowStreamWrapper: Identifiable {
    let id = UUID()
    let result: FollowStreamResult
}
