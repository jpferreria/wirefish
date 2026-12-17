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
        .sheet(item: Binding(
            get: { state.followStreamResult.map { FollowStreamWrapper(result: $0) } },
            set: { if $0 == nil { state.followStreamResult = nil } }
        )) { wrapper in
            FollowStreamSheet(result: wrapper.result)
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

            FilterBarView(state: state)
            Divider()

            HSplitView {
                Group {
                    if state.isLoading && state.packets.isEmpty {
                        ProgressView("Analyzing capture with Wireshark…")
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if state.viewMode == .stories {
                        ActivityStoriesView(state: state)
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

            Button {
                Task { await state.loadInteractiveDemo() }
            } label: {
                Label("Demo", systemImage: "sparkles")
            }
            .help("Open the built-in interactive demo capture")
        }

        ToolbarItem(placement: .principal) {
            if state.hasSession {
                Picker("View Mode", selection: $state.viewMode) {
                    ForEach(WirefishViewMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 240)
            }
        }

        ToolbarItemGroup(placement: .primaryAction) {
            if state.hasSession {
                Button {
                    state.showProFilterBar.toggle()
                } label: {
                    Label("Pro Filter", systemImage: "terminal")
                }
                .help("Toggle raw Wireshark display filter bar")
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
