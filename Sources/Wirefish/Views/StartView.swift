import AppKit
import SwiftUI
import WirefishCore

struct StartView: View {
    @Bindable var state: AppState

    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                // Hero header
                VStack(spacing: 8) {
                    if let iconURL = Bundle.module.url(forResource: "AppIcon", withExtension: "png"),
                       let nsImage = NSImage(contentsOf: iconURL) {
                        Image(nsImage: nsImage)
                            .resizable()
                            .aspectRatio(contentMode: .fit)
                            .frame(width: 96, height: 96)
                    } else {
                        Image(systemName: "waveform.path.ecg.rectangle")
                            .font(.system(size: 46))
                            .foregroundStyle(.tint)
                    }

                    Text("Wirefish")
                        .font(.largeTitle.bold())

                    Text("Friendly network packet inspection powered by your local Wireshark.")
                        .font(.title3)
                        .foregroundStyle(.secondary)

                    if let version = state.binaries.version {
                        Label("Wireshark \(version) detected", systemImage: "checkmark.seal.fill")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.green)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(Color.green.opacity(0.12), in: Capsule())
                            .padding(.top, 2)
                    } else {
                        Button {
                            state.showSetupSheet = true
                        } label: {
                            Label("Wireshark CLI tools not found — View Setup", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption.weight(.medium))
                        }
                        .buttonStyle(.bordered)
                        .tint(.orange)
                    }
                }
                .padding(.top, 20)

                // Permission notice (non-blocking)
                if !state.binaries.hasCapturePermission {
                    HStack(spacing: 12) {
                        Image(systemName: "lock.shield")
                            .font(.title2)
                            .foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Live Wi-Fi capture needs macOS BPF permissions")
                                .font(.headline)
                            Text("You can explore the Interactive Demo or open any `.pcap` file right now, or enable live capture directly with Touch ID / admin password.")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                            if let err = state.permissionErrorMessage {
                                Text(err)
                                    .font(.caption)
                                    .foregroundStyle(.red)
                                    .padding(.top, 2)
                            }
                        }
                        Spacer()
                        HStack(spacing: 8) {
                            Button {
                                Task { await state.enableLiveCapturePermissions() }
                            } label: {
                                HStack(spacing: 5) {
                                    if state.isEnablingCapturePermission {
                                        ProgressView()
                                            .controlSize(.mini)
                                    }
                                    Text(state.isEnablingCapturePermission ? "Enabling…" : "Enable Now…")
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(state.isEnablingCapturePermission)

                            Button("Details…") {
                                state.showSetupSheet = true
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    .padding(14)
                    .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 12))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12)
                            .stroke(Color.orange.opacity(0.28), lineWidth: 1)
                    )
                }

                // Quick actions
                HStack(spacing: 14) {
                    Button {
                        Task { await state.startLiveCapture() }
                    } label: {
                        Label("Start Watching My Network", systemImage: "record.circle")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(!state.binaries.isLiveCaptureReady || state.selectedInterface == nil)

                    Menu {
                        ForEach(DemoScenario.allCases) { scenario in
                            Button {
                                Task { await state.loadInteractiveDemo(scenario: scenario) }
                            } label: {
                                Label(scenario.title, systemImage: scenario.symbolName)
                            }
                        }
                    } label: {
                        Label("Learning Scenarios", systemImage: "sparkles")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                    }
                    .menuStyle(.borderedButton)
                    .controlSize(.large)

                    Button {
                        state.presentOpenFilePanel()
                    } label: {
                        Label("Open .pcap / .pcapng…", systemImage: "folder")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                }

                // 1-Click "Diagnose My Problem" Playbooks
                VStack(alignment: .leading, spacing: 10) {
                    Text("Diagnose My Problem")
                        .font(.headline)

                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 10) {
                        ForEach(DiagnosticPlaybook.allCases) { playbook in
                            Button {
                                state.launchPlaybook(playbook)
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: playbook.symbolName)
                                        .font(.title2)
                                        .foregroundStyle(.tint)
                                        .frame(width: 28)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(playbook.title)
                                            .font(.callout.weight(.semibold))
                                            .foregroundStyle(.primary)
                                        Text(playbook.subtitle)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right")
                                        .font(.caption)
                                        .foregroundStyle(.tertiary)
                                }
                                .padding(12)
                                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 10)
                                        .stroke(Color.secondary.opacity(0.18), lineWidth: 1)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .padding(16)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14))

                // Interface picker
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        Text("Choose a Network Connection")
                            .font(.headline)
                        Spacer()
                        Toggle("Show system interfaces", isOn: $state.showAllInterfaces)
                            .toggleStyle(.switch)
                            .controlSize(.small)
                    }

                    if state.displayedInterfaces.isEmpty {
                        Text("No common network interfaces detected.")
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 12)
                    } else {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 230), spacing: 12)], spacing: 12) {
                            ForEach(state.displayedInterfaces) { iface in
                                InterfaceCard(
                                    interface: iface,
                                    isSelected: state.selectedInterface?.id == iface.id
                                ) {
                                    state.selectedInterfaceID = iface.id
                                }
                            }
                        }
                    }
                }
                .padding(16)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14))

                // Developer & Reliability quick tools
                HStack(spacing: 12) {
                    Button {
                        state.showHTTPSInspectionSheet = true
                    } label: {
                        Label("Guided HTTPS Inspection (SSLKEYLOGFILE)…", systemImage: "lock.open.desktopcomputer")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button {
                        state.showCaptureOptionsSheet = true
                    } label: {
                        Label("Ring Buffer & Auto-Stop…", systemImage: "slider.horizontal.3")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button {
                        Task { await state.startAITraceCapture() }
                    } label: {
                        Label("Trace AI & MCP (Wi-Fi + Localhost)", systemImage: "brain")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!state.binaries.isLiveCaptureReady)

                    Button {
                        state.showAIProxySheet = true
                    } label: {
                        Label("Local AI Trace Proxy…", systemImage: "bolt.horizontal.circle")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(28)
            .frame(maxWidth: 860)
            .frame(maxWidth: .infinity)
        }
    }
}

private struct InterfaceCard: View {
    let interface: NetworkInterface
    let isSelected: Bool
    let onSelect: () -> Void

    var body: some View {
        Button(action: onSelect) {
            HStack(spacing: 12) {
                Image(systemName: interface.symbolName)
                    .font(.title2)
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                    .frame(width: 28)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(interface.displayName)
                            .font(.headline)
                            .lineLimit(1)
                        if interface.isDefault {
                            Text("Active")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.green)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.14), in: Capsule())
                        }
                    }
                    Text(interface.ipAddress.map { "\(interface.deviceName) · \($0)" } ?? interface.deviceName)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(12)
            .background(
                RoundedRectangle(cornerRadius: 10)
                    .fill(isSelected ? Color.accentColor.opacity(0.12) : Color(nsColor: .textBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(isSelected ? Color.accentColor : Color.secondary.opacity(0.2), lineWidth: isSelected ? 1.5 : 1)
            )
        }
        .buttonStyle(.plain)
    }
}
