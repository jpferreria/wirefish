import AppKit
import SwiftUI
import WirefishCore

struct SetupSheetView: View {
    @Bindable var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var copiedCommand = false
    @State private var showManualTerminal = false

    private var fixCommand: String {
        if state.binaries.hasChmodBPFInstalled {
            return "sudo \"/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF\""
        }
        return "brew install --cask wireshark-chmodbpf"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Label("Wireshark & Permissions Check", systemImage: "wrench.and.screwdriver")
                    .font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }

            Text("Wirefish uses your locally installed Wireshark CLI tools with zero bundling bloat.")
                .font(.callout)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 10) {
                StatusRow(
                    title: "tshark (Packet Dissector)",
                    detail: state.binaries.tsharkURL?.path ?? "Not found",
                    ok: state.binaries.tsharkURL != nil
                )
                StatusRow(
                    title: "sharkd (Deep Inspection API)",
                    detail: state.binaries.sharkdURL?.path ?? "Not found",
                    ok: state.binaries.sharkdURL != nil
                )
                StatusRow(
                    title: "dumpcap (Safe Live Capture)",
                    detail: state.binaries.dumpcapURL?.path ?? "Not found",
                    ok: state.binaries.dumpcapURL != nil
                )
                StatusRow(
                    title: "macOS Capture Permission (/dev/bpf0)",
                    detail: state.binaries.hasCapturePermission
                        ? "Ready for live Wi-Fi & Ethernet capture"
                        : "Restricted to root — enable ChmodBPF to capture live",
                    ok: state.binaries.hasCapturePermission
                )
            }
            .padding(14)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))

            if let statusMsg = state.permissionStatusMessage {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                    Text(statusMsg)
                        .font(.callout)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.green.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
            }

            if !state.binaries.hasCapturePermission {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Enable Live Capture")
                        .font(.headline)
                    Text("Wirefish can grant local packet capture permissions using the standard macOS administrator dialog (Touch ID or password) — no Terminal required.")
                        .font(.callout)
                        .foregroundStyle(.secondary)

                    if let err = state.permissionErrorMessage {
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                                .padding(.top, 1)
                            Text(err)
                                .font(.caption)
                                .foregroundStyle(.red)
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                    }

                    HStack(spacing: 10) {
                        Button {
                            Task { await state.enableLiveCapturePermissions() }
                        } label: {
                            HStack(spacing: 6) {
                                if state.isEnablingCapturePermission {
                                    ProgressView()
                                        .controlSize(.small)
                                } else {
                                    Image(systemName: "lock.open.fill")
                                }
                                Text(state.isEnablingCapturePermission ? "Requesting Permission…" : "Enable Live Capture…")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(state.isEnablingCapturePermission)

                        if !state.binaries.hasChmodBPFInstalled {
                            Text("Session access (your user account, mode 0600). Install `wireshark-chmodbpf` below for persistence.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }

                    DisclosureGroup("Or run manually in Terminal", isExpanded: $showManualTerminal) {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(fixCommand)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                                Spacer()
                                Button(copiedCommand ? "Copied!" : "Copy") {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString(fixCommand, forType: .string)
                                    copiedCommand = true
                                }
                                .controlSize(.small)
                            }
                            .padding(10)
                            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))

                            if !state.binaries.hasChmodBPFInstalled {
                                Text("Installing `wireshark-chmodbpf` via Homebrew makes permissions persist across reboots.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.top, 6)
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            }

            HStack {
                Button("Re-check Now") {
                    Task { await state.refreshEnvironmentAsync() }
                }
                .buttonStyle(.bordered)
                .disabled(state.isRefreshingEnvironment)

                Spacer()

                Button("Open Interactive Demo Instead") {
                    dismiss()
                    Task { await state.loadInteractiveDemo() }
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(20)
        .frame(width: 560)
    }
}

private struct StatusRow: View {
    let title: String
    let detail: String
    let ok: Bool

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(ok ? .green : .orange)
                .font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.callout.weight(.semibold))
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
    }
}
