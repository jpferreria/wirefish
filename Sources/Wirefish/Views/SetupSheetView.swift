import AppKit
import SwiftUI
import WirefishCore

struct SetupSheetView: View {
    @Bindable var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var copiedCommand = false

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

            if !state.binaries.hasCapturePermission {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Enable Live Capture in Terminal")
                        .font(.headline)
                    Text("Run this command in Terminal to grant your user account permission to sniff local packets, then click Re-check:")
                        .font(.callout)
                        .foregroundStyle(.secondary)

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
                }
            }

            HStack {
                Button("Re-check Now") {
                    state.refreshEnvironment()
                }
                .buttonStyle(.borderedProminent)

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
