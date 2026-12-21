import SwiftUI
import WirefishCore

/// Card view for the "What's on my Wi-Fi?" / LAN Devices tab (`⌘4`).
struct LocalDevicesView: View {
    @Bindable var state: AppState

    var body: some View {
        let devices = state.localDevices
        if devices.isEmpty {
            ContentUnavailableView(
                "No Local Devices Discovered",
                systemImage: "wifi.router",
                description: Text("Start a live capture or run the Interactive Demo to map routers, Macs, and smart gadgets on your Wi-Fi.")
            )
        } else {
            ScrollView {
                LazyVStack(spacing: 10) {
                    ForEach(devices) { device in
                        LocalDeviceCard(
                            device: device,
                            onFilterTraffic: {
                                if !device.displayFilter.isEmpty {
                                    state.applySuggestedFilter(device.displayFilter)
                                    state.viewMode = .stories
                                }
                            },
                            makeExplanation: {
                                ExplanationResult(
                                    title: device.displayName,
                                    tldr: "\(device.role.label) exchanging \(device.packetCount) packet(s) (\(ByteCountFormatter.string(fromByteCount: Int64(device.totalBytes), countStyle: .file))).",
                                    contextualDetails: [
                                        device.vendor.map { "Vendor: \($0)" },
                                        device.macAddress.map { "Hardware MAC: \($0)" },
                                        "IP Address(es): \(device.ipAddresses.joined(separator: ", "))",
                                        device.protocolsSeen.isEmpty ? nil : "Protocols seen: \(device.protocolsSeen.joined(separator: ", "))"
                                    ].compactMap { $0 }.joined(separator: "\n"),
                                    analogy: "Think of this as a roll call of every device currently chatting on your Wi-Fi.",
                                    health: .normal,
                                    healthBadgeText: device.role.label,
                                    wiresharkTerm: device.displayFilter.isEmpty ? nil : device.displayFilter,
                                    suggestedFilter: device.displayFilter.isEmpty ? nil : device.displayFilter,
                                    providerName: "Wirefish Offline Guide"
                                )
                            },
                            onApplyFilter: { filter in
                                state.applySuggestedFilter(filter)
                                state.viewMode = .stories
                            }
                        )
                    }
                }
                .padding(12)
            }
        }
    }
}

private struct LocalDeviceCard: View {
    let device: LocalLANDevice
    let onFilterTraffic: () -> Void
    let makeExplanation: () -> ExplanationResult
    let onApplyFilter: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                Image(systemName: device.role.symbolName)
                    .font(.title2)
                    .foregroundStyle(device.role == .router ? Color.orange : Color.accentColor)
                    .frame(width: 32)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(device.displayName)
                            .font(.headline)
                        Text(device.role.label)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                        Spacer()
                        Text(ByteCountFormatter.string(fromByteCount: Int64(device.totalBytes), countStyle: .file))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }

                    Text(device.ipAddresses.joined(separator: " · "))
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)

                    if let mac = device.macAddress {
                        Text("MAC \(mac)\(device.vendor.map { " · \($0)" } ?? "")")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
            }

            if !device.protocolsSeen.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(device.protocolsSeen, id: \.self) { proto in
                            Text(proto)
                                .font(.caption2.weight(.medium))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(Color(nsColor: .textBackgroundColor), in: Capsule())
                        }
                    }
                }
            }

            HStack {
                Text("\(device.packetCount) packet(s)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                ExplainButton(
                    makeExplanation: makeExplanation,
                    onApplyFilter: onApplyFilter
                )
                Button("Filter Traffic", action: onFilterTraffic)
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(device.displayFilter.isEmpty)
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Color.secondary.opacity(0.18), lineWidth: 1)
        )
    }
}
