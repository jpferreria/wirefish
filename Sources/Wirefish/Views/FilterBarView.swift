import SwiftUI
import WirefishCore

struct FilterBarView: View {
    @Bindable var state: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(FilterPreset.allCases) { preset in
                            let count = state.presetCount(preset)
                            let isSelected = state.activePreset == preset
                            Button {
                                state.activePreset = preset
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: preset.symbolName)
                                    Text(preset.title)
                                    Text("\(count)")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(isSelected ? .white.opacity(0.9) : .secondary)
                                }
                                .font(.caption.weight(.medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(
                                    isSelected ? Color.accentColor : Color(nsColor: .controlBackgroundColor),
                                    in: Capsule()
                                )
                                .foregroundStyle(isSelected ? Color.white : Color.primary)
                            }
                            .buttonStyle(.plain)
                            .help(preset.subtitle)
                        }
                    }
                }

                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundStyle(.secondary)
                    TextField("Search domain, IP, app, or issue…", text: $state.searchText)
                        .textFieldStyle(.plain)
                    if !state.searchText.isEmpty {
                        Button {
                            state.searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .frame(width: 240)
                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
                )
            }

            if state.showProFilterBar {
                HStack(spacing: 8) {
                    Label("Wireshark Filter", systemImage: "terminal")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    TextField("e.g. tcp.port == 443 || dns.flags.rcode != 0", text: Binding(
                        get: { state.proDisplayFilter },
                        set: { state.updateProDisplayFilter($0) }
                    ))
                    .font(.system(.caption, design: .monospaced))
                    .textFieldStyle(.roundedBorder)

                    if let err = state.proFilterValidationError {
                        Label(err, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundStyle(.red)
                            .lineLimit(1)
                    } else if !state.proDisplayFilter.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Label("Valid (`sharkd`)", systemImage: "checkmark.circle.fill")
                            .font(.caption2)
                            .foregroundStyle(.green)
                    }

                    if !state.proDisplayFilter.isEmpty {
                        Button("Clear") {
                            state.updateProDisplayFilter("")
                        }
                        .controlSize(.small)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}
