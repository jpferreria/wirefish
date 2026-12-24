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

                        if let appFilter = state.selectedAppFilter {
                            HStack(spacing: 5) {
                                Image(systemName: "app.fill")
                                Text("App: \(appFilter)")
                                Button {
                                    state.selectedAppFilter = nil
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                }
                                .buttonStyle(.plain)
                            }
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Color.purple.opacity(0.16), in: Capsule())
                            .foregroundStyle(Color.purple)
                        }

                        if let playbook = state.activePlaybook {
                            HStack(spacing: 5) {
                                Image(systemName: playbook.symbolName)
                                Text(playbook.shortLabel)
                                Button {
                                    state.activePlaybook = nil
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                }
                                .buttonStyle(.plain)
                            }
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Color.orange.opacity(0.16), in: Capsule())
                            .foregroundStyle(Color.orange)
                        }

                        if !state.bookmarks.isEmpty || state.showBookmarkedOnly {
                            Button {
                                state.showBookmarkedOnly.toggle()
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: "bookmark.fill")
                                    Text("Bookmarked")
                                    Text("\(state.bookmarks.count)")
                                        .font(.caption2.monospacedDigit())
                                }
                                .font(.caption.weight(.semibold))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(
                                    state.showBookmarkedOnly ? Color.yellow.opacity(0.32) : Color(nsColor: .controlBackgroundColor),
                                    in: Capsule()
                                )
                                .foregroundStyle(state.showBookmarkedOnly ? Color.primary : Color.orange)
                            }
                            .buttonStyle(.plain)
                        }

                        if let range = state.selectedTimeRange {
                            HStack(spacing: 5) {
                                Image(systemName: "clock")
                                Text(String(format: "%.2fs–%.2fs", range.lowerBound, range.upperBound))
                                Button {
                                    state.selectedTimeRange = nil
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                }
                                .buttonStyle(.plain)
                            }
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Color.teal.opacity(0.16), in: Capsule())
                            .foregroundStyle(Color.teal)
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
                VStack(alignment: .leading, spacing: 6) {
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
                                .help(err)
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

                    if !state.proFilterCompletions.isEmpty {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(state.proFilterCompletions, id: \.field) { suggestion in
                                Button {
                                    state.applyProFilterCompletion(suggestion)
                                } label: {
                                    HStack(spacing: 10) {
                                        Text(suggestion.field)
                                            .font(.system(.caption, design: .monospaced).weight(.medium))
                                            .foregroundStyle(.primary)
                                        Text(suggestion.name)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                        Spacer()
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 5))
                            }
                        }
                        .padding(4)
                        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color.secondary.opacity(0.22), lineWidth: 1)
                        )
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
