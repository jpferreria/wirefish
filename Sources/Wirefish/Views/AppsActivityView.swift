import AppKit
import SwiftUI
import WirefishCore

struct AppsActivityView: View {
    @Bindable var state: AppState

    var body: some View {
        let apps = state.appSummaries
        if apps.isEmpty {
            ContentUnavailableView(
                "No Matching Apps",
                systemImage: "square.grid.2x2",
                description: Text("Start a live capture to attribute network conversations to macOS apps, or clear your current filter.")
            )
        } else {
            ScrollView {
                LazyVStack(spacing: 10) {
                    ForEach(apps) { app in
                        AppActivityCard(
                            app: app,
                            isActiveFilter: state.selectedAppFilter == app.appName,
                            onViewActivities: {
                                state.filterByApp(app.appName)
                            },
                            makeExplanation: {
                                ExplanationResult(
                                    title: app.appName,
                                    tldr: "\(app.appName) generated \(app.storyCount) activity stream(s) (\(app.packetCount) packets, \(ByteCountFormatter.string(fromByteCount: Int64(app.totalBytes), countStyle: .file))).",
                                    contextualDetails: app.problemCount > 0
                                        ? "\(app.problemCount) of its activities experienced retries, resets, or lookup errors. Top destinations: \(app.topDomains.isEmpty ? "local/control traffic" : app.topDomains.joined(separator: ", "))."
                                        : "All observed activities look healthy. Top destinations: \(app.topDomains.isEmpty ? "local/control traffic" : app.topDomains.joined(separator: ", ")).",
                                    analogy: "Think of this as your Mac's network utility bill grouped by app instead of by individual packet.",
                                    health: app.worstHealth,
                                    healthBadgeText: app.problemCount > 0 ? "\(app.problemCount) Problem(s)" : "Healthy",
                                    wiresharkTerm: nil,
                                    suggestedFilter: nil,
                                    providerName: "Wirefish Offline Guide"
                                )
                            }
                        )
                    }
                }
                .padding(12)
            }
        }
    }
}

private struct AppActivityCard: View {
    let app: AppActivitySummary
    let isActiveFilter: Bool
    let onViewActivities: () -> Void
    let makeExplanation: () -> ExplanationResult

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 12) {
                Group {
                    if let nsImage = AppIconResolver.shared.icon(for: app.appBundlePath, pid: app.processPID) {
                        Image(nsImage: nsImage)
                            .resizable()
                            .aspectRatio(contentMode: .fit)
                    } else {
                        Image(systemName: app.isSystemFallback ? "gearshape.2.fill" : "app.fill")
                            .font(.system(size: 22))
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(width: 36, height: 36)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(app.appName)
                            .font(.headline)
                            .lineLimit(1)

                        Spacer()

                        if app.problemCount > 0 {
                            Label("\(app.problemCount) problem(s)", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.red)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(Color.red.opacity(0.12), in: Capsule())
                        } else if app.unencryptedCount > 0 {
                            Label("\(app.unencryptedCount) unencrypted", systemImage: "lock.open.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.blue)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(Color.blue.opacity(0.12), in: Capsule())
                        } else {
                            Label("Healthy", systemImage: "checkmark.circle.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.green)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(Color.green.opacity(0.12), in: Capsule())
                        }
                    }

                    Text("\(app.storyCount) activity stream(s) · \(app.packetCount) packets · \(ByteCountFormatter.string(fromByteCount: Int64(app.totalBytes), countStyle: .file))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if !app.topDomains.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(app.topDomains, id: \.self) { domain in
                            Text(domain)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(Color(nsColor: .textBackgroundColor), in: Capsule())
                        }
                    }
                }
            }

            HStack {
                Spacer()
                ExplainButton(makeExplanation: makeExplanation)
                Button(action: onViewActivities) {
                    Label("View Activities", systemImage: "list.bullet")
                        .font(.caption.weight(.semibold))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .fill(isActiveFilter ? Color.accentColor.opacity(0.11) : Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(isActiveFilter ? Color.accentColor : Color.secondary.opacity(0.18), lineWidth: isActiveFilter ? 1.5 : 1)
        )
    }
}
