import SwiftUI
import WirefishCore

/// Reusable `?` button that opens Wirefish's signature 3-layer Explain Balloon popover.
struct ExplainButton: View {
    let makeExplanation: () -> ExplanationResult
    var onApplyFilter: ((String) -> Void)?
    var onAskAI: (() -> Void)?
    var compact: Bool = false

    @State private var isPresented = false
    @State private var cachedExplanation: ExplanationResult?

    var body: some View {
        Button {
            cachedExplanation = makeExplanation()
            isPresented = true
        } label: {
            if compact {
                Image(systemName: "questionmark.circle.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(.tint)
            } else {
                Label("Explain", systemImage: "questionmark.circle.fill")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.accentColor.opacity(0.12), in: Capsule())
            }
        }
        .buttonStyle(.plain)
        .help("Explain this in plain English")
        .popover(isPresented: $isPresented, arrowEdge: .trailing) {
            if let explanation = cachedExplanation {
                ExplainBalloonView(
                    explanation: explanation,
                    onApplyFilter: { filter in
                        isPresented = false
                        onApplyFilter?(filter)
                    },
                    onAskAI: onAskAI.map { action in
                        {
                            isPresented = false
                            action()
                        }
                    }
                )
            }
        }
    }
}

/// The 3-tier progressive Explain Balloon popover:
/// 1) Plain-English TL;DR + Health Badge
/// 2) Context-aware details + optional analogy
/// 3) Expandable "Under the Hood" Wireshark term + one-click filter
struct ExplainBalloonView: View {
    let explanation: ExplanationResult
    var onApplyFilter: ((String) -> Void)?
    var onAskAI: (() -> Void)?

    @State private var showWiresharkTerm = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Layer 1: Badge + Title + Plain-English TL;DR
            HStack(alignment: .center, spacing: 8) {
                Label(explanation.healthBadgeText, systemImage: explanation.health.symbolName)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(explanation.health.color)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(explanation.health.color.opacity(0.12), in: Capsule())

                Spacer()

                Text(explanation.providerName)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Text(explanation.title)
                .font(.headline)
                .fixedSize(horizontal: false, vertical: true)

            Text(explanation.tldr)
                .font(.body.weight(.medium))
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

            Divider()

            // Layer 2: Contextual details + Analogy
            VStack(alignment: .leading, spacing: 8) {
                Text("What's happening here")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .textCase(.uppercase)

                Text(explanation.contextualDetails)
                    .font(.callout)
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)

                if let analogy = explanation.analogy, !analogy.isEmpty {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "lightbulb.fill")
                            .foregroundStyle(.yellow)
                            .font(.callout)
                        Text(analogy)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                }
            }

            // Layer 3: Optional "Learn the Wireshark term" + Filter shortcut
            if explanation.wiresharkTerm != nil || explanation.suggestedFilter != nil {
                DisclosureGroup("Learn the Wireshark term", isExpanded: $showWiresharkTerm) {
                    VStack(alignment: .leading, spacing: 8) {
                        if let term = explanation.wiresharkTerm {
                            HStack {
                                Text(term)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 5)
                                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))

                                Spacer()
                            }
                        }

                        if let filter = explanation.suggestedFilter, let onApplyFilter {
                            Button {
                                onApplyFilter(filter)
                            } label: {
                                Label("Filter similar packets", systemImage: "line.3.horizontal.decrease.circle")
                                    .font(.caption.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                    .padding(.top, 6)
                }
                .font(.caption.weight(.semibold))
            }

            if let onAskAI {
                Divider()
                HStack {
                    Button {
                        onAskAI()
                    } label: {
                        Label("Ask AI Deep Diagnosis…", systemImage: "sparkles")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.borderless)
                    Spacer()
                    Text("Redacted preview first")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
        }
        .padding(16)
        .frame(width: 380)
    }
}
