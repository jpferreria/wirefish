import SwiftUI
import WirefishCore

struct ActivityStoriesView: View {
    @Bindable var state: AppState

    var body: some View {
        let stories = state.filteredStories
        if stories.isEmpty {
            ContentUnavailableView(
                "No Matching Activities",
                systemImage: "waveform.path.ecg",
                description: Text("Try switching back to All Traffic or clearing your search filter.")
            )
        } else {
            ScrollView {
                LazyVStack(spacing: 10) {
                    ForEach(stories) { story in
                        StoryCardView(
                            story: story,
                            isSelected: state.selectedStoryID == story.id,
                            onSelect: { state.selectStory(story) },
                            makeExplanation: { state.explain(story: story) },
                            onApplyFilter: { state.applySuggestedFilter($0) }
                        )
                    }
                }
                .padding(12)
            }
        }
    }
}

private struct StoryCardView: View {
    let story: ActivityStory
    let isSelected: Bool
    let onSelect: () -> Void
    let makeExplanation: () -> ExplanationResult
    let onApplyFilter: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: story.isEncrypted ? "lock.fill" : story.health.symbolName)
                    .font(.title3)
                    .foregroundStyle(story.health.color)
                    .frame(width: 24)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(story.title)
                            .font(.headline)
                            .lineLimit(1)

                        Text(story.protocolBadge)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())

                        Spacer()

                        Text(story.healthSummary)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(story.health.color)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(story.health.color.opacity(0.12), in: Capsule())
                    }

                    Text(story.plainEnglishNarrative)
                        .font(.callout)
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            HStack(spacing: 12) {
                Text(story.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Text("·")
                    .foregroundStyle(.secondary)

                Text(ByteCountFormatter.string(fromByteCount: Int64(story.totalBytes), countStyle: .file))
                    .font(.caption)
                    .foregroundStyle(.secondary)

                if story.durationMilliseconds > 0 {
                    Text("·")
                        .foregroundStyle(.secondary)
                    Text("\(story.durationMilliseconds) ms")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                ExplainButton(
                    makeExplanation: makeExplanation,
                    onApplyFilter: onApplyFilter
                )
            }
        }
        .padding(12)
        .background(
            RoundedRectangle(cornerRadius: 12)
                .fill(isSelected ? Color.accentColor.opacity(0.11) : Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(isSelected ? Color.accentColor : Color.secondary.opacity(0.18), lineWidth: isSelected ? 1.5 : 1)
        )
        .contentShape(RoundedRectangle(cornerRadius: 12))
        .onTapGesture(perform: onSelect)
    }
}
