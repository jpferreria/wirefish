import SwiftUI
import WirefishCore

private enum DiagramPreviewTab: String, CaseIterable, Identifiable {
    case visual = "Visual Preview"
    case mermaid = "Mermaid Code"

    var id: String { rawValue }
}

struct ActivityDiagramSheet: View {
    @Bindable var state: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var scope: DiagramScope = .selectedStory
    @State private var kind: DiagramKind = .sequence
    @State private var labelStyle: DiagramLabelStyle = .plainEnglish
    @State private var anonymizeIPs = false
    @State private var collapseRepeatedData = true
    @State private var includeBookmarks = true
    @State private var maxSteps = 40
    @State private var maxPeers = 14
    @State private var exportTheme: DiagramExportTheme = .light
    @State private var previewTab: DiagramPreviewTab = .visual
    @State private var zoomScale: CGFloat = 1.0
    @State private var feedbackMessage: String?

    private var options: DiagramOptions {
        DiagramOptions(
            kind: kind,
            scope: scope,
            labelStyle: labelStyle,
            anonymizeIPs: anonymizeIPs,
            collapseRepeatedData: collapseRepeatedData,
            includeBookmarks: includeBookmarks,
            maxSteps: maxSteps,
            maxPeers: maxPeers
        )
    }

    var body: some View {
        let document = state.buildDiagram(options: options)
        let mermaidText = MermaidDiagramRenderer.render(document)

        VStack(spacing: 0) {
            headerBar
            Divider()
            controlsBar
            Divider()

            // Preview area
            Group {
                if previewTab == .visual {
                    visualPreview(for: document)
                } else {
                    mermaidPreview(text: mermaidText)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(nsColor: .underPageBackgroundColor))

            Divider()
            footerBar(for: document)
        }
        .frame(minWidth: 940, minHeight: 650)
        .onAppear {
            if state.diagramInitialScope == .selectedStory, state.selectedStory != nil {
                scope = .selectedStory
                kind = .sequence
            } else {
                scope = .filteredSession
                kind = .topology
            }
        }
    }

    private var headerBar: some View {
        HStack(spacing: 14) {
            HStack(spacing: 8) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .font(.title3)
                    .foregroundStyle(Color.accentColor)
                Text("Activity Diagram")
                    .font(.headline)
            }

            Picker("Scope", selection: $scope) {
                Text("Selected Activity")
                    .tag(DiagramScope.selectedStory)
                    .disabled(state.selectedStory == nil)
                Text("Current Filtered View")
                    .tag(DiagramScope.filteredSession)
            }
            .pickerStyle(.segmented)
            .frame(width: 280)

            Picker("Type", selection: $kind) {
                ForEach(DiagramKind.allCases) { item in
                    Label(item.shortTitle, systemImage: item.symbolName).tag(item)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 260)

            Spacer()

            Button("Close") {
                dismiss()
            }
            .keyboardShortcut(.cancelAction)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private var controlsBar: some View {
        HStack(spacing: 14) {
            Picker("Labels", selection: $labelStyle) {
                ForEach(DiagramLabelStyle.allCases) { style in
                    Text(style.title).tag(style)
                }
            }
            .frame(width: 160)

            if kind == .sequence {
                Toggle("Collapse Data", isOn: $collapseRepeatedData)
                Toggle("Bookmarks", isOn: $includeBookmarks)
                Picker("Max Steps", selection: $maxSteps) {
                    Text("25 steps").tag(25)
                    Text("40 steps").tag(40)
                    Text("80 steps").tag(80)
                }
                .frame(width: 145)
            } else {
                Picker("Max Peers", selection: $maxPeers) {
                    Text("10 peers").tag(10)
                    Text("14 peers").tag(14)
                    Text("25 peers").tag(25)
                }
                .frame(width: 145)
            }

            Toggle("Anonymize IPs", isOn: $anonymizeIPs)

            Picker("Theme", selection: $exportTheme) {
                ForEach(DiagramExportTheme.allCases) { theme in
                    Text(theme.title).tag(theme)
                }
            }
            .frame(width: 115)

            Spacer()

            Picker("Preview", selection: $previewTab) {
                ForEach(DiagramPreviewTab.allCases) { tab in
                    Text(tab.rawValue).tag(tab)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 210)
        }
        .font(.caption)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Color(nsColor: .controlBackgroundColor))
    }

    private func visualPreview(for document: DiagramDocument) -> some View {
        let naturalSize = DiagramCanvasView.computeSize(for: document)
        return VStack(spacing: 0) {
            HStack(spacing: 8) {
                Text("\(Int(naturalSize.width)) × \(Int(naturalSize.height)) pt · Vector PDF & 2× PNG ready")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    zoomScale = max(0.4, zoomScale - 0.15)
                } label: {
                    Image(systemName: "minus.magnifyingglass")
                }
                .buttonStyle(.borderless)

                Text("\(Int((zoomScale * 100).rounded()))%")
                    .font(.caption.monospacedDigit())
                    .frame(width: 44)

                Button {
                    zoomScale = min(2.0, zoomScale + 0.15)
                } label: {
                    Image(systemName: "plus.magnifyingglass")
                }
                .buttonStyle(.borderless)

                Button("Reset") {
                    zoomScale = 1.0
                }
                .controlSize(.mini)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 6)

            ScrollView([.horizontal, .vertical]) {
                DiagramCanvasView(document: document, theme: exportTheme)
                    .scaleEffect(zoomScale, anchor: .topLeading)
                    .frame(
                        width: naturalSize.width * zoomScale,
                        height: naturalSize.height * zoomScale,
                        alignment: .topLeading
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                    .shadow(color: .black.opacity(0.14), radius: 10, y: 4)
                    .padding(20)
            }
        }
    }

    private func mermaidPreview(text: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: "chevron.left.forwardslash.chevron.right")
                    .foregroundStyle(.secondary)
                Text("Compatible with GitHub, Notion, Obsidian, and Mermaid Live Editor.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.top, 10)

            ScrollView([.horizontal, .vertical]) {
                Text(text)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .topLeading)
                    .padding(14)
            }
            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
            )
            .padding([.horizontal, .bottom], 16)
        }
    }

    private func footerBar(for document: DiagramDocument) -> some View {
        HStack(spacing: 10) {
            if let feedbackMessage {
                Label(feedbackMessage, systemImage: "checkmark.circle.fill")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.green)
            } else {
                Text("Export locally — no data leaves your Mac.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Menu {
                Button {
                    feedbackMessage = DiagramExporter.copyImage(document: document, theme: exportTheme)
                } label: {
                    Label("Copy Image (PNG)", systemImage: "photo")
                }
                Button {
                    feedbackMessage = DiagramExporter.copyMermaid(document: document, asMarkdownBlock: false)
                } label: {
                    Label("Copy Mermaid Code", systemImage: "chevron.left.forwardslash.chevron.right")
                }
                Button {
                    feedbackMessage = DiagramExporter.copyMermaid(document: document, asMarkdownBlock: true)
                } label: {
                    Label("Copy Markdown Block (```mermaid)", systemImage: "doc.on.doc")
                }
            } label: {
                Label("Copy", systemImage: "doc.on.doc")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()

            Button {
                if let msg = DiagramExporter.presentSaveMermaid(document: document, asMarkdown: false) {
                    feedbackMessage = msg
                }
            } label: {
                Label("Export .mmd…", systemImage: "chevron.left.forwardslash.chevron.right")
            }

            Button {
                if let msg = DiagramExporter.presentSavePDF(document: document, theme: exportTheme) {
                    feedbackMessage = msg
                }
            } label: {
                Label("Export PDF…", systemImage: "doc.richtext")
            }

            Button {
                if let msg = DiagramExporter.presentSavePNG(document: document, theme: exportTheme) {
                    feedbackMessage = msg
                }
            } label: {
                Label("Export PNG…", systemImage: "photo")
            }
            .buttonStyle(.borderedProminent)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }
}
