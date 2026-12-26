import AppKit
import SwiftUI
import WirefishCore

enum AIDiagnosisTarget: Identifiable, Sendable {
    case story(ActivityStory)
    case packet(PacketSummary)
    case alert(SecurityAlert)
    case stream(FollowStreamResult)
    case settingsOnly

    var id: String {
        switch self {
        case .story(let s): return "story:\(s.id)"
        case .packet(let p): return "packet:\(p.number)"
        case .alert(let a): return "alert:\(a.id.uuidString)"
        case .stream(let f): return "stream:\(f.filter)"
        case .settingsOnly: return "settings"
        }
    }
}

/// Privacy-first optional AI Deep Diagnosis modal showing the exact redacted JSON
/// before anything is ever sent to Ollama, Gemini, or an OpenAI-compatible endpoint.
struct AIDiagnosisSheet: View {
    @Bindable var state: AppState
    let target: AIDiagnosisTarget
    @Environment(\.dismiss) private var dismiss

    @State private var apiKeyInput = ""
    @State private var questionText = ""
    @State private var isSending = false
    @State private var aiResponse: String?
    @State private var aiError: String?
    @State private var copiedAnswer = false

    private var payload: SanitizedDiagnosisPayload? {
        switch target {
        case .story(let story):
            let latency = LatencyAnalyzer.analyze(story: story, allPackets: state.packets)
            return AIRedactionBuilder.buildPayload(
                forStory: story,
                packets: state.packets,
                latency: latency,
                anonymizeIPs: state.aiSettings.anonymizeIPs
            )
        case .packet(let pkt):
            return AIRedactionBuilder.buildPayload(forPacket: pkt, anonymizeIPs: state.aiSettings.anonymizeIPs)
        case .alert(let alert):
            return AIRedactionBuilder.buildPayload(forAlert: alert, anonymizeIPs: state.aiSettings.anonymizeIPs)
        case .stream(let stream):
            return AIRedactionBuilder.buildPayload(forFollowStream: stream, anonymizeIPs: state.aiSettings.anonymizeIPs)
        case .settingsOnly:
            return nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Label("AI Deep Diagnosis (Optional)", systemImage: "sparkles")
                        .font(.title2.bold())
                    Text(payload?.title ?? "Configure your local Ollama or cloud API provider")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text(state.aiSettings.provider.privacyBadge)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(state.aiSettings.provider == .ollama ? Color.green : Color.blue)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background((state.aiSettings.provider == .ollama ? Color.green : Color.blue).opacity(0.12), in: Capsule())
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }

            // Provider settings
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    Picker("Provider", selection: Binding(
                        get: { state.aiSettings.provider },
                        set: { newKind in
                            let previous = state.aiSettings.provider
                            if previous.requiresAPIKey {
                                state.saveAIKey(apiKeyInput, for: previous)
                            }
                            state.aiSettings.provider = newKind
                            state.aiSettings.endpointURL = newKind.defaultEndpoint
                            state.aiSettings.modelName = newKind.defaultModel
                            state.saveAISettings()
                            apiKeyInput = state.loadAIKey(for: newKind)
                        }
                    )) {
                        ForEach(AIProviderKind.allCases) { kind in
                            Text(kind.displayName).tag(kind)
                        }
                    }
                    .frame(width: 240)

                    TextField("Model", text: $state.aiSettings.modelName)
                        .textFieldStyle(.roundedBorder)

                    Toggle("Anonymize IPs", isOn: $state.aiSettings.anonymizeIPs)
                        .toggleStyle(.switch)
                        .controlSize(.small)
                }

                HStack(spacing: 10) {
                    TextField("Endpoint URL", text: $state.aiSettings.endpointURL)
                        .font(.system(.caption, design: .monospaced))
                        .textFieldStyle(.roundedBorder)

                    if state.aiSettings.provider.requiresAPIKey {
                        SecureField("API Key (saved in Keychain)", text: $apiKeyInput)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 220)
                            .onSubmit {
                                state.saveAIKey(apiKeyInput, for: state.aiSettings.provider)
                            }
                    }
                }
            }
            .padding(12)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            .onChange(of: state.aiSettings) { _, _ in
                state.saveAISettings()
            }

            if let payload {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        // Redaction preview
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Redaction Preview — Exact Data Sent")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .textCase(.uppercase)

                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(payload.redactionsApplied, id: \.self) { badge in
                                        Label(badge, systemImage: "checkmark.shield.fill")
                                            .font(.caption2.weight(.medium))
                                            .foregroundStyle(.green)
                                            .padding(.horizontal, 7)
                                            .padding(.vertical, 3)
                                            .background(Color.green.opacity(0.12), in: Capsule())
                                    }
                                }
                            }

                            ScrollView {
                                Text(payload.jsonPreview)
                                    .font(.system(.caption2, design: .monospaced))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .frame(maxHeight: 150)
                            .padding(8)
                            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                        }

                        // Question picker & Send button
                        VStack(alignment: .leading, spacing: 6) {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(payload.suggestedQuestions, id: \.self) { q in
                                        Button(q) {
                                            questionText = q
                                        }
                                        .buttonStyle(.bordered)
                                        .controlSize(.mini)
                                    }
                                }
                            }

                            HStack(spacing: 8) {
                                TextField("Ask a question about this activity…", text: $questionText)
                                    .textFieldStyle(.roundedBorder)

                                Button {
                                    send(payload: payload)
                                } label: {
                                    if isSending {
                                        ProgressView().controlSize(.small)
                                    } else {
                                        Label("Send to AI", systemImage: "paperplane.fill")
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(isSending || questionText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            }
                        }

                        if let err = aiError {
                            Label(err, systemImage: "exclamationmark.triangle.fill")
                                .font(.callout)
                                .foregroundStyle(.red)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.red.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                        }

                        if let answer = aiResponse {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Label("\(state.aiSettings.provider.displayName) Response", systemImage: "sparkles")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button(copiedAnswer ? "Copied!" : "Copy") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(answer, forType: .string)
                                        copiedAnswer = true
                                    }
                                    .controlSize(.mini)
                                }
                                Text(answer)
                                    .font(.body)
                                    .textSelection(.enabled)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
                        }
                    }
                }
            } else {
                Text("Right-click or click **? Explain → Ask AI Deep Diagnosis…** on any Activity Story, packet, security alert, or conversation stream to preview the redacted summary and ask questions.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
                Spacer()
            }
        }
        .padding(18)
        .frame(width: 680, height: target.id == "settings" ? 260 : 600)
        .onAppear {
            apiKeyInput = state.loadAIKey(for: state.aiSettings.provider)
            if questionText.isEmpty, let first = payload?.suggestedQuestions.first {
                questionText = first
            }
        }
        .onDisappear {
            if state.aiSettings.provider.requiresAPIKey {
                state.saveAIKey(apiKeyInput, for: state.aiSettings.provider)
            }
        }
    }

    private func send(payload: SanitizedDiagnosisPayload) {
        let q = questionText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return }
        isSending = true
        aiError = nil
        aiResponse = nil
        copiedAnswer = false
        state.saveAISettings()
        if state.aiSettings.provider.requiresAPIKey {
            state.saveAIKey(apiKeyInput, for: state.aiSettings.provider)
        }

        let settings = state.aiSettings
        let key = state.loadAIKey(for: settings.provider)
        Task {
            do {
                let text = try await AIExplanationService.diagnose(
                    settings: settings,
                    apiKey: key,
                    payload: payload,
                    question: q
                )
                aiResponse = text
            } catch {
                aiError = error.localizedDescription
            }
            isSending = false
        }
    }
}
