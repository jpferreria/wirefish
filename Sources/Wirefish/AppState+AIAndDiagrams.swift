import Foundation
import WirefishCore

extension AppState {
    // MARK: - Activity Diagrams

    func openDiagramSheet(scope: DiagramScope? = nil) {
        if let scope {
            diagramInitialScope = (scope == .selectedStory && selectedStory == nil) ? .filteredSession : scope
        } else {
            diagramInitialScope = selectedStory != nil ? .selectedStory : .filteredSession
        }
        showDiagramSheet = true
    }

    func buildDiagram(options: DiagramOptions) -> DiagramDocument {
        if viewMode == .aiTrace && options.scope == .filteredSession {
            return ActivityDiagramBuilder.buildForAITrace(
                report: aiTraceReport,
                title: sessionTitle.isEmpty ? "AI & MCP Activity Trace" : "AI Trace · \(sessionTitle)",
                options: options
            )
        }
        return ActivityDiagramBuilder.build(
            selectedStory: selectedStory,
            stories: filteredStories,
            packets: filteredPackets,
            allPackets: packets,
            bookmarks: bookmarks,
            localContext: localNetworkContext,
            sessionTitle: sessionTitle,
            options: options
        )
    }

    // MARK: - Local AI Trace Proxy

    func startAIProxy(port: UInt16 = 8899) async {
        aiProxyError = nil
        do {
            let (boundPort, stream) = try await aiProxyServer.start(port: port)
            aiProxyPort = boundPort
            isAIProxyRunning = true
            statusMessage = "AI Trace Proxy listening on 127.0.0.1:\(boundPort)"
            aiProxyTask?.cancel()
            aiProxyTask = Task { [weak self] in
                for await event in stream {
                    guard !Task.isCancelled else { break }
                    await MainActor.run {
                        guard let self else { return }
                        self.proxyAIEvents.insert(event, at: 0)
                        if self.proxyAIEvents.count > 200 {
                            self.proxyAIEvents.removeLast()
                        }
                        self.rebuildAITraceCache()
                    }
                }
            }
        } catch {
            isAIProxyRunning = false
            aiProxyError = "Could not start proxy: \(error.localizedDescription)"
        }
    }

    func stopAIProxy() async {
        aiProxyTask?.cancel()
        aiProxyTask = nil
        await aiProxyServer.stop()
        isAIProxyRunning = false
        statusMessage = "AI Trace Proxy stopped"
    }

    func inspectAIEvent(_ event: AITraceEvent) {
        if let first = event.packetNumbers.first,
           let pkt = packets.first(where: { $0.number == first }) {
            selectPacket(pkt)
        }
    }

    // MARK: - Explanations (Offline Knowledge Engine)

    func explain(aiEvent event: AITraceEvent) -> ExplanationResult {
        let details: String
        if event.isUnexpectedLocalEgress {
            details = "A local AI runtime (\(event.actorName)) opened an outbound connection to \(event.endpointHost), which is not an official model registry. Inspect the packet or add the host to Trusted Hosts if you expect this."
        } else if event.visibility == .encryptedMetadataOnly {
            details = "Encrypted HTTPS connection to \(event.endpointHost). Wirefish shows process, host, timing, and bytes automatically. Start the Local AI Trace Proxy (`127.0.0.1:\(aiProxyPort)`) or configure `SSLKEYLOGFILE` to inspect model and tool-call names."
        } else {
            var lines: [String] = []
            if let model = event.modelName { lines.append("Model: \(model)") }
            if let method = event.mcpMethod { lines.append("MCP method: \(method)") }
            if !event.toolNames.isEmpty { lines.append("Tools invoked: \(event.toolNames.joined(separator: ", "))") }
            if let path = event.endpointPath { lines.append("Endpoint: \(path)") }
            details = lines.isEmpty ? event.summary : lines.joined(separator: " · ")
        }

        let badge = event.isUnexpectedLocalEgress ? "Unexpected Outbound" : event.visibility.badgeLabel
        return ExplanationResult(
            title: "\(event.provider.displayName) · \(event.role.badgeLabel)",
            tldr: event.summary,
            contextualDetails: details,
            analogy: event.provider == .mcp
                ? "Think of MCP like a USB-C adapter that lets an AI app plug into external tools in a standard way."
                : nil,
            health: event.health,
            healthBadgeText: badge,
            wiresharkTerm: event.displayFilter.isEmpty ? nil : event.displayFilter,
            suggestedFilter: event.displayFilter.isEmpty ? nil : event.displayFilter
        )
    }

    func explain(packet: PacketSummary) -> ExplanationResult {
        explainer.explain(packet: packet)
    }

    func explain(treeNode: ProtocolTreeNode, in packet: PacketSummary?) -> ExplanationResult {
        explainer.explain(treeNode: treeNode, in: packet)
    }

    func explain(story: ActivityStory) -> ExplanationResult {
        explainer.explain(story: story)
    }

    func explain(port: Int) -> ExplanationResult {
        explainer.explain(port: port)
    }

    func explain(alert: SecurityAlert) -> ExplanationResult {
        explainer.explain(alert: alert)
    }

    func explain(latencyPhase: LatencyPhase) -> ExplanationResult {
        explainer.explain(latencyPhase: latencyPhase)
    }

    // MARK: - Diagnostic Playbooks

    func launchPlaybook(_ playbook: DiagnosticPlaybook) {
        activePreset = .all
        selectedAppFilter = nil
        selectedTimeRange = nil
        searchText = ""
        proFilterCompletions = []

        if playbook == .localDevices {
            activePlaybook = nil
            viewMode = .devices
        } else if playbook == .aiAndMCP {
            activePlaybook = nil
            viewMode = .aiTrace
        } else {
            activePlaybook = playbook
            viewMode = .stories
        }

        if !hasSession {
            Task {
                if binaries.isLiveCaptureReady {
                    await startLiveCapture()
                } else {
                    await loadInteractiveDemo()
                }
                if playbook == .localDevices {
                    activePlaybook = nil
                    viewMode = .devices
                } else if playbook == .aiAndMCP {
                    activePlaybook = nil
                    viewMode = .aiTrace
                } else {
                    activePlaybook = playbook
                    viewMode = .stories
                }
            }
        }
    }

    // MARK: - Optional AI Deep Diagnosis

    func loadAISettings() {
        guard let data = UserDefaults.standard.data(forKey: Self.aiSettingsDefaultsKey),
              let decoded = try? JSONDecoder().decode(AISettings.self, from: data) else {
            return
        }
        aiSettings = decoded
    }

    func saveAISettings() {
        if let data = try? JSONEncoder().encode(aiSettings) {
            UserDefaults.standard.set(data, forKey: Self.aiSettingsDefaultsKey)
        }
    }

    func loadAIKey(for provider: AIProviderKind) -> String {
        KeychainStore.load(forAccount: provider.rawValue) ?? ""
    }

    func saveAIKey(_ key: String, for provider: AIProviderKind) {
        let trimmed = key.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            KeychainStore.delete(forAccount: provider.rawValue)
        } else {
            KeychainStore.save(secret: trimmed, forAccount: provider.rawValue)
        }
    }

    func openAIDiagnosis(forStory story: ActivityStory) {
        aiDiagnosisRequest = .story(story)
    }

    func openAIDiagnosis(forPacket packet: PacketSummary) {
        aiDiagnosisRequest = .packet(packet)
    }

    func openAIDiagnosis(forAlert alert: SecurityAlert) {
        aiDiagnosisRequest = .alert(alert)
    }

    func openAIDiagnosis(forStream stream: FollowStreamResult) {
        aiDiagnosisRequest = .stream(stream)
    }

    func openAISettings() {
        aiDiagnosisRequest = .settingsOnly
    }
}
