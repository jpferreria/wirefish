import AppKit
import Foundation
import UniformTypeIdentifiers
import WirefishCore

extension AppState {
    // MARK: - Export & Incident Reports

    func presentSaveCapturePanel(filteredOnly: Bool) {
        guard let sourceURL = activeFileURL else { return }
        let filter: String?
        if filteredOnly {
            let pro = proDisplayFilter.trimmingCharacters(in: .whitespacesAndNewlines)
            if !pro.isEmpty {
                filter = pro
            } else if activePreset != .all {
                filter = activePreset.displayFilter
            } else {
                filter = nil
            }
        } else {
            filter = nil
        }
        let defaultName = filteredOnly ? "wirefish-filtered.pcapng" : "wirefish-capture.pcapng"
        runSaveCapturePanel(sourceURL: sourceURL, suggestedName: defaultName, displayFilter: filter)
    }

    func exportStoryCapture(_ story: ActivityStory) {
        guard let sourceURL = activeFileURL else { return }
        let safeTitle = story.protocolBadge.lowercased().replacingOccurrences(of: " ", with: "-")
        runSaveCapturePanel(
            sourceURL: sourceURL,
            suggestedName: "wirefish-\(safeTitle).pcapng",
            displayFilter: story.displayFilter
        )
    }

    func runSaveCapturePanel(sourceURL: URL, suggestedName: String, displayFilter: String?) {
        guard let tsharkURL = binaries.tsharkURL else {
            errorBanner = "Wireshark's `tshark` tool is required to export `.pcapng` files."
            return
        }
        let panel = NSSavePanel()
        panel.title = displayFilter == nil ? "Save Capture File" : "Export Filtered Capture"
        panel.nameFieldStringValue = suggestedName
        if let pcapng = UTType(filenameExtension: "pcapng") {
            panel.allowedContentTypes = [pcapng]
        }

        if panel.runModal() == .OK, let destURL = panel.url {
            Task {
                do {
                    try await ReportExporter.exportCapture(
                        tsharkURL: tsharkURL,
                        sourceURL: sourceURL,
                        destinationURL: destURL,
                        displayFilter: displayFilter,
                        comments: bookmarks,
                        editcapURL: binaries.editcapURL
                    )
                    statusMessage = "Exported \(destURL.lastPathComponent)"
                } catch {
                    errorBanner = error.localizedDescription
                }
            }
        }
    }

    func copyIncidentReport(for story: ActivityStory, anonymizeIPs: Bool) {
        let explanation = explain(story: story)
        let markdown = ReportExporter.generateIncidentReport(
            story: story,
            packets: packets,
            explanation: explanation,
            anonymizeIPs: anonymizeIPs,
            includeDiagram: true,
            bookmarks: bookmarks
        )
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(markdown, forType: .string)
        statusMessage = anonymizeIPs ? "Copied anonymized incident report" : "Copied plain-English incident report"
    }

    // MARK: - Tier 3 Settings, Bookmarks & Notes

    func loadTier3Settings() {
        if let data = UserDefaults.standard.data(forKey: Self.httpsConfigDefaultsKey),
           let decoded = try? JSONDecoder().decode(HTTPSInspectionConfig.self, from: data) {
            httpsConfig = decoded
        }
        if let data = UserDefaults.standard.data(forKey: Self.captureLimitsDefaultsKey),
           let decoded = try? JSONDecoder().decode(CaptureLimits.self, from: data) {
            captureLimits = decoded
        }
        if UserDefaults.standard.object(forKey: Self.showMenuBarDefaultsKey) != nil {
            showMenuBarMonitor = UserDefaults.standard.bool(forKey: Self.showMenuBarDefaultsKey)
        }
    }

    func saveHTTPSConfig() {
        if let data = try? JSONEncoder().encode(httpsConfig) {
            UserDefaults.standard.set(data, forKey: Self.httpsConfigDefaultsKey)
        }
    }

    func saveCaptureLimits() {
        if let data = try? JSONEncoder().encode(captureLimits) {
            UserDefaults.standard.set(data, forKey: Self.captureLimitsDefaultsKey)
        }
    }

    func saveMenuBarPreference() {
        UserDefaults.standard.set(showMenuBarMonitor, forKey: Self.showMenuBarDefaultsKey)
    }

    func setBookmark(frame: Int, note: String) {
        let trimmed = note.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            removeBookmark(frame: frame)
            return
        }
        bookmarks[frame] = trimmed
        statusMessage = "Saved note on packet #\(frame)"
        if let sharkd {
            Task {
                try? await sharkd.setComment(frame: frame, comment: trimmed)
            }
        }
    }

    func removeBookmark(frame: Int) {
        bookmarks.removeValue(forKey: frame)
        statusMessage = "Removed bookmark on packet #\(frame)"
        if let sharkd {
            Task {
                try? await sharkd.setComment(frame: frame, comment: "")
            }
        }
    }

    // MARK: - Alert Settings & Actions

    func loadAlertSettings() {
        guard let data = UserDefaults.standard.data(forKey: Self.alertSettingsDefaultsKey),
              let decoded = try? JSONDecoder().decode(AlertSettings.self, from: data) else {
            return
        }
        alertSettings = decoded
    }

    func saveAlertSettings() {
        notificationService.playSoundForForeground = alertSettings.playSound
        if let data = try? JSONEncoder().encode(alertSettings) {
            UserDefaults.standard.set(data, forKey: Self.alertSettingsDefaultsKey)
        }
    }

    func showToast(for alert: SecurityAlert) {
        activeToastAlert = alert
        toastDismissTask?.cancel()
        toastDismissTask = Task {
            try? await Task.sleep(for: .seconds(8))
            if !Task.isCancelled && activeToastAlert?.id == alert.id {
                activeToastAlert = nil
            }
        }
    }

    func dismissActiveToast() {
        toastDismissTask?.cancel()
        activeToastAlert = nil
    }

    func inspectAlert(_ alert: SecurityAlert) {
        if let idx = alerts.firstIndex(where: { $0.id == alert.id }) {
            alerts[idx].isRead = true
        }
        if activeToastAlert?.id == alert.id {
            dismissActiveToast()
        }
        if let firstFrame = alert.packetNumbers.first,
           let pkt = packets.first(where: { $0.number == firstFrame }) {
            viewMode = .stories
            selectPacket(pkt)
        }
        if !alert.displayFilter.isEmpty {
            applySuggestedFilter(alert.displayFilter)
        }
    }

    func trustAppOrHost(for alert: SecurityAlert) {
        if let proc = alert.processName, !proc.isEmpty {
            alertSettings.trustedApps.insert(proc)
            alerts.removeAll { $0.processName == proc }
            statusMessage = "Trusted app: \(proc)"
        } else {
            func isLocalOrGatewayLabel(_ value: String) -> Bool {
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty || trimmed == "Your Mac" || trimmed.hasPrefix("Your Router") {
                    return true
                }
                let norm = LocalNetworkContext.normalize(trimmed)
                return localNetworkContext.isLocalAddress(norm) || localNetworkContext.isGatewayAddress(norm)
            }

            let target: String?
            if !isLocalOrGatewayLabel(alert.destination) {
                target = alert.destination
            } else if !isLocalOrGatewayLabel(alert.source) {
                target = alert.source
            } else {
                target = nil
            }

            guard let target else {
                statusMessage = "Cannot globally trust your own Mac or router. Ignore this rule or trust the specific app instead."
                return
            }
            alertSettings.trustedHosts.insert(target)
            alerts.removeAll { $0.destination == target || $0.source == target }
            statusMessage = "Trusted host: \(target)"
        }
        if activeToastAlert?.id == alert.id {
            dismissActiveToast()
        }
        saveAlertSettings()
    }

    func markAllAlertsRead() {
        for idx in alerts.indices {
            alerts[idx].isRead = true
        }
    }

    func clearAlerts() {
        alerts.removeAll()
        dismissActiveToast()
        detector.reset()
    }

    func sendTestAlertNotification() {
        saveAlertSettings()
        notificationService.sendTestNotification(playSound: alertSettings.playSound)
        let testAlert = SecurityAlert(
            dedupeKey: "test:\(UUID().uuidString)",
            rule: .directIPConnection,
            severity: .high,
            title: "Test Security Alert",
            summary: alertSettings.playSound
                ? "Notifications with default sound are active for live captures."
                : "Silent visual notifications are active for live captures.",
            details: "This is a harmless test notification triggered from Alert Settings.",
            falsePositiveNote: "No actual suspicious traffic occurred.",
            source: "Your Mac",
            destination: "Wirefish",
            packetNumbers: [],
            displayFilter: ""
        )
        showToast(for: testAlert)
    }
}
