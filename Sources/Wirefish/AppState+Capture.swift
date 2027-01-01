import AppKit
import Foundation
import UniformTypeIdentifiers
import WirefishCore

extension AppState {
    func returnToStart() async {
        await stopLiveCaptureIfRunning()
        hasSession = false
        rawPackets = []
        packets = []
        stories = []
        rebuildDerivedCaches()
        selectedPacketID = nil
        selectedStoryID = nil
        selectedPacketDetail = nil
        selectedByteRange = nil
        activeFileURL = nil
        sharkdLoadedFileURL = nil
        activePreset = .all
        activePlaybook = nil
        selectedTimeRange = nil
        searchText = ""
        selectedAppFilter = nil
        showBookmarkedOnly = false
        bookmarks = [:]
        autoStopNotice = nil
        totalLivePacketsSeen = 0
        proDisplayFilter = ""
        proFilteredPacketNumbers = nil
        proFilterValidationError = nil
        proFilterCompletions = []
        alerts = []
        activeToastAlert = nil
        toastDismissTask?.cancel()
        detector.reset()
        errorBanner = nil
    }

    // MARK: - Open File / Demo / Live Capture

    func presentOpenFilePanel() {
        let panel = NSOpenPanel()
        panel.title = "Open Packet Capture (.pcap or .pcapng)"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        var types: [UTType] = []
        if let pcap = UTType(filenameExtension: "pcap") { types.append(pcap) }
        if let pcapng = UTType(filenameExtension: "pcapng") { types.append(pcapng) }
        panel.allowedContentTypes = types.isEmpty ? [.data] : types

        if panel.runModal() == .OK, let url = panel.url {
            Task { await openCaptureFile(url) }
        }
    }

    func loadInteractiveDemo(scenario: DemoScenario = .allInOne) async {
        let demoDir = FileManager.default.temporaryDirectory.appendingPathComponent("WirefishDemo", isDirectory: true)
        let demoURL = demoDir.appendingPathComponent("wirefish-\(scenario.rawValue).pcap")
        do {
            try DemoPcapGenerator.generateScenario(scenario, at: demoURL)
            await openCaptureFile(demoURL, customTitle: "Demo: \(scenario.title)")
        } catch {
            errorBanner = "Could not create demo capture: \(error.localizedDescription)"
        }
    }

    var effectiveTLSKeylogPath: String? {
        guard httpsConfig.isEnabled else { return nil }
        let path = httpsConfig.keylogFilePath.trimmingCharacters(in: .whitespacesAndNewlines)
        return path.isEmpty ? nil : path
    }

    func reloadCurrentCaptureWithKeylog() async {
        guard let url = activeFileURL else { return }
        let title = sessionTitle
        await openCaptureFile(url, customTitle: title)
    }

    func openCaptureFile(_ url: URL, customTitle: String? = nil) async {
        if binaries.tsharkURL == nil {
            await refreshEnvironmentAsync()
        }
        guard let tsharkURL = binaries.tsharkURL else {
            errorBanner = "Wireshark's `tshark` tool was not found. Open Setup to check installation."
            showSetupSheet = true
            return
        }

        await stopLiveCaptureIfRunning()
        isLoading = true
        errorBanner = nil
        autoStopNotice = nil
        hasSession = true
        sessionTitle = customTitle ?? url.lastPathComponent
        activeFileURL = url
        selectedPacketID = nil
        selectedStoryID = nil
        selectedPacketDetail = nil
        selectedByteRange = nil
        proFilteredPacketNumbers = nil
        showBookmarkedOnly = false

        do {
            let extracted = try await TsharkFieldExtractor.extractFile(
                tsharkURL: tsharkURL,
                fileURL: url,
                tlsKeylogPath: effectiveTLSKeylogPath
            )
            rawPackets = extracted
            bookmarks = [:]
            for pkt in extracted {
                if let comment = pkt.comment, !comment.isEmpty {
                    bookmarks[pkt.number] = comment
                }
            }
            rebuildEnrichedState()
            // Populate Alert Bell silently for offline/demo files (no macOS notification banners).
            detector.reset()
            let (_, offlineAlerts) = detector.ingest(
                packets: packets,
                localContext: localNetworkContext,
                settings: alertSettings
            )
            alerts = offlineAlerts
            activeToastAlert = nil
            if let sharkd {
                try? await sharkd.setTLSKeylogFile(effectiveTLSKeylogPath)
                try await sharkd.load(fileURL: url)
                sharkdLoadedFileURL = url
            }
            if let firstStory = stories.first {
                selectStory(firstStory)
            } else if let firstPacket = packets.first {
                selectPacket(firstPacket)
            }
            statusMessage = "Loaded \(packets.count) packets across \(stories.count) activities"
        } catch {
            errorBanner = "Could not open \(url.lastPathComponent): \(error.localizedDescription)"
        }
        isLoading = false
    }

    func toggleLiveCapture() async {
        if isCapturing {
            await stopLiveCaptureIfRunning()
        } else {
            await startLiveCapture()
        }
    }

    func startAITraceCapture() async {
        await refreshEnvironmentAsync()
        guard let primary = selectedInterface else {
            errorBanner = "No network interface is selected."
            return
        }
        var targets: [NetworkInterface] = [primary]
        if let loopback = interfaces.first(where: { $0.deviceName == "lo0" }),
           loopback.deviceName != primary.deviceName {
            targets.append(loopback)
        }
        viewMode = .aiTrace
        await startLiveCapture(interfacesOverride: targets)
    }

    func startLiveCapture(interfacesOverride: [NetworkInterface]? = nil) async {
        await refreshEnvironmentAsync()
        guard binaries.isLiveCaptureReady else {
            showSetupSheet = true
            return
        }
        guard let iface = selectedInterface else {
            errorBanner = "No network interface is selected."
            return
        }
        let targetInterfaces = interfacesOverride ?? [iface]

        await stopLiveCaptureIfRunning()
        errorBanner = nil
        hasSession = true
        isCapturing = true
        if targetInterfaces.count > 1 {
            let names = targetInterfaces.map(\.deviceName).joined(separator: " + ")
            sessionTitle = "Live AI Trace: \(names)"
        } else {
            sessionTitle = "Live: \(iface.displayName) (\(iface.deviceName))"
        }
        rawPackets = []
        packets = []
        stories = []
        rebuildDerivedCaches()
        selectedPacketID = nil
        selectedStoryID = nil
        selectedPacketDetail = nil
        sharkdLoadedFileURL = nil
        proFilteredPacketNumbers = nil
        alerts = []
        bookmarks = [:]
        showBookmarkedOnly = false
        autoStopNotice = nil
        totalLivePacketsSeen = 0
        activeToastAlert = nil
        toastDismissTask?.cancel()
        detector.reset()

        if alertSettings.isEnabled {
            Task {
                _ = await notificationService.requestAuthorizationIfNeeded()
            }
        }

        do {
            if let sharkd {
                try? await sharkd.setTLSKeylogFile(effectiveTLSKeylogPath)
            }
            let (fileURL, stream) = try await captureManager.startLiveCapture(
                interfaces: targetInterfaces,
                binaries: binaries,
                tlsKeylogPath: effectiveTLSKeylogPath,
                maxCaptureFileMB: captureLimits.maxCaptureFileMB
            )
            activeFileURL = fileURL
            statusMessage = "Listening on \(targetInterfaces.map(\.displayName).joined(separator: " + "))…"

            processPollTask = Task { [weak self] in
                while !Task.isCancelled {
                    let snapshot = await ProcessAttribution.snapshotProcessInfoByPort()
                    await MainActor.run {
                        self?.processInfoByPort = snapshot
                    }
                    try? await Task.sleep(for: .seconds(2))
                }
            }

            liveTask = Task { [weak self] in
                guard let self else { return }
                do {
                    for try await batch in stream {
                        if Task.isCancelled { break }
                        self.appendLiveBatch(batch)
                    }
                } catch {
                    if !Task.isCancelled {
                        self.errorBanner = "Live capture error: \(error.localizedDescription)"
                    }
                }
                self.isCapturing = false
            }
        } catch {
            isCapturing = false
            errorBanner = error.localizedDescription
        }
    }

    func stopLiveCaptureIfRunning() async {
        liveTask?.cancel()
        liveTask = nil
        processPollTask?.cancel()
        processPollTask = nil

        if isCapturing {
            isCapturing = false
            if let fileURL = await captureManager.stopLiveCapture() {
                activeFileURL = fileURL
                if let sharkd {
                    try? await sharkd.load(fileURL: fileURL)
                    sharkdLoadedFileURL = fileURL
                }
                statusMessage = "Capture paused · \(packets.count) packets"
            }
        }
    }

    func appendLiveBatch(_ batch: [PacketSummary]) {
        let previousCount = rawPackets.count
        totalLivePacketsSeen += batch.count
        rawPackets.append(contentsOf: batch)
        var dropped = 0
        let memCap = max(1_000, captureLimits.maxMemoryPackets)
        if rawPackets.count > memCap {
            dropped = rawPackets.count - memCap
            rawPackets.removeFirst(dropped)
        }
        rebuildEnrichedState()

        // Evaluate only the newly appended packets so earlier packets aren't double-counted.
        let newSliceStart = max(0, previousCount - dropped)
        var newlyEnriched: [PacketSummary] = []
        var freshAlerts: [SecurityAlert] = []
        if newSliceStart < packets.count {
            newlyEnriched = Array(packets[newSliceStart...])
            let (newAlerts, allAlerts) = detector.ingest(
                packets: newlyEnriched,
                localContext: localNetworkContext,
                settings: alertSettings
            )
            freshAlerts = newAlerts
            alerts = allAlerts
            for alert in newAlerts {
                showToast(for: alert)
                if alertSettings.shouldNotifySystem(severity: alert.severity) {
                    notificationService.sendNotification(for: alert, playSound: alertSettings.playSound)
                }
            }
        }

        if let trigger = CaptureAutoStopEvaluator.evaluate(
            newPackets: newlyEnriched,
            newAlerts: freshAlerts,
            totalCapturedCount: totalLivePacketsSeen,
            limits: captureLimits
        ) {
            autoStopNotice = trigger.reason
            if let frameNum = trigger.frameNumber,
               let matchPkt = packets.first(where: { $0.number == frameNum }) {
                selectPacket(matchPkt)
            }
            Task { await stopLiveCaptureIfRunning() }
        }

        statusMessage = "Capturing · \(packets.count) packets"
    }

    func rebuildEnrichedState() {
        packets = grouper.enrich(
            packets: rawPackets,
            processInfoByPort: processInfoByPort,
            localContext: localNetworkContext
        )
        stories = grouper.groupStories(from: packets)
        rebuildDerivedCaches()
    }

    // MARK: - Selection & Deep Inspection (`sharkd`)

    func selectStory(_ story: ActivityStory) {
        selectedStoryID = story.id
        if let firstNum = story.packetNumbers.first,
           let pkt = packets.first(where: { $0.number == firstNum }) {
            selectPacket(pkt, preserveStorySelection: true)
        }
    }

    func selectPacket(_ packet: PacketSummary, preserveStorySelection: Bool = false) {
        selectedPacketID = packet.id
        selectedByteRange = nil
        if !preserveStorySelection {
            selectedStoryID = stories.first(where: { $0.packetNumbers.contains(packet.number) })?.id
        }
        loadDetailForPacket(number: packet.number)
    }

    func loadDetailForPacket(number: Int) {
        detailTask?.cancel()
        guard let sharkd, let fileURL = activeFileURL else {
            selectedPacketDetail = nil
            return
        }

        isLoadingDetail = true
        detailTask = Task {
            do {
                if isCapturing || sharkdLoadedFileURL != fileURL {
                    try await sharkd.load(fileURL: fileURL)
                    sharkdLoadedFileURL = fileURL
                }
                let detail = try await sharkd.frameDetail(number: number)
                if !Task.isCancelled && selectedPacketID == number {
                    selectedPacketDetail = detail
                    isLoadingDetail = false
                }
            } catch {
                if !Task.isCancelled {
                    isLoadingDetail = false
                }
            }
        }
    }

    // MARK: - Pro Filter (Backed by `sharkd`)

    func updateProDisplayFilter(_ text: String) {
        proDisplayFilter = text
        filterDebounceTask?.cancel()
        completionDebounceTask?.cancel()
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)

        if trimmed.isEmpty {
            proFilterValidationError = nil
            proFilteredPacketNumbers = nil
            proFilterCompletions = []
            return
        }

        if let tokenMatch = FilterCompletionHelper.extractTrailingToken(from: text) {
            let token = tokenMatch.token
            completionDebounceTask = Task {
                try? await Task.sleep(for: .milliseconds(160))
                guard !Task.isCancelled, let sharkd else { return }
                if let results = try? await sharkd.completeField(token), !Task.isCancelled {
                    let filtered = results.filter { $0.field != token }
                    proFilterCompletions = Array(filtered.prefix(8))
                }
            }
        } else {
            proFilterCompletions = []
        }

        filterDebounceTask = Task {
            try? await Task.sleep(for: .milliseconds(250))
            guard !Task.isCancelled, let sharkd else { return }
            do {
                if let err = try await sharkd.checkFilter(trimmed) {
                    proFilterValidationError = err
                    return
                }
                proFilterValidationError = nil
                if let fileURL = activeFileURL, (isCapturing || sharkdLoadedFileURL != fileURL) {
                    try await sharkd.load(fileURL: fileURL)
                    sharkdLoadedFileURL = fileURL
                }
                let rows = try await sharkd.frames(filter: trimmed, skip: 0, limit: 5000)
                if !Task.isCancelled {
                    proFilteredPacketNumbers = Set(rows.map(\.number))
                }
            } catch {
                if !Task.isCancelled {
                    proFilterValidationError = error.localizedDescription
                }
            }
        }
    }

    func applyProFilterCompletion(_ field: SharkdCompletionField) {
        let updated = FilterCompletionHelper.replacingTrailingToken(in: proDisplayFilter, with: field.field)
        proFilterCompletions = []
        updateProDisplayFilter(updated)
    }

    func applySuggestedFilter(_ filter: String) {
        showProFilterBar = true
        activePreset = .all
        activePlaybook = nil
        selectedTimeRange = nil
        searchText = ""
        selectedAppFilter = nil
        proFilterCompletions = []
        updateProDisplayFilter(filter)
    }

    // MARK: - Follow Stream

    func openFollowStream(_ option: FollowOption) {
        guard let sharkd, let fileURL = activeFileURL else { return }
        followStreamError = nil
        Task {
            do {
                if isCapturing || sharkdLoadedFileURL != fileURL {
                    try await sharkd.load(fileURL: fileURL)
                    sharkdLoadedFileURL = fileURL
                }
                let result = try await sharkd.follow(protocolName: option.protocolName, filter: option.filter)
                followStreamResult = result
            } catch {
                followStreamError = error.localizedDescription
            }
        }
    }
}
