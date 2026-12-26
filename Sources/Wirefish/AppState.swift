import AppKit
import Foundation
import Observation
import UniformTypeIdentifiers
import WirefishCore

public enum WirefishViewMode: String, CaseIterable, Identifiable {
    case stories = "Activity Stories"
    case apps = "By App"
    case devices = "LAN Devices"
    case aiTrace = "AI Trace"
    case packets = "Packet List"

    public var id: String { rawValue }
}

@MainActor
@Observable
final class AppState {
    // Environment & Services
    var binaries = WiresharkToolchain.detect()
    var localNetworkContext = WiresharkToolchain.detectLocalNetworkContext()
    var interfaces: [NetworkInterface] = []
    var selectedInterfaceID: String?
    var showAllInterfaces = false

    private let explainer = OfflineExplanationEngine()
    private let grouper = FlowGrouper()
    private let captureManager = LiveCaptureManager()
    private let aiProxyServer = AITraceProxyServer()
    private var detector = SuspiciousActivityDetector()
    let notificationService = NotificationService()
    private var sharkd: SharkdClient?
    private var sharkdLoadedFileURL: URL?
    private var didBootstrap = false
    private var terminationObserver: NSObjectProtocol?
    private static let alertSettingsDefaultsKey = "wirefish.alertSettings"
    private static let aiSettingsDefaultsKey = "wirefish.aiSettings"
    private static let httpsConfigDefaultsKey = "wirefish.httpsConfig"
    private static let captureLimitsDefaultsKey = "wirefish.captureLimits"
    private static let showMenuBarDefaultsKey = "wirefish.showMenuBarMonitor"

    // Session & Capture State
    var hasSession = false
    var isCapturing = false
    var isLoading = false
    var sessionTitle = ""
    var activeFileURL: URL?
    var statusMessage: String?
    var errorBanner: String?

    // Packet & Story Data
    var rawPackets: [PacketSummary] = []
    var packets: [PacketSummary] = []
    var stories: [ActivityStory] = []
    private var processInfoByPort: [Int: ProcessInfoRecord] = [:]

    // Filtering & Navigation
    var viewMode: WirefishViewMode = .stories
    var activePreset: FilterPreset = .all
    var activePlaybook: DiagnosticPlaybook?
    var selectedTimeRange: ClosedRange<Double>?
    var searchText = ""
    var selectedAppFilter: String?
    var showBookmarkedOnly = false
    var showProFilterBar = false
    var proDisplayFilter = ""
    var proFilterValidationError: String?
    var proFilteredPacketNumbers: Set<Int>?
    var proFilterCompletions: [SharkdCompletionField] = []

    // Selection & Inspector
    var selectedStoryID: String?
    var selectedPacketID: Int?
    var selectedPacketDetail: PacketDetail?
    var isLoadingDetail = false
    var selectedByteRange: Range<Int>?

    // Sheets & Popovers
    var showSetupSheet = false
    var isEnablingCapturePermission = false
    var permissionStatusMessage: String?
    var permissionErrorMessage: String?
    var showAlertsPopover = false
    var showAlertSettingsSheet = false
    var showHTTPSInspectionSheet = false
    var showCaptureOptionsSheet = false
    var showDiagramSheet = false
    var diagramInitialScope: DiagramScope = .selectedStory
    var showAIProxySheet = false
    var isAIProxyRunning = false
    var aiProxyPort: UInt16 = 8899
    var aiProxyError: String?
    var proxyAIEvents: [AITraceEvent] = []
    private var aiProxyTask: Task<Void, Never>?
    var followStreamResult: FollowStreamResult?
    var followStreamError: String?

    // Tier 3: HTTPS Inspection, Ring Buffer / Auto-Stop, Bookmarks & Menu Bar
    var httpsConfig = HTTPSInspectionConfig()
    var captureLimits = CaptureLimits()
    var showMenuBarMonitor = true
    var bookmarks: [Int: String] = [:]
    var autoStopNotice: String?
    private var totalLivePacketsSeen = 0

    // Security Alerts & Notifications
    var alertSettings = AlertSettings()
    var alerts: [SecurityAlert] = []
    var activeToastAlert: SecurityAlert?

    // Optional AI Deep Diagnosis
    var aiSettings = AISettings()
    var aiDiagnosisRequest: AIDiagnosisTarget?

    private var liveTask: Task<Void, Never>?
    private var processPollTask: Task<Void, Never>?
    private var detailTask: Task<Void, Never>?
    private var filterDebounceTask: Task<Void, Never>?
    private var completionDebounceTask: Task<Void, Never>?
    private var toastDismissTask: Task<Void, Never>?

    var unreadAlertCount: Int {
        alerts.count(where: { !$0.isRead })
    }

    var highestUnreadAlertSeverity: AlertSeverity? {
        alerts.filter { !$0.isRead }.map(\.severity).max()
    }

    var selectedInterface: NetworkInterface? {
        interfaces.first(where: { $0.id == selectedInterfaceID }) ?? interfaces.first
    }

    var displayedInterfaces: [NetworkInterface] {
        showAllInterfaces ? interfaces : interfaces.filter(\.isCommon)
    }

    var selectedPacket: PacketSummary? {
        if let id = selectedPacketID {
            return packets.first(where: { $0.id == id })
        }
        return nil
    }

    var selectedStory: ActivityStory? {
        if let id = selectedStoryID {
            return stories.first(where: { $0.id == id })
        }
        return nil
    }

    var filteredPackets: [PacketSummary] {
        packets.filter { packet in
            if let range = selectedTimeRange, !range.contains(packet.timeRelative) {
                return false
            }
            if let playbook = activePlaybook, !playbook.matches(packet) {
                return false
            }
            if let allowed = proFilteredPacketNumbers, !allowed.contains(packet.number) {
                return false
            }
            if let appFilter = selectedAppFilter {
                let effectiveName = packet.processName?.isEmpty == false ? packet.processName! : "System / Background"
                if effectiveName != appFilter { return false }
            }
            if showBookmarkedOnly && bookmarks[packet.number] == nil {
                return false
            }
            guard activePreset.matches(packet) else { return false }
            let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if q.isEmpty { return true }
            return packet.resolvedSource.lowercased().contains(q)
                || packet.resolvedDestination.lowercased().contains(q)
                || packet.protocolName.lowercased().contains(q)
                || packet.humanSummary.lowercased().contains(q)
                || packet.info.lowercased().contains(q)
                || (packet.dnsQuery?.lowercased().contains(q) ?? false)
                || (packet.tlsSNI?.lowercased().contains(q) ?? false)
                || (packet.processName?.lowercased().contains(q) ?? false)
        }
    }

    var filteredStories: [ActivityStory] {
        let matchingPacketSet = Set(filteredPackets.map(\.number))
        return stories.filter { story in
            story.packetNumbers.contains(where: { matchingPacketSet.contains($0) })
        }
    }

    var appSummaries: [AppActivitySummary] {
        let preset = activePreset
        let matchingPresetNumbers = Set(packets.lazy.filter { preset.matches($0) }.map(\.number))
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let baseStories = stories.filter { story in
            if let allowed = proFilteredPacketNumbers,
               !story.packetNumbers.contains(where: { allowed.contains($0) }) {
                return false
            }
            guard story.packetNumbers.contains(where: { matchingPresetNumbers.contains($0) }) else {
                return false
            }
            if q.isEmpty { return true }
            return story.title.lowercased().contains(q)
                || story.plainEnglishNarrative.lowercased().contains(q)
                || (story.processName?.lowercased().contains(q) ?? false)
        }
        return grouper.groupByApp(from: baseStories)
    }

    var trafficTimeline: TrafficTimeline {
        TrafficTimelineBuilder.build(from: packets, targetBucketCount: 48)
    }

    var localDevices: [LocalLANDevice] {
        LANDiscoveryBuilder.discoverDevices(from: packets, localContext: localNetworkContext)
    }

    var selectedStoryLatency: LatencyBreakdown? {
        guard let story = selectedStory else { return nil }
        return LatencyAnalyzer.analyze(story: story, allPackets: packets)
    }

    var aiTraceReport: AITraceReport {
        AITrafficAnalyzer.analyze(
            packets: packets,
            stories: stories,
            proxyEvents: proxyAIEvents,
            localContext: localNetworkContext
        )
    }

    func filterByApp(_ appName: String) {
        selectedAppFilter = appName
        viewMode = .stories
    }

    func presetCount(_ preset: FilterPreset) -> Int {
        packets.count(where: { preset.matches($0) })
    }

    var networkHealthSummary: (healthy: Int, caution: Int, problems: Int) {
        let healthy = stories.count(where: { $0.health == .normal })
        let caution = stories.count(where: { $0.health == .caution })
        let problems = stories.count(where: { $0.health == .warning || $0.health == .error })
        return (healthy, caution, problems)
    }

    // MARK: - Lifecycle

    func bootstrap() {
        guard !didBootstrap else { return }
        didBootstrap = true
        loadAlertSettings()
        loadAISettings()
        loadTier3Settings()
        notificationService.onSelectAlert = { [weak self] alertID in
            guard let self, let alert = self.alerts.first(where: { $0.id == alertID }) else { return }
            self.inspectAlert(alert)
        }
        terminationObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.shutdown()
            }
        }
        refreshEnvironment()
    }

    func shutdown() {
        liveTask?.cancel()
        liveTask = nil
        processPollTask?.cancel()
        processPollTask = nil
        detailTask?.cancel()
        detailTask = nil
        filterDebounceTask?.cancel()
        filterDebounceTask = nil
        completionDebounceTask?.cancel()
        completionDebounceTask = nil
        toastDismissTask?.cancel()
        toastDismissTask = nil
        aiProxyTask?.cancel()
        aiProxyTask = nil

        captureManager.terminateImmediately()
        sharkd?.terminateImmediately()
        let proxy = aiProxyServer
        Task { await proxy.stop() }
    }

    func refreshEnvironment() {
        let detected = WiresharkToolchain.detect()
        self.binaries = detected
        self.localNetworkContext = WiresharkToolchain.detectLocalNetworkContext()
        let list = WiresharkToolchain.listInterfaces(binaries: detected)
        self.interfaces = list
        if selectedInterfaceID == nil || !list.contains(where: { $0.id == selectedInterfaceID }) {
            selectedInterfaceID = list.first(where: \.isDefault)?.id ?? list.first?.id
        }
        if sharkd == nil, let sharkdURL = detected.sharkdURL {
            sharkd = SharkdClient(binaryURL: sharkdURL)
        }
    }

    func enableLiveCapturePermissions() async {
        guard !isEnablingCapturePermission else { return }
        isEnablingCapturePermission = true
        permissionStatusMessage = nil
        permissionErrorMessage = nil

        let result = await CapturePermissionManager.enableLiveCapture(
            hasChmodBPF: binaries.hasChmodBPFInstalled
        )
        refreshEnvironment()
        isEnablingCapturePermission = false

        switch result {
        case .enabled:
            permissionStatusMessage = "Live capture enabled! You can now start watching your network."
            statusMessage = "Live capture permissions enabled"
        case .enabledRequiresRelogin:
            permissionStatusMessage = "Permissions updated and your account was added to `access_bpf`. Sign out and back in to macOS if `/dev/bpf0` is still restricted."
        case .cancelled:
            break
        case .failed(let message):
            permissionErrorMessage = message
        }
    }

    func returnToStart() async {
        await stopLiveCaptureIfRunning()
        hasSession = false
        rawPackets = []
        packets = []
        stories = []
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
        refreshEnvironment()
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
        refreshEnvironment()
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

    private func appendLiveBatch(_ batch: [PacketSummary]) {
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

    private func rebuildEnrichedState() {
        packets = grouper.enrich(
            packets: rawPackets,
            processInfoByPort: processInfoByPort,
            localContext: localNetworkContext
        )
        stories = grouper.groupStories(from: packets)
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

    private func loadDetailForPacket(number: Int) {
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

    private func runSaveCapturePanel(sourceURL: URL, suggestedName: String, displayFilter: String?) {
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
                        self?.proxyAIEvents.insert(event, at: 0)
                        if (self?.proxyAIEvents.count ?? 0) > 200 {
                            self?.proxyAIEvents.removeLast()
                        }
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

    // MARK: - Explanations (Offline Knowledge Engine)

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
