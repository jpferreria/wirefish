import AppKit
import Foundation
import Observation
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
    // Environment & Services (populated asynchronously off @MainActor)
    var binaries = WiresharkBinaries(
        dumpcapURL: nil,
        tsharkURL: nil,
        sharkdURL: nil,
        editcapURL: nil,
        version: nil,
        hasCapturePermission: false,
        hasChmodBPFInstalled: false
    )
    var localNetworkContext: LocalNetworkContext = .empty
    var interfaces: [NetworkInterface] = []
    var selectedInterfaceID: String?
    var showAllInterfaces = false
    var isRefreshingEnvironment = false

    let explainer = OfflineExplanationEngine()
    let grouper = FlowGrouper()
    let captureManager = LiveCaptureManager()
    let aiProxyServer = AITraceProxyServer()
    var detector = SuspiciousActivityDetector()
    let notificationService = NotificationService()
    var sharkd: SharkdClient?
    var sharkdLoadedFileURL: URL?
    var didBootstrap = false
    var terminationObserver: NSObjectProtocol?

    static let alertSettingsDefaultsKey = "wirefish.alertSettings"
    static let aiSettingsDefaultsKey = "wirefish.aiSettings"
    static let httpsConfigDefaultsKey = "wirefish.httpsConfig"
    static let captureLimitsDefaultsKey = "wirefish.captureLimits"
    static let showMenuBarDefaultsKey = "wirefish.showMenuBarMonitor"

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
    var processInfoByPort: [Int: ProcessInfoRecord] = [:]

    // Cached Derived Aggregates (rebuilt on state mutation rather than every SwiftUI body pass)
    var cachedTimeline: TrafficTimeline = .empty
    var cachedLocalDevices: [LocalLANDevice] = []
    var cachedAITraceReport = AITraceReport(
        events: [],
        localRuntimeOutboundCount: 0,
        unexpectedLocalEgressCount: 0,
        cloudProvidersSeen: [],
        mcpToolsInvoked: [],
        totalCloudBytes: 0,
        totalLocalBytes: 0
    )
    var cachedPresetCounts: [FilterPreset: Int] = [:]
    var cachedHealthSummary: (healthy: Int, caution: Int, problems: Int) = (0, 0, 0)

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
    var aiProxyTask: Task<Void, Never>?
    var followStreamResult: FollowStreamResult?
    var followStreamError: String?

    // Tier 3: HTTPS Inspection, Ring Buffer / Auto-Stop, Bookmarks & Menu Bar
    var httpsConfig = HTTPSInspectionConfig()
    var captureLimits = CaptureLimits()
    var showMenuBarMonitor = true
    var bookmarks: [Int: String] = [:]
    var autoStopNotice: String?
    var totalLivePacketsSeen = 0

    // Security Alerts & Notifications
    var alertSettings = AlertSettings()
    var alerts: [SecurityAlert] = []
    var activeToastAlert: SecurityAlert?

    // Optional AI Deep Diagnosis
    var aiSettings = AISettings()
    var aiDiagnosisRequest: AIDiagnosisTarget?

    var liveTask: Task<Void, Never>?
    var processPollTask: Task<Void, Never>?
    var detailTask: Task<Void, Never>?
    var filterDebounceTask: Task<Void, Never>?
    var completionDebounceTask: Task<Void, Never>?
    var toastDismissTask: Task<Void, Never>?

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
        let preset = activePreset
        let playbook = activePlaybook
        let range = selectedTimeRange
        let allowed = proFilteredPacketNumbers
        let appFilter = selectedAppFilter
        let bookmarkedOnly = showBookmarkedOnly
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        return packets.filter { packet in
            if let range, !range.contains(packet.timeRelative) {
                return false
            }
            if let playbook, !playbook.matches(packet) {
                return false
            }
            if let allowed, !allowed.contains(packet.number) {
                return false
            }
            if let appFilter {
                let effectiveName = packet.processName?.isEmpty == false ? packet.processName! : "System / Background"
                if effectiveName != appFilter { return false }
            }
            if bookmarkedOnly && bookmarks[packet.number] == nil {
                return false
            }
            guard preset.matches(packet) else { return false }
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
        cachedTimeline
    }

    var localDevices: [LocalLANDevice] {
        cachedLocalDevices
    }

    var selectedStoryLatency: LatencyBreakdown? {
        guard let story = selectedStory else { return nil }
        return LatencyAnalyzer.analyze(story: story, allPackets: packets)
    }

    var aiTraceReport: AITraceReport {
        cachedAITraceReport
    }

    func filterByApp(_ appName: String) {
        selectedAppFilter = appName
        viewMode = .stories
    }

    func presetCount(_ preset: FilterPreset) -> Int {
        cachedPresetCounts[preset] ?? 0
    }

    var networkHealthSummary: (healthy: Int, caution: Int, problems: Int) {
        cachedHealthSummary
    }

    func rebuildDerivedCaches() {
        cachedTimeline = TrafficTimelineBuilder.build(from: packets, targetBucketCount: 48)
        cachedLocalDevices = LANDiscoveryBuilder.discoverDevices(from: packets, localContext: localNetworkContext)
        rebuildAITraceCache()

        var counts: [FilterPreset: Int] = [:]
        for preset in FilterPreset.allCases {
            counts[preset] = packets.count(where: { preset.matches($0) })
        }
        cachedPresetCounts = counts

        let healthy = stories.count(where: { $0.health == .normal })
        let caution = stories.count(where: { $0.health == .caution })
        let problems = stories.count(where: { $0.health == .warning || $0.health == .error })
        cachedHealthSummary = (healthy, caution, problems)
    }

    func rebuildAITraceCache() {
        cachedAITraceReport = AITrafficAnalyzer.analyze(
            packets: packets,
            stories: stories,
            proxyEvents: proxyAIEvents,
            localContext: localNetworkContext
        )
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
        Task { await refreshEnvironmentAsync() }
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
        Task { await refreshEnvironmentAsync() }
    }

    func refreshEnvironmentAsync() async {
        isRefreshingEnvironment = true
        let snapshot = await Task.detached(priority: .userInitiated) { () -> (WiresharkBinaries, LocalNetworkContext, [NetworkInterface]) in
            let detected = WiresharkToolchain.detect()
            let context = WiresharkToolchain.detectLocalNetworkContext()
            let list = WiresharkToolchain.listInterfaces(binaries: detected)
            return (detected, context, list)
        }.value

        self.binaries = snapshot.0
        self.localNetworkContext = snapshot.1
        self.interfaces = snapshot.2
        if selectedInterfaceID == nil || !snapshot.2.contains(where: { $0.id == selectedInterfaceID }) {
            selectedInterfaceID = snapshot.2.first(where: \.isDefault)?.id ?? snapshot.2.first?.id
        }
        if sharkd == nil, let sharkdURL = snapshot.0.sharkdURL {
            sharkd = SharkdClient(binaryURL: sharkdURL)
        }
        isRefreshingEnvironment = false
    }

    func enableLiveCapturePermissions() async {
        guard !isEnablingCapturePermission else { return }
        isEnablingCapturePermission = true
        permissionStatusMessage = nil
        permissionErrorMessage = nil

        let result = await CapturePermissionManager.enableLiveCapture(
            hasChmodBPF: binaries.hasChmodBPFInstalled
        )
        await refreshEnvironmentAsync()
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
}
