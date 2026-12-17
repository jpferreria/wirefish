import AppKit
import Foundation
import Observation
import UniformTypeIdentifiers
import WirefishCore

public enum WirefishViewMode: String, CaseIterable, Identifiable {
    case stories = "Activity Stories"
    case packets = "Packet List"

    public var id: String { rawValue }
}

@MainActor
@Observable
final class AppState {
    // Environment & Services
    var binaries = WiresharkToolchain.detect()
    var interfaces: [NetworkInterface] = []
    var selectedInterfaceID: String?
    var showAllInterfaces = false

    private let explainer = OfflineExplanationEngine()
    private let grouper = FlowGrouper()
    private let captureManager = LiveCaptureManager()
    private var sharkd: SharkdClient?
    private var sharkdLoadedFileURL: URL?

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
    private var processByPort: [Int: String] = [:]

    // Filtering & Navigation
    var viewMode: WirefishViewMode = .stories
    var activePreset: FilterPreset = .all
    var searchText = ""
    var showProFilterBar = false
    var proDisplayFilter = ""
    var proFilterValidationError: String?
    var proFilteredPacketNumbers: Set<Int>?

    // Selection & Inspector
    var selectedStoryID: String?
    var selectedPacketID: Int?
    var selectedPacketDetail: PacketDetail?
    var isLoadingDetail = false
    var selectedByteRange: Range<Int>?

    // Sheets & Popovers
    var showSetupSheet = false
    var followStreamResult: FollowStreamResult?
    var followStreamError: String?

    private var liveTask: Task<Void, Never>?
    private var processPollTask: Task<Void, Never>?
    private var detailTask: Task<Void, Never>?
    private var filterDebounceTask: Task<Void, Never>?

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
            if let allowed = proFilteredPacketNumbers, !allowed.contains(packet.number) {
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
        refreshEnvironment()
    }

    func refreshEnvironment() {
        let detected = WiresharkToolchain.detect()
        self.binaries = detected
        let list = WiresharkToolchain.listInterfaces(binaries: detected)
        self.interfaces = list
        if selectedInterfaceID == nil || !list.contains(where: { $0.id == selectedInterfaceID }) {
            selectedInterfaceID = list.first(where: \.isDefault)?.id ?? list.first?.id
        }
        if sharkd == nil, let sharkdURL = detected.sharkdURL {
            sharkd = SharkdClient(binaryURL: sharkdURL)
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
        searchText = ""
        proDisplayFilter = ""
        proFilteredPacketNumbers = nil
        proFilterValidationError = nil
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

    func loadInteractiveDemo() async {
        let demoDir = FileManager.default.temporaryDirectory.appendingPathComponent("WirefishDemo", isDirectory: true)
        let demoURL = demoDir.appendingPathComponent("wirefish-interactive-demo.pcap")
        do {
            try DemoPcapGenerator.generateDemoCapture(at: demoURL)
            await openCaptureFile(demoURL, customTitle: "Interactive Demo Capture")
        } catch {
            errorBanner = "Could not create demo capture: \(error.localizedDescription)"
        }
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
        hasSession = true
        sessionTitle = customTitle ?? url.lastPathComponent
        activeFileURL = url
        selectedPacketID = nil
        selectedStoryID = nil
        selectedPacketDetail = nil
        selectedByteRange = nil
        proFilteredPacketNumbers = nil

        do {
            let extracted = try await TsharkFieldExtractor.extractFile(tsharkURL: tsharkURL, fileURL: url)
            rawPackets = extracted
            rebuildEnrichedState()
            if let sharkd {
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

    func startLiveCapture() async {
        refreshEnvironment()
        guard binaries.isLiveCaptureReady else {
            showSetupSheet = true
            return
        }
        guard let iface = selectedInterface else {
            errorBanner = "No network interface is selected."
            return
        }

        await stopLiveCaptureIfRunning()
        errorBanner = nil
        hasSession = true
        isCapturing = true
        sessionTitle = "Live: \(iface.displayName) (\(iface.deviceName))"
        rawPackets = []
        packets = []
        stories = []
        selectedPacketID = nil
        selectedStoryID = nil
        selectedPacketDetail = nil
        sharkdLoadedFileURL = nil
        proFilteredPacketNumbers = nil

        do {
            let (fileURL, stream) = try await captureManager.startLiveCapture(interface: iface, binaries: binaries)
            activeFileURL = fileURL
            statusMessage = "Listening on \(iface.displayName)…"

            processPollTask = Task { [weak self] in
                while !Task.isCancelled {
                    let snapshot = await ProcessAttribution.snapshotProcessByPort()
                    await MainActor.run {
                        self?.processByPort = snapshot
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
        rawPackets.append(contentsOf: batch)
        // Keep up to 10,000 live packets in memory for smooth UI responsiveness.
        if rawPackets.count > 10_000 {
            rawPackets.removeFirst(rawPackets.count - 10_000)
        }
        rebuildEnrichedState()
        statusMessage = "Capturing · \(packets.count) packets"
    }

    private func rebuildEnrichedState() {
        packets = grouper.enrich(packets: rawPackets, processByPort: processByPort)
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
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)

        if trimmed.isEmpty {
            proFilterValidationError = nil
            proFilteredPacketNumbers = nil
            return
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

    func applySuggestedFilter(_ filter: String) {
        showProFilterBar = true
        activePreset = .all
        searchText = ""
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
}
