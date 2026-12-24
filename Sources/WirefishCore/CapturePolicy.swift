import Foundation

/// Ring-buffer limits and automatic stop triggers for long-running live captures.
public struct CaptureLimits: Sendable, Hashable, Codable {
    public var maxMemoryPackets: Int
    public var maxCaptureFileMB: Int
    public var autoStopOnTCPReset: Bool
    public var autoStopOnHTTP5xx: Bool
    public var autoStopOnHighSecurityAlert: Bool
    public var autoStopAfterPackets: Int

    public init(
        maxMemoryPackets: Int = 10_000,
        maxCaptureFileMB: Int = 50,
        autoStopOnTCPReset: Bool = false,
        autoStopOnHTTP5xx: Bool = false,
        autoStopOnHighSecurityAlert: Bool = false,
        autoStopAfterPackets: Int = 0
    ) {
        self.maxMemoryPackets = maxMemoryPackets
        self.maxCaptureFileMB = maxCaptureFileMB
        self.autoStopOnTCPReset = autoStopOnTCPReset
        self.autoStopOnHTTP5xx = autoStopOnHTTP5xx
        self.autoStopOnHighSecurityAlert = autoStopOnHighSecurityAlert
        self.autoStopAfterPackets = autoStopAfterPackets
    }
}

public struct AutoStopTriggerMatch: Sendable, Hashable {
    public let reason: String
    public let frameNumber: Int?

    public init(reason: String, frameNumber: Int? = nil) {
        self.reason = reason
        self.frameNumber = frameNumber
    }
}

public enum CaptureAutoStopEvaluator {
    public static func evaluate(
        newPackets: [PacketSummary],
        newAlerts: [SecurityAlert],
        totalCapturedCount: Int,
        limits: CaptureLimits
    ) -> AutoStopTriggerMatch? {
        if limits.autoStopOnHighSecurityAlert,
           let highAlert = newAlerts.first(where: { $0.severity == .high }) {
            return AutoStopTriggerMatch(
                reason: "Auto-stopped on High-Risk alert: \(highAlert.title)",
                frameNumber: highAlert.packetNumbers.first
            )
        }

        if limits.autoStopOnHTTP5xx,
           let errPkt = newPackets.first(where: { ($0.httpStatusCode ?? 0) >= 500 }) {
            return AutoStopTriggerMatch(
                reason: "Auto-stopped on HTTP \(errPkt.httpStatusCode ?? 500) response (packet #\(errPkt.number))",
                frameNumber: errPkt.number
            )
        }

        if limits.autoStopOnTCPReset,
           let rstPkt = newPackets.first(where: { ($0.tcpFlags ?? "").uppercased().contains("R") }) {
            return AutoStopTriggerMatch(
                reason: "Auto-stopped on TCP Reset (packet #\(rstPkt.number))",
                frameNumber: rstPkt.number
            )
        }

        if limits.autoStopAfterPackets > 0 && totalCapturedCount >= limits.autoStopAfterPackets {
            return AutoStopTriggerMatch(
                reason: "Auto-stopped after reaching \(limits.autoStopAfterPackets) packet limit",
                frameNumber: newPackets.last?.number
            )
        }

        return nil
    }
}
