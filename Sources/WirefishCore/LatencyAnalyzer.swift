import Foundation

public enum LatencyPhaseKind: String, Sendable, Hashable, CaseIterable {
    case dnsLookup
    case tcpConnect
    case tlsHandshake
    case firstResponse

    public var title: String {
        switch self {
        case .dnsLookup: return "DNS Lookup"
        case .tcpConnect: return "TCP Connect"
        case .tlsHandshake: return "TLS Handshake"
        case .firstResponse: return "First Reply"
        }
    }

    public var slowThresholdMs: Double {
        switch self {
        case .dnsLookup: return 100
        case .tcpConnect: return 150
        case .tlsHandshake: return 250
        case .firstResponse: return 300
        }
    }

    public var symbolName: String {
        switch self {
        case .dnsLookup: return "magnifyingglass"
        case .tcpConnect: return "link"
        case .tlsHandshake: return "lock.shield"
        case .firstResponse: return "arrow.down.circle"
        }
    }
}

public struct LatencyPhase: Sendable, Hashable, Identifiable {
    public var id: String { kind.rawValue }
    public let kind: LatencyPhaseKind
    public let title: String
    public let durationMs: Double
    public let offsetMs: Double
    public let packetNumbers: [Int]
    public let isSlow: Bool
    public let isBottleneck: Bool
    public let detail: String

    public init(
        kind: LatencyPhaseKind,
        title: String? = nil,
        durationMs: Double,
        offsetMs: Double,
        packetNumbers: [Int],
        isSlow: Bool,
        isBottleneck: Bool,
        detail: String
    ) {
        self.kind = kind
        self.title = title ?? kind.title
        self.durationMs = max(0, durationMs)
        self.offsetMs = max(0, offsetMs)
        self.packetNumbers = packetNumbers
        self.isSlow = isSlow
        self.isBottleneck = isBottleneck
        self.detail = detail
    }
}

public struct LatencyBreakdown: Sendable, Hashable {
    public let phases: [LatencyPhase]
    public let totalMs: Double
    public let bottleneck: LatencyPhase?
    public let plainEnglishVerdict: String

    public init(phases: [LatencyPhase], totalMs: Double, bottleneck: LatencyPhase?, plainEnglishVerdict: String) {
        self.phases = phases
        self.totalMs = totalMs
        self.bottleneck = bottleneck
        self.plainEnglishVerdict = plainEnglishVerdict
    }
}

/// Breaks an `ActivityStory` down into human-readable handshake & response timing phases.
public enum LatencyAnalyzer {
    public static func analyze(story: ActivityStory, allPackets: [PacketSummary]) -> LatencyBreakdown? {
        let storyPacketSet = Set(story.packetNumbers)
        let storyPackets = allPackets
            .filter { storyPacketSet.contains($0.number) }
            .sorted { $0.number < $1.number }

        guard !storyPackets.isEmpty else { return nil }

        struct RawPhase {
            let kind: LatencyPhaseKind
            let start: Double
            let end: Double
            let frames: [Int]
            let detail: String
        }

        var rawPhases: [RawPhase] = []

        // Determine target domain/IP for correlating a preceding DNS lookup.
        let targetDomain = storyPackets.compactMap(\.tlsSNI).first
            ?? storyPackets.compactMap(\.httpHost).first
            ?? storyPackets.compactMap(\.dnsQuery).first
        let targetIPs = Set(storyPackets.compactMap { pkt -> String? in
            if pkt.destinationPort == 80 || pkt.destinationPort == 443 || pkt.destinationPort == 8443 {
                return LocalNetworkContext.normalize(pkt.destination)
            }
            return nil
        })

        // 1. Preceding DNS Lookup (within 5s before story start, if this isn't already a DNS-only story)
        if !story.id.hasPrefix("dns:") && (targetDomain != nil || !targetIPs.isEmpty) {
            let windowStart = story.startTime - 5.0
            let candidateDNS = allPackets.filter { pkt in
                pkt.protocolName.uppercased() == "DNS" &&
                pkt.timeRelative >= windowStart &&
                pkt.timeRelative <= story.startTime + 0.05
            }
            let dnsResp = candidateDNS.last { pkt in
                guard let ans = pkt.dnsAnswer, !ans.isEmpty else { return false }
                let ansIPs = ans.split(separator: ",").map { LocalNetworkContext.normalize(String($0)) }
                if let dom = targetDomain, let q = pkt.dnsQuery, q.caseInsensitiveCompare(dom) == .orderedSame {
                    return true
                }
                return ansIPs.contains(where: { targetIPs.contains($0) })
            }
            if let resp = dnsResp, let qName = resp.dnsQuery {
                let query = candidateDNS.last { pkt in
                    pkt.dnsAnswer == nil &&
                    pkt.timeRelative <= resp.timeRelative &&
                    (pkt.dnsQuery?.caseInsensitiveCompare(qName) == .orderedSame)
                }
                if let q = query, resp.timeRelative >= q.timeRelative {
                    let ms = Int(((resp.timeRelative - q.timeRelative) * 1000).rounded())
                    rawPhases.append(RawPhase(
                        kind: .dnsLookup,
                        start: q.timeRelative,
                        end: resp.timeRelative,
                        frames: [q.number, resp.number],
                        detail: "Resolved \(qName) in \(ms) ms before opening the connection."
                    ))
                }
            }
        }

        // 2. TCP Connect (SYN -> SYN-ACK, or SYN -> ACK)
        if let syn = storyPackets.first(where: {
            let f = ($0.tcpFlags ?? "").uppercased()
            return f.contains("S") && !f.contains("A")
        }) {
            let synAck = storyPackets.first(where: {
                let f = ($0.tcpFlags ?? "").uppercased()
                return $0.number > syn.number && f.contains("S") && f.contains("A")
            })
            let reply = synAck ?? storyPackets.first(where: {
                let f = ($0.tcpFlags ?? "").uppercased()
                return $0.number > syn.number && f.contains("A") && $0.source != syn.source
            })
            if let r = reply, r.timeRelative >= syn.timeRelative {
                let ms = Int(((r.timeRelative - syn.timeRelative) * 1000).rounded())
                rawPhases.append(RawPhase(
                    kind: .tcpConnect,
                    start: syn.timeRelative,
                    end: r.timeRelative,
                    frames: [syn.number, r.number],
                    detail: "TCP handshake (SYN → \(synAck != nil ? "SYN-ACK" : "ACK")) took \(ms) ms."
                ))
            }
        }

        // 3. TLS Handshake (Client Hello / first TLS packet -> next server TLS packet)
        if let clientTLS = storyPackets.first(where: {
            $0.tlsSNI != nil || $0.protocolName.uppercased().contains("TLS")
        }) {
            let serverTLS = storyPackets.first(where: {
                $0.number > clientTLS.number &&
                $0.source != clientTLS.source &&
                ($0.protocolName.uppercased().contains("TLS") || $0.destinationPort == clientTLS.sourcePort)
            })
            if let srv = serverTLS, srv.timeRelative >= clientTLS.timeRelative {
                let ms = Int(((srv.timeRelative - clientTLS.timeRelative) * 1000).rounded())
                rawPhases.append(RawPhase(
                    kind: .tlsHandshake,
                    start: clientTLS.timeRelative,
                    end: srv.timeRelative,
                    frames: [clientTLS.number, srv.number],
                    detail: "Encrypted TLS setup responded in \(ms) ms."
                ))
            }
        }

        // 4. First Data / Server Reply (HTTP request -> HTTP response, or first PSH data -> server reply)
        if let httpReq = storyPackets.first(where: { $0.httpMethod != nil }),
           let httpResp = storyPackets.first(where: { $0.number > httpReq.number && $0.httpStatusCode != nil }),
           httpResp.timeRelative >= httpReq.timeRelative {
            let ms = Int(((httpResp.timeRelative - httpReq.timeRelative) * 1000).rounded())
            rawPhases.append(RawPhase(
                kind: .firstResponse,
                start: httpReq.timeRelative,
                end: httpResp.timeRelative,
                frames: [httpReq.number, httpResp.number],
                detail: "HTTP \(httpReq.httpMethod ?? "request") received status \(httpResp.httpStatusCode ?? 0) in \(ms) ms."
            ))
        } else if let firstDNSQ = storyPackets.first(where: { $0.protocolName.uppercased() == "DNS" && $0.dnsAnswer == nil && $0.dnsRcode == nil }),
                  let firstDNSR = storyPackets.first(where: { $0.number > firstDNSQ.number && $0.protocolName.uppercased() == "DNS" && ($0.dnsAnswer != nil || $0.dnsRcode != nil) }),
                  firstDNSR.timeRelative >= firstDNSQ.timeRelative {
            let ms = Int(((firstDNSR.timeRelative - firstDNSQ.timeRelative) * 1000).rounded())
            rawPhases.append(RawPhase(
                kind: .dnsLookup,
                start: firstDNSQ.timeRelative,
                end: firstDNSR.timeRelative,
                frames: [firstDNSQ.number, firstDNSR.number],
                detail: "DNS server answered in \(ms) ms."
            ))
        } else if let firstPush = storyPackets.first(where: {
            let f = ($0.tcpFlags ?? "").uppercased()
            return f.contains("P") && !$0.protocolName.uppercased().contains("TLS")
        }),
        let srvReply = storyPackets.first(where: {
            $0.number > firstPush.number && $0.source != firstPush.source
        }),
        srvReply.timeRelative >= firstPush.timeRelative {
            let ms = Int(((srvReply.timeRelative - firstPush.timeRelative) * 1000).rounded())
            rawPhases.append(RawPhase(
                kind: .firstResponse,
                start: firstPush.timeRelative,
                end: srvReply.timeRelative,
                frames: [firstPush.number, srvReply.number],
                detail: "First server reply arrived in \(ms) ms."
            ))
        }

        guard !rawPhases.isEmpty else { return nil }

        let baseline = rawPhases.map(\.start).min() ?? story.startTime
        let durations = rawPhases.map { ($0.end - $0.start) * 1000.0 }
        let longestIdx = durations.enumerated().max(by: { $0.element < $1.element })?.offset ?? 0

        let phases: [LatencyPhase] = rawPhases.enumerated().map { idx, rp in
            let durMs = max(0, (rp.end - rp.start) * 1000.0)
            let offMs = max(0, (rp.start - baseline) * 1000.0)
            let isSlow = durMs > rp.kind.slowThresholdMs
            let isBottleneck = idx == longestIdx && rawPhases.count > 1 || isSlow
            return LatencyPhase(
                kind: rp.kind,
                durationMs: durMs,
                offsetMs: offMs,
                packetNumbers: rp.frames,
                isSlow: isSlow,
                isBottleneck: isBottleneck,
                detail: rp.detail
            )
        }

        let totalMs = max(
            durations.reduce(0, +),
            ((rawPhases.map(\.end).max() ?? baseline) - baseline) * 1000.0
        )
        let bottleneck = phases.max(by: { $0.durationMs < $1.durationMs })
        let verdict: String
        if let bn = bottleneck, bn.isSlow {
            verdict = "Slowest step: \(bn.title) (\(Int(bn.durationMs.rounded())) ms) — likely bottleneck."
        } else if let bn = bottleneck, phases.count > 1 {
            verdict = "All steps look fast (total \(Int(totalMs.rounded())) ms; longest: \(bn.title) at \(Int(bn.durationMs.rounded())) ms)."
        } else {
            verdict = "Measured timing: \(Int(totalMs.rounded())) ms."
        }

        return LatencyBreakdown(
            phases: phases,
            totalMs: totalMs,
            bottleneck: bottleneck,
            plainEnglishVerdict: verdict
        )
    }
}
