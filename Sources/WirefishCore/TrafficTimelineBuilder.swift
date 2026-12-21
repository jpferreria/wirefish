import Foundation

/// A single time slice in the rolling traffic & problem sparkline bar.
public struct TimelineBucket: Sendable, Hashable, Identifiable {
    public let id: Int
    public let startTime: Double
    public let endTime: Double
    public let packetCount: Int
    public let problemCount: Int
    public let byteCount: Int

    public init(
        id: Int,
        startTime: Double,
        endTime: Double,
        packetCount: Int,
        problemCount: Int,
        byteCount: Int
    ) {
        self.id = id
        self.startTime = startTime
        self.endTime = endTime
        self.packetCount = packetCount
        self.problemCount = problemCount
        self.byteCount = byteCount
    }
}

/// Time-bucketed summary used to draw the interactive traffic sparkline.
public struct TrafficTimeline: Sendable, Hashable {
    public let buckets: [TimelineBucket]
    public let minTime: Double
    public let maxTime: Double
    public let maxPacketCount: Int

    public init(buckets: [TimelineBucket], minTime: Double, maxTime: Double, maxPacketCount: Int) {
        self.buckets = buckets
        self.minTime = minTime
        self.maxTime = maxTime
        self.maxPacketCount = maxPacketCount
    }

    public static let empty = TrafficTimeline(buckets: [], minTime: 0, maxTime: 0, maxPacketCount: 0)
}

public enum TrafficTimelineBuilder {
    public static func build(from packets: [PacketSummary], targetBucketCount: Int = 48) -> TrafficTimeline {
        guard !packets.isEmpty, targetBucketCount > 0 else {
            return .empty
        }

        let times = packets.map(\.timeRelative)
        let minTime = times.min() ?? 0
        let rawMax = times.max() ?? minTime
        let span = max(rawMax - minTime, 0.001)
        let maxTime = minTime + span
        let bucketCount = max(1, targetBucketCount)
        let step = span / Double(bucketCount)

        var counts = [Int](repeating: 0, count: bucketCount)
        var problems = [Int](repeating: 0, count: bucketCount)
        var bytes = [Int](repeating: 0, count: bucketCount)

        for packet in packets {
            let relative = packet.timeRelative - minTime
            let rawIdx = Int(relative / step)
            let idx = min(bucketCount - 1, max(0, rawIdx))
            counts[idx] += 1
            bytes[idx] += packet.length
            if packet.severity == .warning || packet.severity == .error || packet.isRetransmission || packet.isDuplicateAck {
                problems[idx] += 1
            }
        }

        let buckets = (0..<bucketCount).map { idx in
            TimelineBucket(
                id: idx,
                startTime: minTime + Double(idx) * step,
                endTime: minTime + Double(idx + 1) * step,
                packetCount: counts[idx],
                problemCount: problems[idx],
                byteCount: bytes[idx]
            )
        }

        return TrafficTimeline(
            buckets: buckets,
            minTime: minTime,
            maxTime: maxTime,
            maxPacketCount: counts.max() ?? 0
        )
    }
}
