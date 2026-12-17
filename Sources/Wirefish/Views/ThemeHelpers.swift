import SwiftUI
import WirefishCore

extension PacketSeverity {
    var color: Color {
        switch self {
        case .normal: return .green
        case .caution: return .blue
        case .warning: return .orange
        case .error: return .red
        }
    }

    var symbolName: String {
        switch self {
        case .normal: return "checkmark.circle.fill"
        case .caution: return "lock.open.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }
}

enum HexFormatter {
    static func format(_ data: Data, highlightRange: Range<Int>? = nil) -> AttributedString {
        var result = AttributedString()
        let bytes = Array(data)
        let bytesPerRow = 16

        for rowStart in stride(from: 0, to: bytes.count, by: bytesPerRow) {
            let rowEnd = min(rowStart + bytesPerRow, bytes.count)

            var offsetStr = AttributedString(String(format: "%04x  ", rowStart))
            offsetStr.foregroundColor = .secondary
            offsetStr.font = .system(.caption, design: .monospaced)
            result.append(offsetStr)

            // Hex columns
            for i in 0..<bytesPerRow {
                let idx = rowStart + i
                if idx < rowEnd {
                    var token = AttributedString(String(format: "%02x ", bytes[idx]))
                    token.font = .system(.caption, design: .monospaced)
                    if let highlightRange, highlightRange.contains(idx) {
                        token.backgroundColor = Color.accentColor.opacity(0.28)
                        token.foregroundColor = .primary
                    }
                    result.append(token)
                } else {
                    var pad = AttributedString("   ")
                    pad.font = .system(.caption, design: .monospaced)
                    result.append(pad)
                }
                if i == 7 {
                    var mid = AttributedString(" ")
                    mid.font = .system(.caption, design: .monospaced)
                    result.append(mid)
                }
            }

            var sep = AttributedString(" │")
            sep.foregroundColor = .secondary
            sep.font = .system(.caption, design: .monospaced)
            result.append(sep)

            // ASCII columns
            for idx in rowStart..<rowEnd {
                let b = bytes[idx]
                let ch = (b >= 32 && b <= 126) ? String(UnicodeScalar(b)) : "."
                var asciiToken = AttributedString(ch)
                asciiToken.font = .system(.caption, design: .monospaced)
                if let highlightRange, highlightRange.contains(idx) {
                    asciiToken.backgroundColor = Color.accentColor.opacity(0.28)
                }
                result.append(asciiToken)
            }

            var nl = AttributedString("│\n")
            nl.foregroundColor = .secondary
            nl.font = .system(.caption, design: .monospaced)
            result.append(nl)
        }

        return result
    }
}
