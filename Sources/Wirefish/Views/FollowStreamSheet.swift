import SwiftUI
import WirefishCore

struct FollowStreamSheet: View {
    let result: FollowStreamResult
    var onAskAI: (() -> Void)?
    @Environment(\.dismiss) private var dismiss
    @State private var showHex = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(result.protocolName) Conversation")
                        .font(.title2.bold())
                    Text("\(result.clientLabel)  ↔  \(result.serverLabel)")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Toggle("Show Hex", isOn: $showHex)
                    .toggleStyle(.switch)
                    .controlSize(.small)

                if let onAskAI {
                    Button {
                        dismiss()
                        onAskAI()
                    } label: {
                        Label("Ask AI…", systemImage: "sparkles")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                Button("Done") {
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            }

            Divider()

            if result.chunks.isEmpty {
                ContentUnavailableView(
                    "No Payload Data",
                    systemImage: "bubble.left.and.bubble.right",
                    description: Text("This stream only contained connection setup/control packets without application data.")
                )
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(result.chunks) { chunk in
                            HStack {
                                if !chunk.isFromClient {
                                    Spacer(minLength: 40)
                                }
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 6) {
                                        Text(chunk.isFromClient ? "Sent (\(result.clientLabel))" : "Received (\(result.serverLabel))")
                                            .font(.caption2.weight(.semibold))
                                        Text("· Packet #\(chunk.frameNumber)")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }

                                    Text(showHex ? hexText(chunk.rawData) : chunk.text)
                                        .font(.system(.caption, design: .monospaced))
                                        .textSelection(.enabled)
                                }
                                .padding(10)
                                .background(
                                    chunk.isFromClient ? Color.accentColor.opacity(0.14) : Color(nsColor: .controlBackgroundColor),
                                    in: RoundedRectangle(cornerRadius: 10)
                                )
                                if chunk.isFromClient {
                                    Spacer(minLength: 40)
                                }
                            }
                        }
                    }
                    .padding(4)
                }
            }
        }
        .padding(18)
        .frame(width: 680, height: 500)
    }

    private func hexText(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined(separator: " ")
    }
}
