import AppKit
import SwiftUI
import WirefishCore

struct AITraceProxySheet: View {
    @Bindable var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var portText = "8899"
    @State private var copiedTitle: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Local AI Trace Proxy", systemImage: "bolt.horizontal.circle")
                    .font(.title2.bold())
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }

            Text("Many cloud AI SDKs ignore `SSLKEYLOGFILE`. Route them through this loopback-only (`127.0.0.1`) proxy to inspect exact Gemini, OpenAI, Anthropic, and Ollama model names, tool calls, latency, and errors — without TLS certificates or storing API keys.")
                .font(.callout)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(state.isAIProxyRunning ? Color.green : Color.secondary)
                        .frame(width: 9, height: 9)
                    Text(state.isAIProxyRunning ? "Running on 127.0.0.1:\(state.aiProxyPort)" : "Stopped")
                        .font(.callout.weight(.semibold))
                }

                Spacer()

                Text("Port:")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("8899", text: $portText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 72)
                    .disabled(state.isAIProxyRunning)

                Button(state.isAIProxyRunning ? "Stop Proxy" : "Start Proxy") {
                    Task {
                        if state.isAIProxyRunning {
                            await state.stopAIProxy()
                        } else {
                            let parsed = UInt16(portText.trimmingCharacters(in: .whitespaces)) ?? 8899
                            await state.startAIProxy(port: parsed)
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(state.isAIProxyRunning ? .red : .accentColor)
            }
            .padding(12)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))

            if let err = state.aiProxyError {
                Label(err, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("Environment Variables (Copy & Run)")
                    .font(.headline)

                let port = state.isAIProxyRunning ? state.aiProxyPort : (UInt16(portText) ?? 8899)
                ForEach(AITraceProxyServer.envSnippets(port: port), id: \.title) { item in
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .font(.caption.weight(.semibold))
                            Text(item.command)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        Spacer()
                        Button(copiedTitle == item.title ? "Copied!" : "Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(item.command, forType: .string)
                            copiedTitle = item.title
                        }
                        .controlSize(.small)
                    }
                    .padding(8)
                    .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                }
            }

            HStack {
                Image(systemName: "lock.shield.fill")
                    .foregroundStyle(.green)
                Text("API keys & auth headers are forwarded upstream and never logged or saved.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(state.proxyAIEvents.count) event(s) captured")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(20)
        .frame(width: 590)
        .onAppear {
            portText = String(state.aiProxyPort)
        }
    }
}
