import SwiftUI
import WirefishCore

struct CaptureOptionsSheet: View {
    @Bindable var state: AppState
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Label("Ring Buffer & Auto-Stop", systemImage: "slider.horizontal.3")
                        .font(.title2.bold())
                    Text("Keep long captures lean and automatically pause when an issue happens.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }

            Form {
                Section("Ring Buffer Limits") {
                    Picker("In-Memory Packet Cap", selection: $state.captureLimits.maxMemoryPackets) {
                        Text("5,000 packets").tag(5_000)
                        Text("10,000 packets").tag(10_000)
                        Text("25,000 packets").tag(25_000)
                        Text("50,000 packets").tag(50_000)
                    }

                    Picker("Max Capture File Size", selection: $state.captureLimits.maxCaptureFileMB) {
                        Text("25 MB").tag(25)
                        Text("50 MB").tag(50)
                        Text("100 MB").tag(100)
                        Text("Unlimited").tag(0)
                    }

                    Text("When the disk file cap is reached, live UI streaming continues while stopping further disk growth.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Section("Auto-Stop Triggers (Live Capture)") {
                    Toggle("Auto-pause on TCP Reset (RST)", isOn: $state.captureLimits.autoStopOnTCPReset)
                    Toggle("Auto-pause on HTTP 5xx Server Error", isOn: $state.captureLimits.autoStopOnHTTP5xx)
                    Toggle("Auto-pause on High-Risk Security Alert", isOn: $state.captureLimits.autoStopOnHighSecurityAlert)

                    Picker("Stop after packet count", selection: $state.captureLimits.autoStopAfterPackets) {
                        Text("Off (Continuous)").tag(0)
                        Text("500 packets").tag(500)
                        Text("2,000 packets").tag(2_000)
                        Text("5,000 packets").tag(5_000)
                    }
                }
            }
            .formStyle(.grouped)
            .onChange(of: state.captureLimits) { _, _ in
                state.saveCaptureLimits()
            }
        }
        .padding(18)
        .frame(width: 520, height: 420)
    }
}
