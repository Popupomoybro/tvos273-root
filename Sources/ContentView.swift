import SwiftUI

@_silgen_name("run_all_exploits")
func run_all_exploits()

struct LogEntry: Identifiable {
    let id = UUID()
    let text: String
}

struct ContentView: View {
    @State private var logs: [LogEntry] = []
    @State private var running = false
    @State private var finished = false

    private func log(_ text: String) {
        DispatchQueue.main.async {
            logs.append(LogEntry(text: text))
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 4) {
                    ForEach(logs) { entry in
                        Text(entry.text)
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.green)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if running {
                        Text("…working…")
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.yellow)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if finished {
                        Text("[!] Session ended. Check panic log if device rebooted.")
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.yellow)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding()
            }
            .navigationTitle("tvOS 27.3 Root")
        }
        .onAppear {
            running = true
            log("[*] tvOS 27.3 beta 24K5286g — Apple TV 4K 3gen (T8110)")
            log("[*] Auto-exploit starting… nothing to tap")
            DispatchQueue.global(qos: .userInitiated).async {
                run_all_exploits()
                DispatchQueue.main.async {
                    running = false
                    finished = true
                    log("[*] Exploit session ended")
                }
            }
        }
    }
}