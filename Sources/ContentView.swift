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
                        Text("…")
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if finished {
                        Text("[*] Done. No triggers won — needs device iteration (heap grooming on real Apple TV).")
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
            log("[*] tvOS 27.3 beta auto-exploit starting…")
            DispatchQueue.global(qos: .userInitiated).async {
                run_all_exploits()
                DispatchQueue.main.async {
                    running = false
                    finished = true
                    log("[*] Exploit attempts finished")
                }
            }
            // Таймаут на случай, если триггеры зависнут
            DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
                if running {
                    running = false
                    finished = true
                    log("[!] Timeout 30s — triggers still running, stopping")
                }
            }
        }
    }
}