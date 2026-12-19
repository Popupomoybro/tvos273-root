import SwiftUI

@_silgen_name("run_all_exploits")
func run_all_exploits()

@_silgen_name("tvos_log")
func tvos_log(_ message: UnsafePointer<CChar>)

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
            if logs.count > 300 {
                logs.removeFirst(logs.count - 300)
            }
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(logs) { entry in
                        Text(entry.text)
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(entry.text.hasPrefix("[+]") || entry.text.hasPrefix("PANIC") ? .green : (entry.text.hasPrefix("[-]") || entry.text.hasPrefix("[!]") ? .yellow : .white))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.disabled)
                    }
                    if running {
                        Text(">>> exploits running — no timeout, wait for kernel panic <<<")
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.yellow)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if finished {
                        Text("[!] Session ended — copy /tmp/tvos_exploit.log from device")
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(.orange)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding()
            }
            .navigationTitle("tvOS 27.3 Root Logs")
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
                    log("[!] If device panicked — check Xcode Device Logs on your Mac")
                }
            }
        }
    }
}

// Экспортируем для вызова из C
@_silgen_name("tvos_log_swift")
func tvos_log_swift(_ message: UnsafePointer<CChar>) {
    let s = String(cString: message)
    log(s)
}