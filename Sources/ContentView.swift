import SwiftUI

@_silgen_name("run_all_exploits")
func run_all_exploits()

@_silgen_name("tvos_log")
func tvos_log(_ message: UnsafePointer<CChar>)

struct LogEntry: Identifiable {
    let id = UUID()
    let text: String
}

class LogStore: ObservableObject {
    @Published var logs: [LogEntry] = []
    static let shared = LogStore()
    func addLog(_ text: String) {
        logs.append(LogEntry(text: text))
        if logs.count > 500 { logs.removeFirst(logs.count - 500) }
    }
}

@_silgen_name("tvos_log_swift")
func tvos_log_swift(_ message: UnsafePointer<CChar>) {
    let s = String(cString: message)
    LogStore.shared.addLog(s)
}

struct ContentView: View {
    @StateObject private var store = LogStore.shared
    @State private var running = false
    @State private var finished = false

    var body: some View {
        NavigationStack {
            List(store.logs) { entry in
                Text(entry.text)
                    .font(.system(.body, design: .monospaced))
                    .foregroundColor(entry.text.hasPrefix("[+]") || entry.text.hasPrefix("PANIC") ? .green : (entry.text.hasPrefix("[-]") || entry.text.hasPrefix("[!]") ? .yellow : .white))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .listRowBackground(Color.black.opacity(0.05))
            }
            .listStyle(.plain)
            .overlay {
                if running {
                    Text(">>> exploits running — no timeout, wait for kernel panic <<<")
                        .font(.system(.body, design: .monospaced))
                        .foregroundColor(.yellow)
                        .padding()
                        .background(Color.black.opacity(0.6))
                        .cornerRadius(8)
                }
                if finished {
                    Text("[!] Session ended — copy /tmp/tvos_exploit.log from device")
                        .font(.system(.body, design: .monospaced))
                        .foregroundColor(.orange)
                        .padding()
                        .background(Color.black.opacity(0.6))
                        .cornerRadius(8)
                }
            }
            .navigationTitle("tvOS 27.3 Root Logs")
        }
        .onAppear {
            running = true
            LogStore.shared.addLog("[*] tvOS 27.3 beta 24K5286g — Apple TV 4K 3gen (T8110)")
            LogStore.shared.addLog("[*] Auto-exploit starting… nothing to tap")
            DispatchQueue.global(qos: .userInitiated).async {
                run_all_exploits()
                DispatchQueue.main.async {
                    running = false
                    finished = true
                    LogStore.shared.addLog("[*] Exploit session ended")
                    LogStore.shared.addLog("[!] If device panicked — check Xcode Device Logs on your Mac")
                }
            }
        }
    }
}