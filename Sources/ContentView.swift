import SwiftUI

@_silgen_name("run_vnode_trigger")
func run_vnode_trigger()

@_silgen_name("run_vnode_hot_trigger")
func run_vnode_hot_trigger()

@_silgen_name("run_vmo_trigger")
func run_vmo_trigger()

@_silgen_name("run_upl_trigger")
func run_upl_trigger()

@_silgen_name("run_phystokv_trigger")
func run_phystokv_trigger()

@_silgen_name("run_iokit_trigger")
func run_iokit_trigger()

struct LogEntry: Identifiable {
    let id = UUID()
    let text: String
}

class LogStore: ObservableObject {
    @Published var logs: [LogEntry] = []
    static let shared = LogStore()
    func addLog(_ text: String) {
        DispatchQueue.main.async {
            self.logs.append(LogEntry(text: text))
            if self.logs.count > 500 {
                self.logs.removeFirst(self.logs.count - 500)
            }
        }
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
            List {
                Section {
                    Text("Build: 24K5286g\nDevice: AppleTV14,1 (T8110)\nKernel: Darwin 27.3.0")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Section("Векторы рутирования") {
                    Button {
                        LogStore.shared.addLog("[V1] vnode link-lock UAF (CVE-2026-132409) — start")
                        run_vnode_trigger()
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("V1. Vnode link-lock UAF")
                                .font(.headline)
                            Text("Живой в 24K5286g. Маркер фикса отсутствует.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(Color.black.opacity(0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                    .focusable(true)

                    Button {
                        LogStore.shared.addLog("[V1b] HotLink x Suspend — start")
                        run_vnode_hot_trigger()
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("V1b. HotLink × Suspend (targeted)")
                                .font(.headline)
                            Text("Точечная механика fix-диффа: 1 hot inode + 1024 hardlinks, clonefile-suspend поверх link-lock.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(Color.black.opacity(0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                    .focusable(true)

                    Button {
                        LogStore.shared.addLog("[V2] vmo-snapshot UAF — start")
                        run_vmo_trigger()
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("V2. Vmo-snapshot UAF")
                                .font(.headline)
                            Text("clonefile + ftruncate + stale-size mmap fault")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(Color.black.opacity(0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                    .focusable(true)

                    Button {
                        LogStore.shared.addLog("[V3] UPL retype UAF — start")
                        run_upl_trigger()
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("V3. UPL retype UAF")
                                .font(.headline)
                            Text("vm_upl_sk_retype_back kalloc_type confusion")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(Color.black.opacity(0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                    .focusable(true)

                    Button {
                        LogStore.shared.addLog("[V4] phystokv_reason — start")
                        run_phystokv_trigger()
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("V4. phystokv_reason probe")
                                .font(.headline)
                            Text("Физический→виртуальный перенос страниц")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(Color.black.opacity(0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                    .focusable(true)

                    Button {
                        LogStore.shared.addLog("[V5] IOKit sweep — start")
                        run_iokit_trigger()
                    } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("V5. IOKit user-client sweep")
                                .font(.headline)
                            Text("AGXAcceleratorG14P, AppleAVE2UserClient, IOSurfaceRoot")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                        .background(Color.black.opacity(0.08))
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                    .focusable(true)
                }

                Section("Логи") {
                    ForEach(store.logs) { entry in
                        Text(entry.text)
                            .font(.system(.body, design: .monospaced))
                            .foregroundColor(entry.text.hasPrefix("[+]") || entry.text.hasPrefix("PANIC") ? .green : (entry.text.hasPrefix("[-]") || entry.text.hasPrefix("[!]") ? .yellow : .white))
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .navigationTitle("tvOS 27.3 Root")
        }
        .onAppear {
            LogStore.shared.addLog("[*] tvOS 27.3 beta 24K5286g — Apple TV 4K 3gen (T8110)")
            LogStore.shared.addLog("[*] Kernel: Darwin 27.3.0, xnu-13432.60.57~13")
            LogStore.shared.addLog("[*] Выберите вектор для запуска")
        }
    }
}