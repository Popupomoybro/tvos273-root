import SwiftUI

@_silgen_name("run_all_exploits")
func run_all_exploits()

struct ContentView: View {
    @State private var status = "Starting exploit..."

    var body: some View {
        VStack(spacing: 20) {
            Text("tvOS 27.3 Root")
                .font(.largeTitle)
                .fontWeight(.bold)
            Text(status)
                .font(.headline)
                .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear {
            status = "Running triggers..."
            run_all_exploits()
            status = "Exploit attempts finished"
        }
    }
}