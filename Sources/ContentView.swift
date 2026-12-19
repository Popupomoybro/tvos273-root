import SwiftUI

struct ContentView: View {
    @State private var status = "Starting exploit..."
    @State private var done = false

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
            runExploits()
        }
    }

    private func runExploits() {
        status = "Running triggers..."
        ExploitRunner.runAllExploits()
        status = "Exploit attempts finished"
        done = true
    }
}