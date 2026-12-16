import SwiftUI

// The same probe runs from the UI, Appium or a simulator launch environment.
@main
struct RamaFP: App {
    @State private var target = ""
    @State private var result = ""
    @State private var running = false
    @State private var launched = false

    var body: some Scene {
        WindowGroup {
            VStack {
                Text("Rama Fingerprinting").font(.title)
                TextField("Collector URL", text: $target)
                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                    .accessibilityIdentifier("target")
                Button("Run URLSession and Alamofire") { run() }
                    .accessibilityIdentifier("run").disabled(running)
                ScrollView {
                    Text(result).accessibilityIdentifier("receipt").accessibilityLabel(result)
                }
            }.padding().onAppear {
                // The view can appear again; only the launch starts the journey.
                if !launched, let url = ProcessInfo.processInfo.environment["RAMA_TARGET"] {
                    launched = true
                    target = url
                    run()
                }
            }
        }
    }

    private func run() {
        running = true
        result = "Running"

        Task {
            defer { running = false }
            do {
                guard let url = URL(string: target), url.host != nil,
                      ["http", "https"].contains(url.scheme) else { throw URLError(.badURL) }
                result = try await collect(url)
            } catch {
                NSLog("Probe failed: %@", error.localizedDescription)
                result = "Failed"
            }
            do {
                try result.write(to: URL.documentsDirectory.appendingPathComponent("receipt.json"),
                                 atomically: true, encoding: .utf8)
            } catch {
                NSLog("Failed to publish receipt: %@", error.localizedDescription)
            }
        }
    }
}
