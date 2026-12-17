import AppKit
import NetworkExtension
import SwiftUI

extension ContainerController {
    @MainActor @objc func editNetworkRules(_: Any?) {
        guard let session = activeManager?.connection as? NETunnelProviderSession,
            session.status == .connected
        else {
            showProviderInactiveAlert(action: "Edit Network Rules")
            return
        }

        NSApp.activate(ignoringOtherApps: true)
        if let window = ruleEditor, window.isVisible {
            window.makeKeyAndOrderFront(nil)
            return
        }

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 740, height: 500),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered, defer: false)
        window.title = "Network Rules"
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: NetworkRuleEditor(session: session) {
            [weak window] in window?.close()
        })
        window.contentMinSize = NSSize(width: 680, height: 360)
        window.center()
        ruleEditor = window
        window.makeKeyAndOrderFront(nil)
    }
}

private struct NetworkRule: Codable, Identifiable, Equatable {
    var id = UUID()
    var exclude = true
    var transport = "Any"
    var network = ""
    var port = ""

    enum CodingKeys: String, CodingKey {
        case exclude, transport, network, port
    }
}

private struct NetworkRuleEditor: View {
    private struct Request: Encodable {
        let op: String
        let rules: [NetworkRule]?
    }

    private struct Reply: Decodable {
        let rules: [NetworkRule]?
        let startup: [NetworkRule]?
        let error: String?
    }

    let session: NETunnelProviderSession
    let close: () -> Void
    @State private var draft: [NetworkRule] = []
    @State private var saved: [NetworkRule] = []
    @State private var startup: [NetworkRule] = []
    @State private var busy = false
    @State private var failure: String?
    @State private var applied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Session rules", systemImage: "network").font(.title2.bold())
                Spacer()
                Button("Restore Defaults") { draft = startup }
                    .disabled(startup.isEmpty)
                    .help("Load the startup rules into the editor. Save to apply them.")
            }
            Text("Exclusions take priority. Use * for any destination and leave the port blank for all ports.")
                .foregroundColor(.secondary)
            HStack(spacing: 10) {
                Text("#").frame(width: 24)
                Text("Action").frame(width: 116, alignment: .leading)
                Text("Protocol").frame(width: 96, alignment: .leading)
                Text("Destination").frame(maxWidth: .infinity, alignment: .leading)
                Text("Port").frame(width: 80, alignment: .leading)
                Spacer().frame(width: 28)
            }
            .font(.subheadline.bold())
            .foregroundColor(.secondary)
            .padding(.horizontal, 12)

            ScrollViewReader { reader in
                VStack(spacing: 12) {
                    ScrollView {
                        VStack(spacing: 0) {
                            ForEach($draft) { $rule in
                                row($rule).id(rule.id)
                                Divider()
                            }
                            if draft.isEmpty && !busy {
                                Text("Add an include rule to select traffic for the proxy.")
                                    .foregroundColor(.secondary).padding()
                            }
                        }
                    }
                    .background(Color(nsColor: .controlBackgroundColor))
                    .cornerRadius(8)
                    HStack {
                        Button {
                            let rule = NetworkRule()
                            draft.append(rule)
                            DispatchQueue.main.async { reader.scrollTo(rule.id, anchor: .bottom) }
                        } label: {
                            Label("Add Rule", systemImage: "plus")
                        }
                        .disabled(saved.isEmpty)
                        Spacer()
                        Text("Restarting the proxy restores the startup rules.")
                            .font(.callout).foregroundColor(.secondary)
                    }
                }
            }

            Divider()
            HStack {
                if busy {
                    ProgressView().controlSize(.small)
                    Text(saved.isEmpty ? "Loading rules…" : "Applying rules…")
                } else if let failure {
                    Text(failure).foregroundColor(.red).fixedSize(horizontal: false, vertical: true)
                } else if draft != saved {
                    Text("Unsaved changes").foregroundColor(.secondary)
                } else if applied {
                    Label("Rules applied", systemImage: "checkmark.circle.fill").foregroundColor(.green)
                }
                Spacer()
                if saved.isEmpty {
                    Button("Reload") { send(nil) }
                }
                Button(draft == saved ? "Close" : "Cancel", action: close)
                    .keyboardShortcut(.cancelAction)
                Button("Save") { send(draft) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(draft == saved || saved.isEmpty)
            }
        }
        .padding(20)
        .disabled(busy)
        .onAppear { send(nil) }
        .onChange(of: draft) { _ in failure = nil }
    }

    private func row(_ binding: Binding<NetworkRule>) -> some View {
        let rule = binding.wrappedValue
        return HStack(spacing: 10) {
            Text(String((draft.firstIndex { $0.id == rule.id } ?? 0) + 1))
                .monospacedDigit().foregroundColor(.secondary).frame(width: 24)
            Picker("Action", selection: binding.exclude) {
                Text("Include").tag(false)
                Text("Exclude").tag(true)
            }.labelsHidden().frame(width: 116)
            Picker("Protocol", selection: binding.transport) {
                ForEach(["Any", "TCP", "UDP"], id: \.self) { Text($0) }
            }.labelsHidden().frame(width: 96)
            TextField("IP address, CIDR or *", text: binding.network)
                .accessibilityLabel("Destination")
            TextField("Any", text: binding.port).frame(width: 80)
                .accessibilityLabel("Remote port")
                .help("Ports 1–65535 except 53")
            Button { draft.removeAll { $0.id == rule.id } } label: {
                Image(systemName: "minus.circle").frame(width: 28)
            }
            .buttonStyle(.borderless)
            .help("Remove rule")
            .accessibilityLabel("Remove rule")
        }
        .padding(.horizontal, 12).padding(.vertical, 7)
    }

    private func send(_ rules: [NetworkRule]?) {
        busy = true
        failure = nil
        do {
            let request = Request(op: rules == nil ? "get-rules" : "replace-rules", rules: rules)
            let data = try JSONEncoder().encode(request)
            try session.sendProviderMessage(data) { response in
                DispatchQueue.main.async {
                    busy = false
                    guard let response, let reply = try? JSONDecoder().decode(Reply.self, from: response)
                    else {
                        failure = "No confirmation. Reopen Network Rules to check the active list."
                        return
                    }
                    guard let current = reply.rules, let defaults = reply.startup else {
                        failure = reply.error ?? "Could not load network rules."
                        return
                    }
                    startup = defaults
                    saved = current
                    draft = current
                    applied = rules != nil
                }
            }
        } catch {
            busy = false
            failure = error.localizedDescription
        }
    }
}
