@_spi(WebSocket) import Alamofire
import Foundation

struct Scenario: Decodable {
    let name, method: String
    let type, body, path: String?
    let headers: [String: String]?
    let count: Int?
}

struct Observation: Codable {
    let client, scenario, protocolName: String
    let status: Int
    var error: String? = nil
}

struct Receipt: Codable {
    let os: String
    let results: [Observation]
}

// MARK: - WebSocket handshake, greeting and echo

private func echo(_ url: URL, native: URLSession, af: Session?) async throws -> String {
    let greeting: URLSessionWebSocketTask.Message
    let response: URLSessionWebSocketTask.Message

    if let af {
        let task = af.webSocketRequest(to: url).webSocketTask()
        // The server sends its greeting immediately. Attach the stream
        // before starting the handshake so no message can be lost.
        var messages = task.streamingMessages().makeAsyncIterator()
        let deadline = Task {
            try await Task.sleep(for: .seconds(15))
            task.cancel()
        }
        defer { deadline.cancel() }
        task.resume()
        guard let first = await messages.next() else { throw URLError(.badServerResponse) }
        greeting = first
        do {
            try await task.send(.string("rama"))
        } catch {
            task.cancel()
            while await messages.next() != nil {}
            throw error
        }
        guard let second = await messages.next() else { throw URLError(.badServerResponse) }
        response = second

        // Closing only starts teardown. Keep the Session alive until the
        // delegate finishes task metrics and ends the message stream.
        task.close(sending: .normalClosure)
        while await messages.next() != nil {}
    } else {
        let task = native.webSocketTask(with: url)
        let deadline = Task {
            try await Task.sleep(for: .seconds(15))
            task.cancel()
        }
        defer {
            deadline.cancel()
            task.cancel(with: .normalClosure, reason: nil)
        }
        task.resume()
        greeting = try await task.receive()
        try await task.send(.string("rama"))
        response = try await task.receive()
    }

    guard case .string("rama") = response, case .string(let text) = greeting,
          let json = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: String],
          let version = json["version"] else { throw URLError(.badServerResponse) }
    return version
}

// MARK: - One scenario, using the selected library’s request defaults

private func send(_ scenario: Scenario, base: URL, native: URLSession, af: Session?) async -> Observation {
    var target = URLComponents(url: base, resolvingAgainstBaseURL: false)!
    target.fragment = nil
    target.queryItems?.append(URLQueryItem(name: "rama-fp-platform", value: "ios"))
    target.queryItems?.append(URLQueryItem(name: "rama-fp-app", value: Bundle.main.bundleIdentifier))
    target.path = scenario.path ?? "/report"
    var request = URLRequest(url: target.url!)
    if base.fragment == "h3" { request.assumesHTTP3Capable = true }
    request.httpMethod = scenario.method
    request.httpBody = scenario.body?.data(using: .utf8)
    if let type = scenario.type { request.setValue(type, forHTTPHeaderField: "Content-Type") }
    for (name, value) in scenario.headers ?? [:] { request.setValue(value, forHTTPHeaderField: name) }

    let client = af == nil ? "UrlSession" : "Alamofire"
    do {
        if scenario.name == "ws" {
            target.scheme = base.scheme == "https" ? "wss" : "ws"
            let version = try await echo(target.url!, native: native, af: af)
            return Observation(client: client, scenario: "ws", protocolName: version, status: 101)
        }

        let response: HTTPURLResponse?
        if let af {
            let result = await af.request(request).resume().serializingData().response
            if let error = result.error { throw error }
            response = result.response
        } else {
            response = try await native.data(for: request).1 as? HTTPURLResponse
        }
        let bootstrap = response?.value(forHTTPHeaderField: "alt-svc")?.contains("h3=") == true
        let version = response?.value(forHTTPHeaderField: "x-rama-protocol")
        return Observation(client: client, scenario: scenario.name,
                           protocolName: version ?? (bootstrap ? "bootstrap" : ""),
                           status: response?.statusCode ?? 0)
    } catch {
        return Observation(client: client, scenario: scenario.name, protocolName: "",
                           status: 0, error: "\((error as NSError).domain) \((error as NSError).code)")
    }
}


// MARK: - Run the shared journey once per independent cookie jar and connection pool

func collect(_ target: URL) async throws -> String {
    let bundle = Bundle.main
    guard let file = bundle.url(forResource: "scenarios", withExtension: "json") else {
        throw URLError(.fileDoesNotExist)
    }
    let scenarios = try JSONDecoder().decode([Scenario].self, from: Data(contentsOf: file))
    let proxyPort = ProcessInfo.processInfo.environment["RAMA_PROXY_PORT"].flatMap(Int.init)
    var observations = [Observation]()
    let automated = ProcessInfo.processInfo.environment["RAMA_TARGET"] != nil
    let progress = URL.documentsDirectory.appendingPathComponent("progress.txt")

    for client in ["UrlSession", "Alamofire"] {
        let useAF = client == "Alamofire"
        let config = useAF ? URLSessionConfiguration.af.default : URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 20
        config.httpCookieStorage = URLSessionConfiguration.ephemeral.httpCookieStorage

        // The isolated inspector test captures one fresh GET per library.
        // Never change a device-wide proxy setting.
        if let proxyPort {
            config.connectionProxyDictionary = [
                "HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": proxyPort,
                "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": proxyPort
            ]
        }

        let af = useAF ? Session(configuration: config, startRequestsImmediately: false) : nil
        let native = af?.session ?? URLSession(configuration: config)
        defer {
            native.finishTasksAndInvalidate()
            withExtendedLifetime(af) {}
        }

        // Preserve scenario order. Only copies of the same scenario overlap.
        for scenario in scenarios where proxyPort == nil || scenario.name == "get" {
            // The native WebSocket APIs use an HTTP/1.1 upgrade.
            if scenario.name == "ws", target.fragment != nil { continue }
            // A simulator launch can succeed without starting the journey.
            // Mark it before sending traffic so a crash identifies the last scenario.
            if automated {
                try "\(client) \(scenario.name)".write(to: progress, atomically: true, encoding: .utf8)
            }
            await withTaskGroup(of: Observation.self) { group in
                for _ in 0..<(scenario.count ?? 1) {
                    group.addTask { await send(scenario, base: target, native: native, af: af) }
                }
                for await observation in group { observations.append(observation) }
            }
        }
    }

    let receipt = Receipt(os: ProcessInfo.processInfo.operatingSystemVersionString, results: observations)
    return String(decoding: try JSONEncoder().encode(receipt), as: UTF8.self)
}
