import Foundation

extension DesktopModel {
  static func delayBatches(_ nodes: [String]) -> [[String]] {
    let reserved: Set<String> = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
    var seen = Set<String>()
    let names = nodes.filter { !reserved.contains($0.uppercased()) && seen.insert($0).inserted }
    let size = 32
    return stride(from: 0, to: names.count, by: size).map {
      Array(names[$0..<min(names.count, $0 + size)])
    }
  }

  /// Finish at most the outstanding native batch after cancellation.
  func measure(_ nodes: [String]) {
    guard latencyTask == nil else { return }
    let batches = Self.delayBatches(nodes)
    guard !batches.isEmpty else {
      issue = t("No proxy nodes available for delay test")
      return
    }
    let profile = active?.string("id")
    let baseline = identity
    let until = ContinuousClock.now + .seconds(120)
    for name in batches.joined() { delays[name] = nil }
    latencyTask = Task {
      defer { latencyTask = nil }
      do {
        for batch in batches {
          try Task.checkCancellation()
          guard profile == active?.string("id"), baseline == identity else {
            throw DesktopError(t("Network changed"))
          }
          guard ContinuousClock.now < until else {
            throw DesktopError(t("Latency test time limit reached"))
          }
          var args: Record = ["proxies": batch, "concurrency": batch.count, "timeout_ms": 5000]
          if let profile { args["profile_id"] = profile }
          let data = try await bridge.invoke("test_proxy_delays", args)
          try Task.checkCancellation()
          guard profile == active?.string("id"), baseline == identity else {
            throw DesktopError(t("Network changed"))
          }
          guard let results = data as? [Record], results.count == batch.count,
            Set(results.map { $0.string("name") }) == Set(batch)
          else { throw DesktopError(t("Invalid service response")) }
          for result in results {
            let name = result.string("name")
            if let delay = result["delay"] as? UInt32, delay > 0 {
              delays[name] = String(delay) + " ms"
            } else if !result.string("error_kind").isEmpty {
              delays[name] = result.string("error_kind")
            } else {
              delays[name] = t("Probe failed")
            }
          }
        }
      } catch is CancellationError {
        issue = t("Latency test cancelled.")
      } catch { issue = error.localizedDescription }
    }
  }
}
