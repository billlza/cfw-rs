import Foundation

/// Compile once per edit, then reuse for every frame, including while paused.
final class ListSearch {
  let text: String
  private let handle: OpaquePointer?
  var literal: Bool { !text.isEmpty && handle == nil }

  init(_ value: String = "") {
    text = value
    var bytes = value
    handle = bytes.withUTF8 { cfw_search_compile($0.baseAddress, $0.count) }
  }

  deinit { cfw_search_free(handle) }

  func matches(_ line: @autoclosure () -> String) -> Bool {
    if text.isEmpty { return true }
    var input = line()
    guard let handle else { return input.localizedCaseInsensitiveContains(text) }
    return input.withUTF8 { cfw_search_matches(handle, $0.baseAddress, $0.count) }
  }
}

enum ConnectionSort: String, CaseIterable {
  case started = "Start time"
  case host = "Host"
  case upload = "Uploaded"
  case download = "Downloaded"
  case speed = "Transfer speed"
  case up = "Upload speed"
  case down = "Download speed"

  func metric(_ row: Record) -> String {
    switch self {
    case .upload, .download: amount(number(row))
    case .up, .down, .speed: amount(number(row), rate: true)
    case .started, .host: amount(row.obj("rate").number("down"), rate: true)
    }
  }

  private func number(_ row: Record) -> Double? {
    switch self {
    case .started: return row.number("started_ms")
    case .host: return nil
    case .upload: return row.number("upload")
    case .download: return row.number("download")
    case .up: return row.obj("rate").number("up")
    case .down: return row.obj("rate").number("down")
    case .speed:
      let rate = row.obj("rate")
      guard let up = rate.number("up"), let down = rate.number("down") else { return nil }
      return up + down
    }
  }

  func visible(_ rows: [Record], search: ListSearch, showProcess: Bool, descending: Bool)
    -> [Record]
  {
    let results = rows.filter { row in
      guard !search.text.isEmpty else { return true }
      let metadata = row.obj("metadata")
      let values = ["host", "sourceIP", "destinationIP", "network", "type"].map {
        metadata.string($0)
      }
      let chains = row["chains"] as? [String] ?? []
      let extra = [row.string("rule"), showProcess ? metadata.string("processPath") : ""]
      return search.matches((values + extra + chains).joined(separator: " "))
    }
    // Sorting is stable. Extract keys once, not in every comparison.
    if self == .host {
      return results.map { row in
        let meta = row.obj("metadata")
        let host = meta.string("host")
        return (row, (host.isEmpty ? meta.string("destinationIP") : host).lowercased())
      }.sorted { descending ? $0.1 > $1.1 : $0.1 < $1.1 }.map { $0.0 }
    }
    return results.map { ($0, number($0)) }.sorted { left, right in
      guard let a = left.1 else { return false }
      guard let b = right.1 else { return true }
      return descending ? a > b : a < b
    }.map { $0.0 }
  }
}
