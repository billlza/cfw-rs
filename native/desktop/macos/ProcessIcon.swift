import AppKit
import SwiftUI

/// Use icons only for local application bundles, never arbitrary paths,
/// remote volumes or URLs received from the controller.
@MainActor
final class ProcessIcons {
  private let cache = NSCache<NSString, NSImage>()
  init() { cache.countLimit = 64 }

  private func bundle(_ path: String) -> String? {
    guard let end = path.range(of: ".app/Contents/MacOS/"), !path.contains("/../") else {
      return nil
    }
    let package = String(path[..<end.lowerBound]) + ".app"
    guard allowed(package) else { return nil }
    return package
  }
  private func allowed(_ path: String) -> Bool {
    path.hasPrefix("/Applications/") || path.hasPrefix("/System/Applications/")
      || path.hasPrefix("/System/Library/CoreServices/")
  }
  func recent(in rows: [Record]) -> [String] {
    var seen = Set<String>()
    var result = [String]()
    for row in rows {
      let path = row.obj("metadata").string("processPath")
      if let group = bundle(path), seen.insert(group).inserted {
        result.append(path)
        if result.count == 3 { break }
      }
    }
    return result
  }
  func icon(_ path: String) -> NSImage? {
    guard let group = bundle(path) else { return nil }
    if let image = cache.object(forKey: group as NSString) { return image }
    let resolved = URL(fileURLWithPath: group).resolvingSymlinksInPath()
    guard allowed(resolved.path), resolved.pathExtension == "app" else { return nil }
    let image = NSWorkspace.shared.icon(forFile: resolved.path)
    cache.setObject(image, forKey: group as NSString)
    return image
  }
}

struct ProcessIcon: View {
  let cache: ProcessIcons
  let path: String
  var body: some View {
    Group {
      if let icon = cache.icon(path) {
        Image(nsImage: icon).resizable().scaledToFit()
      } else {
        Image(systemName: "app.fill").font(.title2).foregroundStyle(.tint)
      }
    }.accessibilityHidden(true)
  }
}
