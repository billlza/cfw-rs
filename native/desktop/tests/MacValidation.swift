import AppKit
import SwiftUI

@MainActor
func validateWindow(_ window: NSWindow, model: DesktopModel) async throws {
  guard let output = ProcessInfo.processInfo.environment["CFW_CAPTURE_DIR"],
    let content = window.contentView
  else { throw DesktopError("Missing validation directory") }
  let root = URL(fileURLWithPath: output)
  func capture(_ name: String) async throws {
    guard let content = window.contentView else { throw DesktopError("Missing view") }
    try await Task.sleep(for: .milliseconds(450))
    content.layoutSubtreeIfNeeded()
    guard window.isVisible, let image = content.bitmapImageRepForCachingDisplay(in: content.bounds)
    else { throw DesktopError("No visible window for " + name) }
    content.cacheDisplay(in: content.bounds, to: image)
    guard let data = image.representation(using: .png, properties: [:]) else {
      throw DesktopError("No PNG")
    }
    try data.write(to: root.appendingPathComponent(name + ".png"))
    print("Captured", name, content.bounds.width, content.bounds.height)
  }
  print("Startup", model.ready, "phase", model.phase, "issue", model.issueMessage ?? "none")
  let hasBridge = FileManager.default.fileExists(
    atPath: Bundle.main.bundlePath + "/Contents/Frameworks/CFWNativeBridge.framework")
  if hasBridge {
    guard model.ready else { throw DesktopError("Installed native bridge failed to initialize") }
  } else {
    guard !model.ready, model.issue?.contains("Native bridge unavailable:") == true,
      model.phase == .unknown, !model.canRun, model.stream.isEmpty, model.traffic.isEmpty
    else { throw DesktopError("An unbundled desktop must fail closed before service startup") }
    print("Rejected missing native bridge before initializing network services")
  }
  guard model.page == .general, model.overview else {
    throw DesktopError("Unexpected initial page")
  }
  window.appearance = NSAppearance(named: .aqua)
  try await capture("general")
  window.appearance = NSAppearance(named: .darkAqua)
  try await capture("general-dark")
  model.overview = false
  try await capture("general-settings")
  for page in Page.allCases.dropFirst() {
    model.navigate(page)
    try await capture(page.id)
    if page == .connections {
      model.diagnostics = true
      try await capture("diagnostics")
    }
  }
  let restored = DesktopModel(defaults: model.defaults)
  guard restored.page == .feedback, !restored.overview, restored.diagnostics else {
    throw DesktopError("Navigation restoration failed")
  }
  model.navigate(.general)
  model.overview = true
  model.diagnostics = false
  window.setContentSize(NSSize(width: 850, height: 603))
  try await capture("compact")
  guard model.page == .general, model.overview, !model.diagnostics else {
    throw DesktopError("Reset failed")
  }
  print("Navigation and restoration passed")
  // Isolated visual states, independent of engine state and traffic.
  // The status model stays untouched. No endpoint is contacted.
  let phases = NSHostingView(rootView: GlassStates())
  phases.sizingOptions = []
  window.contentView = phases
  defer { window.contentView = content }
  window.setContentSize(NSSize(width: 1100, height: 605))
  try await capture("component-states")
}

private struct GlassStates: View {
  private let states: [(String, Phase)] = [
    ("未连接", .off), ("连接中", .pending), ("等待批准", .approval), ("已连接", .connected), ("连接失败", .failed),
  ]
  var body: some View {
    VStack(alignment: .leading, spacing: 23) {
      VStack(alignment: .leading, spacing: 6) {
        Text("Clash for Mac").font(.system(size: 26, weight: .semibold))
        Text("玻璃猫 · SwiftUI 组件状态预览").foregroundStyle(.secondary)
      }.padding(.leading, 7)
      ForEach([false, true], id: \.self) { dark in
        HStack(spacing: 0) {
          ForEach(states.indices, id: \.self) { index in
            let state = states[index]
            VStack(spacing: 12) {
              GlassCat(phase: state.1, foreground: false).frame(width: 360, height: 152)
                .offset(x: -54).frame(width: 198).clipped()
              Text(state.0).font(.system(size: 14, weight: .medium))
            }
          }
        }.padding(.vertical, 15)
          .frame(maxWidth: .infinity)
          .background(
            LinearGradient(
              colors: dark
                ? [
                  Color(red: 0.08, green: 0.17, blue: 0.28),
                  Color(red: 0.12, green: 0.25, blue: 0.42),
                ] : [.white, Color(red: 0.77, green: 0.89, blue: 1)], startPoint: .topLeading,
              endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 22)
          )
          .foregroundStyle(dark ? Color.white : Color(red: 0.09, green: 0.16, blue: 0.25))
          .environment(\.colorScheme, dark ? .dark : .light)
      }
    }.padding(26).frame(maxWidth: .infinity, maxHeight: .infinity)
      .background(Color(red: 0.05, green: 0.10, blue: 0.18)).ignoresSafeArea()
  }
}
