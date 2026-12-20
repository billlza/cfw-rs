import AppKit

@MainActor
func validateWindow(_ window: NSWindow, model: DesktopModel) async throws {
  guard let output = ProcessInfo.processInfo.environment["CFW_CAPTURE_DIR"],
    let content = window.contentView
  else { throw DesktopError("Missing validation directory") }
  let root = URL(fileURLWithPath: output)
  func capture(_ name: String) async throws {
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
}
