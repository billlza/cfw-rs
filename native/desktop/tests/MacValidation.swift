import AppKit
import SwiftUI

// Loading a loose PNG through AppKit can succeed even when the SwiftUI
// view only paints the white tile. Exercise the production view as well.
@MainActor
private func checkServiceIcons() throws {
  for name in ["Claude", "ChatGPT", "Anthropic", "Cloudflare"] {
    let renderer = ImageRenderer(content: ServiceIcon(name: name))
    renderer.scale = 2
    guard let image = renderer.cgImage, image.width == 56, image.height == 56 else {
      throw DesktopError("Invalid service icon size for \(name)")
    }
    let bitmap = NSBitmapImageRep(cgImage: image)
    var ink = 0
    for y in 0..<image.height {
      for x in 0..<image.width {
        if let pixel = bitmap.colorAt(x: x, y: y)?.usingColorSpace(.sRGB),
          pixel.alphaComponent > 0.9, pixel.greenComponent < 0.75
        {
          ink += 1
        }
      }
    }
    guard ink > 100 else { throw DesktopError("Blank service icon for \(name)") }
  }
  print("Rendered all four bundled service icons")
}

@MainActor
func validateWindow(_ window: NSWindow, model: DesktopModel) async throws {
  guard let output = ProcessInfo.processInfo.environment["CFW_CAPTURE_DIR"],
    let content = window.contentView
  else { throw DesktopError("Missing validation directory") }
  try checkServiceIcons()
  try checkMaintenanceAdmission()
  try checkAutomationEditor()
  try checkSessionOptions(defaults: model.defaults)
  try checkListSearch()
  try checkDesktopEvents(defaults: model.defaults)
  let root = URL(fileURLWithPath: output)
  func capture(_ name: String) async throws {
    guard let content = window.contentView else { throw DesktopError("Missing view") }
    try await Task.sleep(for: .milliseconds(450))
    content.layoutSubtreeIfNeeded()
    // AppKit can load SafariServices and WebKit for its own menu items.
    // Check actual hosted views, including subclasses, on every page.
    let webViews = ["WKWebView", "WebView"].compactMap { NSClassFromString($0) }
    var pending = [content]
    var inspected = 0
    while let view = pending.popLast() {
      guard !webViews.contains(where: { view.isKind(of: $0) }) else {
        throw DesktopError("Browser control in " + name)
      }
      inspected += 1
      pending.append(contentsOf: view.subviews)
    }
    print("Checked native view tree", name, inspected)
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
      window.appearance = NSAppearance(named: .aqua)
      try await capture("diagnostics-light")
      window.appearance = NSAppearance(named: .darkAqua)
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
  try await checkGroupReplacement(window)
  // Isolated visual states, independent of engine state and traffic.
  // The status model stays untouched. No endpoint is contacted.
  let phases = NSHostingView(rootView: GlassStates())
  phases.sizingOptions = []
  window.contentView = phases
  defer { window.contentView = content }
  window.setContentSize(NSSize(width: 1100, height: 605))
  try await capture("component-states")
}

@MainActor
private func checkGroupReplacement(_ window: NSWindow) async throws {
  let domain = "com.bill.clashformac.validation.groups.\(UUID().uuidString)"
  guard let defaults = UserDefaults(suiteName: domain) else {
    throw DesktopError("Cannot create proxy validation preferences")
  }
  defer { defaults.removePersistentDomain(forName: domain) }
  let model = DesktopModel(defaults: defaults)
  model.navigate(.proxies)
  let fallback: Record = [
    "kind": "Fallback", "name": "GLOBAL", "now": "GROUP", "options": ["GROUP"],
  ]
  let selector: Record = [
    "kind": "Selector", "name": "GROUP", "now": "Beta", "options": ["Alpha", "Beta"],
  ]
  let saved: Record = [
    "kind": "selector", "name": "Saved", "now": "Alpha", "options": ["Alpha", "Beta"],
  ]
  model.groups = [fallback, selector]
  let original = window.contentView
  defer { window.contentView = original }
  let host = NSHostingView(rootView: DesktopView(model: model))
  host.sizingOptions = []
  window.contentView = host
  for pass in 0..<6 {
    model.navigate(.proxies)
    model.groups = [fallback, selector]
    host.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(110))
    guard model.node == "Beta", host.window === window else {
      throw DesktopError("Proxy group setup failed")
    }
    if pass.isMultiple(of: 2) { model.navigate(.rules) }
    model.groups = [saved]
    host.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(110))
    guard model.node == "Alpha" else { throw DesktopError("Stale proxy selection") }
    model.groups = []
    host.layoutSubtreeIfNeeded()
    try await Task.sleep(for: .milliseconds(60))
    guard model.node == nil else { throw DesktopError("Stale empty group") }
  }
  print("Mounted proxy picker survived group replacement and page changes")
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

private func checkMaintenanceAdmission() throws {
  let id = UUID().uuidString.lowercased()
  let profile = UUID().uuidString.lowercased()
  let raw: Record = ["state": "challenge", "challenge": id, "generation": 19]
  func challenge(_ payload: Record, handoff: Bool = true) throws -> HandoffChallenge? {
    try HandoffChallenge.parse(boot: [
      "migration_handoff": handoff, "migration_handoff_renderer_ready": payload,
    ])
  }
  let issued = try challenge(raw)
  guard let issued, Set(issued.arguments.keys) == ["generation", "challenge"],
    issued.generation == 19, issued.challenge == id,
    try challenge(["state": "published"]) == nil
  else { throw DesktopError("Incorrect handoff dispatch") }
  func mustReject(_ action: () throws -> Void) throws {
    do { try action() } catch is DesktopError { return }
    throw DesktopError("Invalid maintenance input was accepted")
  }
  try mustReject { _ = try challenge(raw, handoff: false) }
  for bad: Any in [0, -1, true, 1.2, 4_294_967_296, "19"] {
    var row = raw
    row["generation"] = bad
    try mustReject { _ = try challenge(row) }
  }
  try mustReject {
    _ = try Retirement([
      "state": "manual_cleanup_required", "action": "ignore", "message": "Unsupported",
    ])
  }
  guard
    try Retirement([
      "state": "manual_cleanup_required", "action": "review_dns", "message": "Review DNS",
    ]) == .dnsReview,
    try Retirement(["state": "post_cutover_cleanup_required", "message": "Interrupted"]) == .recover
  else { throw DesktopError("Incorrect maintenance action") }
  let initial = ContinuousClock.now
  var row: Record = [
    "status": "ready", "target": "tunnel", "profile_id": profile, "receipt_id": id,
    "valid_for_millis": 1000,
  ]
  func prepared() throws -> CutoverReceipt {
    try CutoverReceipt(row, target: "tunnel", profile: profile, requested: initial)
  }
  let proof = try prepared()
  guard proof.current(target: "tunnel", profile: profile, now: initial),
    !proof.current(target: "system_proxy", profile: profile, now: initial),
    !proof.current(target: "tunnel", profile: id, now: initial),
    !proof.current(target: "tunnel", profile: profile, now: initial.advanced(by: .seconds(1)))
  else { throw DesktopError("Cutover receipt binding failed") }
  for bad: Any in [false, 0, 1.5, 300001] {
    row["valid_for_millis"] = bad
    try mustReject { _ = try prepared() }
  }
  row["valid_for_millis"] = 1000
  row["profile_id"] = id
  try mustReject { _ = try prepared() }
  print("Maintenance challenge, recovery routing and receipt expiry passed")
}

private func checkAutomationEditor() throws {
  let settings: Record = [
    "shortcuts": [["action": "toggle_tunnel", "shortcut": "Control+Shift+T"]],
    "network_enabled": true,
    "network_rules": [
      ["network": ["type": "ssid", "name": "校园"], "mode": "tunnel"],
      ["network": ["type": "wifi"], "mode": "off"],
    ],
  ]
  let snapshot: Record = ["settings": settings, "revision": "prior"]
  var draft = try AutomationDraft(snapshot)
  guard NSDictionary(dictionary: snapshot).isEqual(to: draft.arguments) else {
    throw DesktopError("Automation editor did not preserve the source revision or ordered rules")
  }
  draft.keys["toggle_tunnel"] = " "
  draft.rules[0].kind = "wired"
  let edited = draft.arguments.obj("settings")
  guard edited.rows("shortcuts").isEmpty,
    edited.rows("network_rules").first?.obj("network")["name"] == nil
  else {
    throw DesktopError("Removed shortcut or Wi-Fi name survived editing")
  }
  print("Automation edits and revision round trip passed")
}

private func checkListSearch() throws {
  let sample: [Record] = [
    [
      "id": "1", "metadata": ["host": "B.test", "processPath": "/Browser"], "started_ms": 1,
      "upload": 15, "download": 500, "chains": ["London"], "rate": ["up": 2, "down": 3],
    ],
    [
      "id": "2", "metadata": ["destinationIP": "10.1.2.3"], "started_ms": 2,
      "upload": 20, "download": 90, "rate": ["up": 3, "down": 1],
    ],
    ["id": "3", "metadata": ["host": "A.test"], "upload": 15, "download": 700],
  ]
  func ids(
    _ order: ConnectionSort, _ descending: Bool = false,
    _ expression: String = "", show: Bool = true
  ) -> String {
    order.visible(sample, search: ListSearch(expression), showProcess: show, descending: descending)
      .map { $0.string("id") }.joined()
  }
  guard ids(.started) == "123", ids(.started, true) == "213", ids(.host) == "231",
    ids(.upload) == "132", ids(.download, true) == "312", ids(.speed) == "213",
    ids(.up, true) == "213", ids(.down, true) == "123",
    ids(.started, false, #"london|10\.1\."#) == "12",
    ids(.started, false, "BROWSER") == "1",
    ids(.started, false, "BROWSER", show: false).isEmpty,
    ListSearch("[").literal, ListSearch("[").matches("log[0]")
  else { throw DesktopError("Connection search, sorting or process visibility regressed") }
  print("Native expression search, connection ordering and process filtering passed")
}

@MainActor
private func checkSessionOptions(defaults: UserDefaults) throws {
  let session = DesktopModel(defaults: defaults)
  session.groups = [
    ["kind": "Fallback", "name": "GLOBAL", "now": "GROUP"],
    ["kind": "Selector", "name": "GROUP", "now": "Beta"],
  ]
  guard session.node == "Beta" else {
    throw DesktopError("The synthetic GLOBAL group obscured the selected proxy")
  }
  session.groupName = "GLOBAL"
  guard session.node == "GROUP" else { throw DesktopError("Explicit proxy group was lost") }
  session.groupName = ""
  session.groups = []
  session.groupTimeouts["A"] = true
  guard session.hidesTimeouts(in: "A"), !session.hidesTimeouts(in: "B") else {
    throw DesktopError("Timeout filter escaped its proxy group")
  }
  session.hideTimeouts = true
  guard session.groupTimeouts.isEmpty, session.hidesTimeouts(in: "B") else {
    throw DesktopError("The session default did not replace group overrides")
  }
  session.showProcess = false
  let original: Record = ["stream_id": 17, "stream": "connections"]
  session.stream = original
  guard session.cleanupBinding(for: "select_proxy") == nil else {
    throw DesktopError("Cleanup requested for an empty stream")
  }
  session.traffic = ["connections": [["id": "first"]]]
  guard session.cleanupBinding(for: "select_profile") == nil,
    session.cleanupBinding(for: "set_proxy_mode") != nil,
    let binding = session.cleanupBinding(for: "select_proxy"), session.canCleanUp(binding)
  else { throw DesktopError("Unexpected routing cleanup scope") }
  session.stream["stream_id"] = 18
  guard !session.canCleanUp(binding) else { throw DesktopError("Stale connection cleanup") }
  session.paused = true
  guard session.cleanupBinding(for: "select_proxy") == nil else {
    throw DesktopError("Cleanup requested while paused")
  }
  session.paused = false
  session.breakOnProxyChange = false
  let reopened = DesktopModel(defaults: defaults)
  guard session.cleanupBinding(for: "set_proxy_mode") == nil,
    !reopened.hidesTimeouts(in: "A"), reopened.showProcess, reopened.breakOnProxyChange
  else { throw DesktopError("Session settings changed persistent preferences") }
  print("Session filters and connection cleanup binding passed")
}

@MainActor
private func checkDesktopEvents(defaults: UserDefaults) throws {
  let partial: Record = ["ipv4": ["value": "192.0.2.4"], "ipv6": ["reason": "udp_timeout"]]
  let complete: Record = ["ipv4": ["value": "192.0.2.4"], "ipv6": ["value": "2001:db8::4"]]
  guard
    udpComparison(partial, complete) == "The UDP addresses gathered so far match the HTTPS exits.",
    udpComparison(complete, complete) == "Observed UDP and HTTPS exits match.",
    udpComparison(partial, ["ipv4": ["value": "192.0.2.8"]]).hasPrefix("Different"),
    udpComparison(partial, nil).hasPrefix("No comparable")
  else { throw DesktopError("Invalid UDP verdict") }
  print("Partial UDP, complete, changed and unavailable HTTPS comparisons passed")
  let batches = DesktopModel.delayBatches(
    ["DIRECT", "pass", "n1"] + (0..<65).map { "n" + String($0) })
  guard batches.map(\.count) == [32, 32, 1], Set(batches.flatMap { $0 }).count == 65 else {
    throw DesktopError("Offline delay batches exceed their admission bounds")
  }
  let model = DesktopModel(defaults: defaults)
  let initialPage = model.page
  let initialOverview = model.overview
  defer {
    model.overview = initialOverview
    model.navigate(initialPage)
  }
  for (key, page) in [
    ("1", Page.general), ("2", .proxies), ("3", .profiles), ("4", .logs), ("5", .connections),
    ("6", .settings),
  ] {
    model.performShortcut(key)
    guard model.page == page else { throw DesktopError("Wrong shortcut destination") }
  }
  model.performShortcut("O")
  guard
    model.page == .general && model.overview && !model.allowsShortcut("p")
      && !model.allowsShortcut("t")
  else {
    throw DesktopError("Unready runtime accepted network commands")
  }
  print("Six navigation shortcuts, overview and unavailable-network controls passed")
  let local = ["a.JsON", "b.yaml", "c.YML", "d.txt", "e.conf"].map {
    URL(fileURLWithPath: "/tmp/" + $0)
  }
  guard let remote = URL(string: "https://example.invalid/private.yaml"),
    DesktopModel.droppedProfiles(local + [remote, URL(fileURLWithPath: "/tmp/wrong.xlsx")]) == local
  else { throw DesktopError("Incorrect drop admission") }
  model.preparingVersion = "0.6.1"
  func progress(_ version: String, _ phase: String) {
    model.event(
      "cfw://update-progress",
      ["version": version, "phase": phase, "downloaded": UInt64(4), "total": UInt64(10)] as Record)
  }
  progress("0.6.0", "downloading")
  guard model.updateProgress == nil else { throw DesktopError("Stale update progress") }
  progress("0.6.1", "downloading")
  guard model.updateProgress?.contains("40%") == true else {
    throw DesktopError("Download percentage")
  }
  progress("0.6.1", "verifying")
  guard model.updateProgress == model.t("Verifying update…") else {
    throw DesktopError("Verification phase")
  }
  model.report = ["services": []]
  model.reveal = true
  model.event("cfw://routing-mode-changed", NSNull())
  guard model.stale, !model.reveal else {
    throw DesktopError("Routing changes retained a current report")
  }
  print("Dropped file admission, update progress and routing freshness passed")
}
