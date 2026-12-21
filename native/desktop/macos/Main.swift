import AppKit
import SwiftUI

@main @MainActor
final class DesktopApplication: NSObject, NSApplicationDelegate, NSWindowDelegate,
  NSMenuItemValidation
{
  private let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 1100, height: 760),
    styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
    backing: .buffered, defer: false)
  #if DESKTOP_VALIDATION
    private let model: DesktopModel = {
      guard
        let isolated = UserDefaults(
          suiteName: "com.bill.clashformac.native-validation.\(UUID().uuidString)")
      else {
        fatalError("Cannot create the validation preferences domain")
      }
      return DesktopModel(defaults: isolated, pasteboard: .withUniqueName())
    }()
  #else
    private let model = DesktopModel(defaults: .standard)
  #endif
  private var status: NSStatusItem?
  private var exiting = false
  private var started = false
  private var resize: Task<Void, Never>?
  static func main() {
    cfw_prepare_launch()
    let app = NSApplication.shared
    let delegate = DesktopApplication()
    app.delegate = delegate
    withExtendedLifetime(delegate) { app.run() }
  }
  func applicationDidFinishLaunching(_ note: Notification) {
    window.title = "Clash for Mac"
    window.titleVisibility = .hidden
    window.isReleasedWhenClosed = false
    window.titlebarAppearsTransparent = true
    window.backgroundColor = .clear
    window.isOpaque = false
    window.minSize = NSSize(width: 850, height: 603)
    window.center()
    window.delegate = self
    let hosted = NSHostingView(rootView: DesktopView(model: model))
    hosted.sizingOptions = []
    window.contentView = hosted
    menu()
    let bridge = model.bridge
    bridge.event = { [weak self] in self?.event($0, $1) }
    bridge.issue = { [weak self] in self?.model.issue = $0 }
    do {
      guard try bridge.claimWindow() else {
        guard let bundle = Bundle.main.bundleIdentifier, let executable = Bundle.main.executableURL,
          let existing = NSRunningApplication.runningApplications(withBundleIdentifier: bundle)
            .first(where: {
              $0.processIdentifier != ProcessInfo.processInfo.processIdentifier
                && $0.executableURL?.resolvingSymlinksInPath()
                  == executable.resolvingSymlinksInPath()
            })
        else { throw DesktopError(model.t("Another session is running")) }
        NSApp.yieldActivation(to: existing)
        guard existing.activate(options: [.activateAllWindows]) else {
          throw DesktopError(model.t("Another session is running"))
        }
        NSApp.terminate(nil)
        return
      }
      started = true
      Task {
        await geometry()
        await model.connect()
        if !model.ready { show() }
        #if DESKTOP_VALIDATION
          do {
            try await validateWindow(window, model: model)
            NSApp.terminate(nil)
          } catch {
            print(error.localizedDescription)
            command("force_quit_app")
          }
        #endif
      }
    } catch {
      model.issue = error.localizedDescription
      show()
    }
  }
  private func menu() {
    let main = NSMenu()
    let root = NSMenu()
    main.addItem(withTitle: "Clash for Mac", action: nil, keyEquivalent: "").submenu = root
    for (label, id, key) in [
      ("About Clash for Mac", "about", ""), ("Check for Update…", "check-update", ""),
      ("Reload dashboard", "reload-dashboard", "R"),
      ("Open diagnostic logs…", "diagnostic-logs", ""), ("Quit Clash for Mac", "quit", "q"),
    ] {
      let item = root.addItem(
        withTitle: model.t(label), action: #selector(menuItem(_:)), keyEquivalent: key)
      item.target = self
      item.representedObject = id
    }
    let edit = NSMenu(title: model.t("Edit"))
    main.addItem(withTitle: edit.title, action: nil, keyEquivalent: "").submenu = edit
    for (label, action, key) in [
      ("Undo", "undo:", "z"), ("Redo", "redo:", "Z"), ("Cut", "cut:", "x"), ("Copy", "copy:", "c"),
      ("Paste", "paste:", "v"), ("Select All", "selectAll:", "a"),
    ] {
      edit.addItem(withTitle: model.t(label), action: Selector(action), keyEquivalent: key)
    }
    let controls = NSMenu(title: model.t("General"))
    main.addItem(withTitle: controls.title, action: nil, keyEquivalent: "").submenu = controls
    for (label, key) in [
      ("General", "1"), ("Proxies", "2"), ("Profiles", "3"), ("Logs", "4"),
      ("Connections", "5"), ("Settings", "6"), ("Native Overview", "O"), ("Global", "g"),
      ("Rule", "r"), ("Direct", "d"), ("System Proxy", "p"), ("TUN Mode", "t"), ("Save", "s"),
    ] {
      let item = controls.addItem(
        withTitle: model.t(label), action: #selector(shortcut(_:)), keyEquivalent: key)
      item.target = self
    }
    let windows = NSMenu(title: model.t("Window"))
    main.addItem(withTitle: windows.title, action: nil, keyEquivalent: "").submenu = windows
    windows.addItem(
      withTitle: model.t("Minimize"), action: #selector(NSWindow.performMiniaturize(_:)),
      keyEquivalent: "m")
    windows.addItem(
      withTitle: model.t("Zoom"), action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
    NSApp.windowsMenu = windows
    NSApp.mainMenu = main
  }
  func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
    guard menuItem.action == #selector(shortcut(_:)) else { return true }
    return window.isKeyWindow && window.attachedSheet == nil
      && !(window.firstResponder is NSTextView)
      && model.allowsShortcut(menuItem.keyEquivalent)
  }
  @objc private func shortcut(_ item: NSMenuItem) {
    guard validateMenuItem(item) else { return }
    model.performShortcut(item.keyEquivalent)
  }
  @objc private func menuItem(_ sender: NSMenuItem) {
    guard let id = sender.representedObject as? String else { return }
    if id == "quit" || id == "tray-quit" {
      NSApp.terminate(nil)
      return
    }
    command("menu", ["item": id])
  }
  private func tray(_ items: [Record]) {
    let icon = status ?? NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    status = icon
    icon.button?.image = NSImage(
      systemSymbolName: "cat.fill", accessibilityDescription: "Clash for Mac")
    let menu = NSMenu()
    var groups: [String: NSMenu] = [:]
    for row in items {
      let group = row.string("group")
      if !group.isEmpty && groups[group] == nil {
        let sub = NSMenu(title: group)
        menu.addItem(withTitle: group, action: nil, keyEquivalent: "").submenu = sub
        groups[group] = sub
      }
      let parent = groups[group] ?? menu
      parent.autoenablesItems = false
      let item = parent.addItem(
        withTitle: row.string("title"), action: #selector(menuItem(_:)), keyEquivalent: "")
      item.target = self
      item.representedObject = row.string("id")
      item.isEnabled = row.flag("enabled")
      item.state = row.flag("checked") ? .on : .off
    }
    icon.menu = menu
  }
  func windowShouldClose(_ sender: NSWindow) -> Bool {
    if status == nil {
      NSApp.terminate(nil)
      return false
    }
    sender.orderOut(nil)
    command("hidden")
    return false
  }
  func windowDidMove(_ note: Notification) { observeBounds() }
  func windowDidResize(_ note: Notification) { observeBounds() }
  private func observeBounds() {
    guard started else { return }
    resize?.cancel()
    resize = Task {
      do {
        try await Task.sleep(for: .milliseconds(90))
        await geometry()
      } catch is CancellationError { return } catch { model.issue = error.localizedDescription }
    }
  }
  private func geometry() async {
    func bounds(_ rect: NSRect) -> [String: Int] {
      [
        "x": Int(rect.minX), "y": Int(rect.minY), "width": Int(rect.width),
        "height": Int(rect.height),
      ]
    }
    do {
      _ = try await model.bridge.invoke(
        "geometry",
        [
          "bounds": bounds(window.frame),
          "screens": NSScreen.screens.map { bounds($0.visibleFrame) },
        ])
    } catch { model.issue = error.localizedDescription }
  }
  private func command(_ name: String, _ args: Record = [:]) {
    Task {
      do { _ = try await model.bridge.invoke(name, args) } catch {
        model.issue = error.localizedDescription
        show()
      }
    }
  }
  private func updateWindowActivity() {
    model.foreground =
      NSApp.isActive && window.isKeyWindow && window.isVisible
      && window.occlusionState.contains(.visible)
    if !model.foreground { model.reveal = false }
  }
  func windowDidBecomeKey(_ notification: Notification) { updateWindowActivity() }
  func windowDidResignKey(_ notification: Notification) { updateWindowActivity() }
  func windowDidChangeOcclusionState(_ notification: Notification) { updateWindowActivity() }
  func applicationDidResignActive(_ notification: Notification) { updateWindowActivity() }
  func applicationDidBecomeActive(_ notification: Notification) {
    updateWindowActivity()
    if started && model.ready && !window.isVisible && NSApp.activationPolicy() == .regular {
      command("reopen")
    }
  }
  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool
  {
    if started { command("reopen") }
    return false
  }
  func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
    if exiting || !started { return .terminateNow }
    command("quit_app")
    return .terminateCancel
  }
  private func show() {
    NSApp.setActivationPolicy(.regular)
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
  }
  private func event(_ name: String, _ data: Any) {
    switch name {
    case "exit":
      exiting = true
      if let code = data as? Int32, code != 0 { exit(code) }
      NSApp.terminate(nil)
    case "window":
      switch data as? String {
      case "show": show()
      case "hide": window.orderOut(nil)
      case "silent":
        NSApp.setActivationPolicy(.accessory)
        window.orderOut(nil)
      case "center":
        window.center()
        show()
      case "refresh": Task { await model.refresh() }
      default: model.issue = "Unsupported window event"
      }
    case "restore":
      if let r = data as? [String: Int], let x = r["x"], let y = r["y"], let width = r["width"],
        let height = r["height"]
      {
        window.setFrame(NSRect(x: x, y: y, width: width, height: height), display: true)
      }
    case "tray": if let items = data as? [Record] { tray(items) }
    default:
      model.event(name, data)
      if name == "locale" { menu() }
    }
  }
}
