import SwiftUI

// The ordinary dashboard can open maintenance, but the signed handoff
// process alone can present a receipt or submit an explicit confirmation.
enum Retirement: Equatable {
  case prepare, running, complete, recover, dnsReview

  init(_ body: Record) throws {
    let message = body.string("message")
    let hasMessage =
      !message.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && message.count <= 2048
    switch body.string("state") {
    case "awaiting_confirmation" where body.count == 1: self = .prepare
    case "cleaning" where body.count == 1: self = .running
    case "cleared" where body.count == 1: self = .complete
    case "post_cutover_cleanup_required" where body.count == 2 && hasMessage: self = .recover
    case "recovery_start_required"
    where body.count == 3 && hasMessage
      && ["system_proxy", "tunnel"].contains(body.string("target")):
      self = .recover
    case "manual_cleanup_required" where body.count == 3 && hasMessage:
      switch body.string("action") {
      case "retry": self = .recover
      case "review_dns": self = .dnsReview
      default: throw DesktopError("Unknown legacy cleanup action")
      }
    default: throw DesktopError("Invalid legacy maintenance state")
    }
  }

  var actionable: Bool { self == .prepare || self == .recover || self == .dnsReview }
}

private func validID(_ value: String) -> Bool {
  guard let id = UUID(uuidString: value), id.uuidString.lowercased() == value else { return false }
  return (1...5).contains(id.uuid.6 >> 4) && id.uuid.8 >> 6 == 2
}

struct HandoffChallenge: Equatable {
  let generation: UInt32
  let challenge: String

  static func parse(boot: Record) throws -> Self? {
    guard let role = boot["migration_handoff"] as? NSNumber,
      CFGetTypeID(role) == CFBooleanGetTypeID(),
      let handoff = boot["migration_handoff"] as? Bool
    else {
      throw DesktopError("Unknown launch role")
    }
    let response = boot["migration_handoff_renderer_ready"]
    if !handoff {
      guard response is NSNull else { throw DesktopError("Unexpected maintenance credentials") }
      return nil
    }
    guard let data = response as? Record else { throw DesktopError("Missing handoff credentials") }
    if data.string("state") == "published", data.count == 1 { return nil }
    let uuid = data.string("challenge")
    guard data.count == 3, data.string("state") == "challenge",
      validID(uuid), uuid.split(separator: "-")[2].first == "4",
      let raw = data["generation"] as? NSNumber, CFGetTypeID(raw) != CFBooleanGetTypeID(),
      let generation = UInt32(exactly: raw), generation > 0
    else { throw DesktopError("Invalid handoff challenge") }
    return Self(generation: generation, challenge: uuid)
  }

  var arguments: Record { ["generation": generation, "challenge": challenge] }
}

struct CutoverReceipt: Equatable {
  let id: String
  let target: String
  let profile: String
  let deadline: ContinuousClock.Instant

  init(_ value: Record, target: String, profile: String, requested: ContinuousClock.Instant) throws
  {
    let id = value.string("receipt_id")
    guard value.string("status") == "ready", value.count == 5,
      ["tunnel", "system_proxy"].contains(target), value.string("target") == target,
      value.string("profile_id") == profile, validID(profile), validID(id),
      let millis = value["valid_for_millis"] as? NSNumber,
      CFGetTypeID(millis) != CFBooleanGetTypeID(),
      let lifetime = Int(exactly: millis), (1...300000).contains(lifetime)
    else { throw DesktopError("Invalid cutover receipt") }
    self.id = id
    self.target = target
    self.profile = profile
    self.deadline = requested.advanced(by: .milliseconds(lifetime))
  }

  func current(target: String, profile: String?, now: ContinuousClock.Instant = .now) -> Bool {
    target == self.target && profile == self.profile && now < deadline
  }
}

extension DesktopModel {
  func readRetirement() async {
    do {
      let data = try await bridge.object("legacy_retirement_status")
      retirement = try Retirement(data)
      retirementMessage = data["message"] as? String
    } catch {
      retirement = nil
      retirementMessage = error.localizedDescription
      issue =
        t("Legacy CFM maintenance state cannot be verified") + " · " + error.localizedDescription
    }
  }

  // Called only from the mounted maintenance view, with window actions and
  // the Rust notification callback installed. Never acknowledge on boot alone.
  func acknowledge(_ challenge: HandoffChallenge) async {
    guard handoff, ready, pendingChallenge == challenge, retirement?.actionable == true,
      bridge.event != nil, !acknowledging
    else { return }
    acknowledging = true
    defer { acknowledging = false }
    do {
      _ = try await bridge.invoke(
        "acknowledge_migration_handoff_renderer_ready", challenge.arguments)
      pendingChallenge = nil
    } catch { issue = error.localizedDescription }
  }

  func recoverIdentity() async {
    guard !busy, ready, !handoff, phase == .off, !restartRequired else { return }
    busy = true
    defer { busy = false }
    do {
      let reply = try await bridge.object("recover_installation_identity")
      guard reply.flag("requires_restart"), let recovered = reply["recovered"] as? Bool else {
        throw DesktopError("Invalid installation recovery response")
      }
      restartRequired = true
      guard recovered, reply["error"] is NSNull else {
        throw DesktopError(reply["error"] as? String ?? "Invalid installation recovery outcome")
      }
      _ = try await bridge.invoke("restart_after_identity_recovery")
    } catch { issue = error.localizedDescription }
  }
}

struct MaintenanceEntry: View {
  let model: DesktopModel
  @State private var confirmRecovery = false
  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Label(model.t("Installation identity"), systemImage: "key").font(.headline)
      Button(model.t("Recover and restart")) { confirmRecovery = true }
        .disabled(model.phase != .off || model.handoff)
        .confirmationDialog(model.t("Installation identity"), isPresented: $confirmRecovery) {
          Button(model.t("Recover and restart")) { Task { await model.recoverIdentity() } }
        } message: {
          Text(
            model.t(
              "If switching macOS accounts or losing your Keychain identity prevents connections, stop the engine, authenticate with macOS, and recover. The app will restart."
            ))
        }
      Divider()
      Label(model.t("Legacy maintenance"), systemImage: "arrow.triangle.2.circlepath").font(
        .headline)
      if let message = model.retirementMessage { Text(message).textSelection(.enabled) }
      switch model.retirement {
      case .complete: Text(model.t("No legacy cleanup is pending."))
      case .running: Text(model.t("Legacy CFM maintenance is in progress"))
      case .prepare, .recover, .dnsReview:
        let recovery = model.retirement == .recover
        Button(model.t(recovery ? "Open Recovery…" : "Open Legacy Maintenance…")) {
          model.run("begin_migration_handoff")
        }.disabled(!recovery && model.active == nil)
      case nil: Text(model.t("Legacy CFM maintenance state cannot be verified"))
      }
    }
  }
}

struct MaintenanceSession: View {
  let model: DesktopModel
  @State private var target = "system_proxy"
  @State private var receipt: CutoverReceipt?
  @State private var confirmed: String?
  @State private var reviewed: String?
  @State private var note: String?
  @State private var confirmRecovery = false
  private var targetLabel: String { model.t(target == "tunnel" ? "TUN Mode" : "System Proxy") }
  private var profile: String? { model.active?["id"] as? String }

  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 16) {
        Label(model.t("Legacy CFM maintenance session"), systemImage: "shield.lefthalf.filled")
          .font(.title2.bold())
        if let message = model.retirementMessage { Text(message).textSelection(.enabled) }
        switch model.retirement {
        case .complete: Text(model.t("Legacy CFM maintenance is complete"))
        case .running: ProgressView(model.t("Legacy CFM maintenance is in progress"))
        case .recover:
          Button(model.t("Recover Replacement")) { confirmRecovery = true }
            .confirmationDialog(
              model.t("Recover the legacy CFM operation"), isPresented: $confirmRecovery
            ) {
              Button(model.t("Recover Replacement")) { model.run("recover_legacy_cutover") }
            }
        case .prepare, .dnsReview: preparation
        case nil: Text(model.t("Legacy CFM maintenance state cannot be verified"))
        }
        if let note { Text(note).foregroundStyle(.secondary) }
      }.padding(20).frame(maxWidth: .infinity, alignment: .leading).card()
        .disabled(model.busy || !model.ready || model.pendingChallenge != nil)
    }
    .task(id: model.pendingChallenge) {
      if let challenge = model.pendingChallenge { await model.acknowledge(challenge) }
    }
    .onChange(of: target) { reset() }
    .onChange(of: profile) { reset() }
    .onChange(of: model.retirement) { reset() }
  }

  private func reset() {
    receipt = nil
    confirmed = nil
    reviewed = nil
    note = nil
  }

  @ViewBuilder private var preparation: some View {
    if let active = model.active, let profile {
      Text(active.label("name")).font(.headline)
      Picker(model.t("Engine"), selection: $target) {
        Text(model.t("System Proxy")).tag("system_proxy")
        Text(model.t("TUN Mode")).tag("tunnel")
      }.pickerStyle(.segmented)
      Button(
        model.t("Prepare cutover to {value1}").replacingOccurrences(
          of: "{value1}", with: targetLabel)
      ) {
        reset()
        let requested = ContinuousClock.now
        let captured = target
        model.run("prepare_legacy_cutover", ["target": captured]) { value in
          do {
            guard let row = value as? Record, row.string("target") == captured,
              profile == self.profile, target == captured
            else { throw DesktopError("Preparation no longer matches the active profile") }
            if row.count == 2 && row.string("status") == "awaiting_approval" {
              note = model.t(
                "System Extension approval is required in System Settings. Approve it, then Prepare again."
              )
            } else {
              receipt = try CutoverReceipt(
                row, target: captured, profile: profile, requested: requested)
            }
          } catch { model.issue = error.localizedDescription }
        }
      }
      if let receipt {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
          if receipt.current(target: target, profile: profile) {
            confirmation(receipt)
          } else {
            Text(model.t("The cutover preparation expired. Prepare the replacement again."))
          }
        }
      }
    } else {
      Text(
        model.t(
          "Import and select a replacement profile on Profiles before retiring older CFM components. Normal networking uses the System Proxy and TUN switches."
        ))
    }
  }

  @ViewBuilder private func confirmation(_ current: CutoverReceipt) -> some View {
    Toggle(
      model.t("I have reviewed DNS for every active service in System Settings."),
      isOn: Binding(get: { reviewed == current.id }, set: { reviewed = $0 ? current.id : nil }))
    Toggle(
      model.t(
        "I understand this one-way cutover retires older CFM components and managed data and cannot be undone."
      ),
      isOn: Binding(get: { confirmed == current.id }, set: { confirmed = $0 ? current.id : nil }))
    Button(
      model.t("Confirm one-way cutover to {value1}").replacingOccurrences(
        of: "{value1}", with: targetLabel), role: .destructive
    ) {
      guard receipt == current, current.current(target: target, profile: profile),
        confirmed == current.id,
        model.handoff, model.pendingChallenge == nil
      else { return }
      let args: Record = [
        "receipt_id": current.id, "cutover_confirmed": true,
        "dns_review_confirmed": reviewed == current.id,
      ]
      reset()
      model.run("disable_service_mode", args)
    }.disabled(
      confirmed != current.id || (model.retirement == .dnsReview && reviewed != current.id))
  }
}
