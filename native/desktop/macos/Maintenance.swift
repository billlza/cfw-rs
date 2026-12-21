import SwiftUI

struct MaintenanceActions: View {
  let model: DesktopModel
  @State private var unused: Record?
  @State private var migration: Record?
  @State private var notice: String?
  @State private var reset = false
  @State private var query: String = ""
  @State private var answer: String?
  @State private var selectedType = "A"
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Label(model.t("DNS lookup"), systemImage: "network").font(.headline)
      HStack {
        TextField(model.t("Host"), text: $query).textFieldStyle(.roundedBorder)
        Picker("", selection: $selectedType) {
          Text("A").tag("A")
          Text("AAAA").tag("AAAA")
        }.labelsHidden().frame(width: 88)
        Button(model.t("Search")) {
          answer = nil
          model.run("dns_query", ["name": query, "record_type": selectedType]) { data in
            do { answer = try formatted(data) } catch { model.issue = error.localizedDescription }
          }
        }.disabled(query.isEmpty || model.phase != .connected)
      }
      if let answer { Text(answer).font(.body.monospaced()).textSelection(.enabled) }
      Divider()
      HStack {
        Button(model.t("Clean up credentials")) {
          model.run("preview_credential_gc") { value in
            guard let item = value as? Record, let id = item["preview_id"] as? String,
              UUID(uuidString: id) != nil,
              let count = item["orphan_count"] as? UInt32,
              let references = item["orphan_references"] as? [Record], count == references.count
            else {
              model.issue = "Invalid credential preview"
              return
            }
            if count == 0 {
              // No cleanup authority is retained for an empty preview.
              notice = model.t("Unused credentials") + " · 0"
            } else {
              unused = item
            }
          }
        }
        Button(model.t("Migrate subscription")) {
          // macOS only admits the user's existing legacy application directory.
          model.run("preview_legacy_cfw_profile_migration") { value in
            guard let item = value as? Record else {
              model.issue = model.t("Invalid service response")
              return
            }
            switch item.string("status") {
            case "ready" where item["preview_id"] is String:
              migration = item
            case "no_active_profile":
              notice = model.t("No active subscription")
            case "not_subscription" where item["reason"] is String:
              notice = item.string("reason")
            default:
              model.issue = model.t("Invalid service response")
            }
          }
        }.disabled(model.phase != .off)
        Button(model.t("Restore defaults")) { reset = true }
      }
      SettingsRepair(model: model)
      if let notice { Text(notice).foregroundStyle(.secondary).textSelection(.enabled) }
    }
    .confirmationDialog(
      model.t("Remove unused credentials?"),
      isPresented: Binding(get: { unused != nil }, set: { if !$0 { unused = nil } }),
      presenting: unused
    ) { item in
      if (item.number("orphan_count") ?? 0) > 0 {
        Button(model.t("Delete"), role: .destructive) {
          model.run("commit_credential_gc", ["preview_id": item.string("preview_id")]) { value in
            if let count = (value as? Record)?.number("removed_count") {
              notice = model.t("Removed") + " · " + String(Int(count))
            }
          }
        }
      }
      Button(model.t("Cancel"), role: .cancel) {
        model.run("cancel_credential_gc", ["preview_id": item.string("preview_id")])
      }
    } message: { item in
      Text(
        model.t("Unused credentials") + " · " + String(Int(item.number("orphan_count") ?? 0)) + "\n"
          + item.rows("orphan_references").map { $0.label("id") }.joined(separator: "\n"))
    }
    .confirmationDialog(
      model.t("Migrate subscription"),
      isPresented: Binding(get: { migration != nil }, set: { if !$0 { migration = nil } }),
      presenting: migration
    ) { item in
      Button(model.t("Import")) {
        model.run(
          "commit_legacy_cfw_profile_migration",
          ["preview_id": item.string("preview_id"), "confirmed": true]
        ) { value in
          if let item = value as? Record { notice = model.t("Import") + " · " + item.label("name") }
        }
      }
    } message: { item in
      Text(
        item.label("name") + " · " + item.label("source_host") + " · "
          + amount(item.number("legacy_bytes")))
    }
    .confirmationDialog(model.t("Restore defaults?"), isPresented: $reset) {
      Button(model.t("Restore defaults"), role: .destructive) {
        model.run("reset_settings_snapshot")
      }
    }
  }
}

extension DesktopModel {
  func reviewUpdate() async {
    do {
      let resolution = try await bridge.object("resolve_update_install")
      let outcome = resolution.obj("outcome")
      let version = outcome.string("version")
      switch outcome.string("state") {
      case "installed" where !version.isEmpty:
        updateNotice = t("Installed") + " · " + version
      case "failed" where !version.isEmpty && !outcome.string("code").isEmpty:
        updateNotice =
          t("Update v{version} was not installed").replacingOccurrences(
            of: "{version}", with: version)
          + " · " + outcome.string("code")
        issue = updateNotice
      case "none": break
      default: throw DesktopError("Unexpected update outcome")
      }
      if let pending = resolution["pending"] as? Record {
        guard !pending.string("version").isEmpty,
          ["staged", "preparing", "committing"].contains(pending.string("phase"))
        else {
          throw DesktopError("Invalid pending update")
        }
        if pending.string("phase") == "staged" {
          stagedVersion = pending.string("version")
        } else {
          updateNotice = pending.label("version") + " · " + pending.label("phase")
        }
      } else if resolution["pending"] is NSNull {
        stagedVersion = nil
        if settings.flag("check_for_updates") {
          let result = try await bridge.object("check_for_updates")
          guard result["available"] is Bool else { throw DesktopError("Invalid update response") }
          update = result
        }
      } else {
        throw DesktopError("Missing pending update state")
      }
    } catch { issue = error.localizedDescription }
  }
}

struct UpdateActions: View {
  @Bindable var model: DesktopModel
  @State private var confirm = false
  var body: some View {
    VStack(spacing: 12) {
      if let note = model.updateNotice { Text(note).textSelection(.enabled) }
      Button(model.t("Check for Update…")) {
        model.run("check_for_updates") { value in
          guard let update = value as? Record, update["available"] is Bool else {
            model.issue = "Invalid update response"
            return
          }
          model.update = update
        }
      }.buttonStyle(.borderedProminent).disabled(
        !model.ready || model.busy || model.stagedVersion != nil)
      if let result = model.update {
        if result.flag("available"), let version = result["version"] as? String {
          Text(version).font(.title2.bold())
          Text(result.string("notes")).textSelection(.enabled)
          let args = ["expected_version": version]
          HStack {
            Button(model.t("Release page")) { model.run("open_available_update", args) }
            if result.obj("install").flag("supported"), model.stagedVersion == nil {
              Button(model.t("Download and verify")) {
                model.run("prepare_update_install", args) { value in
                  guard let checked = (value as? Record)?["version"] as? String, checked == version
                  else {
                    model.issue = "Unexpected staged version"
                    return
                  }
                  model.stagedVersion = checked
                  confirm = true
                }
              }
            }
          }.disabled(model.busy)
        } else if result["available"] as? Bool == false {
          Text(model.t("Up to date"))
        }
      }
      if let version = model.stagedVersion {
        Button(model.t("Install and restart") + " · " + version) { confirm = true }.disabled(
          model.busy || model.cancellingUpdate)
      }
      if let progress = model.updateProgress {
        HStack {
          ProgressView().controlSize(.small)
          Text(progress).monospacedDigit()
        }
      }
      if model.preparingVersion != nil || model.stagedVersion != nil {
        Button(model.t("Cancel")) {
          model.cancellingUpdate = true
          Task {
            defer { model.cancellingUpdate = false }
            do {
              let result = try await model.bridge.object("cancel_update_install")
              switch result.string("cancelled") {
              case "staged", "preparation": model.stagedVersion = nil
              case "nothing": await model.reviewUpdate()
              default: model.issue = model.t("Invalid service response")
              }
            } catch { model.issue = error.localizedDescription }
          }
        }.disabled(model.cancellingUpdate || (model.busy && model.preparingVersion == nil))
      }
    }.confirmationDialog(
      model.t("Install and restart?"), isPresented: $confirm, presenting: model.stagedVersion
    ) { version in
      Button(model.t("Install and restart") + " · " + version) {
        model.run("commit_update_install", ["expected_version": version])
      }
    }
  }
}

private struct SettingsRepair: View {
  let model: DesktopModel
  @State private var files: [Record]?
  @State private var selected: Record?
  @State private var receipt: String?
  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      Button(model.t("Check settings files")) {
        files = nil
        model.run("read_unreadable_settings") { data in
          guard let items = data as? [Record] else {
            model.issue = "Invalid settings report"
            return
          }
          files = items
        }
      }
      if let files {
        if files.isEmpty { Text(model.t("No unreadable settings")).foregroundStyle(.secondary) }
        ForEach(files.indices, id: \.self) { index in
          let row = files[index]
          HStack {
            Text(row.label("file") + " · " + row.label("reason")).textSelection(.enabled)
            Spacer()
            if row.flag("replaceable") {
              Button(model.t("Restore defaults")) { selected = row }
            }
          }
        }
      }
      if let receipt { Text(model.t("Backup") + " · " + receipt).textSelection(.enabled) }
    }.confirmationDialog(
      model.t("Keep a copy and reset this file?"),
      isPresented: Binding(get: { selected != nil }, set: { if !$0 { selected = nil } }),
      presenting: selected
    ) { row in
      Button(model.t("Restore defaults") + " · " + row.label("file"), role: .destructive) {
        model.run("replace_unreadable_settings", ["file": row.string("file")]) { data in
          guard let result = data as? Record, let kept = result["kept_as"] as? String,
            result.string("file") == row.string("file")
          else {
            model.issue = "Invalid settings recovery receipt"
            return
          }
          files = nil
          receipt = kept
        }
      }
    }
  }
}
