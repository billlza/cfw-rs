import CoreImage.CIFilterBuiltins
import SwiftUI

struct VaultForm: Identifiable {
  let id: String
  let entries: [Record]
}
struct VaultEditor: View {
  let model: DesktopModel
  let form: VaultForm
  @State private var values: [Int: String] = [:]
  @State private var issue: String?
  @State private var saving = false
  @Environment(\.dismiss) var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(model.t("Credentials")).font(.title2.bold())
      if form.entries.isEmpty { Text(model.t("No credentials required")) }
      ScrollView {
        VStack(alignment: .leading, spacing: 14) {
          ForEach(form.entries.indices, id: \.self) { i in
            let item = form.entries[i]
            let reference = item.obj("reference")
            Label(
              reference.label("id") + " · " + reference.label("kind"),
              systemImage: item.flag("present") ? "lock.fill" : "lock.open")
            SecureField(
              model.t("Secret"), text: Binding(get: { values[i] ?? "" }, set: { values[i] = $0 }))
          }
        }
      }
      if let issue { Text(issue).foregroundStyle(.red) }
      HStack {
        Spacer()
        Button(model.t("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(model.t("Apply")) {
          saving = true
          Task {
            defer { saving = false }
            do {
              let entries = form.entries.indices.compactMap { i -> Record? in
                guard let secret = values[i], !secret.isEmpty else { return nil }
                return ["reference": form.entries[i].obj("reference"), "secret": secret]
              }
              _ = try await model.bridge.invoke(
                "provision_profile_credentials", ["profile_id": form.id, "credentials": entries])
              values.removeAll()
              dismiss()
              await model.refresh()
            } catch { issue = error.localizedDescription }
          }
        }.disabled(!values.values.contains { !$0.isEmpty })
      }.disabled(saving)
    }.padding(22).frame(width: 490, height: 410).interactiveDismissDisabled(saving)
      .onDisappear { values.removeAll() }
  }
}
struct SubscriptionQR: Identifiable {
  let id = UUID()
  let image: CGImage
  init(_ bytes: Data) throws {
    let filter = CIFilter.qrCodeGenerator()
    filter.message = bytes
    filter.correctionLevel = "M"
    guard let output = filter.outputImage,
      let image = CIContext().createCGImage(output, from: output.extent)
    else {
      throw DesktopError("Unable to encode subscription")
    }
    self.image = image
  }
}
struct ProfileOptions: View {
  let model: DesktopModel
  @State private var interval: String?
  var body: some View {
    Picker(
      model.t("Auto update"),
      selection: Binding(
        get: { interval },
        set: { choice in
          guard let choice else { return }
          model.run("set_subscription_update_interval", ["interval": choice]) { result in
            interval = (result as? Record)?["interval"] as? String
          }
        })
    ) {
      ForEach(["off", "six_hours", "twelve_hours", "daily", "weekly"], id: \.self) { key in
        Text(model.t(key)).tag(Optional(key))
      }
    }.fixedSize().disabled(interval == nil || model.busy)
      .task {
        guard model.ready else { return }
        do {
          interval = try await model.bridge.object("subscription_updates")["interval"] as? String
        } catch { model.issue = error.localizedDescription }
      }
  }
}
extension Workspace {
  func edit(_ id: String, section: String? = nil) {
    model.run("read_profile_text", ["id": id]) { value in
      guard let text = value as? Record else {
        model.issue = "Invalid profile"
        return
      }
      do {
        var body = text.string("body")
        if let section {
          guard let document = try JSONSerialization.jsonObject(with: Data(body.utf8)) as? Record,
            let field = document[section]
          else { throw DesktopError(model.t("Not provided")) }
          body = String(
            decoding: try JSONSerialization.data(
              withJSONObject: field, options: [.prettyPrinted, .sortedKeys]), as: UTF8.self)
        }
        editor = DocumentPanel(title: text.label("name"), value: body) { _, input in
          var next = input
          if let section {
            guard
              var document = try JSONSerialization.jsonObject(with: Data(text.string("body").utf8))
                as? Record
            else { throw DesktopError("Invalid profile") }
            document[section] = try JSONSerialization.jsonObject(with: Data(input.utf8))
            next = String(
              decoding: try JSONSerialization.data(
                withJSONObject: document, options: [.sortedKeys]), as: UTF8.self)
          }
          _ = try await model.bridge.invoke(
            "save_profile_text", ["id": id, "body": next, "expected_digest": text.string("digest")])
        }
      } catch { model.issue = error.localizedDescription }
    }
  }
}
