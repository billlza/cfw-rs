import SwiftUI

private let serviceNames = ["Claude", "ChatGPT", "Anthropic", "Cloudflare"]
private func verdict(_ response: Record) -> String {
  guard let status = response.obj("value").number("http_status") else {
    return response.label("reason")
  }
  switch Int(status) {
  case 200...299: return "Reachable"
  case 300...399: return "Redirect"
  case 401: return "Authentication required"
  case 403: return "Access denied"
  case 429: return "Rate limited"
  default: return "HTTP error"
  }
}
private func observedTime(_ report: Record?) -> String {
  guard let ms = report?.number("observed_at_ms") else { return "—" }
  return Date(timeIntervalSince1970: ms / 1000).formatted(date: .omitted, time: .standard)
}
struct ServiceIcon: View {
  let name: String

  var body: some View {
    if let icon = NSImage(named: "Service-\(name)") {
      Image(nsImage: icon)
        .renderingMode(.original).resizable().interpolation(.high).scaledToFit()
        .padding(name == "Claude" ? 4 : 0)
        .frame(width: 28, height: 28)
        .background(.white)
        .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        .accessibilityHidden(true)
    }
  }
}

private struct Service: View {
  let model: DesktopModel
  let name: String
  let expanded: Bool
  private var record: Record? { model.report?.rows("services").first { $0.string("name") == name } }
  var body: some View {
    HStack(spacing: 10) {
      ServiceIcon(name: name)
      VStack(alignment: .leading) {
        Text(name).font(.system(size: 14, weight: .medium))
        if expanded, let host = record?["host"] as? String {
          Text(host).font(.caption).foregroundStyle(.secondary)
        }
      }.frame(minWidth: expanded ? 116 : 0, alignment: .leading)
      Spacer(minLength: 2)
      if model.requestID != nil && expanded {
        Text(model.t("Waiting for report")).foregroundStyle(.secondary)
      } else if let record {
        let response = record.obj("response")
        let ms = response.obj("value").number("elapsed_ms")
        let status = verdict(response)
        let code = response.obj("value").number("http_status").map { String(Int($0)) } ?? ""
        if status == "Reachable" && !model.stale { Circle().fill(.mint).frame(width: 7, height: 7) }
        if expanded || status != "Reachable" {
          Text(model.t(status) + " " + (expanded ? code : "")).foregroundStyle(
            status == "Reachable" ? Color.primary : .orange)
        }
        if expanded {
          Spacer()
          Text(egress(record.obj("egress"))).font(.callout).textSelection(.enabled)
          Spacer()
          if let ms { ProgressView(value: min(1, ms / maximum)).frame(maxWidth: 85) }
        }
        Text(ms.map { String(Int($0)) + " ms" } ?? "—").monospacedDigit().foregroundStyle(
          .secondary)
      } else {
        Text("—").foregroundStyle(.secondary)
      }
    }.lineLimit(1).minimumScaleFactor(0.7)
  }
  private var maximum: Double {
    max(
      1,
      model.report?.rows("services").compactMap {
        $0.obj("response").obj("value").number("elapsed_ms")
      }.max() ?? 1)
  }
  func egress(_ entry: Record) -> String {
    guard !entry.isEmpty else { return model.t("Not provided") }
    if entry.string("status") == "failed" { return entry.label("reason") }
    return model.reveal ? entry.obj("value").label("ip") : model.t("Hidden")
  }
}
struct ServiceSummary: View {
  let model: DesktopModel
  var body: some View {
    Button {
      model.diagnostics = true
      model.reveal = false
      model.navigate(.connections)
    } label: {
      VStack(spacing: 0) {
        HStack {
          Text(model.t("Service status")).panelTitle()
          Spacer()
          Text(model.stale ? model.t("Out of date") : observedTime(model.report)).foregroundStyle(
            .secondary)
          Image(systemName: "chevron.right")
        }.padding(.bottom, 6)
        ForEach(serviceNames, id: \.self) { name in
          if name != serviceNames.first { Divider() }
          Service(model: model, name: name, expanded: false).frame(maxHeight: .infinity)
        }
        Text(model.t(model.report == nil ? "Not checked yet" : "Last check · HTTP response time"))
          .font(.caption).foregroundStyle(.secondary).frame(
            maxWidth: .infinity, alignment: .leading
          ).padding(.top, 5)
      }.padding(18).card()
    }.buttonStyle(.plain)
  }
}
struct DiagnosticPanel: View {
  @Bindable var model: DesktopModel
  @State private var confirmIP = false
  private var address: String? { model.report?.obj("routed_egress").obj("value")["ip"] as? String }
  var body: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 14) {
        HStack {
          Text(model.t("Service status")).panelTitle()
          Text(
            model.t(
              model.stale ? "Out of date" : model.report == nil ? "Not checked yet" : "Last check")
              + " " + observedTime(model.report)
          ).foregroundStyle(.secondary)
          Spacer()
          Button(model.t(model.reveal ? "Hide IP" : "Show IP")) { model.reveal.toggle() }.disabled(
            model.requestID != nil)
          if model.requestID != nil { ProgressView().controlSize(.small) }
          Button(
            model.t(
              model.requestID != nil ? "Cancel" : model.report == nil ? "Run checks" : "Check again"
            )
          ) { model.check() }.buttonStyle(.borderedProminent).disabled(!model.ready)
        }
        HStack {
          path("system_egress", "System request path", "laptopcomputer")
          PathWaves(active: model.foreground && model.requestID != nil).frame(
            minWidth: 40, maxWidth: .infinity)
          path("routed_egress", "Proxy request path", "cat.fill")
        }.padding(22).frame(height: 130).card()
        HStack(spacing: 20) {
          Spacer()
          ForEach(["ipv4", "ipv6"], id: \.self) { key in
            let item = model.report?.obj(key) ?? [:]
            Text(
              key.uppercased() + "  "
                + (model.requestID != nil
                  ? model.t("Checking…")
                  : item["value"] != nil
                    ? model.reveal ? item.label("value") : model.t("Hidden") : item.label("reason"))
            )
            .textSelection(.enabled)
          }
          Spacer()
        }
        VStack {
          HStack {
            ForEach(["Service", "HTTP response", "Service exit", "HTTP duration"], id: \.self) {
              key in Text(model.t(key)).frame(maxWidth: .infinity, alignment: .leading)
            }
          }.foregroundStyle(.secondary)
          ForEach(serviceNames, id: \.self) { name in
            Divider()
            Service(model: model, name: name, expanded: true).frame(height: 43)
          }
        }.padding(15).card()
        Text(
          model.t(
            "Checks contact Cloudflare, ipify, Claude, ChatGPT and Anthropic. System requests may also use a VPN or TUN."
          )
        ).font(.callout).foregroundStyle(.secondary)
        HStack(spacing: 18) {
          Button(model.t("IP information")) { confirmIP = true }.disabled(
            address == nil || model.stale)
          Button(model.t("Check DNS")) { probe("connection_dns_check") }
          Button(model.t("Check UDP")) { probe("connection_udp_check") }
          Spacer()
        }.disabled(!model.ready || model.requestID != nil)
        Text(model.t("DNS uses bash.ws. UDP uses Cloudflare STUN from this app.")).font(.caption)
          .foregroundStyle(.secondary)
        if let data = model.udpProbe {
          ProbeDetails(model: model, data: data).padding().card()
        }
        if let data = model.extraProbe {
          ProbeDetails(model: model, data: data).padding().card()
        }
      }
    }.onDisappear {
      model.reveal = false
      model.extraProbe = nil
      model.extraRevision = nil
      model.udpProbe = nil
      model.udpRevision = nil
    }
    .confirmationDialog(model.t("Send this exit IP to IPQuery?"), isPresented: $confirmIP) {
      Button(model.t("Continue")) { if let address { probe("connection_ip_information", address) } }
    }
  }
  func probe(_ command: String, _ ip: String? = nil) {
    model.check(command, ip: ip)
  }
  func path(_ key: String, _ title: String, _ icon: String) -> some View {
    let result = model.report?.obj(key) ?? [:]
    let item = result.obj("value")
    let location = [item.string("country"), item.string("colo")].filter { !$0.isEmpty }.joined(
      separator: " · ")
    return HStack {
      Image(systemName: icon).font(.system(size: 32)).foregroundStyle(.tint)
      VStack(alignment: .leading, spacing: 7) {
        Text(model.t(title)).foregroundStyle(.secondary)
        Text(model.requestID != nil ? model.t("Checking…") : location.shown).font(.title3.bold())
        Text(
          item["ip"] == nil
            ? result.label("reason") : model.reveal ? item.string("ip") : model.t("IP hidden")
        ).textSelection(.enabled)
      }
    }
  }
}
struct PathWaves: View {
  var active: Bool
  @Environment(\.accessibilityReduceMotion) var reduce
  var body: some View {
    TimelineView(.animation(minimumInterval: 1 / 30, paused: !active || reduce)) { time in
      let phase = active && !reduce ? time.date.timeIntervalSinceReferenceDate * 2 : 0
      Canvas { context, size in
        for direction in [-1.0, 1.0] {
          var p = Path()
          for i in 0...100 {
            let t = Double(i) / 100
            let pt = CGPoint(
              x: t * size.width,
              y: size.height * 0.5 + direction * sin(t * Double.pi) * sin(t * 7 + phase) * 22)
            if i == 0 { p.move(to: pt) } else { p.addLine(to: pt) }
          }
          context.stroke(p, with: .color(direction < 0 ? .azure : .mintFlow), lineWidth: 2)
        }
      }
    }
  }
}
struct LiveConnections: View {
  @Bindable var model: DesktopModel
  @State private var search = ListSearch()
  @State private var order = ConnectionSort.started
  @State private var descending = false
  @State private var close: Record?
  @State private var details = false
  var filtered: [Record] {
    order.visible(
      model.connections, search: search, showProcess: model.showProcess, descending: descending)
  }
  private var controls: some View {
    HStack {
      Text(model.traffic.number("count").map { String(Int($0)) } ?? "—").panelTitle()
      TextField(
        model.t("Search domains, processes or rules"),
        text: Binding(get: { search.text }, set: { search = ListSearch($0) })
      )
      .textFieldStyle(.roundedBorder)
      .accessibilityLabel(model.t("Search domains, processes or rules"))
      if search.literal { Text(model.t("Plain text search")).font(.caption) }
      Picker("", selection: $order) {
        ForEach(ConnectionSort.allCases, id: \.self) { sort in
          Text(model.t(sort.rawValue)).tag(sort)
        }
      }.labelsHidden().frame(width: 108).onChange(of: order) { descending = false }
      Button {
        descending.toggle()
      } label: {
        Image(systemName: descending ? "arrow.down" : "arrow.up")
      }.accessibilityLabel(model.t(descending ? "Descending order" : "Ascending order"))
      Button(model.t(model.paused ? "Resume" : "Pause")) { model.toggleStream(log: false) }
      Menu {
        Toggle(model.t("Show process"), isOn: $model.showProcess)
        Button(model.t("Close all connections"), role: .destructive) {
          close = ["expected": model.stream]
        }.disabled(model.stream.isEmpty)
      } label: {
        Image(systemName: "ellipsis")
      }.frame(width: 49)
    }
  }
  var body: some View {
    VStack {
      controls
      if let total = model.traffic.number("count"), Int(total) > model.connections.count {
        Text("\(model.connections.count) / \(Int(total))").font(.caption)
          .foregroundStyle(.secondary)
      }
      GeometryReader { geo in
        let narrow = geo.size.width < 760
        let items = filtered
        let detail = model.connections.first { $0.string("id") == model.detail }
        HStack(spacing: 14) {
          ScrollView {
            LazyVStack(spacing: 0) {
              if items.isEmpty {
                Text(
                  model.t(
                    model.paused
                      ? "Paused" : model.traffic.isEmpty ? "Unavailable" : "No connections")
                ).foregroundStyle(.secondary).padding(50)
              }
              ForEach(items.indices, id: \.self) { i in
                let connection = items[i]
                Button {
                  withAnimation(.smooth(duration: 0.4)) { model.detail = connection.string("id") }
                } label: {
                  HStack {
                    ProcessIcon(
                      cache: model.icons,
                      path: model.showProcess
                        ? connection.obj("metadata").string("processPath") : ""
                    ).frame(width: 33, height: 33)
                    VStack(alignment: .leading) {
                      Text(process(connection)).bold()
                      Text(host(connection)).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text(order.metric(connection)).monospacedDigit()
                  }.lineLimit(1).truncationMode(.middle).padding(.horizontal, 14).frame(height: 64)
                    .background(
                      model.detail == connection.string("id") ? Color.azure.opacity(0.22) : .clear,
                      in: RoundedRectangle(cornerRadius: 13))
                }.buttonStyle(.plain)
                Divider()
              }
            }
          }.card()
          if !narrow, let detail { inspector(detail) }
        }.overlay(alignment: .trailing) {
          if narrow, let detail {
            inspector(detail).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18))
          }
        }
      }
    }.confirmationDialog(
      model.t("Close connection?"),
      isPresented: Binding(get: { close != nil }, set: { if !$0 { close = nil } }),
      presenting: close
    ) { args in
      Button(model.t("Close"), role: .destructive) {
        model.run(args["id"] == nil ? "close_all_connections" : "close_connection", args)
      }
    }
  }
  func host(_ row: Record) -> String {
    let m = row.obj("metadata")
    return m.string("host").isEmpty ? m.label("destinationIP") : m.string("host")
  }
  func process(_ row: Record) -> String {
    let path = row.obj("metadata").string("processPath")
    return model.showProcess && !path.isEmpty
      ? (path as NSString).lastPathComponent : model.t("Not provided")
  }
  func inspector(_ row: Record) -> some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 14) {
        HStack {
          Text(process(row)).panelTitle()
          Spacer()
          Button {
            model.detail = nil
          } label: {
            Image(systemName: "xmark")
          }.accessibilityLabel(model.t("Close"))
        }
        HStack {
          Text(host(row)).textSelection(.enabled)
          let address = host(row)
          if !address.isEmpty && address != "—" {
            Button(model.t("Copy host")) {
              model.pasteboard.clearContents()
              if !model.pasteboard.setString(address, forType: .string) {
                model.issue = model.t("Unable to copy host")
              }
            }
          }
        }
        Divider()
        Text(model.t("Connection path")).bold()
        ForEach(
          [
            process(row), row.label("rule"),
            (row["chains"] as? [String] ?? []).joined(separator: " → ").shown,
          ].indices, id: \.self
        ) { i in
          let values = [
            process(row), row.label("rule"),
            (row["chains"] as? [String] ?? []).joined(separator: " → ").shown,
          ]
          Label(values[i], systemImage: "circle.circle").foregroundStyle(.tint).textSelection(
            .enabled)
        }
        Divider()
        Text(model.t("Last 30 seconds")).bold()
        TrafficChart(samples: row.rows("history"), window: 30).frame(height: 72)
        LabeledContent(model.t("Uploaded"), value: amount(row.number("upload")))
        LabeledContent(model.t("Downloaded"), value: amount(row.number("download")))
        LabeledContent(model.t("Start time"), value: row.label("start"))
        LabeledContent(model.t("Rule"), value: row.label("rulePayload"))
        ForEach(row.obj("metadata").keys.sorted(), id: \.self) { key in
          if model.showProcess || !key.hasPrefix("process") {
            LabeledContent(key, value: row.obj("metadata").label(key)).textSelection(.enabled)
          }
        }
        Button(model.t("Close this connection"), role: .destructive) {
          close = ["expected": model.stream, "id": row.string("id")]
        }.disabled(model.stream.isEmpty || model.busy)
      }.padding(18)
    }.frame(width: 304).card().transition(.move(edge: .trailing).combined(with: .opacity))
  }
}

// Both reports contain canonical IpAddr strings from the same Rust process.
func udpComparison(_ udp: Record, _ https: Record?) -> String {
  var seen = 0
  var matched = 0
  for family in ["ipv4", "ipv6"] {
    guard let observed = udp.obj(family)["value"] as? String else { continue }
    seen += 1
    guard let reference = https?.obj(family)["value"] as? String else { continue }
    if observed != reference {
      return "Different UDP and HTTPS exits observed. Review your routing and TUN settings."
    }
    matched += 1
  }
  if seen == 0 { return "No public UDP candidate was observed; this does not prove protection." }
  if seen != matched { return "No comparable HTTPS result; run connectivity checks first." }
  return matched == 2
    ? "Observed UDP and HTTPS exits match."
    : "The UDP addresses gathered so far match the HTTPS exits."
}

private struct ProbeDetails: View {
  let model: DesktopModel
  let data: Record
  private func address(_ row: Record, _ key: String) -> String {
    guard row[key] is String else { return row.label("reason") }
    return model.reveal ? row.string(key) : model.t("IP hidden")
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 9) {
      if data["resolvers"] != nil {
        LabeledContent(
          model.t("Lookup failures"), value: String(Int(data.number("lookup_failures") ?? 0)))
        let entries = data.rows("resolvers")
        ForEach(entries.indices, id: \.self) { i in
          let entry = entries[i]
          LabeledContent(
            address(entry, "ip"), value: entry.label("country") + " · " + entry.label("asn"))
        }
      } else if data["ipv4"] != nil {
        ForEach(["ipv4", "ipv6"], id: \.self) { key in
          LabeledContent("UDP · " + key.uppercased(), value: address(data.obj(key), "value"))
        }
        let current =
          !model.stale && model.udpRevision != nil && model.udpRevision == model.reportRevision
        Text(model.t(udpComparison(data, current ? model.report : nil))).font(.callout)
        if ["ipv4", "ipv6"].contains(where: { data.obj($0).string("reason") == "udp_timeout" }) {
          Text(model.t("UDP check timed out. Verification is incomplete.")).foregroundStyle(.orange)
        }
      } else {
        LabeledContent("IPQuery", value: address(data, "ip"))
        ForEach(["country", "region", "city", "isp", "company", "asn", "timezone"], id: \.self) {
          key in
          if let value = data[key] as? String { LabeledContent(model.t(key), value: value) }
        }
        Divider()
        let risk = data.obj("risk")
        ForEach(risk.keys.sorted(), id: \.self) { key in
          if let value = risk[key] as? NSNumber {
            LabeledContent(
              model.t(key),
              value: key == "risk_score"
                ? value.stringValue : model.t(value.boolValue ? "Yes" : "No"))
          }
        }
      }
    }.textSelection(.enabled)
  }
}
