import SwiftUI

struct DesktopView: View {
  @Bindable var model: DesktopModel
  @Environment(\.colorScheme) var scheme
  @Environment(\.accessibilityReduceMotion) var reduce
  @Environment(\.accessibilityReduceTransparency) var opaque
  @Namespace private var nav
  private var dark: Bool { (model.theme ?? scheme) == .dark }
  var body: some View {
    VStack(spacing: 0) {
      HStack {
        Text(model.t(model.handoff ? "Legacy maintenance" : model.page.label)).padding(.leading, 78)
          .foregroundStyle(.secondary)
        Spacer()
        if model.loading || model.busy { ProgressView().controlSize(.small) }
        Button(model.t("Reload")) {
          Task { if model.ready { await model.refresh() } else { await model.connect() } }
        }
        .controlSize(.small).disabled(model.loading)
      }.padding(.horizontal, 14).frame(height: 36)
      HStack(spacing: 14) {
        sidebar.frame(width: 196).card(22).disabled(model.handoff || model.restartRequired)
        VStack(spacing: 0) {
          if let error = model.issueMessage {
            HStack {
              Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
              Text(error).font(.callout).lineLimit(2).textSelection(.enabled)
              Spacer()
              Button {
                model.issue = nil
              } label: {
                Image(systemName: "xmark.circle.fill")
              }.buttonStyle(.plain).accessibilityLabel(model.t("Dismiss"))
            }.padding(10).background(.orange.opacity(0.12)).padding(.top, 10)
          }
          if model.restartRequired {
            VStack(spacing: 16) {
              Text(
                model.t("Restart the app to reload its installation identity before connecting."))
              Button(model.t("Restart app")) { model.run("restart_after_identity_recovery") }
                .disabled(model.busy)
            }.padding(28)
          } else if model.handoff {
            MaintenanceSession(model: model).padding(.top, 20)
          } else {
            if model.retirement == .recover, model.page != .settings {
              HStack {
                Text(model.t("The unfinished legacy transaction requires explicit recovery."))
                Button(model.t("Settings")) { model.navigate(.settings) }
              }.padding(.top, 10)
            }
            header.frame(height: 70)
            switch model.page {
            case .general:
              if model.overview { Overview(model: model) } else { GeneralSettings(model: model) }
            case .connections:
              if model.diagnostics {
                DiagnosticPanel(model: model)
              } else {
                LiveConnections(model: model)
              }
            default: Workspace(model: model).id(model.page)
            }
          }
        }.padding(.horizontal, 18).padding(.bottom, 18)
          .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
          .background(
            (dark ? Color(red: 0.04, green: 0.09, blue: 0.16) : Color.white).opacity(
              opaque ? 1 : 0.68), in: RoundedRectangle(cornerRadius: 22)
          )
          .overlay(RoundedRectangle(cornerRadius: 22).strokeBorder(.primary.opacity(0.12)))
      }.padding([.horizontal, .bottom], 14)
    }
    .background(
      LinearGradient(
        colors: dark
          ? [
            Color(red: 0.09, green: 0.18, blue: 0.28), Color(red: 0.12, green: 0.26, blue: 0.44),
            Color(red: 0.045, green: 0.09, blue: 0.16),
          ]
          : [
            Color(red: 0.97, green: 0.98, blue: 1), Color(red: 0.82, green: 0.9, blue: 1),
            Color(red: 0.91, green: 0.95, blue: 1),
          ], startPoint: .topLeading, endPoint: .bottomTrailing)
    )
    .foregroundStyle(
      dark ? Color(red: 0.93, green: 0.96, blue: 1) : Color(red: 0.1, green: 0.17, blue: 0.29)
    )
    .dropDestination(for: URL.self) { files, _ in model.importDroppedProfiles(files) }
    .environment(\.colorScheme, dark ? .dark : .light)
    .font(
      model.settings.string("font_family").isEmpty
        ? .body : .custom(model.settings.string("font_family"), size: 13, relativeTo: .body)
    )
    .tint(dark ? Color.azure : .ocean)
    .ignoresSafeArea()
    .task(id: model.page) { if model.ready { await model.refresh() } }
    .task {
      while !Task.isCancelled {
        do { try await Task.sleep(for: .seconds(2)) } catch { return }
        if model.foreground { await model.checkFreshness() }
      }
    }
  }
  private var sidebar: some View {
    VStack(spacing: 0) {
      VStack(alignment: .leading, spacing: 7) {
        ForEach(["up", "down"], id: \.self) { key in
          Label(
            amount(model.traffic.obj("rate").number(key), rate: true),
            systemImage: key == "up" ? "arrow.up" : "arrow.down"
          )
          .font(.system(size: 14, design: .monospaced)).lineLimit(1)
        }
      }.frame(height: 90)
      ForEach(Page.allCases) { item in
        let selected = model.page == item
        Button {
          withAnimation(reduce ? nil : .smooth(duration: 0.35)) { model.navigate(item) }
        } label: {
          HStack(spacing: 15) {
            Image(systemName: item.icon).frame(width: 20).foregroundStyle(
              dark ? Color.azure : .ocean)
            Text(model.t(item.label)).lineLimit(1).minimumScaleFactor(0.77)
            Spacer(minLength: 0)
          }.font(.system(size: 15, weight: selected ? .semibold : .regular)).padding(
            .horizontal, 16
          )
          .frame(maxWidth: .infinity, maxHeight: 46).contentShape(Capsule())
          .background {
            if selected {
              Capsule().fill(
                .linearGradient(
                  colors: [Color.azure.opacity(0.52), Color.ocean.opacity(0.13)],
                  startPoint: .topLeading, endPoint: .bottomTrailing)
              )
              .overlay(Capsule().strokeBorder(.blue.opacity(0.5))).matchedGeometryEffect(
                id: "navigation", in: nav)
            }
          }
        }.buttonStyle(.plain).accessibilityIdentifier("nav-" + item.id).accessibilityAddTraits(
          selected ? .isSelected : []
        )
        .frame(maxHeight: .infinity)
      }
      Divider().padding(.vertical, 9)
      HStack {
        Text(model.t("Uptime")).foregroundStyle(.secondary)
        Spacer()
        TimelineView(.periodic(from: model.launched, by: 1)) { time in
          Text(duration(time.date.timeIntervalSince(model.launched))).monospacedDigit()
        }
      }.padding(.horizontal, 12)
      HStack {
        Status(model: model)
        Spacer()
      }.padding(12)
    }.padding(.horizontal, 8).padding(.vertical, 8)
  }
  private var header: some View {
    HStack(spacing: 14) {
      if model.page == .general {
        Kitty(dark: dark, globe: false).frame(width: 46)
        Text("Clash for Mac").font(.system(size: 26)).lineLimit(1).minimumScaleFactor(0.7)
        Spacer(minLength: 4)
        Picker("", selection: $model.overview) {
          Text(model.t("General settings")).tag(false)
          Text(model.t("Overview")).tag(true)
        }.frame(maxWidth: 225)
      } else {
        Label(model.t(model.page.label), systemImage: model.page.icon).font(.title2.bold())
        if model.page == .connections {
          Picker("", selection: $model.diagnostics) {
            Text(model.t("Live connections")).tag(false)
            Text(model.t("Connection diagnostics")).tag(true)
          }.frame(maxWidth: 310)
        }
        Spacer()
      }
    }.pickerStyle(.segmented).labelsHidden().controlSize(.large)
  }
}

struct Status: View {
  let model: DesktopModel
  var body: some View {
    HStack(spacing: 8) {
      Circle().fill(
        model.phase == .connected
          ? Color.mint : model.phase == .failed ? .red : model.phase == .off ? .secondary : .orange
      ).frame(width: 10, height: 10)
      Text(model.status).lineLimit(1)
    }
  }
}
struct Overview: View {
  let model: DesktopModel
  @Environment(\.colorScheme) var scheme
  var body: some View {
    GeometryReader { frame in
      ScrollView {
        VStack(spacing: 14) {
          hero
          if frame.size.width < 760 {
            TrafficPanel(model: model).frame(height: 274)
            ServiceSummary(model: model).frame(height: 280)
          } else {
            HStack(spacing: 14) {
              TrafficPanel(model: model)
              ServiceSummary(model: model).frame(width: frame.size.width * 0.38)
            }.frame(height: max(232, frame.size.height - 327))
          }
          Button {
            model.diagnostics = false
            model.navigate(.connections)
          } label: {
            HStack(spacing: 12) {
              Image(systemName: "link").foregroundStyle(.tint)
              Text(model.t("Live connections")).font(.headline)
              Text(model.traffic.number("count").map { String(Int($0)) } ?? "—").foregroundStyle(
                .tint
              ).bold()
              Spacer()
              HStack(spacing: 8) {
                ForEach(model.icons.recent(in: model.connections), id: \.self) { path in
                  ProcessIcon(cache: model.icons, path: path).frame(width: 26, height: 26)
                }
              }
              Text(model.t("View connection path")).font(.callout).foregroundStyle(.secondary)
              Image(systemName: "chevron.right")
            }.padding(.horizontal, 20).frame(height: 71).card()
          }.buttonStyle(.plain)
        }
      }.scrollIndicators(.hidden)
    }
  }
  private var hero: some View {
    VStack(spacing: 0) {
      ZStack(alignment: .leading) {
        GlassCat(phase: model.phase, foreground: model.foreground).padding(.leading, 195)
        VStack(alignment: .leading, spacing: 12) {
          Status(model: model).bold()
          Button {
            model.navigate(.proxies)
          } label: {
            HStack {
              Text(model.node ?? model.t("Proxies")).font(.system(size: 34, weight: .bold))
                .lineLimit(1).truncationMode(.middle).minimumScaleFactor(0.6)
              Image(systemName: "chevron.down").bold()
            }
          }.buttonStyle(.plain)
          HStack {
            Text(
              model.ready
                ? model.active?.string("name") ?? model.t("No profile")
                : model.t("Service not ready")
            ).lineLimit(1)
            if model.groups.count > 1 { Text(model.group?.string("name") ?? "").lineLimit(1) }
            Divider().frame(height: 16)
            Text(
              model.t("Node latency") + " "
                + (model.delays[model.node ?? ""] ?? model.t("Untested")))
          }.font(.callout).foregroundStyle(.secondary)
        }.frame(maxWidth: 390, alignment: .leading).padding(.leading, 23)
      }.frame(height: 170)
      Divider()
      HStack(spacing: 18) {
        Picker(
          "",
          selection: Binding(
            get: { model.mode?.lowercased() },
            set: { if let value = $0 { model.run("set_proxy_mode", ["mode": value]) } })
        ) {
          ForEach(["Global", "Rule", "Direct"], id: \.self) { item in
            Text(model.t(item)).tag(Optional(item.lowercased()))
          }
        }.labelsHidden().pickerStyle(.segmented).frame(maxWidth: 240)
          .disabled(model.mode == nil || model.phase != .connected || model.busy)
        Divider().frame(height: 22)
        EngineToggle(model: model, isTunnel: false)
        EngineToggle(model: model, isTunnel: true)
        Spacer(minLength: 0)
      }.padding(.horizontal, 20).frame(height: 57).background(.blue.opacity(0.04))
    }.background(
      LinearGradient(
        colors: [.clear, Color.azure.opacity(scheme == .dark ? 0.22 : 0.34)], startPoint: .leading,
        endPoint: .trailing)
    )
    .clipShape(RoundedRectangle(cornerRadius: 18)).card()
  }
}
struct EngineToggle: View {
  let model: DesktopModel
  let isTunnel: Bool
  var body: some View {
    let caps = model.engine.obj("capabilities")
    let on = isTunnel ? model.tunnel : model.proxy
    let combined = isTunnel ? model.proxy : model.tunnel
    if model.phase == .unknown || model.phase == .failed {
      Label(model.t(isTunnel ? "TUN Mode" : "System Proxy"), systemImage: "questionmark.circle")
        .foregroundStyle(.secondary).help(model.status)
    } else {
      Toggle(
        model.t(isTunnel ? "TUN Mode" : "System Proxy"),
        isOn: Binding(
          get: { on },
          set: { next in
            model.run(isTunnel ? "set_tun_enabled" : "set_system_proxy_enabled", ["enabled": next])
          })
      ).toggleStyle(.switch).fixedSize()
        .disabled(
          !model.canRun
            || (!on
              && (!caps.flag(isTunnel ? "tunnel" : "system_proxy")
                || (combined && !caps.flag("tunnel_system_proxy"))))
        )
    }
  }
}
