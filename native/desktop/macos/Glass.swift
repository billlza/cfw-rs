import SwiftUI

extension Color {
  static let ocean = Color(red: 0.09, green: 0.46, blue: 0.97)
  static let azure = Color(red: 0.41, green: 0.7, blue: 1)
  static let mintFlow = Color(red: 0.17, green: 0.82, blue: 0.78)
}
struct Card: ViewModifier {
  @Environment(\.colorScheme) var scheme
  var radius: CGFloat
  func body(content: Content) -> some View {
    let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
    content.background(
      scheme == .dark
        ? Color(red: 0.1, green: 0.18, blue: 0.29).opacity(0.58) : Color.white.opacity(0.76),
      in: shape
    )
    .overlay(shape.strokeBorder(Color.primary.opacity(0.105), lineWidth: 1))
    .shadow(color: .black.opacity(0.045), radius: 5, y: 2)
  }
}
extension View {
  func card(_ radius: CGFloat = 18) -> some View { modifier(Card(radius: radius)) }
  func panelTitle() -> some View { font(.system(size: 17, weight: .semibold)) }
}
struct Cat: Shape {
  func path(in rect: CGRect) -> Path {
    var p = Path()
    p.move(to: CGPoint(x: 23, y: 86))
    p.addCurve(
      to: CGPoint(x: 4, y: 69), control1: CGPoint(x: 11, y: 86), control2: CGPoint(x: 4, y: 78))
    p.addCurve(
      to: CGPoint(x: 30, y: 57), control1: CGPoint(x: 4, y: 56), control2: CGPoint(x: 19, y: 50))
    for (x, y) in [(34, 14), (51, 30), (63, 29), (81, 12), (87, 84)] {
      p.addLine(to: CGPoint(x: x, y: y))
    }
    p.closeSubpath()
    var tail = Path()
    tail.move(to: CGPoint(x: 13, y: 71))
    tail.addCurve(
      to: CGPoint(x: 14, y: 46), control1: CGPoint(x: -9, y: 65), control2: CGPoint(x: 1, y: 41))
    p.addPath(tail.strokedPath(StrokeStyle(lineWidth: 7, lineCap: .round)))
    return p.applying(
      CGAffineTransform(translationX: rect.minX + rect.width * 0.05, y: rect.minY)
        .scaledBy(x: rect.width / 96, y: rect.height / 96))
  }
}
struct Kitty: View {
  let dark: Bool
  let globe: Bool
  var body: some View {
    ZStack {
      Cat().fill(
        LinearGradient(
          colors: globe && dark
            ? [.white, .white, .azure] : [dark ? .azure : Color(red: 0.1, green: 0.24, blue: 0.45)],
          startPoint: .top, endPoint: .bottom))
      GeometryReader { geo in
        ForEach([0.5, 0.77], id: \.self) { x in
          Circle().fill(dark && globe ? Color(red: 0.07, green: 0.21, blue: 0.38) : .white)
            .frame(width: geo.size.width * 0.08).position(
              x: geo.size.width * x, y: geo.size.height * 0.46)
        }
      }
    }.aspectRatio(1, contentMode: .fit).accessibilityHidden(true)
  }
}
struct GlassCat: View {
  @Environment(\.accessibilityReduceMotion) var reduce
  @Environment(\.colorScheme) var scheme
  let phase: Phase
  let foreground: Bool
  private var animate: Bool {
    !reduce && foreground && (phase == .connected || phase == .pending)
  }
  var body: some View {
    TimelineView(.animation(minimumInterval: 1 / 30, paused: !animate)) { timeline in
      let time =
        animate
        ? timeline.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 2000) : 1.3
      let dark = scheme == .dark
      GeometryReader { geo in
        let radius = min(74, geo.size.width * 0.17)
        ZStack {
          Canvas { context, size in
            for n in 0..<23 {
              let i = Double(n)
              let step = sin(i * 1.61 + time * 0.44)
              var wave = Path()
              func pt(_ x: Double, _ y: Double) -> CGPoint {
                CGPoint(x: size.width * x, y: size.height * y)
              }
              wave.move(to: pt(0, 0.83 + 0.2 * step))
              wave.addCurve(
                to: pt(0.31, 0.48 + 0.14 * cos(i * 1.1 + time * 0.38)),
                control1: pt(0.13, 0.76 + 0.1 * step), control2: pt(0.16, 0.36 + 0.2 * step))
              wave.addCurve(
                to: pt(0.77, 0.83 + step * 0.088), control1: pt(0.47, 0.5 + step * 0.16),
                control2: pt(0.51, 1.05 - 0.1 * step))
              wave.addCurve(
                to: pt(1.07, 0.36 + step * 0.16), control1: pt(0.87, 0.73 + step * 0.1),
                control2: pt(0.92, 0.49 + step * 0.22))
              let bright = dark ? Color(red: 0.65, green: 0.88, blue: 1) : Color.white
              let gradient = Gradient(colors: [
                .clear, n % 3 == 0 ? bright : Color.azure, Color.ocean, bright,
              ])
              let paint = GraphicsContext.Shading.linearGradient(
                gradient, startPoint: .zero, endPoint: pt(1, 0))
              context.opacity = n % 4 == 0 ? 0.1 : 0.42
              context.stroke(wave, with: paint, lineWidth: n % 4 == 0 ? 10 : 1.1)
            }
          }
          .mask(
            LinearGradient(
              colors: [.clear, .white, .white, .white, .white], startPoint: .leading,
              endPoint: .trailing))
          let tint: Color = dark ? .azure : .ocean
          ZStack {
            Circle().fill(
              RadialGradient(
                colors: [tint.opacity(0.52), tint.opacity(0.18), .white.opacity(0.3)],
                center: .center, startRadius: 0, endRadius: radius))
            Circle().strokeBorder(
              .linearGradient(
                colors: [.white, .white.opacity(0.2), .white.opacity(0.88)],
                startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 2.5)
            Circle().inset(by: 5).trim(from: 0.54, to: 0.81).stroke(
              .white.opacity(0.65), lineWidth: 2)
            Ellipse().fill(.white.opacity(0.94)).blur(radius: 5).frame(
              width: radius * 0.43, height: radius * 0.18
            ).rotationEffect(.degrees(-45)).offset(x: -radius * 0.62, y: -radius * 0.62)
            Ellipse().fill(.cyan.opacity(0.52)).blur(radius: 9).frame(
              width: radius * 1.2, height: radius * 0.28
            ).offset(y: radius * 0.73)
            Ellipse().fill(.white.opacity(0.7)).blur(radius: 2)
              .frame(width: radius * 0.085, height: radius * 0.42)
              .offset(x: radius * 0.82, y: radius * (0.04 + 0.10 * CGFloat(sin(time * 0.9))))
            Circle().inset(by: 4).trim(from: 0.06, to: 0.36)
              .stroke(
                .linearGradient(
                  colors: [.white, .cyan.opacity(0.3), .white], startPoint: .leading,
                  endPoint: .trailing), lineWidth: 2.2)
            Kitty(dark: dark, globe: true).frame(width: radius * 1.21)
            if phase == .pending {
              Circle().trim(from: 0, to: 0.23).stroke(tint, lineWidth: 3).rotationEffect(
                .radians(time * 3))
            }
            if phase == .approval || phase == .failed {
              Image(systemName: "exclamationmark.circle.fill").font(.title)
                .symbolRenderingMode(.palette).foregroundStyle(
                  .white, phase == .approval ? Color.orange : .red
                )
                .offset(x: radius * 0.72, y: radius * 0.68)
            }
          }.frame(width: radius * 2, height: radius * 2)
            .position(
              x: geo.size.width * 0.65 + 3 * sin(time * 0.59),
              y: geo.size.height * 0.5 + 3.6 * sin(time * 1.1))
        }
      }
    }.opacity(phase == .connected ? 1 : phase == .pending ? 0.73 : 0.5)
      .allowsHitTesting(false).accessibilityHidden(true)
  }
}
func amount(_ value: Double?, rate: Bool = false) -> String {
  guard var value, value.isFinite, value >= 0 else { return "—" }
  let units = ["B", "KiB", "MiB", "GiB", "TiB"]
  var index = 0
  while value >= 1024 && index < units.count - 1 {
    value /= 1024
    index += 1
  }
  return String(format: index == 0 ? "%.0f" : "%.2f", value) + " " + units[index]
    + (rate ? "/s" : "")
}
func duration(_ time: TimeInterval) -> String {
  let t = max(0, Int(time))
  return String(format: "%02d:%02d:%02d", t / 3600, t / 60 % 60, t % 60)
}
struct TrafficChart: View {
  var samples: [Record]
  var window: Double = 60
  @Environment(\.colorScheme) var scheme
  var body: some View {
    let dark = scheme == .dark
    let top = max(
      1, samples.reduce(0.0) { max($0, $1.number("up") ?? 0, $1.number("down") ?? 0) } * 1.12)
    Canvas { context, size in
      for i in 0...3 {
        let y = size.height * Double(i) / 3
        var grid = Path()
        grid.move(to: CGPoint(x: 0, y: y))
        grid.addLine(to: CGPoint(x: size.width, y: y))
        context.stroke(
          grid, with: .color(.secondary.opacity(0.3)),
          style: StrokeStyle(lineWidth: 1, dash: [2, 3]))
      }
      for key in ["down", "up"] {
        let color: Color = key == "down" ? (dark ? .azure : .ocean) : (dark ? .mintFlow : .teal)
        var path = Path()
        for sample in samples {
          guard let age = sample.number("age"), let speed = sample.number(key) else { continue }
          let point = CGPoint(
            x: (1 - age / window) * size.width, y: (1 - speed / top) * size.height)
          if sample.flag("start") || path.isEmpty {
            path.move(to: point)
          } else {
            path.addLine(to: point)
          }
        }
        context.stroke(
          path, with: .color(color),
          style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
        if let end = path.currentPoint {
          context.fill(
            Path(ellipseIn: CGRect(x: end.x - 3, y: end.y - 3, width: 6, height: 6)),
            with: .color(color))
        }
      }
    }.accessibilityHidden(true)
  }
}
struct TrafficPanel: View {
  let model: DesktopModel
  var body: some View {
    VStack(spacing: 16) {
      HStack {
        Text(model.t("Live traffic")).panelTitle()
        Spacer()
        Text(model.t("Last 60 seconds")).foregroundStyle(.secondary)
      }
      HStack {
        ForEach(["down", "up"], id: \.self) { key in
          let speed = model.traffic.obj("rate").number(key)
          let peak = model.traffic.rows("history").compactMap { $0.number(key) }.max()
          VStack(alignment: .leading, spacing: 6) {
            Text((key == "down" ? "↓ " : "↑ ") + amount(speed, rate: true))
              .font(.system(size: 22, weight: .semibold)).foregroundStyle(
                key == "down" ? Color.accentColor : .teal)
            Text(
              amount(model.traffic.number(key == "up" ? "upload" : "download")) + " · "
                + model.t("Peak") + " " + amount(peak, rate: true)
            )
            .font(.caption).foregroundStyle(.secondary)
          }.monospacedDigit().lineLimit(1).minimumScaleFactor(0.75).frame(
            maxWidth: .infinity, alignment: .leading)
        }
      }
      TrafficChart(samples: model.traffic.rows("history")).frame(minHeight: 84)
      HStack {
        Text("−60 s")
        Spacer()
        Text("−30 s")
        Spacer()
        Text(model.t("Now"))
      }.foregroundStyle(.secondary).font(.caption)
    }.padding(20).card()
  }
}
