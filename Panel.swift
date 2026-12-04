import AppKit
import CoreText
import SwiftUI

// MARK: - Vectra Connect Unified Design Code (Dec 2026 tokens)

enum VectraTheme {
    // Core canvas & surface tokens (Vectra_Frontend/src/theme/designTokens.ts)
    static let bgDeep = Color(red: 13/255, green: 17/255, blue: 23/255)          // #0D1117
    static let bgApp = Color(red: 22/255, green: 27/255, blue: 34/255)           // #161B22
    static let surface = Color(red: 33/255, green: 38/255, blue: 45/255)         // #21262D
    static let surfaceRaised = Color(red: 48/255, green: 54/255, blue: 61/255)   // #30363D

    // Typography inks
    static let textStrong = Color.white                                          // #FFFFFF
    static let text = Color(red: 201/255, green: 209/255, blue: 217/255)         // #C9D1D9
    static let textMuted = Color(red: 139/255, green: 148/255, blue: 158/255)    // #8B949E

    // Brand Cyan & Atmospheric Violet
    static let cyan = Color(red: 59/255, green: 201/255, blue: 219/255)          // #3BC9DB
    static let cyanLight = Color(red: 102/255, green: 217/255, blue: 232/255)    // #66D9E8
    static let cyanDark = Color(red: 21/255, green: 170/255, blue: 191/255)      // #15AABF
    static let cyanDarker = Color(red: 12/255, green: 133/255, blue: 153/255)    // #0C8599 (primary CTA)
    static let cyanHover = Color(red: 11/255, green: 114/255, blue: 133/255)     // #0B7285
    static let violet = Color(red: 151/255, green: 117/255, blue: 250/255)       // #9775FA
    static let violetLight = Color(red: 177/255, green: 151/255, blue: 252/255)  // #B197FC

    // Semantic tones (ROUTER_TONE_COLOR + rwColors)
    static let teal = Color(red: 18/255, green: 184/255, blue: 134/255)          // #12B886
    static let tealLight = Color(red: 32/255, green: 201/255, blue: 151/255)     // #20C997
    static let green = Color(red: 64/255, green: 192/255, blue: 87/255)          // #40C057
    static let warning = Color(red: 240/255, green: 140/255, blue: 0/255)        // #F08C00
    static let warningLight = Color(red: 255/255, green: 169/255, blue: 77/255)  // #FFA94D
    static let danger = Color(red: 224/255, green: 49/255, blue: 49/255)         // #E03131
    static let dangerText = Color(red: 255/255, green: 107/255, blue: 107/255)   // #FF6B6B

    // Borders & inner surfaces
    static let border = Color(red: 72/255, green: 79/255, blue: 88/255)          // #484F58
    static let borderMuted = Color(red: 139/255, green: 148/255, blue: 158/255, opacity: 0.20)
    static let borderStrong = Color(red: 59/255, green: 201/255, blue: 219/255, opacity: 0.38)
    static let rowFill = Color.white.opacity(0.04)

    // Radii (rwRadii)
    static let radiusXs: CGFloat = 4
    static let radiusSm: CGFloat = 6
    static let radiusMd: CGFloat = 8

    // Gradients (rwGradients)
    static var panelGradient: LinearGradient {
        LinearGradient(colors: [surface, bgApp], startPoint: .topLeading, endPoint: .bottomTrailing)
    }
    static var cyanSoftGradient: LinearGradient {
        LinearGradient(
            colors: [
                Color(red: 21/255, green: 170/255, blue: 191/255, opacity: 0.15),
                Color(red: 16/255, green: 152/255, blue: 173/255, opacity: 0.10)
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }
    static var featuredCardGradient: LinearGradient {
        LinearGradient(
            colors: [
                Color(red: 21/255, green: 170/255, blue: 191/255, opacity: 0.15),
                bgApp
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    // Font registration & resolution (Montserrat UI + Unbounded brand wordmark)
    private static var fontsRegistered = false
    private static var fontAvailability = [String: Bool]()

    static func registerBundledFonts() {
        guard !fontsRegistered else { return }
        fontsRegistered = true
        guard let fontsDir = Bundle.main.resourceURL?.appendingPathComponent("Fonts"),
              let urls = try? FileManager.default.contentsOfDirectory(at: fontsDir, includingPropertiesForKeys: nil) else {
            return
        }
        for url in urls where url.pathExtension.lowercased() == "ttf" {
            CTFontManagerRegisterFontsForURL(url as CFURL, .process, nil)
        }
    }

    private static func hasFont(_ postScriptName: String) -> Bool {
        registerBundledFonts()
        if let cached = fontAvailability[postScriptName] { return cached }
        let ok = NSFont(name: postScriptName, size: 12) != nil
        fontAvailability[postScriptName] = ok
        return ok
    }

    static func brand(_ size: CGFloat) -> Font {
        if hasFont("Unbounded-Bold") {
            return .custom("Unbounded-Bold", size: size)
        }
        return .system(size: size, weight: .bold)
    }

    static func ui(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        let name: String
        switch weight {
        case .bold, .heavy, .black: name = "Montserrat-Bold"
        case .semibold: name = "Montserrat-SemiBold"
        case .medium: name = "Montserrat-Medium"
        default: name = "Montserrat-Regular"
        }
        if hasFont(name) {
            return .custom(name, size: size)
        }
        return .system(size: size, weight: weight)
    }

    static func mono(_ size: CGFloat, weight: Font.Weight = .medium) -> Font {
        .system(size: size, weight: weight, design: .monospaced)
    }

    static func recommendationAccent(_ state: Recommendation) -> Color {
        switch state {
        case .clear: return teal
        case .caution: return warning
        case .avoid: return danger
        }
    }

    static func recommendationInk(_ state: Recommendation) -> Color {
        switch state {
        case .clear: return tealLight
        case .caution: return warningLight
        case .avoid: return dangerText
        }
    }
}

// MARK: - Vectra Motion System (unified with Vectra Connect rwMotion)

enum VectraMotion {
    static let pressIn = Animation.easeOut(duration: 0.07)
    static let pressOut = Animation.spring(response: 0.22, dampingFraction: 0.78)
    static let control = Animation.spring(response: 0.24, dampingFraction: 0.84)
    static let navigate = Animation.spring(response: 0.28, dampingFraction: 0.88)
    static let card = Animation.easeOut(duration: 0.24)
    static let pop = Animation.spring(response: 0.28, dampingFraction: 0.66)
    static let staggerStep: Double = 0.036
}

// Lightweight ObservableObject state holders (avoids SwiftUIMacros.StateMacro on bare CLT swiftc)
private final class VectraBoolBox: ObservableObject {
    @Published var value: Bool
    init(_ value: Bool = false) { self.value = value }
}

private final class VectraIntBox: ObservableObject {
    @Published var value: Int? = nil
}

private final class VectraPageMotionBox: ObservableObject {
    @Published var offsetX: CGFloat = 0
    @Published var opacity: Double = 1
    var initialized = false
}

private final class VectraPhaseBox: ObservableObject {
    @Published var phase: CGFloat = -1.0
}

private final class VectraSheenBox: ObservableObject {
    @Published var offset: CGFloat = -240
    @Published var visible = false
}

private final class VectraRadarBox: ObservableObject {
    @Published var angle: Double = 0
    @Published var pulse = false
}

private final class VectraMedallionBox: ObservableObject {
    @Published var haloScale: CGFloat = 0.94
    @Published var haloOpacity: Double = 0
    @Published var iconScale: CGFloat = 1.0
}

private final class VectraNavBox: ObservableObject {
    var lastDepth = 0
    @Published var navForward = true
    @Published var brandHovered = false
}

struct VectraAppearModifier<Trigger: Equatable>: ViewModifier {
    let index: Int
    let trigger: Trigger
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var state = VectraBoolBox(false)

    func body(content: Content) -> some View {
        content
            .opacity(reduceMotion || state.value ? 1 : 0)
            .offset(y: reduceMotion || state.value ? 0 : 8)
            .scaleEffect(reduceMotion || state.value ? 1 : 0.985)
            .onAppear { play() }
            .onChange(of: trigger) { _ in play() }
    }

    private func play() {
        if reduceMotion {
            state.value = true
            return
        }
        state.value = false
        let delay = min(Double(index), 6) * VectraMotion.staggerStep
        DispatchQueue.main.async {
            withAnimation(VectraMotion.navigate.delay(delay)) {
                state.value = true
            }
        }
    }
}

struct VectraPageEnterModifier: ViewModifier {
    let key: String
    let forward: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var state = VectraPageMotionBox()

    func body(content: Content) -> some View {
        content
            .offset(x: reduceMotion ? 0 : state.offsetX)
            .opacity(reduceMotion ? 1 : state.opacity)
            .onAppear { state.initialized = true }
            .onChange(of: key) { _ in
                guard state.initialized, !reduceMotion else {
                    state.offsetX = 0
                    state.opacity = 1
                    return
                }
                state.offsetX = forward ? 14 : -14
                state.opacity = 0.01
                withAnimation(VectraMotion.navigate) {
                    state.offsetX = 0
                    state.opacity = 1
                }
            }
    }
}

extension View {
    func vectraAppear<T: Equatable>(index: Int, trigger: T) -> some View {
        modifier(VectraAppearModifier(index: index, trigger: trigger))
    }

    func vectraPageEnter(key: String, forward: Bool) -> some View {
        modifier(VectraPageEnterModifier(key: key, forward: forward))
    }
}

private struct VectraShimmerBar: View {
    let accent: Color
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var state = VectraPhaseBox()

    var body: some View {
        Rectangle()
            .fill(accent.opacity(0.24))
            .frame(height: 2)
            .overlay(
                LinearGradient(
                    colors: [.clear, accent.opacity(0.95), Color.white.opacity(0.65), accent.opacity(0.95), .clear],
                    startPoint: .leading,
                    endPoint: .trailing
                )
                .frame(width: 140, height: 2)
                .offset(x: reduceMotion ? 0 : state.phase * 220)
            )
            .clipped()
            .onAppear {
                guard !reduceMotion else { return }
                state.phase = -1.0
                withAnimation(.easeInOut(duration: 1.35).repeatForever(autoreverses: false)) {
                    state.phase = 1.0
                }
            }
    }
}

private struct VectraSheenSweep: View {
    let trigger: Bool
    var tint: Color = .white
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var state = VectraSheenBox()

    var body: some View {
        LinearGradient(
            colors: [.clear, tint.opacity(0.16), .clear],
            startPoint: .leading,
            endPoint: .trailing
        )
        .frame(width: 96)
        .rotationEffect(.degrees(16))
        .offset(x: state.offset)
        .opacity(state.visible && !reduceMotion ? 1 : 0)
        .allowsHitTesting(false)
        .onChange(of: trigger) { active in
            guard active, !reduceMotion else { return }
            state.offset = -240
            state.visible = true
            withAnimation(.easeInOut(duration: 0.52)) {
                state.offset = 280
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.54) {
                state.visible = false
            }
        }
    }
}

private struct VectraScanRadar: View {
    let accent: Color
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var state = VectraRadarBox()

    var body: some View {
        ZStack {
            if !reduceMotion {
                RoundedRectangle(cornerRadius: VectraTheme.radiusSm + 2, style: .continuous)
                    .strokeBorder(accent.opacity(state.pulse ? 0.0 : 0.55), lineWidth: 1.5)
                    .scaleEffect(state.pulse ? 1.38 : 0.96)
                RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
                    .stroke(
                        AngularGradient(
                            gradient: Gradient(colors: [
                                accent.opacity(0.0),
                                accent.opacity(0.15),
                                accent.opacity(0.95),
                                Color.white.opacity(0.65)
                            ]),
                            center: .center,
                            angle: .degrees(state.angle)
                        ),
                        lineWidth: 1.75
                    )
            }
        }
        .allowsHitTesting(false)
        .onAppear {
            guard !reduceMotion else { return }
            state.angle = 0
            state.pulse = false
            withAnimation(.linear(duration: 1.25).repeatForever(autoreverses: false)) {
                state.angle = 360
            }
            withAnimation(.easeOut(duration: 1.45).repeatForever(autoreverses: false)) {
                state.pulse = true
            }
        }
    }
}

struct VectraHeroMedallion: View {
    let symbol: String
    let tint: Color
    let accent: Color
    var scanning: Bool = false
    var pulseKey: String = ""
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var state = VectraMedallionBox()

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
        ZStack {
            if !reduceMotion && state.haloOpacity > 0.001 {
                RoundedRectangle(cornerRadius: VectraTheme.radiusSm + 2, style: .continuous)
                    .strokeBorder(accent.opacity(state.haloOpacity), lineWidth: 1.5)
                    .scaleEffect(state.haloScale)
            }
            shape
                .fill(accent.opacity(0.15))
                .overlay(shape.strokeBorder(accent.opacity(scanning ? 0.45 : 0.32), lineWidth: 1))
            if scanning {
                VectraScanRadar(accent: accent)
            }
            Image(systemName: symbol)
                .font(.system(size: 17.5, weight: .semibold))
                .foregroundStyle(tint)
                .scaleEffect(state.iconScale)
        }
        .frame(width: 38, height: 38)
        .animation(VectraMotion.card, value: accent)
        .onChange(of: pulseKey) { _ in
            guard !reduceMotion, !scanning else { return }
            state.haloScale = 0.92
            state.haloOpacity = 0.68
            state.iconScale = 0.86
            withAnimation(VectraMotion.pop) {
                state.iconScale = 1.0
            }
            withAnimation(.easeOut(duration: 0.56)) {
                state.haloScale = 1.46
                state.haloOpacity = 0
            }
        }
    }
}

struct VectraBackdrop: View {
    var body: some View {
        ZStack {
            LinearGradient(
                colors: [VectraTheme.bgApp, VectraTheme.bgDeep],
                startPoint: .top,
                endPoint: .bottom
            )
            // Subtle 52×52 technical grid (rwGradients.appBackground)
            Canvas { context, size in
                let step: CGFloat = 52
                var path = Path()
                var x: CGFloat = step
                while x < size.width {
                    path.move(to: CGPoint(x: x, y: 0))
                    path.addLine(to: CGPoint(x: x, y: size.height))
                    x += step
                }
                var y: CGFloat = step
                while y < size.height {
                    path.move(to: CGPoint(x: 0, y: y))
                    path.addLine(to: CGPoint(x: size.width, y: y))
                    y += step
                }
                context.stroke(
                    path,
                    with: .color(Color(red: 139/255, green: 148/255, blue: 158/255, opacity: 0.045)),
                    lineWidth: 1
                )
            }
            // Top-left Vectra cyan radial glow
            RadialGradient(
                colors: [
                    Color(red: 6/255, green: 182/255, blue: 212/255, opacity: 0.11),
                    Color(red: 6/255, green: 182/255, blue: 212/255, opacity: 0.035),
                    Color.clear
                ],
                center: UnitPoint(x: 0.08, y: 0.0),
                startRadius: 4,
                endRadius: 270
            )
            // Top-right Vectra violet radial glow
            RadialGradient(
                colors: [
                    Color(red: 121/255, green: 80/255, blue: 242/255, opacity: 0.11),
                    Color(red: 121/255, green: 80/255, blue: 242/255, opacity: 0.035),
                    Color.clear
                ],
                center: UnitPoint(x: 1.0, y: 0.08),
                startRadius: 4,
                endRadius: 240
            )
        }
    }
}

struct VectraCard<Content: View>: View {
    var tone: Color? = nil
    var featured: Bool = false
    var scanning: Bool = false
    var hoverSheen: Bool = false
    var padding: CGFloat = 12
    @ViewBuilder let content: () -> Content
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        let accent = tone ?? (featured ? VectraTheme.cyan : nil)
        let baseBorder = accent.map { $0.opacity(featured ? 0.42 : 0.34) } ?? VectraTheme.border
        let activeBorder = hoverSheen && hovered
            ? (accent ?? VectraTheme.cyan).opacity(0.56)
            : baseBorder
        VStack(alignment: .leading, spacing: 0) {
            content()
        }
        .padding(padding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            ZStack(alignment: .top) {
                if featured {
                    VectraTheme.featuredCardGradient
                } else {
                    VectraTheme.panelGradient
                }
                if let accent {
                    RadialGradient(
                        colors: [accent.opacity(featured ? (hovered ? 0.22 : 0.16) : 0.18), Color.clear],
                        center: UnitPoint(x: 0.5, y: 0.0),
                        startRadius: 2,
                        endRadius: 195
                    )
                    if scanning {
                        VectraShimmerBar(accent: accent)
                    } else {
                        LinearGradient(
                            colors: [.clear, accent.opacity(hovered ? 0.72 : 0.55), .clear],
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                        .frame(height: featured ? 2 : 1)
                    }
                } else if scanning {
                    VectraShimmerBar(accent: VectraTheme.cyan)
                }
                if hoverSheen {
                    VectraSheenSweep(trigger: hovered, tint: accent ?? VectraTheme.cyanLight)
                }
            }
        )
        .clipShape(shape)
        .overlay(shape.strokeBorder(activeBorder, lineWidth: 1))
        .animation(VectraMotion.card, value: tone)
        .animation(VectraMotion.control, value: hovered)
        .onHover { isOver in
            if hoverSheen { hoverState.value = isOver }
        }
    }
}

struct VectraIconWell: View {
    let symbol: String
    var tint: Color = VectraTheme.cyanLight
    var backgroundTint: Color? = nil
    var size: CGFloat = 28
    var highlighted: Bool = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
        let fillBase = backgroundTint ?? tint
        ZStack {
            shape
                .fill(fillBase.opacity(highlighted ? 0.22 : 0.14))
                .overlay(shape.strokeBorder(fillBase.opacity(highlighted ? 0.46 : 0.28), lineWidth: 1))
            Image(systemName: symbol)
                .font(.system(size: size * 0.46, weight: .semibold))
                .foregroundStyle(tint)
                .scaleEffect(highlighted ? 1.07 : 1.0)
        }
        .frame(width: size, height: size)
        .animation(VectraMotion.control, value: highlighted)
    }
}

struct VectraBadge: View {
    let text: String
    var symbol: String? = nil
    var accent: Color = VectraTheme.textMuted
    var textColor: Color? = nil
    var muted: Bool = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
        HStack(spacing: 4) {
            if let symbol {
                Image(systemName: symbol)
                    .font(.system(size: 10, weight: .bold))
            }
            Text(text)
                .font(VectraTheme.ui(10.5, weight: .semibold))
                .lineLimit(1)
        }
        .foregroundStyle(textColor ?? (muted ? VectraTheme.textMuted : accent))
        .padding(.horizontal, 8)
        .padding(.vertical, 3.5)
        .background(
            muted
                ? AnyShapeStyle(VectraTheme.bgDeep.opacity(0.75))
                : AnyShapeStyle(LinearGradient(
                    colors: [accent.opacity(0.18), accent.opacity(0.10)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )),
            in: shape
        )
        .overlay(
            shape.strokeBorder(
                muted ? VectraTheme.borderMuted : accent.opacity(0.36),
                lineWidth: 1
            )
        )
        .fixedSize()
        .animation(VectraMotion.card, value: text)
    }
}

struct VectraDivider: View {
    var verticalPadding: CGFloat = 0
    var body: some View {
        Rectangle()
            .fill(VectraTheme.borderMuted)
            .frame(height: 1)
            .padding(.vertical, verticalPadding)
    }
}

struct VectraSectionLabel: View {
    let title: String
    init(_ title: String) { self.title = title }
    var body: some View {
        Text(title.uppercased())
            .font(VectraTheme.ui(10, weight: .bold))
            .tracking(0.6)
            .foregroundStyle(VectraTheme.textMuted)
    }
}

private struct VectraRowButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(reduceMotion ? 1 : (configuration.isPressed ? 0.985 : 1.0))
            .animation(configuration.isPressed ? VectraMotion.pressIn : VectraMotion.pressOut, value: configuration.isPressed)
    }
}

struct VectraInteractiveRow<Content: View>: View {
    var filled: Bool = false
    let action: () -> Void
    @ViewBuilder let content: (_ hovered: Bool) -> Content
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
        Button(action: action) {
            content(hovered)
                .background(
                    hovered
                        ? Color.white.opacity(filled ? 0.08 : 0.055)
                        : (filled ? VectraTheme.rowFill : Color.clear),
                    in: shape
                )
                .overlay(
                    shape.strokeBorder(
                        hovered ? VectraTheme.borderStrong.opacity(0.42) : Color.clear,
                        lineWidth: 1
                    )
                )
                .contentShape(Rectangle())
        }
        .buttonStyle(VectraRowButtonStyle())
        .animation(VectraMotion.control, value: hovered)
        .onHover { hoverState.value = $0 }
    }
}

struct VectraLinkRow: View {
    let icon: String
    let title: String
    var subtitle: String? = nil
    var trailing: String? = nil
    var tint: Color = VectraTheme.cyanLight
    let action: () -> Void

    var body: some View {
        VectraInteractiveRow(filled: true, action: action) { hovered in
            HStack(spacing: 10) {
                VectraIconWell(symbol: icon, tint: tint, backgroundTint: tint, size: 28, highlighted: hovered)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(VectraTheme.ui(12.5, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    if let subtitle, !subtitle.isEmpty {
                        Text(subtitle)
                            .font(VectraTheme.ui(11, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 6)
                if let trailing, !trailing.isEmpty {
                    Text(trailing)
                        .font(VectraTheme.ui(10.5, weight: .semibold))
                        .foregroundStyle(VectraTheme.cyanLight)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(VectraTheme.cyan.opacity(0.12), in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                }
                Image(systemName: "chevron.right")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(hovered ? VectraTheme.cyanLight : VectraTheme.textMuted)
                    .offset(x: hovered ? 3 : 0)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
        }
    }
}

struct VectraSegmentedControl<Value: Hashable>: View {
    let options: [(title: String, value: Value)]
    @Binding var selection: Value
    @Namespace private var pillNS
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraIntBox()

    var body: some View {
        let hoveredIndex = hoverState.value
        let track = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        HStack(spacing: 3) {
            ForEach(Array(options.enumerated()), id: \.offset) { idx, option in
                let selected = option.value == selection
                let pill = RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
                Button {
                    if reduceMotion {
                        selection = option.value
                    } else {
                        withAnimation(VectraMotion.control) {
                            selection = option.value
                        }
                    }
                } label: {
                    ZStack {
                        if selected {
                            pill
                                .fill(VectraTheme.surface)
                                .overlay(pill.strokeBorder(VectraTheme.borderStrong, lineWidth: 1))
                                .matchedGeometryEffect(id: "vectraSegPill", in: pillNS)
                        } else if hoveredIndex == idx {
                            pill.fill(Color.white.opacity(0.045))
                        }
                        Text(option.title)
                            .font(VectraTheme.ui(11.5, weight: selected ? .semibold : .medium))
                            .foregroundStyle(selected ? VectraTheme.textStrong : (hoveredIndex == idx ? VectraTheme.text : VectraTheme.textMuted))
                            .padding(.vertical, 6)
                            .frame(maxWidth: .infinity)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { isOver in
                    hoverState.value = isOver ? idx : (hoverState.value == idx ? nil : hoverState.value)
                }
            }
        }
        .padding(3)
        .background(VectraTheme.bgDeep, in: track)
        .overlay(track.strokeBorder(VectraTheme.border, lineWidth: 1))
    }
}

private struct VectraPrimaryButtonBody: View {
    let label: AnyView
    let isPressed: Bool
    let compact: Bool
    let fullWidth: Bool
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        let fillColor: Color = !isEnabled
            ? VectraTheme.surfaceRaised.opacity(0.6)
            : (isPressed ? VectraTheme.cyanHover : (hovered ? Color(red: 14/255, green: 148/255, blue: 171/255) : VectraTheme.cyanDarker))
        label
            .font(VectraTheme.ui(compact ? 11.5 : 12.5, weight: .semibold))
            .foregroundStyle(isEnabled ? VectraTheme.textStrong : VectraTheme.textMuted)
            .padding(.horizontal, compact ? 12 : 14)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .frame(minHeight: compact ? 30 : 36)
            .background(fillColor, in: shape)
            .overlay(
                VectraSheenSweep(trigger: hovered && isEnabled, tint: .white)
                    .clipShape(shape)
            )
            .overlay(
                shape.strokeBorder(
                    isEnabled ? VectraTheme.cyan.opacity(isPressed ? 0.55 : (hovered ? 0.45 : 0.22)) : VectraTheme.borderMuted,
                    lineWidth: 1
                )
            )
            .scaleEffect(reduceMotion || !isEnabled ? 1 : (isPressed ? 0.97 : 1.0))
            .animation(isPressed ? VectraMotion.pressIn : VectraMotion.pressOut, value: isPressed)
            .animation(VectraMotion.control, value: hovered)
            .contentShape(Rectangle())
            .onHover { hoverState.value = $0 }
    }
}

struct VectraPrimaryButtonStyle: ButtonStyle {
    var compact: Bool = false
    var fullWidth: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        VectraPrimaryButtonBody(
            label: AnyView(configuration.label),
            isPressed: configuration.isPressed,
            compact: compact,
            fullWidth: fullWidth
        )
    }
}

private struct VectraTonalButtonBody: View {
    let label: AnyView
    let isPressed: Bool
    let compact: Bool
    let fullWidth: Bool
    let positive: Bool
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        let ink = positive ? VectraTheme.tealLight : VectraTheme.cyanLight
        let border = positive ? VectraTheme.teal.opacity(0.50) : (hovered ? VectraTheme.cyan.opacity(0.55) : VectraTheme.borderStrong)
        label
            .font(VectraTheme.ui(compact ? 11.5 : 12.5, weight: .semibold))
            .foregroundStyle(isEnabled ? ink : VectraTheme.textMuted)
            .padding(.horizontal, compact ? 11 : 13)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .frame(minHeight: compact ? 30 : 36)
            .background(
                positive
                    ? AnyShapeStyle(VectraTheme.teal.opacity(isPressed ? 0.24 : 0.16))
                    : (isPressed
                        ? AnyShapeStyle(VectraTheme.cyanDark.opacity(0.28))
                        : (hovered
                            ? AnyShapeStyle(VectraTheme.cyanDark.opacity(0.22))
                            : AnyShapeStyle(VectraTheme.cyanSoftGradient))),
                in: shape
            )
            .overlay(
                shape.strokeBorder(
                    isEnabled ? border : VectraTheme.borderMuted,
                    lineWidth: 1
                )
            )
            .opacity(isEnabled ? 1 : 0.55)
            .scaleEffect(reduceMotion || !isEnabled ? 1 : (isPressed ? 0.975 : 1.0))
            .animation(isPressed ? VectraMotion.pressIn : VectraMotion.pressOut, value: isPressed)
            .animation(VectraMotion.control, value: hovered)
            .animation(VectraMotion.card, value: positive)
            .contentShape(Rectangle())
            .onHover { hoverState.value = $0 }
    }
}

struct VectraTonalButtonStyle: ButtonStyle {
    var compact: Bool = false
    var fullWidth: Bool = false
    var positive: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        VectraTonalButtonBody(
            label: AnyView(configuration.label),
            isPressed: configuration.isPressed,
            compact: compact,
            fullWidth: fullWidth,
            positive: positive
        )
    }
}

private struct VectraNeutralButtonBody: View {
    let label: AnyView
    let isPressed: Bool
    let compact: Bool
    let fullWidth: Bool
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        label
            .font(VectraTheme.ui(compact ? 11.5 : 12.5, weight: .medium))
            .foregroundStyle(isEnabled ? (hovered ? VectraTheme.textStrong : VectraTheme.text) : VectraTheme.textMuted)
            .padding(.horizontal, compact ? 11 : 13)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .frame(minHeight: compact ? 30 : 36)
            .background(
                isPressed
                    ? AnyShapeStyle(VectraTheme.surfaceRaised)
                    : (hovered ? AnyShapeStyle(VectraTheme.surfaceRaised.opacity(0.75)) : AnyShapeStyle(VectraTheme.panelGradient)),
                in: shape
            )
            .overlay(shape.strokeBorder(hovered && isEnabled ? VectraTheme.borderStrong : VectraTheme.border, lineWidth: 1))
            .opacity(isEnabled ? 1 : 0.55)
            .scaleEffect(reduceMotion || !isEnabled ? 1 : (isPressed ? 0.975 : 1.0))
            .animation(isPressed ? VectraMotion.pressIn : VectraMotion.pressOut, value: isPressed)
            .animation(VectraMotion.control, value: hovered)
            .contentShape(Rectangle())
            .onHover { hoverState.value = $0 }
    }
}

struct VectraNeutralButtonStyle: ButtonStyle {
    var compact: Bool = false
    var fullWidth: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        VectraNeutralButtonBody(
            label: AnyView(configuration.label),
            isPressed: configuration.isPressed,
            compact: compact,
            fullWidth: fullWidth
        )
    }
}

private struct VectraDangerButtonBody: View {
    let label: AnyView
    let isPressed: Bool
    let compact: Bool
    let fullWidth: Bool
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        label
            .font(VectraTheme.ui(compact ? 11.5 : 12.5, weight: .semibold))
            .foregroundStyle(isEnabled ? VectraTheme.dangerText : VectraTheme.textMuted)
            .padding(.horizontal, compact ? 11 : 13)
            .frame(maxWidth: fullWidth ? .infinity : nil)
            .frame(minHeight: compact ? 30 : 36)
            .background(
                VectraTheme.danger.opacity(isPressed ? 0.22 : (hovered ? 0.14 : 0.08)),
                in: shape
            )
            .overlay(
                shape.strokeBorder(VectraTheme.danger.opacity(hovered ? 0.52 : 0.32), lineWidth: 1)
            )
            .opacity(isEnabled ? 1 : 0.55)
            .scaleEffect(reduceMotion || !isEnabled ? 1 : (isPressed ? 0.975 : 1.0))
            .animation(isPressed ? VectraMotion.pressIn : VectraMotion.pressOut, value: isPressed)
            .animation(VectraMotion.control, value: hovered)
            .contentShape(Rectangle())
            .onHover { hoverState.value = $0 }
    }
}

struct VectraDangerButtonStyle: ButtonStyle {
    var compact: Bool = false
    var fullWidth: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        VectraDangerButtonBody(
            label: AnyView(configuration.label),
            isPressed: configuration.isPressed,
            compact: compact,
            fullWidth: fullWidth
        )
    }
}

private struct VectraInlineButtonBody: View {
    let label: AnyView
    let isPressed: Bool
    let accent: Bool
    let danger: Bool
    let horizontalPadding: CGFloat
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
        let fg: Color = !isEnabled
            ? VectraTheme.textMuted
            : (danger ? VectraTheme.dangerText : (accent ? VectraTheme.cyanLight : (hovered ? VectraTheme.textStrong : VectraTheme.text)))
        let bg: Color = danger
            ? VectraTheme.danger.opacity(isPressed ? 0.20 : (hovered ? 0.14 : 0.08))
            : (accent
                ? VectraTheme.cyan.opacity(isPressed ? 0.24 : (hovered ? 0.18 : 0.12))
                : Color.white.opacity(isPressed ? 0.13 : (hovered ? 0.10 : 0.06)))
        label
            .font(VectraTheme.ui(11, weight: .medium))
            .foregroundStyle(fg)
            .padding(.horizontal, horizontalPadding)
            .frame(height: 26)
            .background(bg, in: shape)
            .opacity(isEnabled ? 1 : 0.5)
            .scaleEffect(reduceMotion || !isEnabled ? 1 : (isPressed ? 0.97 : 1.0))
            .animation(isPressed ? VectraMotion.pressIn : VectraMotion.pressOut, value: isPressed)
            .animation(VectraMotion.control, value: hovered)
            .contentShape(Rectangle())
            .onHover { hoverState.value = $0 }
    }
}

struct VectraInlineButtonStyle: ButtonStyle {
    var accent: Bool = false
    var danger: Bool = false
    var horizontalPadding: CGFloat = 9

    func makeBody(configuration: Configuration) -> some View {
        VectraInlineButtonBody(
            label: AnyView(configuration.label),
            isPressed: configuration.isPressed,
            accent: accent,
            danger: danger,
            horizontalPadding: horizontalPadding
        )
    }
}

private struct VectraTextLinkButtonBody: View {
    let label: AnyView
    let isPressed: Bool
    @Environment(\.isEnabled) private var isEnabled
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        label
            .font(VectraTheme.ui(11.5, weight: .medium))
            .foregroundStyle(!isEnabled ? VectraTheme.textMuted : (hovered || isPressed ? VectraTheme.textStrong : VectraTheme.cyanLight))
            .padding(.horizontal, 4)
            .padding(.vertical, 2)
            .contentShape(Rectangle())
            .onHover { hoverState.value = $0 }
    }
}

struct VectraTextLinkButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        VectraTextLinkButtonBody(
            label: AnyView(configuration.label),
            isPressed: configuration.isPressed
        )
    }
}

struct VectraToggleStyle: ToggleStyle {
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        let on = configuration.isOn
        Button {
            if reduceMotion {
                configuration.isOn.toggle()
            } else {
                withAnimation(VectraMotion.control) {
                    configuration.isOn.toggle()
                }
            }
        } label: {
            ZStack(alignment: on ? .trailing : .leading) {
                Capsule()
                    .fill(on ? VectraTheme.cyanDark : VectraTheme.bgDeep)
                    .overlay(
                        Capsule().strokeBorder(
                            on ? VectraTheme.cyan.opacity(0.85) : VectraTheme.border,
                            lineWidth: 1
                        )
                    )
                Circle()
                    .fill(Color.white)
                    .shadow(color: Color.black.opacity(0.32), radius: 1.5, x: 0, y: 1)
                    .frame(width: 14, height: 14)
                    .padding(3)
            }
            .frame(width: 34, height: 20)
            .opacity(isEnabled ? 1 : 0.45)
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityRepresentation {
            Toggle(isOn: configuration.$isOn) {
                configuration.label
            }
        }
    }
}

struct VectraFieldStyle: ViewModifier {
    var mono: Bool = true
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        content
            .textFieldStyle(.plain)
            .font(mono ? VectraTheme.mono(12, weight: .regular) : VectraTheme.ui(12, weight: .regular))
            .foregroundStyle(VectraTheme.textStrong)
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(VectraTheme.bgDeep, in: shape)
            .overlay(shape.strokeBorder(VectraTheme.border, lineWidth: 1))
    }
}

extension View {
    func vectraField(mono: Bool = true) -> some View {
        modifier(VectraFieldStyle(mono: mono))
    }
}

private struct VectraFlowLayout: Layout {
    var spacing: CGFloat = 5
    var rowSpacing: CGFloat = 5

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var maxRowWidth: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > maxWidth {
                x = 0
                y += rowHeight + rowSpacing
                rowHeight = 0
            }
            maxRowWidth = max(maxRowWidth, x + size.width)
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
        return CGSize(width: maxRowWidth, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0
        for view in subviews {
            let size = view.sizeThatFits(.unspecified)
            if x > bounds.minX && x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + rowSpacing
                rowHeight = 0
            }
            view.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            x += size.width + spacing
            rowHeight = max(rowHeight, size.height)
        }
    }
}

// MARK: - Header Controls

private struct VectraBackButton: View {
    let action: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: "chevron.left")
                    .font(.system(size: 11, weight: .bold))
                    .offset(x: hovered && !reduceMotion ? -2 : 0)
                Text("Назад")
                    .font(VectraTheme.ui(12, weight: .semibold))
            }
            .foregroundStyle(VectraTheme.cyanLight)
            .padding(.horizontal, 8)
            .padding(.vertical, 4.5)
            .background(VectraTheme.cyan.opacity(hovered ? 0.18 : 0.10), in: shape)
            .overlay(shape.strokeBorder(hovered ? VectraTheme.cyan.opacity(0.60) : VectraTheme.borderStrong, lineWidth: 1))
            .contentShape(Rectangle())
        }
        .buttonStyle(VectraRowButtonStyle())
        .animation(VectraMotion.control, value: hovered)
        .onHover { hoverState.value = $0 }
    }
}

private struct VectraStorePillButton: View {
    let action: () -> Void
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: "bag.fill")
                    .font(.system(size: 10.5, weight: .semibold))
                Text("Магазин")
                    .font(VectraTheme.ui(11.5, weight: .semibold))
            }
            .foregroundStyle(hovered ? VectraTheme.textStrong : VectraTheme.cyanLight)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(
                hovered
                    ? AnyShapeStyle(VectraTheme.cyanDark.opacity(0.28))
                    : AnyShapeStyle(VectraTheme.cyanSoftGradient),
                in: Capsule()
            )
            .overlay(VectraSheenSweep(trigger: hovered, tint: VectraTheme.cyanLight).clipShape(Capsule()))
            .overlay(Capsule().strokeBorder(hovered ? VectraTheme.cyan.opacity(0.65) : VectraTheme.borderStrong, lineWidth: 1))
            .contentShape(Capsule())
        }
        .buttonStyle(VectraRowButtonStyle())
        .animation(VectraMotion.control, value: hovered)
        .onHover { hoverState.value = $0 }
        .accessibilityLabel("Магазин")
    }
}

private struct VectraGearButton: View {
    let action: () -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var hoverState = VectraBoolBox(false)

    var body: some View {
        let hovered = hoverState.value
        let shape = RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous)
        Button(action: action) {
            Image(systemName: "gearshape")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(hovered ? VectraTheme.cyanLight : VectraTheme.text)
                .rotationEffect(.degrees(hovered && !reduceMotion ? 28 : 0))
                .frame(width: 28, height: 28)
                .background(
                    hovered ? AnyShapeStyle(VectraTheme.surfaceRaised.opacity(0.85)) : AnyShapeStyle(VectraTheme.panelGradient),
                    in: shape
                )
                .overlay(shape.strokeBorder(hovered ? VectraTheme.borderStrong : VectraTheme.border, lineWidth: 1))
                .contentShape(Rectangle())
        }
        .buttonStyle(VectraRowButtonStyle())
        .animation(VectraMotion.control, value: hovered)
        .onHover { hoverState.value = $0 }
        .accessibilityLabel("Настройки")
    }
}

// MARK: - Main Guard Panel

struct GuardPanel: View {
    @ObservedObject var model: Monitor
    @ObservedObject private var proxy: ProxyClient
    @ObservedObject private var store: StoreModel
    @ObservedObject private var updater: AppUpdater
    @ObservedObject private var killSwitch: KillSwitch
    @StateObject private var nav = VectraNavBox()

    private static let isoFormatter = ISO8601DateFormatter()

    init(model:Monitor) {
        self.model=model
        self.proxy=model.proxy
        self.store=model.store
        self.updater=model.updater
        self.killSwitch=model.killSwitch
    }
    private func quickBuyProxy(bindService: String? = nil, months: Int? = nil) {
        if store.product("proxy")?.available == true {
            var payload: [String: Any] = [
                "productId": "proxy",
                "country": store.selectedCountry,
                "months": months ?? store.selectedMonths,
                "protocol": store.selectedProtocol
            ]
            if let bindService, !bindService.isEmpty {
                payload["bindService"] = bindService
            }
            store.createOrder(payload)
        } else {
            store.open("proxy")
        }
    }
    private func friendlyShortReason(_ finding: Finding) -> String {
        switch finding {
        case .reputationOnly: return "Проверка оценила другой адрес"
        case .trustUnavailable: return "Не удалось подтвердить доверие к IP"
        case .infoUnavailable: return "Не удалось получить сведения об IP"
        case .moderateIP: return "Средний риск адреса"
        case .moderateAI: return "Умеренный риск для ИИ"
        case .riskyIP: return "Высокий риск адреса"
        case .riskyAI: return "Высокий риск для этого сервиса"
        default: return finding.shortReason
        }
    }
    private func friendlyExplanation(for hosts: [String]) -> String {
        let raw = model.explanation(for: hosts)
        if !raw.contains("IP123") && !raw.contains("IPinfo") { return raw }
        if let worst = hosts.map({ model.displayedFinding($0) }).max(by: { $0.rawValue < $1.rawValue }) {
            let friendly = worst.friendlyExplanation
            if !friendly.contains("IP123") && !friendly.contains("IPinfo") { return friendly }
        }
        return raw
            .replacingOccurrences(of: "по IP123", with: "по проверке")
            .replacingOccurrences(of: "IP123", with: "Проверка репутации")
            .replacingOccurrences(of: "IPinfo", with: "Проверка адреса")
    }
    private func paused(_ service:String?) -> Bool {
        if proxy.paused {return true}
        guard let service,let plan=proxy.plan else{return false}
        return plan.CommonPaused == true && plan.Profiles[service] == nil
    }
    private func needsProxy(_ service: String?) -> Bool {
        service == "Antigravity" && proxy.plan == nil && !proxy.paused
    }
    private let googleProxyReason = "Guard проверяет выход Google только через настроенный прокси."
    private func hosts(_ service:String) -> [String] {
        Monitor.serviceHosts(service)
    }
    private var selectedHosts:[String] {model.selectedService.map(hosts) ?? model.monitoredHosts}
    private var verdict:Recommendation {model.displayed(selectedHosts)}
    private var proxyMode:Bool { model.proxy.proxyOnly && model.proxy.ready }
    private var appVersion: String? {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
    }
    private var isSubpage: Bool {
        model.permissions || model.selectedService != nil || model.proxySettings || model.showConnections || model.store.isOpen
    }
    private var pageKey: String {
        if let screen = model.store.screen { return "store:" + screen }
        if model.showConnections { return "connections" }
        if model.proxySettings { return "proxy" }
        if model.permissions { return "settings" }
        if model.showHistory, let s = model.selectedService { return "history:" + s }
        if model.technical, let s = model.selectedService { return "tech:" + s }
        if let s = model.selectedService { return "service:" + s }
        return "home"
    }
    private var pageDepth: Int {
        let base = (model.selectedService != nil || model.permissions) ? 1 : 0
        if let screen = model.store.screen {
            if screen == "list" { return base + 1 }
            if screen.hasPrefix("item:") { return base + 3 }
            return base + 2
        }
        if model.showConnections { return base + 1 }
        if model.proxySettings { return base + 1 }
        if model.showHistory || model.technical { return 2 }
        if model.permissions || model.selectedService != nil { return 1 }
        return 0
    }
    private var subpageTitle: String {
        if let screen = model.store.screen {
            switch screen {
            case "list": return "Магазин"
            case "proxy": return "Чистый прокси"
            case "card": return "Карта Vectra Pay"
            case "claude": return "Аккаунт Claude"
            case "purchases": return "Мои покупки"
            case let s where s.hasPrefix("partner:"):
                return model.store.product(s)?.title ?? "Партнёрский сервис"
            default: return "Покупка"
            }
        }
        if model.showConnections { return "Подключения" }
        if model.proxySettings { return "Общий прокси" }
        if model.permissions { return "Настройки" }
        if model.showHistory { return "История IP" }
        if model.technical { return "Технические сведения" }
        if let service = model.selectedService { return service }
        return "AI Exit Guard"
    }

    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            // Header (Vectra MainHeader grammar)
            HStack(spacing: 8) {
                if isSubpage {
                    VectraBackButton {
                        if model.store.isOpen { model.store.goBack() }
                        else if model.showConnections {model.showConnections=false}
                        else if model.proxySettings {proxy.replacing=false;model.proxySettings=false}
                        else if model.showHistory {model.showHistory=false}
                        else if model.technical {model.technical=false}
                        else {model.permissions=false;model.selectedService=nil}
                    }
                    Text(subpageTitle)
                        .font(VectraTheme.ui(13.5, weight: .bold))
                        .foregroundStyle(VectraTheme.textStrong)
                        .lineLimit(1)
                } else {
                    ZStack {
                        RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
                            .fill(VectraTheme.panelGradient)
                            .overlay(
                                RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous)
                                    .strokeBorder(nav.brandHovered ? VectraTheme.cyan.opacity(0.65) : VectraTheme.borderStrong, lineWidth: 1)
                            )
                        Image(systemName: "shield")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Circle()
                            .fill(VectraTheme.cyan)
                            .frame(width: 4.5, height: 4.5)
                            .scaleEffect(nav.brandHovered ? 1.25 : 1.0)
                    }
                    .frame(width: 26, height: 26)
                    .animation(VectraMotion.control, value: nav.brandHovered)
                    .onHover { nav.brandHovered = $0 }
                    Text("AI Exit Guard")
                        .font(VectraTheme.brand(12))
                        .foregroundStyle(VectraTheme.textStrong)
                        .lineLimit(1)
                    if let appVersion {
                        Text(verbatim: appVersion)
                            .font(VectraTheme.mono(10, weight: .medium)).monospacedDigit()
                            .foregroundStyle(VectraTheme.textMuted)
                            .padding(.horizontal, 5.5).padding(.vertical, 2)
                            .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous).strokeBorder(VectraTheme.borderMuted, lineWidth: 1))
                    }
                }
                Spacer(minLength: 4)
                if !isSubpage {
                    VectraStorePillButton { model.store.open("list") }
                    VectraGearButton { model.permissions=true; model.readPermissions() }
                } else if let appVersion {
                    Text(verbatim: appVersion)
                        .font(VectraTheme.mono(10, weight: .medium)).monospacedDigit()
                        .foregroundStyle(VectraTheme.textMuted)
                        .padding(.horizontal, 5.5).padding(.vertical, 2)
                        .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous).strokeBorder(VectraTheme.borderMuted, lineWidth: 1))
                }
            }

            // Content body with directional page entrance
            VStack(alignment: .leading, spacing: 12) {
                if model.store.isOpen {
                    StoreView(store:model.store,proxy:model.proxy)
                } else if model.showConnections {
                    ConnectionsPanel(list:model.connections,proxy:model.proxy,height:model.connectionHeight)
                } else if model.proxySettings {
                    ProxyEditor(proxy:model.proxy, store:model.store, openBuyProxy: { model.proxySettings=false; model.store.open("proxy") })
                } else if model.permissions {
                    settingsPage
                } else if model.showHistory, let service=model.selectedService {
                    historyPage(service)
                } else if model.technical, let service=model.selectedService {
                    technicalPage(service)
                } else {
                    if model.selectedService == nil && model.updater.showBanner {
                        UpdateBanner(updater:model.updater)
                            .vectraAppear(index: 0, trigger: model.panelOpenEpoch)
                    }
                    heroBlock
                        .vectraAppear(index: 0, trigger: model.panelOpenEpoch)
                    if let service=model.selectedService {
                        serviceDetailSection(service)
                    } else {
                        let homeHealth = model.proxyHealth()
                        if proxyMode && model.online && (homeHealth == .unreachable || homeHealth == .degraded || homeHealth == .authError || homeHealth == .reputationOnly) {
                            diagnosticChainCard(for: model.monitoredHosts)
                                .vectraAppear(index: 1, trigger: model.panelOpenEpoch)
                        }
                        VectraCard(padding: 10) {
                            VectraSectionLabel("Сервисы")
                                .padding(.horizontal, 4)
                                .padding(.top, 2)
                                .padding(.bottom, 6)
                            serviceRow("Claude","sun.max.fill", VectraTheme.warningLight, VectraTheme.warning)
                            VectraDivider(verticalPadding: 2)
                            serviceRow("ChatGPT","bubble.left.and.bubble.right.fill", VectraTheme.tealLight, VectraTheme.teal)
                            VectraDivider(verticalPadding: 2)
                            serviceRow("Antigravity","sparkles", VectraTheme.violetLight, VectraTheme.violet)
                        }
                        .vectraAppear(index: 1, trigger: model.panelOpenEpoch)
                        MainProxyCard(monitor:model,proxy:proxy,store:model.store)
                            .vectraAppear(index: 2, trigger: model.panelOpenEpoch)
                        VectraCard(padding: 6) {
                            VectraInteractiveRow(action: { model.showConnections=true }) { hovered in
                                HStack(spacing: 10) {
                                    VectraIconWell(symbol: "arrow.left.arrow.right", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28, highlighted: hovered)
                                    Text("Активные подключения")
                                        .font(VectraTheme.ui(12.5, weight: .semibold))
                                        .foregroundStyle(VectraTheme.textStrong)
                                    Spacer()
                                    Image(systemName:"chevron.right")
                                        .font(.system(size: 10.5, weight: .semibold))
                                        .foregroundStyle(hovered ? VectraTheme.cyanLight : VectraTheme.textMuted)
                                        .offset(x: hovered ? 3 : 0)
                                }
                                .padding(.horizontal, 6)
                                .padding(.vertical, 5)
                            }
                        }
                        .vectraAppear(index: 3, trigger: model.panelOpenEpoch)
                    }
                    if !needsProxy(model.selectedService) {
                        VectraDivider()
                        HStack(spacing: 10) {
                            if model.running { ProgressView().controlSize(.small).accessibilityLabel("Идёт проверка") }
                            VStack(alignment:.leading,spacing:2){
                                let freshDate = model.fresh.compactMap{model.rows[$0]?.Checked}.max().flatMap{Self.isoFormatter.date(from:$0)}
                                let stale = model.isCheckStale()
                                let footerText: String = {
                                    if model.running { return "Проверяем адрес…" }
                                    if let d = freshDate { return "Проверено в " + d.formatted(date: .omitted, time: .shortened) }
                                    if stale, let d = model.lastCheckedAt { return "Устарело · в " + d.formatted(date: .omitted, time: .shortened) }
                                    return "Адрес ещё не проверен"
                                }()
                                let footerColor: Color = model.running
                                    ? VectraTheme.cyanLight
                                    : (stale && model.lastCheckHadIssue ? VectraTheme.warningLight : VectraTheme.textMuted)
                                Text(footerText)
                                    .font(VectraTheme.ui(11, weight: .medium))
                                    .foregroundStyle(footerColor)
                                if !model.running && model.nextRetryAt != nil {
                                    Text("Повторим проверку автоматически")
                                        .font(VectraTheme.ui(10.5, weight: .regular))
                                        .foregroundStyle(VectraTheme.cyanLight.opacity(0.9))
                                } else if model.proxy.expected.isEmpty && !proxy.paused {
                                    Text("Только наблюдение")
                                        .font(VectraTheme.ui(10.5, weight: .regular))
                                        .foregroundStyle(VectraTheme.textMuted.opacity(0.85))
                                }
                            }
                            Spacer()
                            Button(action:model.checkManual){
                                Text(model.running ? "Проверяем…" : "Проверить адрес")
                            }
                            .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                            .disabled(model.running || !model.online || !model.directProbeAllowed)
                        }
                    }
                }
            }
            .vectraPageEnter(key: pageKey, forward: nav.navForward)
            .onChange(of: pageKey) { _ in
                let d = pageDepth
                nav.navForward = d >= nav.lastDepth
                nav.lastDepth = d
            }
        }
        .padding(16)
        .frame(width:408)
        .fixedSize(horizontal:false,vertical:true)
        .foregroundStyle(VectraTheme.text)
        .tint(VectraTheme.cyanDark)
        .background(VectraBackdrop())
        .preferredColorScheme(.dark)
        .onAppear { model.updater.checkOnce() }
    }

    // MARK: - Hero Card (Vectra RouterTopologyHero / RwCard grammar)

    @ViewBuilder
    private var heroBlock: some View {
        if paused(model.selectedService) {
            VectraCard(padding: 12) {
                HStack(spacing: 12) {
                    VectraHeroMedallion(symbol: "pause.circle.fill", tint: VectraTheme.textMuted, accent: VectraTheme.textMuted, scanning: false, pulseKey: "paused")
                    VStack(alignment:.leading,spacing:3) {
                        Text("Прокси на паузе")
                            .font(VectraTheme.ui(15.5, weight: .bold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Text("Чтобы продолжить, откройте «Прокси» и подключите сохранённый профиль.")
                            .font(VectraTheme.ui(11.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                }
            }
        } else if needsProxy(model.selectedService) {
            let hasProxies = !proxy.availableProxies(store: store).isEmpty
            VectraCard(tone: VectraTheme.cyan, padding: 12) {
                HStack(spacing: 12) {
                    VectraHeroMedallion(symbol: "network", tint: VectraTheme.cyanLight, accent: VectraTheme.cyan, scanning: false, pulseKey: "needsProxy")
                    VStack(alignment:.leading, spacing: 3) {
                        Text("ANTIGRAVITY")
                            .font(VectraTheme.ui(10, weight: .bold))
                            .tracking(0.6)
                            .foregroundStyle(VectraTheme.cyanLight)
                        Text("Нужен прокси")
                            .font(VectraTheme.ui(15.5, weight: .bold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Text(hasProxies ? "Выберите прокси ниже — он подключится для Antigravity в 1 клик." : googleProxyReason)
                            .font(VectraTheme.ui(11.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                }
            }
        } else if proxyMode && model.selectedService == nil {
            let health = model.proxyHealth()
            let vpn = model.activeVPNName()
            let vpnLabel = vpn.isEmpty ? "VPN" : vpn
            let heroMeta: (title: String, subtitle: String, symbol: String, tint: Color, tone: Color, key: String) = {
                if !model.online {
                    return ("Нет сети", "Соединение восстановится, когда появится интернет.", "wifi.slash", VectraTheme.warningLight, VectraTheme.warning, "proxy-offline")
                }
                switch health {
                case .authError:
                    return ("Ошибка входа в прокси", "Не подошёл логин или пароль. Проверьте настройки прокси.", "xmark.octagon.fill", VectraTheme.dangerText, VectraTheme.danger, "proxy-auth")
                case .unreachable:
                    let sub = model.proxyRoutedViaVPN
                        ? "Трафик к прокси идёт через \(vpnLabel) (двойной хоп). Выключите VPN на минуту для проверки или добавьте IP прокси в исключения."
                        : "Релей запущен, но внешний прокси не ответил. Повторите проверку или выберите другой прокси."
                    return ("Прокси не отвечает", sub, "exclamationmark.triangle.fill", VectraTheme.warningLight, VectraTheme.warning, "proxy-unreachable")
                case .degraded:
                    let sub = model.proxyRoutedViaVPN
                        ? "Часть доменов не ответила — прокси идёт через \(vpnLabel) (двойной хоп)."
                        : "Часть доменов ИИ не ответила. Повторите проверку через минуту."
                    return ("Сбой связи с прокси", sub, "exclamationmark.triangle.fill", VectraTheme.warningLight, VectraTheme.warning, "proxy-degraded")
                case .reputationOnly:
                    return ("Прокси работает", "Сервисы ИИ доступны. Сервис оценки репутации временно не ответил — повторим проверку автоматически.", "checkmark.circle.fill", VectraTheme.tealLight, VectraTheme.teal, "proxy-reponly")
                case .ok:
                    return ("Только прокси", "Адрес можно проверить вручную.", "network", VectraTheme.cyanLight, VectraTheme.cyan, "proxy-online")
                }
            }()
            VectraCard(tone: heroMeta.tone, scanning: model.running, padding: 12) {
                HStack(spacing: 12) {
                    VectraHeroMedallion(
                        symbol: heroMeta.symbol,
                        tint: heroMeta.tint,
                        accent: heroMeta.tone,
                        scanning: model.running,
                        pulseKey: heroMeta.key
                    )
                    VStack(alignment:.leading,spacing:3) {
                        Text(heroMeta.title)
                            .font(VectraTheme.ui(15.5, weight: .bold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Text(heroMeta.subtitle)
                            .font(VectraTheme.ui(11.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                }
            }
        } else if proxyMode && model.fresh.isDisjoint(with:selectedHosts) {
            VectraCard(tone: VectraTheme.cyan, scanning: model.running, padding: 12) {
                HStack(spacing: 12) {
                    VectraHeroMedallion(symbol: "network", tint: VectraTheme.cyanLight, accent: VectraTheme.cyan, scanning: model.running, pulseKey: "proxy-unchecked")
                    VStack(alignment:.leading, spacing: 3) {
                        Text(model.selectedService ?? "Прокси")
                            .font(VectraTheme.ui(15.5, weight: .bold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Text(model.running ? "Проверяем адрес…" : "Адрес ещё не проверен.")
                            .font(VectraTheme.ui(11.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                    }
                }
            }
        } else {
            let accent = VectraTheme.recommendationAccent(verdict)
            let ink = VectraTheme.recommendationInk(verdict)
            let showQuickFix = model.selectedService != nil
                && !model.fresh.isEmpty
                && verdict == .avoid
                && proxy.expected.isEmpty
                && !proxy.paused
                && !proxy.ready
                && proxy.availableProxies(store: store).isEmpty
            VectraCard(tone: accent, scanning: model.running, padding: 12) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 12) {
                        VectraHeroMedallion(
                            symbol: verdict.symbol,
                            tint: ink,
                            accent: accent,
                            scanning: model.running,
                            pulseKey: "\(model.selectedService ?? "all"):\(verdict.rawValue):\(model.running ? 1 : 0)"
                        )
                        VStack(alignment:.leading,spacing:3) {
                            if let service=model.selectedService {
                                Text(service.uppercased())
                                    .font(VectraTheme.ui(10, weight: .bold))
                                    .tracking(0.6)
                                    .foregroundStyle(VectraTheme.textMuted)
                            }
                            Text(verdict.title)
                                .font(VectraTheme.ui(15.5, weight: .bold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text(friendlyExplanation(for: selectedHosts))
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.text)
                                .fixedSize(horizontal:false,vertical:true)
                        }
                    }
                    if showQuickFix {
                        let proxyAvailable = store.product("proxy")?.available == true
                        let priceSuffix = proxyAvailable
                            ? (store.priceLabel(for: "proxy", variantKey: "\(store.selectedMonths)").map { " · \($0)" } ?? "")
                            : ""
                        Button("Исправить в 1 клик · Чистый IP\(priceSuffix)") {
                            quickBuyProxy()
                        }
                        .buttonStyle(VectraPrimaryButtonStyle(fullWidth: true))
                        .disabled(store.busy || store.isAwaitingPayment)
                        if model.selectedService != nil && !store.statusMessage.isEmpty {
                            Text(store.statusMessage)
                                .font(VectraTheme.ui(11, weight: .medium))
                                .foregroundStyle(VectraTheme.cyanLight)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Subpages (Settings, Service Detail, History, Diagnostics)

    @ViewBuilder
    private var settingsPage: some View {
        VectraCard(padding: 12) {
            VectraSectionLabel("Система")
                .padding(.bottom, 8)
            VStack(alignment: .leading, spacing: 8) {
                VectraLinkRow(icon: "network", title: "Общий прокси", subtitle: "Профили и маршруты сервисов") {
                    model.proxySettings = true
                }
                VectraLinkRow(icon: "arrow.left.arrow.right", title: "Активные подключения", subtitle: "Живые соединения приложений ИИ") {
                    model.showConnections = true
                }
            }
            VectraDivider(verticalPadding: 10)
            setting("bell.fill", "Уведомления", model.notificationState,
                    model.notificationState=="Разрешены" ? "Тест" : model.notificationState=="Выключены" ? "Настройки" : "Разрешить",
                    model.notifications)
            VectraDivider(verticalPadding: 8)
            setting("power", "Запуск при входе", model.loginState,
                    model.loginState=="Выключен" ? "Включить" : "Настройки",
                    model.login)
            VectraDivider(verticalPadding: 8)
            HStack(alignment:.top,spacing:10) {
                VectraIconWell(symbol: "lock.shield.fill", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28)
                VStack(alignment:.leading,spacing:2) {
                    Text("Защищённый DNS")
                        .font(VectraTheme.ui(12.5, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    Text(model.systemDNSState.label)
                        .font(VectraTheme.ui(11, weight: .medium))
                        .foregroundStyle(VectraTheme.cyanLight)
                    Text("Шифрует DNS-запросы, чтобы обойти сбои провайдера и VPN.")
                        .font(VectraTheme.ui(10.5, weight: .regular))
                        .foregroundStyle(VectraTheme.textMuted)
                        .fixedSize(horizontal:false,vertical:true)
                }
                Spacer(minLength:4)
                Toggle("Защищённый DNS",isOn:Binding(get:{ model.systemDNSEnabled },set:{ model.setSystemDNSEnabled($0) }))
                    .labelsHidden().toggleStyle(VectraToggleStyle())
            }
        }

        VectraCard(padding: 12) {
            VectraSectionLabel("Обслуживание")
                .padding(.bottom, 8)
            AntigravityPatchRow(patch:model.antigravity)
            VectraDivider(verticalPadding: 10)
            AppUpdateRow(updater:model.updater)
        }

        DiagnosticsReportCard(model:model)

        if (!model.proxy.managesDomains && killSwitch.state != .off) || killSwitch.state == .conflict {
            KillSwitchCard(lock:killSwitch,proxy:model.proxy)
        }

        if !model.repairedMCPHosts.isEmpty {
            VectraCard(tone: VectraTheme.warning, padding: 12) {
                VectraSectionLabel("Временный DNS для MCP")
                    .padding(.bottom, 6)
                Text(model.repairedMCPHosts.joined(separator: ", "))
                    .font(VectraTheme.mono(11, weight: .regular))
                    .foregroundStyle(VectraTheme.text)
                    .textSelection(.enabled)
                    .padding(.bottom, 8)
                Button("Снять до перезапуска Guard", action: model.suspendMCPDNS)
                    .buttonStyle(VectraNeutralButtonStyle(compact: true))
            }
        }

        if !proxy.message.isEmpty {
            VectraCard(tone: VectraTheme.warning, padding: 10) {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(VectraTheme.warningLight)
                    Text(proxy.message)
                        .font(VectraTheme.ui(11.5, weight: .medium))
                        .foregroundStyle(VectraTheme.warningLight)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }

        Button("Завершить AI Exit Guard") { NSApp.terminate(nil) }
            .buttonStyle(VectraDangerButtonStyle(fullWidth: true))
    }

    @ViewBuilder
    private func serviceDetailSection(_ service: String) -> some View {
        VectraCard(padding: 12) {
            ServiceProxyEditor(
                service: service,
                proxy: model.proxy,
                store: model.store,
                openProxySettings: { model.proxySettings = true }
            )
            .id(service)
        }
        let routes=hosts(service)
        if model.displayed(routes) != .clear || model.proxyRoutedViaVPN {
            diagnosticChainCard(for: routes)
        }
        if service=="Antigravity" {
            if !needsProxy(service), let code=model.rows[Monitor.googleHost]?.TraceCountry,!code.isEmpty {
                VectraCard(padding: 12) {
                    HStack {
                        Text("Страна у Google")
                            .font(VectraTheme.ui(12, weight: .medium))
                            .foregroundStyle(VectraTheme.textMuted)
                        Spacer()
                        Text(Locale(identifier:"ru").localizedString(forRegionCode:code) ?? code)
                            .font(VectraTheme.ui(12.5, weight: .semibold))
                            .foregroundStyle(VectraTheme.textStrong)
                    }
                }
            }
        } else {
            VectraCard(padding: 12) {
                VectraSectionLabel("Маршруты")
                    .padding(.bottom, 8)
                usage("В браузере",routes[0])
                VectraDivider(verticalPadding: 7)
                if service=="Claude" {
                    usage("Claude Code · напрямую",routes[1])
                } else {
                    usage("Codex · вход через ChatGPT",routes[0])
                    VectraDivider(verticalPadding: 7)
                    usage("Codex · с ключом OpenAI",routes[1])
                }
                Text("Оценка по адресу сервиса. При отдельном прокси или другом провайдере маршрут командной строки может отличаться.")
                    .font(VectraTheme.ui(10.5, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal:false,vertical:true)
                    .padding(.top, 8)
            }
        }
        VectraCard(padding: 10) {
            VStack(spacing: 6) {
                VectraLinkRow(icon: "clock.arrow.circlepath", title: "История IP") {
                    model.showHistory = true
                }
                VectraLinkRow(icon: "terminal", title: "Технические сведения") {
                    model.technical = true
                }
                VectraLinkRow(icon: model.reportCopied ? "checkmark" : "doc.on.doc",
                              title: model.reportCopied ? "Отчёт скопирован" : "Скопировать отчёт") {
                    model.copyDiagnosticReport()
                }
            }
        }
    }

    @ViewBuilder
    private func historyPage(_ service: String) -> some View {
        Text("Две смены за 15 минут — предупреждение для новых адресов.")
            .font(VectraTheme.ui(11.5, weight: .regular))
            .foregroundStyle(VectraTheme.textMuted)
            .fixedSize(horizontal: false, vertical: true)
        VectraCard(padding: 12) {
            ScrollView {
                VStack(alignment:.leading,spacing:10) {
                    ForEach(Array(hosts(service).enumerated()),id:\.element){idx, host in
                        if idx > 0 { VectraDivider() }
                        Text(Monitor.label(host))
                            .font(VectraTheme.ui(12.5, weight: .bold))
                            .foregroundStyle(VectraTheme.textStrong)
                        let entries=Array(model.history.visits(host).reversed())
                        if entries.isEmpty {
                            Text("Пока нет адресов")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                        }
                        ForEach(entries.indices,id:\.self){i in
                            let visit=entries[i]
                            HStack {
                                VStack(alignment:.leading, spacing: 2){
                                    Text(visit.ip)
                                        .font(VectraTheme.mono(12, weight: .semibold))
                                        .foregroundStyle(VectraTheme.textStrong)
                                        .textSelection(.enabled)
                                    Text(visit.last.formatted(date:.abbreviated,time:.shortened))
                                        .font(VectraTheme.ui(10.5, weight: .regular))
                                        .foregroundStyle(VectraTheme.textMuted)
                                }
                                Spacer()
                                VectraBadge(
                                    text: visit.approved ? "Был разрешён" : "Замечен",
                                    accent: visit.approved ? VectraTheme.teal : VectraTheme.textMuted,
                                    textColor: visit.approved ? VectraTheme.tealLight : VectraTheme.textMuted,
                                    muted: !visit.approved
                                )
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .background(VectraTheme.rowFill, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                        }
                    }
                }
            }.frame(height:230)
        }
    }

    @ViewBuilder
    private func diagnosticChainCard(for targetHosts: [String]) -> some View {
        let steps = model.diagnosticChain(for: targetHosts)
        let hasBad = steps.contains { $0.state == .bad }
        let hasWarn = steps.contains { $0.state == .warn }
        let tone: Color? = hasBad ? VectraTheme.danger : (hasWarn ? VectraTheme.warning : nil)
        VectraCard(tone: tone, padding: 12) {
            VStack(alignment: .leading, spacing: 7) {
                VectraSectionLabel("Диагностика цепочки")
                ForEach(Array(steps.enumerated()), id: \.element.id) { idx, step in
                    if idx > 0 { VectraDivider(verticalPadding: 1) }
                    HStack(alignment: .top, spacing: 8) {
                        let iconInfo: (String, Color) = {
                            switch step.state {
                            case .ok: return ("checkmark.circle.fill", VectraTheme.tealLight)
                            case .warn: return ("exclamationmark.triangle.fill", VectraTheme.warningLight)
                            case .bad: return ("xmark.octagon.fill", VectraTheme.dangerText)
                            case .pending: return ("clock.fill", VectraTheme.cyanLight)
                            case .neutral: return ("minus.circle", VectraTheme.textMuted)
                            }
                        }()
                        Image(systemName: iconInfo.0)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(iconInfo.1)
                            .frame(width: 15, alignment: .center)
                            .padding(.top, 1.5)
                        VStack(alignment: .leading, spacing: 1.5) {
                            Text(step.title)
                                .font(VectraTheme.ui(11.5, weight: .semibold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text(step.detail)
                                .font(VectraTheme.ui(11, weight: .regular))
                                .foregroundStyle(step.state == .ok || step.state == .neutral ? VectraTheme.textMuted : iconInfo.1)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 0)
                    }
                }
                if model.proxyRoutedViaVPN && !model.proxyExclusionTargets.isEmpty {
                    VectraDivider(verticalPadding: 2)
                    HStack(spacing: 8) {
                        Text(model.proxyExclusionTargets.joined(separator: ", "))
                            .font(VectraTheme.mono(10.5, weight: .medium))
                            .foregroundStyle(VectraTheme.text)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                        Spacer(minLength: 4)
                        Button(model.proxyIPsCopied ? "Скопировано ✓" : "Скопировать IP") {
                            model.copyProxyExclusionIPs()
                        }
                        .buttonStyle(VectraTonalButtonStyle(compact: true, positive: model.proxyIPsCopied))
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func technicalPage(_ service: String) -> some View {
        let serviceHosts = hosts(service)
        diagnosticChainCard(for: serviceHosts)
        let hasData = serviceHosts.contains { model.rows[$0] != nil }
        if !hasData {
            VectraCard(padding: 14) {
                HStack(spacing: 10) {
                    VectraIconWell(symbol: "terminal", tint: VectraTheme.textMuted, backgroundTint: VectraTheme.textMuted, size: 28)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Данных проверки пока нет")
                            .font(VectraTheme.ui(12.5, weight: .semibold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Text("Подключите прокси или нажмите «Проверить адрес», чтобы увидеть технические сведения.")
                            .font(VectraTheme.ui(11, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        } else {
            ForEach(serviceHosts, id: \.self) { host in
                diagnostics(host, service)
            }
        }
        Button(model.reportCopied ? "Отчёт скопирован" : "Скопировать отчёт") {
            model.copyDiagnosticReport()
        }
        .buttonStyle(VectraTonalButtonStyle(fullWidth: true, positive: model.reportCopied))
    }

    func usage(_ label:String,_ host:String)->some View {
        HStack {
            Text(label)
                .font(VectraTheme.ui(12.5, weight: .medium))
                .foregroundStyle(VectraTheme.text)
            Spacer()
            if paused(model.selectedService) {
                VectraBadge(text: "На паузе", muted: true)
            } else if proxyMode && !model.fresh.contains(host) {
                VectraBadge(text: "Нет проверки", muted: true)
            } else {
                status(model.displayed([host]))
            }
        }
    }

    func status(_ state:Recommendation)->some View {
        let label: String
        switch state {
        case .clear: label = "Низкий риск"
        case .caution: label = proxyMode ? "Есть замечание" : "Повремените"
        case .avoid: label = proxyMode ? "Высокий риск" : "Не входить"
        }
        return VectraBadge(
            text: label,
            symbol: state.symbol,
            accent: VectraTheme.recommendationAccent(state),
            textColor: VectraTheme.recommendationInk(state)
        )
    }

    private func serviceRouteSubtitle(_ name: String) -> String? {
        guard proxy.ready, let currentPlan = proxy.plan else { return nil }
        if let indiv = currentPlan.Profiles[name] {
            let epKey = indiv.Endpoint.endpointKey
            let country = proxy.library.entries.first(where: { $0.plan.Common.endpointKey == epKey })?.country
                ?? proxy.prechecks[epKey]?.localizedCountry
                ?? ""
            let ip = !indiv.Expected.isEmpty ? indiv.Expected : "\(indiv.Endpoint.Host):\(indiv.Endpoint.Port)"
            return country.isEmpty ? "Свой прокси · \(ip)" : "Свой прокси · \(country)\n\(ip)"
        }
        if currentPlan.CommonPaused != true {
            return "Общий прокси"
        }
        return nil
    }

    func serviceRow(_ name:String,_ symbol:String,_ tint:Color,_ bgTint:Color)->some View {
        let routes = hosts(name)
        let checkedRoutes = proxyMode ? routes.filter { model.fresh.contains($0) } : routes
        let state = model.displayed(routes)
        let finding = routes.map { model.displayedFinding($0) }.max { $0.rawValue < $1.rawValue }
        let routeLabel = serviceRouteSubtitle(name)
        let hasIndividual = proxy.ready && proxy.plan?.Profiles[name] != nil
        return VectraInteractiveRow(action: { model.selectedService=name; model.technical=false }) { hovered in
            HStack(alignment:.center,spacing:10) {
                VectraIconWell(symbol: symbol, tint: tint, backgroundTint: bgTint, size: 28, highlighted: hovered)
                VStack(alignment:.leading,spacing:2) {
                    Text(name)
                        .font(VectraTheme.ui(13, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    if needsProxy(name) {
                        let hasOwned = !proxy.availableProxies(store: store).isEmpty
                        Text(hasOwned ? "Выберите один из ваших прокси внутри" : googleProxyReason)
                            .font(VectraTheme.ui(11, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    } else if !paused(name), !checkedRoutes.isEmpty, let finding {
                        let baseSubtitle: String = !model.online ? "Нет сети"
                            : (finding.verdict == .clear && state != .clear ? "Ждём подтверждения прокси"
                            : (model.shortIssue(for: routes) ?? friendlyShortReason(finding)))
                        let subtitle: String = (finding == .clear && state == .clear && routeLabel != nil)
                            ? (routeLabel ?? baseSubtitle)
                            : (hasIndividual && routeLabel != nil ? "\(baseSubtitle) · Свой прокси" : baseSubtitle)
                        Text(subtitle)
                            .font(VectraTheme.ui(11, weight: .regular))
                            .foregroundStyle(hasIndividual && finding == .clear && state == .clear ? VectraTheme.cyanLight : VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    } else if !paused(name), let routeLabel {
                        Text(routeLabel)
                            .font(VectraTheme.ui(11, weight: .regular))
                            .foregroundStyle(hasIndividual ? VectraTheme.cyanLight : VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                }
                Spacer(minLength: 6)
                if paused(name) {
                    VectraBadge(text: "На паузе", muted: true)
                } else if needsProxy(name) {
                    VectraBadge(text: "Нужен прокси", muted: true)
                } else if checkedRoutes.isEmpty {
                    VectraBadge(
                        text: hasIndividual ? "Свой прокси" : "Общий прокси",
                        accent: hasIndividual ? VectraTheme.cyan : VectraTheme.textMuted,
                        textColor: hasIndividual ? VectraTheme.cyanLight : VectraTheme.textMuted,
                        muted: !hasIndividual
                    )
                } else {
                    status(state)
                }
                Image(systemName:"chevron.right")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(hovered ? VectraTheme.cyanLight : VectraTheme.textMuted)
                    .offset(x: hovered ? 3 : 0)
            }
            .padding(.horizontal, 4)
            .padding(.vertical, 6)
        }.accessibilityElement(children:.combine)
    }

    func setting(_ icon:String,_ title:String,_ status:String,_ action:String,_ f:@escaping()->Void)->some View{
        HStack(spacing: 10){
            VectraIconWell(symbol: icon, tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28)
            VStack(alignment:.leading, spacing: 2){
                Text(title)
                    .font(VectraTheme.ui(12.5, weight: .semibold))
                    .foregroundStyle(VectraTheme.textStrong)
                Text(status)
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
            }
            Spacer(minLength: 4)
            Button(action, action: f)
                .buttonStyle(VectraTonalButtonStyle(compact: true))
        }
    }

    private func humanizeSignals(_ tags: [String]) -> String {
        tags.map { tag in
            switch tag.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
            case "proxy": return "прокси"
            case "hosting": return "дата-центр"
            case "vpn": return "VPN"
            case "tor": return "Tor"
            case "relay": return "ретранслятор"
            case "mobile": return "мобильная сеть"
            case "residential": return "домашняя сеть"
            default: return tag
            }
        }.joined(separator: ", ")
    }

    private func humanizeDetail(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "IP123: ", with: "")
            .replacingOccurrences(of: "IP123", with: "Проверка репутации")
            .replacingOccurrences(of: "IPinfo: ", with: "")
            .replacingOccurrences(of: "IPinfo", with: "Проверка сети")
    }

    @ViewBuilder func diagnostics(_ host:String,_ name:String)->some View {
        if let r=model.rows[host]{
            let current=model.fresh.contains(host)
            VectraCard(padding: 12) {
                VStack(alignment:.leading,spacing:5){
                    Text(r.Host)
                        .font(VectraTheme.mono(12.5, weight: .bold))
                        .foregroundStyle(VectraTheme.cyanLight)
                    Text(current ? model.finding(r.Host).friendlyExplanation : "Предыдущая проверка")
                        .font(VectraTheme.ui(11.5, weight: .regular))
                        .foregroundStyle(VectraTheme.text)
                        .fixedSize(horizontal: false, vertical: true)
                    VectraDivider(verticalPadding: 3)
                    Group {
                        if !r.Detail.isEmpty { diagRow("Подробности", humanizeDetail(r.Detail)) }
                        if let code=r.TraceCountry, !code.isEmpty { diagRow("Страна выхода", Locale(identifier:"ru").localizedString(forRegionCode:code) ?? code) }
                        if !r.IP.isEmpty { diagRow("IP проверки домена", r.IP, mono: true) }
                        if !r.AssessmentIP.isEmpty { diagRow("IP проверки репутации", r.AssessmentIP, mono: true) }
                        if let trust=r.Trust { diagRow("Доверие "+name, String(format:"%.1f/100", trust), mono: true) }
                        if let risk=r.Risk { diagRow("Общий риск адреса", String(format:"%.1f/100", risk), mono: true) }
                        else if !r.RiskDetail.isEmpty { diagRow("Общий риск", humanizeDetail(r.RiskDetail)) }
                        if !r.Network.isEmpty || !r.Country.isEmpty {
                            let cName = r.Country.isEmpty ? "" : (Locale(identifier: "ru").localizedString(forRegionCode: r.Country) ?? r.Country)
                            diagRow("Сеть и провайдер", [cName, r.Network].filter{!$0.isEmpty}.joined(separator:" · "))
                        }
                        if let tags=r.Signals,!tags.isEmpty { diagRow("Признаки сети", humanizeSignals(tags)) }
                        if !r.InfoDetail.isEmpty { diagRow("Сведения о сети", humanizeDetail(r.InfoDetail)) }
                    }
                }.textSelection(.enabled)
            }
        }
    }

    private func diagRow(_ label: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(VectraTheme.ui(11, weight: .regular))
                .foregroundStyle(VectraTheme.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 6)
            Text(value)
                .font(mono ? VectraTheme.mono(11, weight: .semibold) : VectraTheme.ui(11, weight: .medium))
                .foregroundStyle(VectraTheme.textStrong)
                .multilineTextAlignment(.trailing)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct UpdateBanner:View {
    @ObservedObject var updater:AppUpdater
    var body:some View {
        let installing = updater.state == "installing"
        let buttonTitle = installing ? "Устанавливаем…" : (updater.busy ? "Загрузка…" : "Обновить")
        VectraCard(tone: VectraTheme.cyan, featured: true, scanning: updater.busy || installing, hoverSheen: true, padding: 10) {
            HStack(spacing:10) {
                VectraIconWell(symbol: "arrow.down.circle.fill", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28)
                VStack(alignment:.leading,spacing:2) {
                    Text("Доступно обновление \(updater.latest)")
                        .font(VectraTheme.ui(12, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    Text(installing ? "Установщик обновления открыт" : "Загрузка с GitHub")
                        .font(VectraTheme.ui(10.5, weight: .regular))
                        .foregroundStyle(VectraTheme.textMuted)
                }
                Spacer()
                Button(buttonTitle){ updater.install() }
                    .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                    .disabled(updater.busy || installing)
            }
        }
    }
}

private struct AppUpdateRow:View {
    @ObservedObject var updater:AppUpdater
    var body:some View {
        let installing = updater.state == "installing"
        HStack(alignment:.top,spacing:10) {
            VectraIconWell(symbol: "arrow.down.app.fill", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28)
            VStack(alignment:.leading,spacing:2) {
                Text("Обновления Guard")
                    .font(VectraTheme.ui(12.5, weight: .semibold))
                    .foregroundStyle(VectraTheme.textStrong)
                Text(updater.summary)
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(updater.state=="error" ? VectraTheme.dangerText : (updater.hasUpdate || installing) ? VectraTheme.cyanLight : VectraTheme.textMuted)
                    .fixedSize(horizontal:false,vertical:true)
            }
            Spacer(minLength:4)
            if installing {
                Button("Устанавливаем…") {}
                    .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                    .disabled(true)
            } else if updater.hasUpdate {
                Button(updater.busy ? "Загрузка…" : "Обновить"){ updater.install() }
                    .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                    .disabled(updater.busy)
            } else {
                Button(updater.busy ? "Проверяем…" : "Проверить"){ updater.check() }
                    .buttonStyle(VectraTonalButtonStyle(compact: true))
                    .disabled(updater.busy)
            }
        }
    }
}

private struct DiagnosticsReportCard:View {
    @ObservedObject var model:Monitor
    var body:some View {
        VectraCard(scanning: model.diagBusy, padding: 12) {
            VectraSectionLabel("Диагностика и баг-репорт")
                .padding(.bottom, 6)
            HStack(alignment: .top, spacing: 10) {
                VectraIconWell(symbol: "doc.text.magnifyingglass", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28)
                Text("Соберёт состояние Guard, DNS, системный прокси и подключения ИИ-клиентов — без логинов, паролей и переписок.")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.bottom, 8)

            VStack(spacing: 6) {
                TextField("Что пошло не так? (необязательно)", text: $model.diagNote)
                    .vectraField(mono: false)
                    .disabled(model.diagBusy)
                TextField("Ваш Telegram @username (необязательно)", text: $model.diagContact)
                    .vectraField(mono: false)
                    .disabled(model.diagBusy)
            }
            .padding(.bottom, 8)

            HStack(spacing: 6) {
                Button(model.reportCopied ? "Скопировано" : "Скопировать") {
                    model.runDiagnostics("copy")
                }
                .buttonStyle(VectraTonalButtonStyle(compact: true, positive: model.reportCopied))
                .disabled(model.diagBusy)
                Button("В файл") {
                    model.runDiagnostics("save")
                }
                .buttonStyle(VectraNeutralButtonStyle(compact: true))
                .disabled(model.diagBusy)
                Spacer(minLength: 4)
                Button(model.diagBusy ? "Отправляем…" : "Отправить отчёт") {
                    model.runDiagnostics("send")
                }
                .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                .disabled(model.diagBusy)
            }

            if model.diagState == "sent", !model.diagReportID.isEmpty {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Отчёт отправлен · \(model.diagReportID)")
                            .font(VectraTheme.mono(11.5, weight: .semibold))
                            .foregroundStyle(VectraTheme.tealLight)
                            .textSelection(.enabled)
                        Text("Передайте этот код в поддержку — данные уже у нас.")
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                    }
                    Spacer(minLength: 4)
                    Button {
                        model.copyDiagReportID()
                    } label: {
                        Text(model.diagCodeCopied ? "Скопировано" : "Копировать код")
                            .lineLimit(1)
                    }
                    .buttonStyle(VectraTonalButtonStyle(compact: true, positive: model.diagCodeCopied))
                    .accessibilityLabel("Копировать код отчёта")
                }
                .padding(8)
                .background(VectraTheme.teal.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(VectraTheme.teal.opacity(0.32), lineWidth: 1))
                .padding(.top, 8)
            } else if !model.diagDetail.isEmpty {
                Text(model.diagDetail)
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(model.diagState == "error" ? VectraTheme.dangerText : VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 6)
            }
        }
    }
}

private struct AntigravityPatchRow:View {
    @ObservedObject var patch:AntigravityPatch
    var body:some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment:.top,spacing:10) {
                VectraIconWell(symbol: "wrench.and.screwdriver.fill", tint: patch.tint, backgroundTint: patch.tint, size: 28)
                VStack(alignment:.leading,spacing:2) {
                    Text("Патч Antigravity")
                        .font(VectraTheme.ui(12.5, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    Label(patch.title,systemImage:patch.symbol)
                        .font(VectraTheme.ui(11, weight: .medium))
                        .foregroundStyle(patch.tint)
                        .fixedSize(horizontal: false, vertical: true)
                    if !patch.subtitle.isEmpty {
                        Text(patch.subtitle)
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                    if !patch.actionError.isEmpty {
                        Text(patch.actionError)
                            .font(VectraTheme.ui(10.5, weight: .medium))
                            .foregroundStyle(VectraTheme.dangerText)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                    if !patch.updateNote.isEmpty {
                        Text(patch.updateNote)
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(patch.update=="error" ? VectraTheme.dangerText : VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                }
                Spacer(minLength:4)
                HStack(spacing:6) {
                    Button { patch.checkUpdate() } label:{
                        Image(systemName:"arrow.triangle.2.circlepath")
                            .font(.system(size: 11.5, weight: .semibold))
                            .frame(width: 14, height: 14)
                    }
                    .buttonStyle(VectraInlineButtonStyle(horizontalPadding: 6))
                    .disabled(patch.busy)
                    .help("Проверить обновление патчера")
                    .accessibilityLabel("Проверить обновление патчера")
                    Button { patch.refresh() } label:{
                        Image(systemName:"arrow.clockwise")
                            .font(.system(size: 11.5, weight: .semibold))
                            .frame(width: 14, height: 14)
                    }
                    .buttonStyle(VectraInlineButtonStyle(horizontalPadding: 6))
                    .disabled(patch.busy)
                    .help("Проверить состояние патча")
                    .accessibilityLabel("Проверить состояние патча")
                    if patch.canRestore && !patch.canPatch {
                        Button { patch.restore() } label: {
                            Text("Восстановить").lineLimit(1).fixedSize()
                        }
                        .buttonStyle(VectraNeutralButtonStyle(compact: true))
                        .disabled(patch.busy)
                    } else {
                        Button { patch.apply() } label: {
                            Text("Пропатчить").lineLimit(1).fixedSize()
                        }
                        .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                        .disabled(!patch.canPatch)
                    }
                }
                .fixedSize()
                .layoutPriority(1)
            }
            if patch.state == "partial" || patch.canInstallUpdate {
                HStack(spacing: 8) {
                    if patch.state == "partial" {
                        Button { patch.restore() } label: {
                            Text("Восстановить").lineLimit(1)
                        }
                        .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))
                        .disabled(patch.busy)
                    }
                    if patch.canInstallUpdate {
                        Button { patch.installUpdate() } label: {
                            Text("Обновить патчер").lineLimit(1)
                        }
                        .buttonStyle(VectraTonalButtonStyle(compact: true, fullWidth: true))
                        .disabled(patch.busy)
                    }
                }
            }
        }
        .onAppear { patch.refresh() }
    }
}

private struct MainProxyCard:View {
    @ObservedObject var monitor:Monitor
    @ObservedObject var proxy:ProxyClient
    @ObservedObject var store:StoreModel
    @StateObject private var manualInput = VectraBoolBox(false)
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var state:(String,Color,String) {
        if proxy.ready && proxy.plan?.CommonPaused==true{return ("Отдельные маршруты",VectraTheme.cyanLight,"network")}
        if proxy.busy {return ("Проверяем…",VectraTheme.cyanLight,"clock")}
        if proxy.paused {return ("На паузе",VectraTheme.textMuted,"pause.circle")}
        if !proxy.vaultWarning.isEmpty || (!proxy.ready && !proxy.expected.isEmpty) {return ("Ошибка",VectraTheme.warning,"exclamationmark.circle.fill")}
        if proxy.expected.isEmpty {return ("Выключен",VectraTheme.textMuted,"circle")}
        if !proxy.ready || !monitor.online {return ("Нет соединения",VectraTheme.warning,"exclamationmark.circle.fill")}
        switch monitor.proxyHealth() {
        case .authError: return ("Ошибка входа",VectraTheme.danger,"xmark.octagon.fill")
        case .unreachable: return ("Нет ответа",VectraTheme.warning,"exclamationmark.triangle.fill")
        case .degraded: return ("Сбой связи",VectraTheme.warning,"exclamationmark.triangle.fill")
        case .reputationOnly, .ok: return ("Подключён",VectraTheme.teal,"network")
        }
    }

    private func connectItem(_ item: AvailableProxyItem) {
        if let saved = item.savedEntry {
            proxy.selectSaved(saved)
        } else {
            proxy.useAsCommon(line: item.connectionLine, scheme: item.endpoint.Scheme, country: item.country)
        }
    }

    private var ipProtectionRow: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Защита по IP")
                    .font(VectraTheme.ui(12.5, weight: .semibold))
                    .foregroundStyle(VectraTheme.textStrong)
                Text(
                    proxy.ipProtectionEnabled
                        ? (proxy.ready
                           ? "Блокирует запросы к ИИ при опасном IP."
                           : "Включится автоматически при подключении прокси.")
                        : "Guard только предупреждает о риске."
                )
                .font(VectraTheme.ui(11, weight: .regular))
                .foregroundStyle(VectraTheme.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            Toggle("Защита по IP", isOn: Binding(
                get: { proxy.ipProtectionEnabled },
                set: { monitor.setIPProtection($0) }
            ))
            .labelsHidden()
            .toggleStyle(VectraToggleStyle())
        }
    }

    var body:some View {
        let status=state
        let available = proxy.availableProxies(store: store)
        let isBroken = !proxy.ready && !proxy.paused && (!proxy.expected.isEmpty || !proxy.vaultWarning.isEmpty)
        let proxyProd = store.product("proxy")
        let proxyAvailable = proxyProd?.available == true
        let priceSuffix = store.priceLabel(for: "proxy", variantKey: "\(store.selectedMonths)").map { " · \($0)" } ?? ""
        let individuals = proxy.activeIndividualSummaries()
        let featuredProxy: AvailableProxyItem? = {
            if let currentId = proxy.library.current,
               let match = available.first(where: { $0.savedEntry?.id == currentId }) {
                return match
            }
            return available.first
        }()

        VectraCard(padding: 12) {
            VStack(alignment:.leading,spacing:10) {
                VectraInteractiveRow(action: { monitor.proxySettings=true }) { hovered in
                    HStack(spacing: 10) {
                        VectraIconWell(symbol: "network", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28, highlighted: hovered)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Прокси")
                                .font(VectraTheme.ui(13, weight: .semibold))
                                .foregroundStyle(VectraTheme.textStrong)
                            if proxy.ready {
                                let subtitle = !proxy.activeCommonTitle.isEmpty
                                    ? proxy.activeCommonTitle
                                    : (individuals.map { "\($0.service): \($0.label)" }.joined(separator: " · "))
                                if !subtitle.isEmpty {
                                    Text(subtitle)
                                        .font(VectraTheme.mono(10.5, weight: .medium))
                                        .foregroundStyle(VectraTheme.cyanLight)
                                        .lineLimit(1)
                                }
                            } else if !available.isEmpty {
                                Text("Сохранено прокси: \(available.count)")
                                    .font(VectraTheme.ui(10.5, weight: .regular))
                                    .foregroundStyle(VectraTheme.textMuted)
                            }
                        }
                        Spacer(minLength: 4)
                        let health = monitor.proxyHealth()
                        let isConnected = proxy.ready && monitor.online && proxy.plan?.CommonPaused != true && (health == .ok || health == .reputationOnly)
                        let isIndivOnly = proxy.ready && proxy.plan?.CommonPaused == true
                        let isDanger = proxy.ready && monitor.online && health == .authError
                        let isWarn = isBroken || (!proxy.expected.isEmpty && (!proxy.ready || !monitor.online)) || (proxy.ready && monitor.online && (health == .unreachable || health == .degraded))
                        VectraBadge(
                            text: status.0,
                            accent: isDanger ? VectraTheme.danger : (isConnected ? VectraTheme.teal : (isIndivOnly ? VectraTheme.cyan : (isWarn ? VectraTheme.warning : VectraTheme.textMuted))),
                            textColor: isDanger ? VectraTheme.dangerText : (isConnected ? VectraTheme.tealLight : (isIndivOnly ? VectraTheme.cyanLight : (isWarn ? VectraTheme.warningLight : VectraTheme.textMuted))),
                            muted: !isConnected && !isIndivOnly && !isWarn && !isDanger
                        )
                        Image(systemName:"chevron.right")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(hovered ? VectraTheme.cyanLight : VectraTheme.textMuted)
                            .offset(x: hovered ? 3 : 0)
                    }
                    .padding(.horizontal, 4)
                    .padding(.vertical, 3)
                }

                if !proxy.routeWarning.isEmpty {
                    Text(proxy.routeWarning)
                        .font(VectraTheme.ui(11, weight: .medium))
                        .foregroundStyle(VectraTheme.warningLight)
                }

                if store.isAwaitingPayment {
                    VectraDivider()
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            ProgressView()
                                .controlSize(.small)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Ждём подтверждения оплаты")
                                    .font(VectraTheme.ui(12, weight: .semibold))
                                    .foregroundStyle(VectraTheme.textStrong)
                                Text(store.pendingIsRenew ? "После оплаты срок прокси продлится автоматически." : "После оплаты прокси подключится автоматически.")
                                    .font(VectraTheme.ui(10.5, weight: .regular))
                                    .foregroundStyle(VectraTheme.textMuted)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        HStack(spacing: 8) {
                            if StoreModel.validatedWebURL(store.pendingPaymentUrl) != nil {
                                Button("Открыть оплату") {
                                    store.openPendingPayment()
                                }
                                .buttonStyle(VectraPrimaryButtonStyle(compact: true, fullWidth: true))
                            }
                            Button("Отменить") {
                                store.cancelPendingOrder()
                            }
                            .buttonStyle(VectraNeutralButtonStyle(compact: true))
                        }
                    }
                    .padding(10)
                    .background(VectraTheme.cyan.opacity(0.08), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.borderStrong, lineWidth: 1))
                }

                // Case 1: Broken / failed startup recovery state
                if isBroken {
                    VectraDivider()
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(VectraTheme.warningLight)
                            Text(proxy.vaultWarning.isEmpty
                                 ? (proxy.message.isEmpty ? "Не удалось восстановить сохранённый прокси." : proxy.message)
                                 : proxy.vaultWarning)
                                .font(VectraTheme.ui(11, weight: .medium))
                                .foregroundStyle(VectraTheme.text)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        HStack(spacing: 6) {
                            if !proxy.expected.isEmpty {
                                Button("Повторить") { proxy.restore() }
                                    .buttonStyle(VectraNeutralButtonStyle(compact: true))
                                    .disabled(proxy.busy)
                            }
                            Button("Выбрать") { monitor.proxySettings = true }
                                .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                            Spacer(minLength: 2)
                            Button("Сбросить") { proxy.resetBrokenVault() }
                                .buttonStyle(VectraDangerButtonStyle(compact: true))
                                .disabled(proxy.busy)
                        }
                    }
                    .padding(10)
                    .background(VectraTheme.warning.opacity(0.10), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.warning.opacity(0.35), lineWidth: 1))
                }

                // Case 2: Connected
                if proxy.ready {
                    let health = monitor.proxyHealth()
                    if health == .unreachable || health == .degraded {
                        Text("Локальный релей запущен, но внешний прокси не ответил на проверку.")
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(VectraTheme.warningLight)
                            .fixedSize(horizontal: false, vertical: true)
                    } else if monitor.proxyRoutedViaVPN && !monitor.proxyExclusionTargets.isEmpty {
                        let vpn = monitor.activeVPNName()
                        let vpnLabel = vpn.isEmpty ? "VPN" : vpn
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(VectraTheme.warningLight)
                            Text("Прокси идёт через \(vpnLabel) (двойной хоп). Добавьте IP в исключения VPN.")
                                .font(VectraTheme.ui(10.5, weight: .regular))
                                .foregroundStyle(VectraTheme.text)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 4)
                            Button(monitor.proxyIPsCopied ? "Скопировано" : "IP") {
                                monitor.copyProxyExclusionIPs()
                            }
                            .buttonStyle(VectraInlineButtonStyle(accent: true))
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 6)
                        .background(VectraTheme.warning.opacity(0.10), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.warning.opacity(0.28), lineWidth: 1))
                    }
                    if !individuals.isEmpty {
                        VectraFlowLayout(spacing: 5, rowSpacing: 5) {
                            ForEach(individuals, id: \.service) { item in
                                Text("\(item.service): свой IP")
                                    .font(VectraTheme.ui(10, weight: .semibold))
                                    .foregroundStyle(VectraTheme.cyanLight)
                                    .lineLimit(1)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 3)
                                    .background(VectraTheme.cyan.opacity(0.12), in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                            }
                        }
                    }
                    VectraDivider()
                    ipProtectionRow
                } else if let primary = featuredProxy {
                    // Case 3: Disconnected/paused, user already has 1..N proxies (always compact on Home)
                    let isPrechecking = proxy.prechecking.contains(primary.id)
                    let pre = proxy.prechecks[primary.id]
                    VectraDivider()
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(primary.primaryLabel)
                                        .font(VectraTheme.ui(13, weight: .semibold))
                                        .foregroundStyle(VectraTheme.textStrong)
                                        .lineLimit(1)
                                        .layoutPriority(1)
                                    if !primary.secondaryAddress.isEmpty {
                                        Text(primary.secondaryAddress)
                                            .font(VectraTheme.mono(11, weight: .regular))
                                            .foregroundStyle(VectraTheme.textMuted)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                }
                                if isPrechecking {
                                    Text("Проверяем сервисы…")
                                        .font(VectraTheme.ui(10.5, weight: .medium))
                                        .foregroundStyle(VectraTheme.cyanLight)
                                } else if let pre {
                                    Text(pre.compactOverall)
                                        .font(VectraTheme.ui(10.5, weight: .medium))
                                        .foregroundStyle(pre.status == "ok" ? VectraTheme.tealLight : (pre.status == "partial" ? VectraTheme.warningLight : VectraTheme.dangerText))
                                        .lineLimit(1)
                                } else if let exp = primary.expiresAt, !exp.isEmpty {
                                    Text("\(primary.schemeBadge) · до \(exp)")
                                        .font(VectraTheme.ui(10.5, weight: .regular))
                                        .foregroundStyle(VectraTheme.textMuted)
                                        .lineLimit(1)
                                } else {
                                    Text(primary.schemeBadge)
                                        .font(VectraTheme.ui(10.5, weight: .regular))
                                        .foregroundStyle(VectraTheme.textMuted)
                                }
                            }
                            Spacer(minLength: 4)
                            HStack(spacing: 6) {
                                Button(isPrechecking ? "…" : "Тест") {
                                    proxy.precheck(line: primary.connectionLine, scheme: primary.endpoint.Scheme, key: primary.id)
                                }
                                .buttonStyle(VectraNeutralButtonStyle(compact: true))
                                .disabled(isPrechecking || proxy.busy)
                                .accessibilityLabel("Проверить прокси \(primary.primaryLabel)")

                                Button("Подключить") {
                                    connectItem(primary)
                                }
                                .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                                .disabled(proxy.busy)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(VectraTheme.rowFill, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))

                        HStack(spacing: 8) {
                            Button(available.count > 1 ? "Все прокси (\(available.count))" : "Управление") {
                                proxy.replacing = false
                                monitor.proxySettings = true
                            }
                            .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))

                            Button("Добавить свой") {
                                proxy.replacing = true
                                monitor.proxySettings = true
                            }
                            .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))
                        }

                        if proxy.busy {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                Text(proxy.message.isEmpty ? "Подключаем прокси…" : proxy.message)
                                    .font(VectraTheme.ui(11, weight: .medium))
                                    .foregroundStyle(VectraTheme.cyanLight)
                            }
                        } else if !proxy.message.isEmpty && !isBroken {
                            Text(proxy.message)
                                .font(VectraTheme.ui(11, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    VectraDivider()
                    ipProtectionRow
                } else if proxy.paused {
                    // Legacy paused state with empty library
                    VectraDivider()
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Сохранённый выход")
                                .font(VectraTheme.ui(12, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                            Spacer()
                            Text(proxy.savedIP)
                                .font(VectraTheme.mono(12, weight: .semibold))
                                .foregroundStyle(VectraTheme.textStrong)
                        }
                        HStack(spacing: 8) {
                            Button("Подключить снова") { proxy.resumeSaved() }
                                .buttonStyle(VectraPrimaryButtonStyle(compact: true, fullWidth: true))
                            Button("Другой") { monitor.proxySettings = true; proxy.replacing = true }
                                .buttonStyle(VectraNeutralButtonStyle(compact: true))
                        }
                        .disabled(proxy.busy)
                    }
                    VectraDivider()
                    ipProtectionRow
                } else if !isBroken {
                    // Case 4: Brand new user (0 proxies) — calm, minimal, 1 clear primary CTA
                    if !store.isAwaitingPayment {
                        VectraDivider()
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 6) {
                                Text("Чистый IP · \(store.selectedCountry) · \(store.selectedMonths) мес")
                                    .font(VectraTheme.ui(11.5, weight: .regular))
                                    .foregroundStyle(VectraTheme.textMuted)
                                    .lineLimit(1)
                                Spacer(minLength: 4)
                                Button("Изменить") {
                                    monitor.store.open("proxy")
                                }
                                .buttonStyle(VectraTextLinkButtonStyle())
                            }

                            Button {
                                if proxyAvailable {
                                    monitor.store.createOrder([
                                        "productId": "proxy",
                                        "country": monitor.store.selectedCountry,
                                        "months": monitor.store.selectedMonths,
                                        "protocol": monitor.store.selectedProtocol
                                    ])
                                } else {
                                    monitor.store.open("proxy")
                                }
                            } label: {
                                Text(proxyAvailable ? "Купить чистый IP\(priceSuffix)" : "Выбрать чистый IP")
                            }
                            .buttonStyle(VectraPrimaryButtonStyle(fullWidth: true))
                            .disabled(store.busy || store.isAwaitingPayment)

                            if !store.statusMessage.isEmpty {
                                Text(store.statusMessage)
                                    .font(VectraTheme.ui(11, weight: .medium))
                                    .foregroundStyle(VectraTheme.cyanLight)
                                    .fixedSize(horizontal: false, vertical: true)
                            }

                            if store.auth == nil && store.authBusy {
                                HStack(spacing: 8) {
                                    ProgressView().controlSize(.small)
                                    Text("Ждём вход через Vectra ID…")
                                        .font(VectraTheme.ui(11, weight: .medium))
                                        .foregroundStyle(VectraTheme.cyanLight)
                                    Spacer()
                                    Button("Отменить") { store.cancelVectraLogin() }
                                        .buttonStyle(VectraInlineButtonStyle())
                                }
                            } else {
                                HStack(spacing: 8) {
                                    Button("Свой прокси") {
                                        proxy.replacing = true
                                        monitor.proxySettings = true
                                    }
                                    .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))

                                    if store.auth == nil {
                                        Button("Войти · Vectra ID") {
                                            store.startVectraLogin()
                                        }
                                        .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))
                                    }
                                }
                            }
                        }
                    }
                    if proxy.busy {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text(proxy.message.isEmpty ? "Подключаем…" : proxy.message)
                                .font(VectraTheme.ui(11, weight: .medium))
                                .foregroundStyle(VectraTheme.cyanLight)
                        }
                    } else if !proxy.message.isEmpty {
                        Text(proxy.message)
                            .font(VectraTheme.ui(11, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                    VectraDivider()
                    ipProtectionRow
                }
            }
        }
        .onAppear {
            if store.product("proxy")?.available != true && store.product("proxy")?.priceLabel == nil {
                store.refreshCatalog()
            }
        }
    }
}

private final class ServiceProxyForm: ObservableObject {
    @Published var manualOpen = false
    @Published var searchQuery = ""
}

private struct ServiceProxyEditor:View {
    let service:String
    @ObservedObject var proxy:ProxyClient
    @ObservedObject var store:StoreModel
    let openProxySettings: () -> Void
    @StateObject private var form = ServiceProxyForm()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var proxyAvailable: Bool {
        store.product("proxy")?.available == true
    }

    private var proxyPriceSuffix: String {
        store.priceLabel(for: "proxy", variantKey: "\(store.selectedMonths)").map { " · \($0)" } ?? ""
    }

    private var oneMonthPriceSuffix: String {
        store.priceLabel(for: "proxy", variantKey: "1").map { " · \($0)" } ?? ""
    }

    private func buyGeneralProxy() {
        if proxyAvailable {
            store.createOrder([
                "productId": "proxy",
                "country": store.selectedCountry,
                "months": store.selectedMonths,
                "protocol": store.selectedProtocol
            ])
        } else {
            store.open("proxy")
        }
    }

    private func buyIndividualProxy() {
        if proxyAvailable {
            store.createOrder([
                "productId": "proxy",
                "country": store.selectedCountry,
                "months": 1,
                "protocol": store.selectedProtocol,
                "bindService": service
            ])
        } else {
            store.open("proxy")
        }
    }

    private var currentRouteBadge: (text: String, accent: Color, ink: Color, muted: Bool) {
        if proxy.ready, let plan = proxy.plan {
            if plan.Profiles[service] != nil {
                return ("Свой", VectraTheme.teal, VectraTheme.tealLight, false)
            }
            if plan.CommonPaused != true {
                return ("Общий", VectraTheme.cyan, VectraTheme.cyanLight, false)
            }
        }
        return ("Не выбран", VectraTheme.textMuted, VectraTheme.textMuted, true)
    }

    private var currentRouteSubtitle: String? {
        guard proxy.ready, let plan = proxy.plan else { return nil }
        if let indiv = plan.Profiles[service] {
            let epKey = indiv.Endpoint.endpointKey
            let country = proxy.library.entries.first(where: { $0.plan.Common.endpointKey == epKey })?.country
                ?? proxy.prechecks[epKey]?.localizedCountry
                ?? ""
            let ip = !indiv.Expected.isEmpty ? indiv.Expected : "\(indiv.Endpoint.Host):\(indiv.Endpoint.Port)"
            return country.isEmpty ? ip : "\(country) · \(ip)"
        }
        if plan.CommonPaused != true {
            let commonText = proxy.activeCommonTitle.isEmpty ? proxy.expected : proxy.activeCommonTitle
            return commonText.isEmpty ? nil : commonText
        }
        return nil
    }

    var body:some View {
        let available = proxy.availableProxies(store: store)
        let filtered = available.count > 4 ? available.filter { $0.matches(query: form.searchQuery) } : available
        let badge = currentRouteBadge
        let hasActiveCommon = proxy.ready && proxy.plan != nil && proxy.plan?.CommonPaused != true
        let usingCommon = hasActiveCommon && proxy.plan?.Profiles[service] == nil
        let totalRowCount = filtered.count + (hasActiveCommon ? 1 : 0)

        VStack(alignment:.leading,spacing:10){
            // Clean header: title + optional active exit + concise status badge
            HStack(spacing: 10) {
                VectraIconWell(symbol: "network", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Прокси для \(service)")
                        .font(VectraTheme.ui(13, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                        .lineLimit(1)
                    if let sub = currentRouteSubtitle {
                        Text(sub)
                            .font(VectraTheme.mono(10.5, weight: .medium))
                            .foregroundStyle(VectraTheme.cyanLight)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 4)
                VectraBadge(text: badge.text, accent: badge.accent, textColor: badge.ink, muted: badge.muted)
            }

            if !available.isEmpty {
                if available.count > 4 {
                    HStack(spacing: 8) {
                        HStack(spacing: 6) {
                            Image(systemName: "magnifyingglass")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(VectraTheme.textMuted)
                            TextField("Поиск по стране или IP…", text: $form.searchQuery)
                                .textFieldStyle(.plain)
                                .font(VectraTheme.ui(12, weight: .regular))
                                .foregroundStyle(VectraTheme.textStrong)
                            if !form.searchQuery.isEmpty {
                                Button { form.searchQuery = "" } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(VectraTheme.textMuted)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel("Очистить поиск")
                            }
                        }
                        .padding(.horizontal, 9)
                        .frame(height: 30)
                        .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.border, lineWidth: 1))

                        Button(proxy.measuring ? "Проверяем…" : "Проверить все") {
                            proxy.checkLibrary(store: store)
                        }
                        .buttonStyle(VectraNeutralButtonStyle(compact: true))
                        .disabled(proxy.measuring || proxy.busy)
                    }
                } else {
                    HStack {
                        VectraSectionLabel("Выберите прокси")
                        Spacer()
                        Button(proxy.measuring ? "Проверяем…" : "Проверить все") {
                            proxy.checkLibrary(store: store)
                        }
                        .buttonStyle(VectraInlineButtonStyle())
                        .disabled(proxy.measuring || proxy.busy)
                    }
                }
            }

            // Unified grouped list — consistent row height, inside-row aligned Test pill, bounded scroll
            if hasActiveCommon || !available.isEmpty {
                if totalRowCount == 0 {
                    Text("Ничего не найдено")
                        .font(VectraTheme.ui(11.5, weight: .regular))
                        .foregroundStyle(VectraTheme.textMuted)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.vertical, 14)
                        .background(VectraTheme.rowFill, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                } else {
                    let listRows = VStack(spacing: 0) {
                        if hasActiveCommon {
                            Button {
                                if !usingCommon && !proxy.busy {
                                    proxy.useCommon(service)
                                }
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: usingCommon ? "checkmark.circle.fill" : "circle")
                                        .font(.system(size: 15, weight: .medium))
                                        .foregroundStyle(usingCommon ? VectraTheme.tealLight : VectraTheme.textMuted.opacity(0.6))
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Общий прокси")
                                            .font(VectraTheme.ui(12.5, weight: .semibold))
                                            .foregroundStyle(VectraTheme.textStrong)
                                        if !proxy.activeCommonTitle.isEmpty {
                                            Text(proxy.activeCommonTitle)
                                                .font(VectraTheme.mono(10.5, weight: .regular))
                                                .foregroundStyle(VectraTheme.textMuted)
                                                .lineLimit(1)
                                        }
                                    }
                                    Spacer(minLength: 4)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 9)
                                .frame(maxWidth: .infinity, minHeight: 46, alignment: .leading)
                                .background(usingCommon ? VectraTheme.teal.opacity(0.08) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .disabled(proxy.busy)
                            .accessibilityAddTraits(usingCommon ? .isSelected : [])
                        }

                        ForEach(Array(filtered.enumerated()), id: \.element.id) { idx, item in
                            let assigned = proxy.isAssigned(item.endpoint, to: service)
                            let isPrechecking = proxy.prechecking.contains(item.id)
                            let pre = proxy.prechecks[item.id]
                            let svcCheck = pre?.serviceResult(service)

                            if idx > 0 || hasActiveCommon {
                                VectraDivider()
                                    .padding(.horizontal, 10)
                            }

                            HStack(spacing: 8) {
                                Button {
                                    if !proxy.busy {
                                        proxy.useForService(service, line: item.connectionLine, scheme: item.endpoint.Scheme, country: item.country)
                                    }
                                } label: {
                                    HStack(spacing: 10) {
                                        Image(systemName: assigned ? "checkmark.circle.fill" : "circle")
                                            .font(.system(size: 15, weight: .medium))
                                            .foregroundStyle(assigned ? VectraTheme.tealLight : VectraTheme.textMuted.opacity(0.6))
                                        VStack(alignment: .leading, spacing: 2) {
                                            HStack(spacing: 6) {
                                                Text(item.primaryLabel)
                                                    .font(VectraTheme.ui(12.5, weight: .semibold))
                                                    .foregroundStyle(VectraTheme.textStrong)
                                                    .lineLimit(1)
                                                    .layoutPriority(1)
                                                if !item.secondaryAddress.isEmpty {
                                                    Text(item.secondaryAddress)
                                                        .font(VectraTheme.mono(10.5, weight: .regular))
                                                        .foregroundStyle(VectraTheme.textMuted)
                                                        .lineLimit(1)
                                                        .truncationMode(.middle)
                                                }
                                            }
                                            if isPrechecking {
                                                Text("Проверяем…")
                                                    .font(VectraTheme.ui(10.5, weight: .medium))
                                                    .foregroundStyle(VectraTheme.cyanLight)
                                                    .lineLimit(1)
                                            } else if let pre, svcCheck != nil {
                                                let ok = svcCheck?.isOK == true
                                                Text(pre.compactServiceStatus(service))
                                                    .font(VectraTheme.ui(10.5, weight: .medium))
                                                    .foregroundStyle(ok ? VectraTheme.tealLight : VectraTheme.dangerText)
                                                    .lineLimit(1)
                                            } else if let saved = item.savedEntry, let obs = proxy.observations[saved.id] {
                                                Text(obs.replacingOccurrences(of: "\n", with: " · "))
                                                    .font(VectraTheme.ui(10.5, weight: .regular))
                                                    .foregroundStyle(VectraTheme.textMuted)
                                                    .lineLimit(1)
                                            } else {
                                                Text("Не проверен")
                                                    .font(VectraTheme.ui(10.5, weight: .regular))
                                                    .foregroundStyle(VectraTheme.textMuted)
                                                    .lineLimit(1)
                                            }
                                        }
                                        Spacer(minLength: 4)
                                    }
                                    .frame(maxWidth: .infinity, minHeight: 46, alignment: .leading)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .disabled(proxy.busy)
                                .accessibilityAddTraits(assigned ? .isSelected : [])

                                Button {
                                    proxy.precheck(line: item.connectionLine, scheme: item.endpoint.Scheme, key: item.id)
                                } label: {
                                    if isPrechecking {
                                        ProgressView().controlSize(.mini).frame(minWidth: 34)
                                    } else {
                                        Text("Тест")
                                    }
                                }
                                .buttonStyle(VectraInlineButtonStyle())
                                .disabled(isPrechecking || proxy.busy)
                                .accessibilityLabel("Проверить прокси \(item.primaryLabel)")
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 2)
                            .background(assigned ? VectraTheme.teal.opacity(0.08) : Color.clear)
                        }
                    }
                    Group {
                        if totalRowCount > 4 {
                            ScrollView {
                                listRows
                            }
                            .scrollIndicators(.visible)
                            .frame(maxHeight: 208)
                        } else {
                            listRows
                        }
                    }
                    .background(VectraTheme.rowFill, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                    .clipShape(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.borderMuted, lineWidth: 1))
                }
            }

            if proxy.busy {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(proxy.profileMessage.isEmpty ? (proxy.message.isEmpty ? "Применяем прокси…" : proxy.message) : proxy.profileMessage)
                        .font(VectraTheme.ui(11, weight: .medium))
                        .foregroundStyle(VectraTheme.cyanLight)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else if !proxy.profileMessage.isEmpty {
                Text(proxy.profileMessage)
                    .font(VectraTheme.ui(11, weight: .medium))
                    .foregroundStyle(VectraTheme.cyanLight)
                    .fixedSize(horizontal: false, vertical: true)
            } else if !proxy.message.isEmpty && !proxy.ready {
                Text(proxy.message)
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Clean, equal-height action footer
            if available.isEmpty {
                HStack(spacing: 6) {
                    Text("\(store.selectedCountry) · \(service == "Antigravity" ? 1 : store.selectedMonths) мес")
                        .font(VectraTheme.ui(11, weight: .regular))
                        .foregroundStyle(VectraTheme.textMuted)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Button("Изменить") {
                        store.open("proxy")
                    }
                    .buttonStyle(VectraTextLinkButtonStyle())
                }

                Button("Купить IP для \(service)\(proxyAvailable ? (service == "Antigravity" ? oneMonthPriceSuffix : proxyPriceSuffix) : "")") {
                    if service == "Antigravity" { buyIndividualProxy() } else { buyGeneralProxy() }
                }
                .buttonStyle(VectraPrimaryButtonStyle(fullWidth: true))
                .disabled(store.busy || store.isAwaitingPayment)

                if store.auth == nil && store.authBusy {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Ждём вход через Vectra ID…")
                            .font(VectraTheme.ui(11, weight: .medium))
                            .foregroundStyle(VectraTheme.cyanLight)
                        Spacer()
                        Button("Отменить") { store.cancelVectraLogin() }
                            .buttonStyle(VectraInlineButtonStyle())
                    }
                } else {
                    HStack(spacing: 8) {
                        Button(form.manualOpen ? "Скрыть форму" : "Свой прокси") {
                            withAnimation(reduceMotion ? nil : VectraMotion.control) {
                                form.manualOpen.toggle()
                            }
                        }
                        .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))

                        if store.auth == nil {
                            Button("Войти · Vectra ID") {
                                store.startVectraLogin()
                            }
                            .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))
                        }
                    }
                }
            } else {
                HStack(spacing: 8) {
                    Button(form.manualOpen ? "Скрыть форму" : "Свой прокси") {
                        withAnimation(reduceMotion ? nil : VectraMotion.control) {
                            form.manualOpen.toggle()
                        }
                    }
                    .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))

                    Button("Купить IP\(proxyAvailable ? oneMonthPriceSuffix : "")") {
                        buyIndividualProxy()
                    }
                    .buttonStyle(VectraTonalButtonStyle(compact: true, fullWidth: true))
                    .disabled(store.busy || store.isAwaitingPayment)
                }
            }

            if form.manualOpen {
                ProxyFields(
                    endpoint: proxy.plan?.Profiles[service]?.Endpoint,
                    actionTitle: "Применить",
                    busy: proxy.busy,
                    proxy: proxy
                ) { line, scheme in
                    proxy.useForService(service, line: line, scheme: scheme)
                }
                .padding(.top, 2)
            }

            if !store.statusMessage.isEmpty {
                Text(store.statusMessage)
                    .font(VectraTheme.ui(11, weight: .medium))
                    .foregroundStyle(VectraTheme.cyanLight)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }.onAppear{
            proxy.profileMessage=""
            if store.product("proxy")?.available != true && store.product("proxy")?.priceLabel == nil {
                store.refreshCatalog()
            }
        }.onReceive(proxy.$profileMessage){note in
            if note=="Маршрут сохранён." {form.manualOpen=false}
        }
    }
}
