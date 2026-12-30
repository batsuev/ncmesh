import AVKit
import SwiftUI
import UIKit

enum VoicePalette {
    static let bg = Color(red: 0.043, green: 0.059, blue: 0.090)
    static let surface = Color(red: 0.075, green: 0.102, blue: 0.149)
    static let surface2 = Color(red: 0.110, green: 0.145, blue: 0.208)
    static let border = Color(red: 0.173, green: 0.224, blue: 0.302)
    static let text = Color(red: 0.945, green: 0.961, blue: 0.984)
    static let muted = Color(red: 0.580, green: 0.651, blue: 0.745)
    static let teal = Color(red: 0.133, green: 0.765, blue: 0.710)
    static let tealSoft = teal.opacity(0.16)
    static let green = Color(red: 0.204, green: 0.827, blue: 0.600)
    static let greenSoft = green.opacity(0.16)
    static let amber = Color(red: 0.961, green: 0.620, blue: 0.043)
    static let amberSoft = amber.opacity(0.16)
    static let red = Color(red: 0.937, green: 0.267, blue: 0.267)
    static let redSoft = red.opacity(0.16)
}

func formatCallDuration(_ seconds: Int64) -> String {
    let s = max(0, seconds)
    let hrs = s / 3600
    let mins = (s % 3600) / 60
    let secs = s % 60
    if hrs > 0 {
        return String(format: "%d:%02d:%02d", hrs, mins, secs)
    }
    return String(format: "%02d:%02d", mins, secs)
}

struct VoiceAvatar: View {
    let name: String
    let seed: String
    let size: CGFloat
    var speaking: Bool = false

    private var initials: String {
        let parts = name.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
        if parts.count >= 2 {
            return String(parts[0].prefix(1) + parts[1].prefix(1)).uppercased()
        }
        return String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(2)).uppercased().ifEmpty("?")
    }

    private var bgColor: Color {
        var h: UInt32 = 0
        for b in seed.utf8 { h = h &* 31 &+ UInt32(b) }
        return Color(hue: Double(h % 360) / 360.0, saturation: 0.55, brightness: 0.45)
    }

    var body: some View {
        ZStack {
            Circle()
                .fill(bgColor)
                .frame(width: size, height: size)
            Text(initials)
                .font(.system(size: max(14, size * 0.36), weight: .bold))
                .foregroundStyle(Color.white)
        }
        .overlay(
            Circle()
                .stroke(speaking ? VoicePalette.teal : Color.clear, lineWidth: 3)
                .frame(width: size + 8, height: size + 8)
        )
    }
}

/// Native iOS system audio route picker (AirPods / Bluetooth / Speaker / Earpiece).
struct SystemAudioRoutePicker: UIViewRepresentable {
    func makeUIView(context: Context) -> AVRoutePickerView {
        let view = AVRoutePickerView()
        view.tintColor = UIColor.white
        view.activeTintColor = UIColor(red: 0.133, green: 0.765, blue: 0.710, alpha: 1.0)
        view.prioritizesVideoDevices = false
        return view
    }

    func updateUIView(_ uiView: AVRoutePickerView, context: Context) {}
}

private extension String {
    func ifEmpty(_ fallback: String) -> String {
        isEmpty ? fallback : self
    }
}
