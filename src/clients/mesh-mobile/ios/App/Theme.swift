import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

enum IosPalette {
    static let bg = Color(red: 0.043, green: 0.063, blue: 0.094)
    static let surface = Color(red: 0.075, green: 0.106, blue: 0.153)
    static let surface2 = Color(red: 0.106, green: 0.149, blue: 0.212)
    static let border = Color(red: 0.173, green: 0.227, blue: 0.306)
    static let text = Color(red: 0.941, green: 0.957, blue: 0.980)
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

/// Cached CoreImage QR renderer (kept outside SwiftUI `body` to avoid per-frame allocations).
@MainActor
final class QrCodeCache {
    static let shared = QrCodeCache()

    private let context = CIContext()
    private var lastPayload: String = ""
    private var cachedImage: UIImage?

    private init() {}

    func image(for payload: String, maxBytes: Int) -> UIImage? {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= maxBytes else { return nil }
        if trimmed == lastPayload, let cachedImage {
            return cachedImage
        }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(trimmed.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cg = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        let img = UIImage(cgImage: cg)
        lastPayload = trimmed
        cachedImage = img
        return img
    }
}

struct StatusPill: View {
    let text: String
    let color: Color
    let bg: Color

    var body: some View {
        Text(text)
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(bg, in: Capsule())
    }
}

struct SurfaceCard<Content: View>: View {
    let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(IosPalette.surface, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(IosPalette.border, lineWidth: 1)
        )
    }
}
