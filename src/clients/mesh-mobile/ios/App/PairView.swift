import NcmeshIosCore
import SwiftUI
import UIKit

struct PairView: View {
    @Bindable var store: VpnStore
    @State private var permanentPrivate: Bool = true
    @State private var includeRelays: Bool = true
    @State private var includeDirect: Bool = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SurfaceCard {
                    Text("Pair with Peer URI")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    TextEditor(text: Binding(
                        get: { store.pairInput },
                        set: { store.updatePairInput($0) }
                    ))
                    .font(.system(size: 13, design: .monospaced))
                    .frame(minHeight: 88)
                    .scrollContentBackground(.hidden)
                    .padding(8)
                    .background(IosPalette.surface2, in: RoundedRectangle(cornerRadius: 10))

                    if let preview = store.uriPreview {
                        if preview.valid {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Valid Peer: \(preview.peerName ?? preview.shortId ?? "Peer")")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(IosPalette.green)
                                if let v6 = preview.overlayIpv6, !v6.isEmpty {
                                    Text("IPv6 \(v6)")
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(IosPalette.muted)
                                }
                                if let redacted = preview.redactedUri, !redacted.isEmpty {
                                    Text(redacted)
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(IosPalette.muted)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            }
                        } else if let err = preview.error {
                            Text(err)
                                .font(.system(size: 12))
                                .foregroundStyle(IosPalette.red)
                        }
                    }

                    HStack(spacing: 10) {
                        Button("Paste") {
                            if let clip = UIPasteboard.general.string {
                                store.updatePairInput(clip)
                            }
                        }
                        .buttonStyle(.bordered)

                        Button {
                            Task { await store.pairCurrentUri() }
                        } label: {
                            Text("Pair Device")
                                .font(.system(size: 14, weight: .bold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(IosPalette.teal)
                        .disabled(!store.connected || !(store.uriPreview?.valid ?? false))
                    }
                }

                SurfaceCard {
                    Text("Share This Device")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    Toggle("Permanent Private Address", isOn: $permanentPrivate)
                        .font(.system(size: 14))
                    Toggle("Embed Relay Hints", isOn: $includeRelays)
                        .font(.system(size: 14))
                    Toggle("Embed Direct Endpoints", isOn: $includeDirect)
                        .font(.system(size: 14))

                    Button {
                        Task {
                            await store.generateShareUri(
                                permanentPrivate: permanentPrivate,
                                includeRelays: includeRelays,
                                includeDirect: includeDirect
                            )
                        }
                    } label: {
                        Text("Generate Shareable Address")
                            .font(.system(size: 14, weight: .bold))
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(IosPalette.teal)
                    .disabled(!store.connected)

                    if !store.shareUri.isEmpty {
                        if let qr = QrCodeCache.shared.image(
                            for: store.shareUri,
                            maxBytes: store.settings.ui.maxQrCodePayloadBytes
                        ) {
                            Image(uiImage: qr)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 200, height: 200)
                                .padding(10)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                                .frame(maxWidth: .infinity)
                        }

                        Text(store.shareUri)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(IosPalette.muted)
                            .lineLimit(3)
                            .truncationMode(.middle)

                        HStack(spacing: 10) {
                            Button("Copy URI") {
                                UIPasteboard.general.string = store.shareUri
                                store.showToast("Share URI copied")
                            }
                            .buttonStyle(.bordered)

                            ShareLink(item: store.shareUri) {
                                Text("Share")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(IosPalette.teal)
                        }
                    }
                }
            }
            .padding(16)
        }
        .background(IosPalette.bg)
    }
}
