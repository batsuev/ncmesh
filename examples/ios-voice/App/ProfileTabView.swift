import SwiftUI
import UIKit

struct ProfileTabView: View {
    @Bindable var store: VoiceCallStore
    @State private var nameDraft: String = ""
    @State private var relaysDraft: String = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 14) {
                        VoiceAvatar(
                            name: store.status.displayName,
                            seed: store.status.nodeId.isEmpty ? store.status.displayName : store.status.nodeId,
                            size: 54
                        )
                        VStack(alignment: .leading, spacing: 4) {
                            Text(store.status.displayName)
                                .font(.system(size: 18, weight: .bold))
                                .foregroundStyle(VoicePalette.text)
                            Text(store.seedCustodyLabel)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(VoicePalette.teal)
                        }
                    }

                    if !store.status.callCard.isEmpty {
                        Text("Your Direct Call Card")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(VoicePalette.muted)
                        Text(store.status.callCard)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(VoicePalette.text)
                            .lineLimit(3)
                            .truncationMode(.middle)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(VoicePalette.surface2, in: RoundedRectangle(cornerRadius: 10))

                        HStack(spacing: 10) {
                            Button("Copy Card") {
                                UIPasteboard.general.string = store.status.callCard
                                store.showToast("Call card copied")
                            }
                            .buttonStyle(.bordered)

                            ShareLink(item: store.status.callCard) {
                                Text("Share Card")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(VoicePalette.teal)
                        }
                    } else {
                        Text("Toggle Online in the top bar to generate your direct ncmesh Call Card and receive incoming calls.")
                            .font(.system(size: 13))
                            .foregroundStyle(VoicePalette.muted)
                    }
                }
                .padding(18)
                .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 18))
                .overlay(RoundedRectangle(cornerRadius: 18).stroke(VoicePalette.border, lineWidth: 1))

                VStack(alignment: .leading, spacing: 12) {
                    Text("Display Name")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(VoicePalette.text)
                    HStack {
                        TextField("Your name", text: $nameDraft)
                            .padding(10)
                            .background(VoicePalette.surface2, in: RoundedRectangle(cornerRadius: 10))
                        Button("Save") {
                            store.setDisplayName(nameDraft)
                            store.showToast("Name updated")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(VoicePalette.teal)
                    }
                }
                .padding(18)
                .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 18))
                .overlay(RoundedRectangle(cornerRadius: 18).stroke(VoicePalette.border, lineWidth: 1))

                VStack(alignment: .leading, spacing: 12) {
                    Text("Mesh Relays")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(VoicePalette.text)
                    TextEditor(text: $relaysDraft)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(minHeight: 68)
                        .scrollContentBackground(.hidden)
                        .padding(8)
                        .background(VoicePalette.surface2, in: RoundedRectangle(cornerRadius: 10))
                    Button("Save Relays") {
                        store.saveRelaysCsv(relaysDraft)
                    }
                    .buttonStyle(.bordered)
                }
                .padding(18)
                .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 18))
                .overlay(RoundedRectangle(cornerRadius: 18).stroke(VoicePalette.border, lineWidth: 1))
            }
            .padding(16)
        }
        .background(VoicePalette.bg)
        .onAppear {
            if nameDraft.isEmpty { nameDraft = store.status.displayName }
            if relaysDraft.isEmpty { relaysDraft = store.relaysCsv }
        }
    }
}
