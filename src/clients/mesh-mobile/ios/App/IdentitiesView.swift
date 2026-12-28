import NcmeshIosCore
import SwiftUI
import UIKit

struct IdentitiesView: View {
    @Bindable var store: VpnStore
    @State private var newIdName: String = ""
    @State private var newIdEphemeral: Bool = false
    @State private var backupPassphrase: String = ""
    @State private var exportedArmored: String = ""
    @State private var importArmored: String = ""
    @State private var backupStatus: String = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SurfaceCard {
                    Text("Key Custody")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)
                    Text(store.seedCustodyPosture)
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(IosPalette.teal)
                }

                SurfaceCard {
                    Text("Active Identities")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    if store.identities.identities.isEmpty {
                        Text("Connect VPN to manage default and multi-identity nodes.")
                            .font(.system(size: 13))
                            .foregroundStyle(IosPalette.muted)
                    } else {
                        ForEach(store.identities.identities) { item in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Button {
                                        store.selectIdentity(item.id)
                                    } label: {
                                        HStack(spacing: 6) {
                                            Text(item.id)
                                                .font(.system(size: 15, weight: .bold))
                                                .foregroundStyle(
                                                    store.selectedIdentityId == item.id ? IosPalette.teal : IosPalette.text
                                                )
                                            if item.ephemeral {
                                                StatusPill(text: "Ephemeral", color: IosPalette.amber, bg: IosPalette.amberSoft)
                                            }
                                        }
                                    }
                                    Spacer()
                                    StatusPill(
                                        text: item.statusLabel,
                                        color: item.running ? IosPalette.green : IosPalette.muted,
                                        bg: item.running ? IosPalette.greenSoft : IosPalette.surface2
                                    )
                                }

                                Text("\(item.overlayIpv6) · \(item.peersSummary)")
                                    .font(.system(size: 12, design: .monospaced))
                                    .foregroundStyle(IosPalette.muted)

                                HStack(spacing: 10) {
                                    if item.running {
                                        Button("Stop") { Task { await store.stopIdentity(item.id) } }
                                            .buttonStyle(.bordered)
                                    } else {
                                        Button("Start") { Task { await store.startIdentity(item.id) } }
                                            .buttonStyle(.borderedProminent)
                                            .tint(IosPalette.teal)
                                    }
                                    if item.id != "default" {
                                        Button("Delete", role: .destructive) {
                                            Task { await store.deleteIdentity(item.id) }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                }
                            }
                            .padding(.vertical, 6)
                        }
                    }
                }

                SurfaceCard {
                    Text("Create Identity")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    TextField("Identity ID (e.g. work)", text: $newIdName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(size: 14, design: .monospaced))
                        .padding(10)
                        .background(IosPalette.surface2, in: RoundedRectangle(cornerRadius: 10))

                    Toggle("RAM-only Ephemeral Identity", isOn: $newIdEphemeral)
                        .font(.system(size: 14))

                    Button("Create & Start") {
                        let clean = newIdName.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !clean.isEmpty else { return }
                        newIdName = ""
                        Task { await store.createIdentity(id: clean, ephemeral: newIdEphemeral, autoStart: true) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(IosPalette.teal)
                    .disabled(!store.connected || newIdName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                SurfaceCard {
                    Text("Encrypted Backup (\(store.selectedIdentityId))")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    SecureField("Passphrase (min \(store.settings.security.minBackupPassphraseBytes) chars)", text: $backupPassphrase)
                        .padding(10)
                        .background(IosPalette.surface2, in: RoundedRectangle(cornerRadius: 10))

                    HStack(spacing: 10) {
                        Button("Export Backup") {
                            let pass = backupPassphrase
                            Task {
                                let res = await store.exportIdentityBackup(id: store.selectedIdentityId, passphrase: pass)
                                if res.ok, let arm = res.armored {
                                    exportedArmored = arm
                                    backupStatus = "Exported (\(res.peerFiles) peer records)"
                                } else {
                                    backupStatus = res.error ?? "Export failed"
                                }
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(IosPalette.teal)
                        .disabled(!store.connected || backupPassphrase.utf8.count < store.settings.security.minBackupPassphraseBytes)

                        if !exportedArmored.isEmpty {
                            Button("Copy Armored") {
                                UIPasteboard.general.string = exportedArmored
                                store.showToast("Encrypted backup copied")
                            }
                            .buttonStyle(.bordered)
                        }
                    }

                    TextEditor(text: $importArmored)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(minHeight: 72)
                        .scrollContentBackground(.hidden)
                        .padding(8)
                        .background(IosPalette.surface2, in: RoundedRectangle(cornerRadius: 10))

                    Button("Import Armored Backup") {
                        let arm = importArmored.trimmingCharacters(in: .whitespacesAndNewlines)
                        let pass = backupPassphrase
                        guard !arm.isEmpty else { return }
                        Task {
                            let res = await store.importIdentityBackup(
                                id: store.selectedIdentityId,
                                armored: arm,
                                passphrase: pass
                            )
                            backupStatus = res.ok
                                ? "Imported (\(res.peerFiles) peer records)"
                                : (res.error ?? "Import failed")
                            if res.ok { importArmored = "" }
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(!store.connected || importArmored.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || backupPassphrase.isEmpty)

                    if !backupStatus.isEmpty {
                        Text(backupStatus)
                            .font(.system(size: 12))
                            .foregroundStyle(IosPalette.teal)
                    }
                }
            }
            .padding(16)
        }
        .background(IosPalette.bg)
    }
}
