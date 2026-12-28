import NcmeshVoiceCore
import SwiftUI
import UIKit

struct RoomsTabView: View {
    @Bindable var store: VoiceCallStore
    @State private var roomName: String = ""
    @State private var inviteInput: String = ""

    private var recentRooms: [CallHistoryEntry] {
        store.callHistory.filter { $0.direction == .room }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(spacing: 12) {
                        Image(systemName: "person.3.fill")
                            .font(.system(size: 20))
                            .foregroundStyle(VoicePalette.teal)
                            .frame(width: 44, height: 44)
                            .background(VoicePalette.tealSoft, in: Circle())
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Start a Voice Room")
                                .font(.system(size: 17, weight: .bold))
                                .foregroundStyle(VoicePalette.text)
                            Text("Encrypted group audio for up to 32 browser & mobile peers")
                                .font(.system(size: 12))
                                .foregroundStyle(VoicePalette.muted)
                        }
                    }

                    TextField("Room name (optional)", text: $roomName)
                        .padding(12)
                        .background(VoicePalette.surface2, in: RoundedRectangle(cornerRadius: 12))

                    Button {
                        let name = roomName
                        roomName = ""
                        store.startGroupRoom(name)
                    } label: {
                        Label("Create & Join Room", systemImage: "plus.circle.fill")
                            .font(.system(size: 15, weight: .bold))
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(VoicePalette.teal)
                }
                .padding(18)
                .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 18))
                .overlay(RoundedRectangle(cornerRadius: 18).stroke(VoicePalette.teal.opacity(0.45), lineWidth: 1))

                VStack(alignment: .leading, spacing: 12) {
                    Text("Join with Call Link or Invite Key")
                        .font(.system(size: 17, weight: .bold))
                        .foregroundStyle(VoicePalette.text)
                    Text("Paste a https://mymesh.dev/#call=... link or full invite key from a browser or friend.")
                        .font(.system(size: 12))
                        .foregroundStyle(VoicePalette.muted)

                    TextEditor(text: $inviteInput)
                        .font(.system(size: 13, design: .monospaced))
                        .frame(minHeight: 76)
                        .scrollContentBackground(.hidden)
                        .padding(8)
                        .background(VoicePalette.surface2, in: RoundedRectangle(cornerRadius: 12))

                    HStack(spacing: 10) {
                        Button("Paste") {
                            if let clip = UIPasteboard.general.string {
                                inviteInput = clip
                            }
                        }
                        .buttonStyle(.bordered)

                        Button {
                            let raw = inviteInput
                            inviteInput = ""
                            store.dialOrJoin(raw)
                        } label: {
                            Text("Join Room")
                                .font(.system(size: 14, weight: .bold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(VoicePalette.teal)
                        .disabled(!VoiceAddressClassifier.isRoomInvite(inviteInput))
                    }
                }
                .padding(18)
                .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 18))
                .overlay(RoundedRectangle(cornerRadius: 18).stroke(VoicePalette.border, lineWidth: 1))

                if !recentRooms.isEmpty {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Recent Rooms")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(VoicePalette.muted)
                        ForEach(recentRooms.prefix(6)) { room in
                            Button {
                                if !room.targetPayload.isEmpty {
                                    store.dialOrJoin(room.targetPayload)
                                }
                            } label: {
                                HStack(spacing: 12) {
                                    VoiceAvatar(name: room.title, seed: room.title, size: 38)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(room.title)
                                            .font(.system(size: 15, weight: .semibold))
                                            .foregroundStyle(VoicePalette.text)
                                        if room.durationSec > 0 {
                                            Text(formatCallDuration(room.durationSec))
                                                .font(.system(size: 12))
                                                .foregroundStyle(VoicePalette.muted)
                                        }
                                    }
                                    Spacer()
                                }
                                .padding(12)
                                .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 14))
                                .overlay(RoundedRectangle(cornerRadius: 14).stroke(VoicePalette.border, lineWidth: 1))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .padding(16)
        }
        .background(VoicePalette.bg)
        .onChange(of: store.prefillInvite) { _, next in
            if let next, !next.isEmpty {
                inviteInput = next
                store.prefillInvite = nil
            }
        }
    }
}
