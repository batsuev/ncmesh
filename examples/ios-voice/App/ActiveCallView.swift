import NcmeshVoiceCore
import SwiftUI
import UIKit

struct ActiveCallView: View {
    @Bindable var store: VoiceCallStore
    @State private var showDetailsSheet: Bool = false

    private var remotePeers: [ParticipantSnapshot] {
        store.status.participants.filter { !$0.isSelf }
    }

    private var isRingingOut: Bool {
        store.status.outgoingRingStatus == "dialing" || store.status.outgoingRingStatus == "ringing"
    }

    private var shareableInvite: String {
        store.status.shortCallUrl.isEmpty ? store.status.inviteToken : store.status.shortCallUrl
    }

    private var hasShortLink: Bool {
        !store.status.shortCallUrl.isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            // Phone-style Call Header
            HStack(spacing: 8) {
                HStack(spacing: 5) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(store.onHold ? VoicePalette.amber : VoicePalette.teal)
                    Text(store.onHold ? "On Hold" : "E2E")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(store.onHold ? VoicePalette.amber : VoicePalette.teal)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 5)
                .background(VoicePalette.tealSoft, in: Capsule())

                if store.status.locked {
                    Text("Locked")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(VoicePalette.amber)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(VoicePalette.amberSoft, in: Capsule())
                }

                Spacer()

                if store.status.isHost && !store.status.locked && !shareableInvite.isEmpty {
                    Button {
                        UIPasteboard.general.string = shareableInvite
                        store.showToast(hasShortLink ? "Call link copied" : "Invite key copied")
                    } label: {
                        Label(hasShortLink ? "Link" : "Invite", systemImage: "doc.on.doc")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    .buttonStyle(.bordered)
                    .tint(VoicePalette.teal)
                }

                if store.status.isHost {
                    Button {
                        store.toggleRoomLocked()
                    } label: {
                        Label(
                            store.status.locked ? "Unlock" : "Lock",
                            systemImage: store.status.locked ? "lock.open.fill" : "lock.fill"
                        )
                        .font(.system(size: 12, weight: .semibold))
                    }
                    .buttonStyle(.bordered)
                    .tint(store.status.locked ? VoicePalette.amber : VoicePalette.muted)
                }

                Button {
                    showDetailsSheet = true
                } label: {
                    Image(systemName: "info.circle")
                        .font(.system(size: 18))
                        .foregroundStyle(VoicePalette.muted)
                }
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)

            // Main Call Stage
            if remotePeers.count <= 1 {
                Spacer()
                soloOrDirectStage
                Spacer()
            } else {
                groupStage
            }

            // Phone Control Pad + Centered Red End Button
            VStack(spacing: 20) {
                HStack(spacing: 22) {
                    callControlButton(
                        title: store.status.muted ? "Unmute" : "Mute",
                        systemImage: store.status.muted ? "mic.slash.fill" : "mic.fill",
                        active: store.status.muted,
                        activeColor: VoicePalette.red
                    ) {
                        store.toggleMute()
                    }

                    callControlButton(
                        title: store.speakerEnabled ? "Speaker" : "Earpiece",
                        systemImage: store.speakerEnabled ? "speaker.wave.3.fill" : "phone.fill",
                        active: store.speakerEnabled,
                        activeColor: VoicePalette.teal
                    ) {
                        store.toggleSpeaker()
                    }

                    VStack(spacing: 6) {
                        SystemAudioRoutePicker()
                            .frame(width: 56, height: 56)
                            .background(VoicePalette.surface2, in: Circle())
                        Text("Audio")
                            .font(.system(size: 12))
                            .foregroundStyle(VoicePalette.muted)
                    }

                    callControlButton(
                        title: store.onHold ? "Resume" : "Hold",
                        systemImage: store.onHold ? "play.fill" : "pause.fill",
                        active: store.onHold,
                        activeColor: VoicePalette.amber
                    ) {
                        store.toggleHold()
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 16)
                .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 26).stroke(VoicePalette.border, lineWidth: 1))

                Button {
                    store.hangupCall()
                } label: {
                    Image(systemName: "phone.down.fill")
                        .font(.system(size: 28, weight: .bold))
                        .foregroundStyle(Color.white)
                        .frame(width: 72, height: 72)
                        .background(VoicePalette.red, in: Circle())
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 22)
        }
        .background(VoicePalette.bg)
        .sheet(isPresented: $showDetailsSheet) {
            NavigationStack {
                List {
                    Section("Codec & Transport") {
                        Text("\(store.status.isHost ? "Host" : "Participant") · TX G.711 u-law 16k · RX \(store.rxCodecLabel)")
                            .font(.system(size: 12, design: .monospaced))
                        Text("TX \(store.status.txPackets) pkts (\(store.status.txBytes) B) · RX \(store.status.rxPackets) pkts (\(store.status.rxBytes) B)")
                            .font(.system(size: 12, design: .monospaced))
                    }
                    if store.status.isHost && !store.status.locked {
                        Section("Invite") {
                            if !store.status.shortCallUrl.isEmpty {
                                Button("Copy Short Link (mymesh.dev)") {
                                    UIPasteboard.general.string = store.status.shortCallUrl
                                    store.showToast("Short call link copied")
                                }
                            }
                            if !store.status.inviteToken.isEmpty {
                                Button("Copy Full Invite Key") {
                                    UIPasteboard.general.string = store.status.inviteToken
                                    store.showToast("Full invite key copied")
                                }
                            }
                        }
                    }
                    if !store.status.events.isEmpty {
                        Section("Recent Events") {
                            ForEach(store.status.events.suffix(8).reversed()) { ev in
                                Text(ev.message)
                                    .font(.system(size: 12, design: .monospaced))
                            }
                        }
                    }
                }
                .navigationTitle("Call Details")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { showDetailsSheet = false }
                    }
                }
            }
        }
    }

    private var soloOrDirectStage: some View {
        let heroPeer = remotePeers.first
        let heroName: String = {
            if let heroPeer { return heroPeer.name }
            if isRingingOut, !store.status.outgoingTargetName.isEmpty { return store.status.outgoingTargetName }
            return store.status.roomName.isEmpty ? store.status.displayName : store.status.roomName
        }()
        let heroSpeaking = heroPeer?.speaking ?? (store.localSpeaking && !store.status.muted)
        let subtitle: String = {
            if store.onHold { return "Call on hold · \(formatCallDuration(store.callDurationSec))" }
            if store.status.outgoingRingStatus == "ringing" { return "Ringing…" }
            if store.status.outgoingRingStatus == "dialing" { return "Dialing…" }
            if heroPeer != nil { return formatCallDuration(store.callDurationSec) }
            return "Waiting for others · \(formatCallDuration(store.callDurationSec))"
        }()

        return VStack(spacing: 16) {
            VoiceAvatar(
                name: heroName,
                seed: heroPeer?.peerId ?? heroName,
                size: 112,
                speaking: heroSpeaking
            )
            Text(heroName)
                .font(.system(size: 26, weight: .bold))
                .foregroundStyle(VoicePalette.text)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
            Text(subtitle)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(isRingingOut ? VoicePalette.amber : VoicePalette.teal)

            if isRingingOut {
                Button("Cancel Ring") { store.cancelOutgoingRing() }
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(VoicePalette.amber)
            } else if heroPeer == nil && store.status.isHost {
                if store.status.locked {
                    Text("Room locked — tap Unlock for a fresh link")
                        .font(.system(size: 13))
                        .foregroundStyle(VoicePalette.amber)
                } else if !shareableInvite.isEmpty {
                    HStack(spacing: 12) {
                        Button {
                            UIPasteboard.general.string = shareableInvite
                            store.showToast(hasShortLink ? "Call link copied" : "Invite key copied")
                        } label: {
                            Label(hasShortLink ? "Copy Link" : "Copy Key", systemImage: "doc.on.doc")
                                .font(.system(size: 14, weight: .bold))
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(VoicePalette.teal)

                        ShareLink(item: shareableInvite) {
                            Label("Share", systemImage: "square.and.arrow.up")
                                .font(.system(size: 14, weight: .semibold))
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(.top, 6)
                }
            }
        }
    }

    private var groupStage: some View {
        let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]
        return VStack(alignment: .leading, spacing: 10) {
            Text(store.status.roomName.isEmpty ? "Voice Room" : store.status.roomName)
                .font(.system(size: 20, weight: .bold))
                .foregroundStyle(VoicePalette.text)
            Text("\(formatCallDuration(store.callDurationSec)) · \(store.status.participants.count) participants")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(VoicePalette.teal)

            ScrollView {
                LazyVGrid(columns: columns, spacing: 12) {
                    ForEach(store.status.participants) { p in
                        let speaking = p.isSelf ? (store.localSpeaking && !p.muted) : p.speaking
                        VStack(spacing: 8) {
                            VoiceAvatar(name: p.name, seed: p.peerId.isEmpty ? p.name : p.peerId, size: 56, speaking: speaking)
                            Text(p.isSelf ? "\(p.name) (You)" : p.name)
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(VoicePalette.text)
                                .lineLimit(1)
                            Text(p.muted ? "Muted" : (speaking ? "Speaking" : (p.isHost ? "Host" : "Connected")))
                                .font(.system(size: 12))
                                .foregroundStyle(p.muted ? VoicePalette.red : (speaking ? VoicePalette.teal : VoicePalette.muted))
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 16)
                        .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 16))
                        .overlay(
                            RoundedRectangle(cornerRadius: 16)
                                .stroke(speaking ? VoicePalette.teal : VoicePalette.border, lineWidth: speaking ? 2 : 1)
                        )
                    }
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 10)
    }

    private func callControlButton(
        title: String,
        systemImage: String,
        active: Bool,
        activeColor: Color,
        action: @escaping () -> Void
    ) -> some View {
        VStack(spacing: 6) {
            Button(action: action) {
                Image(systemName: systemImage)
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(Color.white)
                    .frame(width: 56, height: 56)
                    .background(active ? activeColor : VoicePalette.surface2, in: Circle())
            }
            Text(title)
                .font(.system(size: 12))
                .foregroundStyle(VoicePalette.muted)
        }
    }
}
