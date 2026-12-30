import NcmeshVoiceCore
import SwiftUI
import UIKit

struct VoiceRootView: View {
    @Bindable var store: VoiceCallStore

    var body: some View {
        ZStack(alignment: .bottom) {
            if store.inActiveCall {
                ActiveCallView(store: store)
            } else {
                VStack(spacing: 0) {
                    topBar

                    if !store.hasMicPermission {
                        micPermissionBanner
                    }

                    if let err = store.lastError {
                        Text(err)
                            .font(.system(size: 12))
                            .foregroundStyle(VoicePalette.text)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(VoicePalette.redSoft, in: RoundedRectangle(cornerRadius: 10))
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(VoicePalette.red, lineWidth: 1))
                            .padding(.horizontal, 16)
                            .padding(.top, 6)
                    }

                    TabView(selection: $store.selectedTab) {
                        CallsTabView(store: store)
                            .tabItem { Label("Calls", systemImage: "phone.fill") }
                            .tag(VoiceTab.calls)

                        ContactsTabView(store: store)
                            .tabItem { Label("Contacts", systemImage: "person.crop.circle") }
                            .tag(VoiceTab.contacts)

                        RoomsTabView(store: store)
                            .tabItem { Label("Rooms", systemImage: "person.3.fill") }
                            .tag(VoiceTab.rooms)

                        ProfileTabView(store: store)
                            .tabItem { Label("Me", systemImage: "person.badge.key.fill") }
                            .tag(VoiceTab.profile)
                    }
                    .tint(VoicePalette.teal)
                }
                .background(VoicePalette.bg)
            }

            if let incoming = store.status.incomingRing, !store.inActiveCall {
                incomingOverlay(incoming)
            }

            if let toast = store.toast {
                Text(toast)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(VoicePalette.text)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(VoicePalette.surface2, in: Capsule())
                    .overlay(Capsule().stroke(VoicePalette.border, lineWidth: 1))
                    .shadow(radius: 8)
                    .padding(.bottom, store.inActiveCall ? 110 : 68)
                    .onTapGesture { store.clearToast() }
                    .task(id: toast) {
                        try? await Task.sleep(for: .seconds(store.settings.ui.toastDurationSeconds))
                        if store.toast == toast {
                            store.clearToast()
                        }
                    }
            }
        }
    }

    private var topBar: some View {
        HStack {
            Text(store.selectedTab.rawValue)
                .font(.system(size: 24, weight: .bold))
                .foregroundStyle(VoicePalette.text)

            Spacer()

            Button {
                store.toggleAvailability(!store.status.running)
            } label: {
                HStack(spacing: 6) {
                    Circle()
                        .fill(store.status.running ? VoicePalette.green : VoicePalette.muted)
                        .frame(width: 8, height: 8)
                    Text(store.status.running ? "Online" : "Offline")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(store.status.running ? VoicePalette.green : VoicePalette.muted)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(
                    store.status.running ? VoicePalette.greenSoft : VoicePalette.surface2,
                    in: Capsule()
                )
                .overlay(
                    Capsule().stroke(
                        store.status.running ? VoicePalette.green.opacity(0.5) : VoicePalette.border,
                        lineWidth: 1
                    )
                )
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
        .background(VoicePalette.bg)
    }

    private var micPermissionBanner: some View {
        HStack(spacing: 8) {
            Image(systemName: "mic.slash.fill")
                .foregroundStyle(VoicePalette.amber)
            Text("Microphone off (listen-only)")
                .font(.system(size: 12))
                .foregroundStyle(VoicePalette.text)
            Spacer()
            Button("Allow") { store.requestMicPermission() }
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(VoicePalette.amber)
            Button("Settings") {
                if let url = URL(string: UIApplication.openSettingsURLString) {
                    UIApplication.shared.open(url)
                }
            }
            .font(.system(size: 12))
            .foregroundStyle(VoicePalette.muted)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(VoicePalette.amberSoft, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(VoicePalette.amber.opacity(0.6), lineWidth: 1))
        .padding(.horizontal, 16)
    }

    private func incomingOverlay(_ incoming: IncomingRingSnapshot) -> some View {
        VStack(spacing: 14) {
            Text("ENCRYPTED NCMESH CALL")
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(VoicePalette.teal)
            VoiceAvatar(name: incoming.callerName, seed: incoming.callerPeerId, size: 72, speaking: true)
            Text(incoming.callerName.isEmpty ? "Incoming Call" : incoming.callerName)
                .font(.system(size: 22, weight: .bold))
                .foregroundStyle(VoicePalette.text)
            Text(incoming.roomName)
                .font(.system(size: 14))
                .foregroundStyle(VoicePalette.muted)
            HStack(spacing: 24) {
                Button {
                    store.declineIncomingCall(callId: incoming.callId)
                } label: {
                    Label("Decline", systemImage: "phone.down.fill")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, 20)
                        .padding(.vertical, 12)
                        .background(VoicePalette.red, in: Capsule())
                }
                Button {
                    store.answerIncomingCall(callId: incoming.callId)
                } label: {
                    Label("Answer", systemImage: "phone.fill")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(Color.white)
                        .padding(.horizontal, 20)
                        .padding(.vertical, 12)
                        .background(VoicePalette.green, in: Capsule())
                }
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity)
        .background(VoicePalette.surface, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 24).stroke(VoicePalette.teal, lineWidth: 1.5))
        .padding(20)
        .shadow(radius: 16)
    }
}
