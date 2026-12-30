import NcmeshVoiceCore
import SwiftUI
import UIKit

struct CallsTabView: View {
    @Bindable var store: VoiceCallStore
    @State private var showDialSheet: Bool = false
    @State private var dialInput: String = ""
    @State private var missedOnly: Bool = false

    private var visibleHistory: [CallHistoryEntry] {
        missedOnly ? store.callHistory.filter { $0.direction == .missed } : store.callHistory
    }

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            VStack(spacing: 10) {
                // Phone-style Quick Dial / Search bar
                Button {
                    showDialSheet = true
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(VoicePalette.muted)
                        Text("Dial a Call Card, Room Link, or Invite Key")
                            .font(.system(size: 14))
                            .foregroundStyle(VoicePalette.muted)
                        Spacer()
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .background(VoicePalette.surface, in: Capsule())
                    .overlay(Capsule().stroke(VoicePalette.border, lineWidth: 1))
                }
                .padding(.horizontal, 16)

                HStack {
                    Picker("Filter", selection: $missedOnly) {
                        Text("All").tag(false)
                        Text("Missed").tag(true)
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 200)

                    Spacer()

                    if !store.callHistory.isEmpty {
                        Button("Clear") { store.clearHistory() }
                            .font(.system(size: 13))
                            .foregroundStyle(VoicePalette.muted)
                    }
                }
                .padding(.horizontal, 16)

                if visibleHistory.isEmpty {
                    Spacer()
                    VStack(spacing: 10) {
                        Image(systemName: "phone.badge.waveform")
                            .font(.system(size: 40))
                            .foregroundStyle(VoicePalette.teal)
                        Text(missedOnly ? "No Missed Calls" : "No Recent Calls")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(VoicePalette.text)
                        Text("Tap the dial button to call a peer or join a pinned mymesh.dev link.")
                            .font(.system(size: 13))
                            .foregroundStyle(VoicePalette.muted)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 36)
                    }
                    Spacer()
                } else {
                    List(visibleHistory) { item in
                        HStack(spacing: 12) {
                            VoiceAvatar(name: item.title, seed: item.title, size: 42)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.title)
                                    .font(.system(size: 15, weight: .semibold))
                                    .foregroundStyle(item.direction == .missed ? VoicePalette.red : VoicePalette.text)
                                HStack(spacing: 6) {
                                    Image(systemName: iconFor(item.direction))
                                        .font(.system(size: 12))
                                        .foregroundStyle(item.direction == .missed ? VoicePalette.red : VoicePalette.muted)
                                    Text(item.durationSec > 0 ? formatCallDuration(item.durationSec) : item.direction.rawValue.capitalized)
                                        .font(.system(size: 12))
                                        .foregroundStyle(VoicePalette.muted)
                                }
                            }
                            Spacer()
                            if !item.targetPayload.isEmpty {
                                Button {
                                    store.dialOrJoin(item.targetPayload)
                                } label: {
                                    Image(systemName: "phone.fill")
                                        .foregroundStyle(VoicePalette.teal)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .listRowBackground(VoicePalette.surface)
                    }
                    .scrollContentBackground(.hidden)
                }
            }
            .background(VoicePalette.bg)

            Button {
                showDialSheet = true
            } label: {
                Image(systemName: "circle.grid.3x3.fill")
                    .font(.system(size: 22))
                    .foregroundStyle(Color.black)
                    .frame(width: 58, height: 58)
                    .background(VoicePalette.teal, in: Circle())
                    .shadow(radius: 8)
            }
            .padding(20)
        }
        .onChange(of: store.prefillDial) { _, next in
            if let next, !next.isEmpty {
                dialInput = next
                showDialSheet = true
                store.prefillDial = nil
            }
        }
        .sheet(isPresented: $showDialSheet) {
            NavigationStack {
                VStack(spacing: 16) {
                    TextEditor(text: $dialInput)
                        .font(.system(size: 13, design: .monospaced))
                        .frame(minHeight: 110)
                        .scrollContentBackground(.hidden)
                        .padding(10)
                        .background(VoicePalette.surface2, in: RoundedRectangle(cornerRadius: 12))

                    HStack(spacing: 12) {
                        Button("Paste") {
                            if let clip = UIPasteboard.general.string {
                                dialInput = clip
                            }
                        }
                        .buttonStyle(.bordered)

                        Button {
                            let target = dialInput
                            dialInput = ""
                            showDialSheet = false
                            store.dialOrJoin(target)
                        } label: {
                            Text(VoiceAddressClassifier.isCallAddress(dialInput) ? "Call Now" : "Join Room")
                                .font(.system(size: 15, weight: .bold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(VoicePalette.teal)
                        .disabled(!VoiceAddressClassifier.isCallAddress(dialInput) && !VoiceAddressClassifier.isRoomInvite(dialInput))
                    }
                    Spacer()
                }
                .padding(20)
                .background(VoicePalette.bg)
                .navigationTitle("Dial or Join")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { showDialSheet = false }
                    }
                }
            }
        }
    }

    private func iconFor(_ dir: CallDirection) -> String {
        switch dir {
        case .incoming: return "phone.arrow.down.left"
        case .outgoing: return "phone.arrow.up.right"
        case .missed: return "phone.arrow.down.left.fill"
        case .room: return "person.3.fill"
        }
    }
}
