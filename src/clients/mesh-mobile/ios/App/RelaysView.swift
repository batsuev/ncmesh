import NcmeshIosCore
import SwiftUI

struct RelaysView: View {
    @Bindable var store: VpnStore
    @State private var newEndpoint: String = ""
    @State private var isTcp: Bool = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SurfaceCard {
                    Text("Transport Policy")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    Toggle(
                        "Relay-Only Mode (Zero Direct Probes)",
                        isOn: Binding(
                            get: { store.snapshot.relayOnly },
                            set: { val in Task { await store.setRelayOnly(val) } }
                        )
                    )
                    .font(.system(size: 14))
                    .disabled(!store.connected)

                    Toggle(
                        "Community Relays",
                        isOn: Binding(
                            get: { store.snapshot.communityRelaysEnabled },
                            set: { val in Task { await store.setCommunityRelaysEnabled(val) } }
                        )
                    )
                    .font(.system(size: 14))
                    .disabled(!store.connected)
                }

                SurfaceCard {
                    Text("Add Custom Relay")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    TextField("relay.example.com:443", text: $newEndpoint)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(size: 14, design: .monospaced))
                        .padding(10)
                        .background(IosPalette.surface2, in: RoundedRectangle(cornerRadius: 10))

                    Toggle("Use TCP / TLS Cover", isOn: $isTcp)
                        .font(.system(size: 14))

                    HStack(spacing: 10) {
                        Button("Add Relay") {
                            let ep = newEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !ep.isEmpty else { return }
                            newEndpoint = ""
                            Task { await store.addRelay(endpoint: ep, isTcp: isTcp) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(IosPalette.teal)
                        .disabled(!store.connected || newEndpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        Button("Restore Defaults") {
                            Task { await store.restoreDefaultRelays() }
                        }
                        .buttonStyle(.bordered)
                        .disabled(!store.connected)
                    }
                }

                SurfaceCard {
                    HStack {
                        Text("Configured Relays")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(IosPalette.text)
                        Spacer()
                        Text("\(store.snapshot.metrics.healthyRelays)/\(store.snapshot.metrics.relaysTotal) healthy")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(IosPalette.teal)
                    }

                    if store.snapshot.relays.isEmpty {
                        Text("Connect VPN to inspect live relay health and RTT.")
                            .font(.system(size: 13))
                            .foregroundStyle(IosPalette.muted)
                    } else {
                        ForEach(store.snapshot.relays) { relay in
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("\(relay.proto) · \(relay.addr)")
                                        .font(.system(size: 13, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(IosPalette.text)
                                    Text("RTT \(relay.rttDisplay) · Loss \(relay.lossDisplay) · \(relay.status)")
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(IosPalette.muted)
                                }
                                Spacer()
                                Button(role: .destructive) {
                                    Task { await store.removeRelay(endpoint: relay.addr, isTcp: relay.isTcp) }
                                } label: {
                                    Image(systemName: "trash")
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .padding(16)
        }
        .background(IosPalette.bg)
    }
}
