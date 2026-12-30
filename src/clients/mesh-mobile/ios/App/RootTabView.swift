import NcmeshIosCore
import SwiftUI

struct RootTabView: View {
    @Bindable var store: VpnStore

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                topStatusBar

                TabView(selection: $store.selectedTab) {
                    PeersView(store: store)
                        .tabItem { Label("Peers", systemImage: "network") }
                        .tag(MainTab.peers)

                    PairView(store: store)
                        .tabItem { Label("Pair", systemImage: "qrcode") }
                        .tag(MainTab.pair)

                    RelaysView(store: store)
                        .tabItem { Label("Relays", systemImage: "antenna.radiowaves.left.and.right") }
                        .tag(MainTab.relays)

                    IdentitiesView(store: store)
                        .tabItem { Label("Identities", systemImage: "person.2.badge.key") }
                        .tag(MainTab.identities)

                    TunnelView(store: store)
                        .tabItem { Label("Tunnel", systemImage: "shield.lefthalf.filled") }
                        .tag(MainTab.tunnel)
                }
                .tint(IosPalette.teal)
            }
            .background(IosPalette.bg)

            if let toast = store.toastMessage {
                Text(toast)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(IosPalette.text)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(IosPalette.surface2, in: Capsule())
                    .overlay(Capsule().stroke(IosPalette.border, lineWidth: 1))
                    .shadow(radius: 8)
                    .padding(.bottom, 64)
                    .onTapGesture { store.clearToast() }
                    .task(id: toast) {
                        try? await Task.sleep(for: .seconds(store.settings.ui.toastDurationSeconds))
                        if store.toastMessage == toast {
                            store.clearToast()
                        }
                    }
            }
        }
    }

    private var topStatusBar: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text("ncmesh VPN")
                        .font(.system(size: 18, weight: .bold))
                        .foregroundStyle(IosPalette.text)
                    StatusPill(
                        text: store.connected ? "Connected" : (store.busy ? "Starting…" : "Disconnected"),
                        color: store.connected ? IosPalette.green : (store.busy ? IosPalette.amber : IosPalette.muted),
                        bg: store.connected ? IosPalette.greenSoft : (store.busy ? IosPalette.amberSoft : IosPalette.surface2)
                    )
                }
                if store.connected, !store.snapshot.local.overlayIpv6.isEmpty {
                    Text("\(store.selectedIdentityId) · \(store.snapshot.local.overlayIpv6)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(IosPalette.muted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer()

            Button {
                if store.connected {
                    store.disconnect()
                } else {
                    Task { await store.connect() }
                }
            } label: {
                Text(store.connected ? "Stop" : "Connect")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(store.connected ? IosPalette.red : Color.black)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(
                        store.connected ? IosPalette.redSoft : IosPalette.teal,
                        in: Capsule()
                    )
            }
            .disabled(store.busy)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(IosPalette.surface)
        .overlay(alignment: .bottom) {
            Divider().overlay(IosPalette.border)
        }
    }
}
