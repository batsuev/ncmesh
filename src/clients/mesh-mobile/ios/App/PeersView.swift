import NcmeshIosCore
import SwiftUI
import UIKit

struct PeersView: View {
    @Bindable var store: VpnStore
    @State private var selectedPeer: PeerModel?
    @State private var renameDraft: String = ""
    @State private var dnsLabelDraft: String = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                if let err = store.lastError {
                    Text(err)
                        .font(.system(size: 13))
                        .foregroundStyle(IosPalette.text)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(IosPalette.redSoft, in: RoundedRectangle(cornerRadius: 12))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(IosPalette.red, lineWidth: 1))
                }

                metricsSummaryCard

                if !store.connected {
                    SurfaceCard {
                        Text("VPN Tunnel Offline")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(IosPalette.text)
                        Text("Tap Connect to start the iOS Packet Tunnel and reach your mesh peers.")
                            .font(.system(size: 13))
                            .foregroundStyle(IosPalette.muted)
                    }
                } else if store.snapshot.peers.isEmpty {
                    SurfaceCard {
                        Text("No Paired Peers Yet")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(IosPalette.text)
                        Text("Open the Pair tab to share your QR code or paste another device's ncmesh:// address.")
                            .font(.system(size: 13))
                            .foregroundStyle(IosPalette.muted)
                    }
                } else {
                    ForEach(store.snapshot.peers) { peer in
                        peerCard(peer)
                    }
                }
            }
            .padding(16)
        }
        .background(IosPalette.bg)
        .sheet(item: $selectedPeer) { peer in
            peerActionsSheet(peer)
        }
    }

    private var metricsSummaryCard: some View {
        let m = store.snapshot.metrics
        return SurfaceCard {
            HStack {
                metricCell(title: "Peers Online", value: "\(m.peersOnline)/\(m.peersTotal)", accent: IosPalette.teal)
                Spacer()
                metricCell(title: "Direct / Relay", value: "\(m.directPeers) / \(m.relayedPeers)", accent: IosPalette.green)
                Spacer()
                metricCell(title: "Traffic", value: String(format: "%.1f/%.1f", m.rxMbps, m.txMbps), accent: IosPalette.text)
            }
        }
    }

    private func metricCell(title: String, value: String, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.system(size: 12))
                .foregroundStyle(IosPalette.muted)
            Text(value)
                .font(.system(size: 15, weight: .bold, design: .monospaced))
                .foregroundStyle(accent)
        }
    }

    private func peerCard(_ peer: PeerModel) -> some View {
        let online = peer.status.caseInsensitiveCompare("online") == .orderedSame
        return SurfaceCard {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(peer.name.isEmpty ? peer.shortId : peer.name)
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(IosPalette.text)
                        if peer.isActiveExit {
                            StatusPill(text: "Exit Node", color: IosPalette.amber, bg: IosPalette.amberSoft)
                        }
                    }
                    if !peer.fqdn.isEmpty {
                        Text(peer.fqdn)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(IosPalette.teal)
                    }
                }
                Spacer()
                StatusPill(
                    text: online ? peer.transportLabel.ifEmpty("Online") : "Offline",
                    color: online ? IosPalette.green : IosPalette.muted,
                    bg: online ? IosPalette.greenSoft : IosPalette.surface2
                )
            }

            VStack(alignment: .leading, spacing: 3) {
                if !peer.overlayIpv6.isEmpty {
                    Text("IPv6  \(peer.overlayIpv6)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(IosPalette.muted)
                }
                if !peer.cgnatIpv4.isEmpty {
                    Text("IPv4  \(peer.cgnatIpv4)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(IosPalette.muted)
                }
            }

            HStack {
                Text("RTT \(peer.rttDisplay) · \(peer.throughputDisplay)")
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(IosPalette.muted)
                Spacer()
                Button("Manage") {
                    renameDraft = peer.name
                    dnsLabelDraft = ""
                    selectedPeer = peer
                }
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(IosPalette.teal)
            }
        }
    }

    private func peerActionsSheet(_ peer: PeerModel) -> some View {
        NavigationStack {
            Form {
                Section("Quick Actions") {
                    Button("Ping Peer") {
                        Task { await store.pingPeer(peer.id) }
                    }
                    Button("Re-probe Direct Path") {
                        Task { await store.reprobePeer(peer.id) }
                    }
                    if !peer.overlayIpv6.isEmpty {
                        Button("Copy Overlay IPv6") {
                            UIPasteboard.general.string = peer.overlayIpv6
                            store.showToast("IPv6 copied")
                        }
                    }
                    if peer.isActiveExit {
                        Button("Disable Exit Node") {
                            Task { await store.setExitNode(nil) }
                            selectedPeer = nil
                        }
                    } else if peer.canExit {
                        Button("Use as Exit Node") {
                            Task { await store.setExitNode(peer.id) }
                            selectedPeer = nil
                        }
                    }
                }

                Section("Rename Peer") {
                    TextField("Peer display name", text: $renameDraft)
                    Button("Save Name") {
                        let clean = renameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !clean.isEmpty else { return }
                        Task { await store.renamePeer(peer.id, newName: clean) }
                        selectedPeer = nil
                    }
                }

                Section("Split DNS Label (*.mesh)") {
                    TextField("e.g. nas or home", text: $dnsLabelDraft)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("Bind DNS Name") {
                        let label = dnsLabelDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !label.isEmpty else { return }
                        Task { await store.bindDnsName(label: label, peerId: peer.id) }
                        selectedPeer = nil
                    }
                }

                Section {
                    Button("Disconnect Session", role: .destructive) {
                        Task { await store.disconnectPeer(peer.id) }
                        selectedPeer = nil
                    }
                    Button("Unpair Peer", role: .destructive) {
                        Task { await store.removePeer(peer.id) }
                        selectedPeer = nil
                    }
                }
            }
            .navigationTitle(peer.name.isEmpty ? peer.shortId : peer.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Done") { selectedPeer = nil }
                }
            }
        }
    }
}

private extension String {
    func ifEmpty(_ fallback: String) -> String {
        isEmpty ? fallback : self
    }
}
