import NcmeshIosCore
import SwiftUI
import UIKit

struct TunnelView: View {
    @Bindable var store: VpnStore
    @State private var diagnosticsText: String = ""
    @State private var showingDiagnostics: Bool = false

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SurfaceCard {
                    Text("iOS Network Extension Tunnel")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    detailRow("Overlay IPv6", store.snapshot.overlayIpv6Prefix)
                    detailRow("Local IPv6", store.snapshot.local.overlayIpv6.ifEmpty("—"))
                    detailRow("CGNAT IPv4", store.snapshot.cgnatIpv4 ? store.snapshot.cgnatIpv4Prefix : "Disabled")
                    detailRow("Local IPv4", store.snapshot.local.cgnatIpv4.ifEmpty("—"))
                    detailRow("MTU", "\(store.snapshot.mtu)")
                    detailRow("DNS Server", store.snapshot.overlayIpv6Dns)
                    detailRow("Key Custody", store.seedCustodyPosture)

                    if store.snapshot.overlayIpv6Shifted {
                        StatusPill(
                            text: "IPv6 Shifted: \(store.snapshot.overlayIpv6ShiftReason ?? "conflict avoided")",
                            color: IosPalette.amber,
                            bg: IosPalette.amberSoft
                        )
                    }
                    if store.snapshot.cgnatIpv4Shifted {
                        StatusPill(
                            text: "IPv4 Shifted: \(store.snapshot.cgnatIpv4ShiftReason ?? "conflict avoided")",
                            color: IosPalette.amber,
                            bg: IosPalette.amberSoft
                        )
                    }
                }

                SurfaceCard {
                    Text("Tunnel Options")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(IosPalette.text)

                    Toggle(
                        "Split DNS (*.mesh)",
                        isOn: Binding(
                            get: { store.snapshot.splitDns },
                            set: { val in Task { await store.setSplitDns(val) } }
                        )
                    )
                    .font(.system(size: 14))
                    .disabled(!store.connected)

                    Toggle(
                        "CGNAT IPv4 Overlay",
                        isOn: Binding(
                            get: { store.snapshot.cgnatIpv4 },
                            set: { val in Task { await store.setCgnatIpv4(val) } }
                        )
                    )
                    .font(.system(size: 14))
                    .disabled(!store.connected)

                    Toggle(
                        "Allow Inbound Pairing",
                        isOn: Binding(
                            get: { store.snapshot.inboundPairingAllowed },
                            set: { val in Task { await store.setInboundPairingAllowed(val) } }
                        )
                    )
                    .font(.system(size: 14))
                    .disabled(!store.connected)

                    HStack(spacing: 10) {
                        Button("Re-probe Paths") {
                            Task { await store.notifyWake() }
                        }
                        .buttonStyle(.bordered)
                        .disabled(!store.connected)

                        Button("Diagnostics") {
                            Task {
                                diagnosticsText = (try? await store.fetchDiagnostics()) ?? "Unavailable"
                                showingDiagnostics = true
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(IosPalette.teal)
                        .disabled(!store.connected)
                    }
                }

                if !store.snapshot.events.isEmpty {
                    SurfaceCard {
                        Text("Recent Tunnel Events")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(IosPalette.text)

                        ForEach(store.snapshot.events.suffix(12).reversed()) { ev in
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(ev.ts) · \(ev.title)")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(IosPalette.text)
                                if !ev.detail.isEmpty {
                                    Text(ev.detail)
                                        .font(.system(size: 12))
                                        .foregroundStyle(IosPalette.muted)
                                }
                            }
                        }
                    }
                }
            }
            .padding(16)
        }
        .background(IosPalette.bg)
        .sheet(isPresented: $showingDiagnostics) {
            NavigationStack {
                ScrollView {
                    Text(diagnosticsText)
                        .font(.system(size: 12, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(16)
                }
                .navigationTitle("Diagnostics")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("Copy") {
                            UIPasteboard.general.string = diagnosticsText
                            store.showToast("Diagnostics copied")
                        }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done") { showingDiagnostics = false }
                    }
                }
            }
        }
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(label)
                .font(.system(size: 13))
                .foregroundStyle(IosPalette.muted)
            Spacer()
            Text(value)
                .font(.system(size: 13, design: .monospaced))
                .foregroundStyle(IosPalette.text)
                .multilineTextAlignment(.trailing)
        }
    }
}

private extension String {
    func ifEmpty(_ fallback: String) -> String {
        isEmpty ? fallback : self
    }
}
