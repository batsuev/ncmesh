import NcmeshIosCore
import SwiftUI

@main
struct NcmeshIosApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var store = VpnStore()

    var body: some Scene {
        WindowGroup {
            RootTabView(store: store)
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    let raw = url.absoluteString
                    if raw.hasPrefix("ncmesh://") {
                        store.updatePairInput(raw)
                        store.selectedTab = .pair
                    }
                }
                .onChange(of: scenePhase) { _, phase in
                    store.setForegroundActive(phase == .active)
                }
        }
    }
}
