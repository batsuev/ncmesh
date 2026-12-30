import SwiftUI

@main
struct NcmeshVoiceApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var store = VoiceCallStore()

    var body: some Scene {
        WindowGroup {
            VoiceRootView(store: store)
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    store.handleIncomingUrl(url)
                }
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        store.refreshMicPermission()
                    }
                }
        }
    }
}
