import SwiftUI

/// Cache management and settings; photo replacement starts on the cache itself.
struct RootView: View {
    @EnvironmentObject private var settings: SettingsStore
    @State private var showGuide = false

    var body: some View {
        TabView {
            NavigationStack { CarPlayBrowserView() }
                .tabItem { Label(L("ROOT_CARPLAY"), systemImage: "car.fill") }

            NavigationStack { BackupListView() }
                .tabItem { Label(L("BROWSER_BACKUPS"), systemImage: "clock.arrow.circlepath") }

            NavigationStack { SettingsView() }
                .tabItem { Label(L("ROOT_SETTINGS"), systemImage: "gearshape.fill") }
        }
        .tint(Color(red: 0.05, green: 0.42, blue: 0.86))
        .sheet(isPresented: $showGuide) {
            GuideView()
                .environmentObject(settings)
        }
        .onAppear {
            guard !settings.hasSeenGuide else { return }
            settings.hasSeenGuide = true
            showGuide = true
        }
    }
}
