import SwiftUI
import UIKit

/// 千慕内的 CarPlay 壁纸编辑器宿主。
/// 壁纸模块移植自 CarCanvas（GPL-3.0-or-later），沙盒访问使用 hotd0g，不依赖 App Group。
struct QianMuWallpaperRootView: View {
    @StateObject private var settings = SettingsStore.shared
    @StateObject private var history = HistoryStore.shared

    var body: some View {
        RootView()
            .environmentObject(settings)
            .environmentObject(history)
    }
}

@MainActor
enum QianMuWallpaperFeature {
    static func makeViewController() -> UIViewController {
        CCLog.startSession()
        _ = SandboxTokenStore.consumeSavedTokens()
        let host = UIHostingController(rootView: QianMuWallpaperRootView())
        host.modalPresentationStyle = .pageSheet
        if let sheet = host.sheetPresentationController {
            sheet.detents = [.large()]
            sheet.prefersGrabberVisible = true
            sheet.prefersScrollingExpandsWhenScrolledToEdge = false
        }
        return host
    }
}
