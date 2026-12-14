import SwiftUI

@MainActor
struct SettingsView: View {
    @EnvironmentObject private var settings: SettingsStore
    @StateObject private var edits = CacheEditStore.shared
    @State private var showGuide = false
    @State private var showClear = false
    @State private var showLogViewer = false
    @State private var isClearing = false
    @State private var showRespringPrompt = false
    @State private var isRespringing = false
    @State private var message: String?
    @State private var messageIsError = false
    @State private var tokenPaths: [String] = SandboxTokenStore.activeTokenPaths
    @State private var tokenMessage: String?

    private var appVersion: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "-"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "-"
        return "\(short) (\(build))"
    }

    var body: some View {
        Form {
            Section {
                Button { showGuide = true } label: {
                    Label(L("SETTINGS_GUIDE"), systemImage: "book.pages")
                }
            } header: {
                Text(L("SETTINGS_SECTION_GUIDE"))
            } footer: {
                Text(L("SETTINGS_GUIDE_SUBTITLE"))
            }

            Section {
                Button { pasteToken() } label: {
                    Label(L("TOKEN_PASTE"), systemImage: "doc.on.clipboard")
                }
                if !tokenPaths.isEmpty {
                    Button(role: .destructive) {
                        SandboxTokenStore.clearImportedTokens()
                        tokenPaths = []
                        tokenMessage = L("TOKEN_CLEARED")
                    } label: {
                        Label(L("TOKEN_CLEAR"), systemImage: "trash")
                    }
                }
            } header: {
                Text(L("TOKEN_SECTION_TITLE"))
            } footer: {
                Text(L("TOKEN_FOOTER"))
            }

            if !tokenPaths.isEmpty {
                Section(L("TOKEN_ACTIVE")) {
                    ForEach(tokenPaths, id: \.self) { p in
                        Text(p).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                }
            }

            Section {
                Picker(selection: $settings.channelOrder) {
                    ForEach(CPBitmapTemplate.ChannelOrder.allCases) { order in
                        Text(order.label).tag(order)
                    }
                } label: {
                    Label(L("SETTINGS_CHANNEL_ORDER"), systemImage: "paintpalette")
                }
            } header: {
                Text(L("SETTINGS_SECTION_CPBITMAP"))
            } footer: {
                Text(L("SETTINGS_CHANNEL_ORDER_FOOTER"))
            }

            Section(L("SETTINGS_SECTION_ABOUT")) {
                LabeledContent {
                    Text(appVersion).foregroundStyle(.secondary)
                } label: {
                    Label("Version", systemImage: "info.circle")
                }
                LabeledContent("Bundle", value: Bundle.main.bundleIdentifier ?? "-")
                    .font(.caption)
            }

            Section {
                Link(destination: URL(string: "https://t.me/linkpass666")!) {
                    Label(L("SETTINGS_CHANNEL_TELEGRAM"), systemImage: "paperplane")
                }
                Link(destination: URL(string: "https://afdian.com/a/linkpass")!) {
                    Label(L("SETTINGS_DONATE"), systemImage: "heart")
                }
            } header: {
                Text(L("SETTINGS_SECTION_DEVELOPER"))
            } footer: {
                Text(L("SETTINGS_CHANNEL_TELEGRAM_SUBTITLE") + " · " + L("SETTINGS_DONATE_SUBTITLE"))
            }

            Section(L("SETTINGS_SECTION_CREDITS")) {
                Link(destination: URL(string: "https://github.com/lostfnm/hotd0g")!) {
                    Label("lostfnm / hotd0g", systemImage: "link")
                }
                Link(destination: URL(string: "https://github.com/Dcsyhi1998/CarCanvas")!) {
                    Label("Dcsyhi / CarCanvas", systemImage: "link")
                }
                Link(destination: URL(string: "https://github.com/YangJiiii/blobswap")!) {
                    Label("YangJiiii / blobswap", systemImage: "link")
                }
            }

            Section {
                Button(role: .destructive) { showClear = true } label: {
                    Label(L("WALLPAPER_CLEAR_SAVED_DATA"), systemImage: "trash")
                }
                .disabled(isClearing || edits.isWorking)
                // Anchor the dialog to the button; on the Form it pops
                // from the wrong place.
                .confirmationDialog(L("WALLPAPER_CLEAR_CONFIRM_TITLE"), isPresented: $showClear) {
                    Button(L("WALLPAPER_CLEAR"), role: .destructive) { clearCache() }
                } message: { Text(L("WALLPAPER_CLEAR_CONFIRM_MESSAGE")) }
                if isClearing { ProgressView(L("COMMON_PLEASE_WAIT")) }
            } footer: {
                Text(L("SETTINGS_CACHE_CLEAR_FOOTER"))
            }

            Section {
                Button { showLogViewer = true } label: {
                    Label(L("SETTINGS_LOG_VIEW"), systemImage: "doc.text.magnifyingglass")
                }
            } footer: {
                Text(L("SETTINGS_LOG_FOOTER"))
            }
        }
        .navigationTitle(L("SETTINGS_TITLE"))
        .sheet(isPresented: $showGuide) { GuideView().environmentObject(settings) }
        .alert(messageIsError ? L("COMMON_ERROR") : L("COMMON_SUCCESS"),
               isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
            Button(L("COMMON_OK")) { message = nil }
        } message: { Text(message ?? "") }
        .sheet(isPresented: $showLogViewer) {
            LogViewerView()
        }
        .alert(L("TOKEN_SECTION_TITLE"), isPresented: Binding(
            get: { tokenMessage != nil },
            set: { if !$0 { tokenMessage = nil } }
        )) {
            Button(L("COMMON_OK")) { tokenMessage = nil }
        } message: { Text(tokenMessage ?? "") }
        .confirmationDialog(L("CACHE_CLEAR_RESPRING_TITLE"), isPresented: $showRespringPrompt) {
            Button(L("CACHE_CLEAR_RESPRING_NOW")) { isRespringing = true }
            Button(L("CACHE_CLEAR_RESPRING_LATER"), role: .cancel) {}
        } message: { Text(L("CACHE_CLEAR_RESPRING_MESSAGE")) }
        .fullScreenCover(isPresented: $isRespringing) { NeoSpringOverlay() }
    }

    private func pasteToken() {
        guard let raw = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            tokenMessage = L("TOKEN_CLIPBOARD_EMPTY")
            return
        }
        let result = SandboxTokenStore.importTokens(raw)
        tokenPaths = SandboxTokenStore.activeTokenPaths
        tokenMessage = result.consumed > 0 ? L("TOKEN_IMPORTED") : L("TOKEN_INVALID")
    }

    private func clearCache() {
        guard !isClearing && !edits.isWorking else { return }
        isClearing = true
        Task {
            do {
                let count = try await edits.clearCacheAndBackups()
                message = LF("CACHE_CLEAR_DONE", count)
                messageIsError = false
                // The CarPlay daemon keeps its own index of the cache; it only
                // regenerates wallpapers after that index is reset by a respring.
                showRespringPrompt = true
            } catch {
                message = error.localizedDescription
                messageIsError = true
            }
            isClearing = false
        }
    }
}
