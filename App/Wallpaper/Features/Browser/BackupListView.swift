import SwiftUI

/// Every original backup ever read, newest rules first: sorted by filename,
/// Light before Dark. Long-press a row to restore just that one.
@MainActor
struct BackupListView: View {
    @EnvironmentObject private var history: HistoryStore
    @EnvironmentObject private var settings: SettingsStore
    @StateObject private var edits = CacheEditStore.shared
    @State private var showRestoreAllConfirm = false
    @State private var error: String?
    @State private var previews: [String: CGImage] = [:]

    private var backups: [HistoryStore.OriginalBackup] {
        history.originalBackups.sorted { a, b in
            let ka = nameKey(a.cacheFileName), kb = nameKey(b.cacheFileName)
            if ka.0 != kb.0 { return ka.0 < kb.0 }
            if ka.1 != kb.1 { return ka.1 < kb.1 }
            return a.cacheFileName < b.cacheFileName
        }
    }

    private func nameKey(_ fileName: String) -> (String, Int) {
        for (suffix, order) in [("-Light", 0), ("-Dark", 1)] {
            if let range = fileName.range(of: suffix) {
                return (String(fileName[..<range.lowerBound]), order)
            }
        }
        return (fileName, 0)
    }

    var body: some View {
        List {
            Section {
                if backups.isEmpty {
                    Text(L("HISTORY_BACKUP_EMPTY")).foregroundStyle(.secondary)
                }
                ForEach(backups) { backup in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "clock.arrow.circlepath")
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 30, height: 30)
                            .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(backup.cacheFileName)
                                .font(.caption.monospaced()).lineLimit(1).truncationMode(.tail)
                            Text(backup.createdAt.formatted() + " · " + sourceLabel(backup))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                    .contextMenu {
                        Button { restore([backup]) } label: {
                            Label(L("WALLPAPER_RESTORE"), systemImage: "arrow.uturn.backward")
                        }
                        .disabled(edits.isWorking || !edits.isReady
                                  || history.backupFailures.contains(backup.cacheFileName))
                    } preview: {
                        if let image = previews[backup.cacheFileName] {
                            Image(decorative: image, scale: 1).resizable().scaledToFit()
                        }
                    }
                }
                if !history.backupFailures.isEmpty {
                    Text(LF("HISTORY_BACKUP_FAILED", history.backupFailures.joined(separator: ", ")))
                        .font(.caption).foregroundStyle(.red)
                }
            } header: {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("\(L("BROWSER_BACKUPS")) \(backups.count)")
                        Spacer()
                        Button(L("WALLPAPER_RESTORE")) { showRestoreAllConfirm = true }
                            .buttonStyle(.bordered).controlSize(.small)
                            .disabled(backups.isEmpty || !history.backupFailures.isEmpty
                                      || edits.isWorking || !edits.isReady)
                    }
                    Text(L("BACKUP_LONG_PRESS_HINT"))
                        .font(.caption).foregroundStyle(.secondary).textCase(nil)
                }.textCase(nil)
            }
        }
        .task(id: backups.map(\.cacheFileName)) { await loadPreviews() }
        .navigationTitle(L("BROWSER_BACKUPS"))
        .navigationBarTitleDisplayMode(.inline)
        .confirmationDialog(L("CACHE_RESTORE_ALL_TITLE"), isPresented: $showRestoreAllConfirm) {
            Button(L("WALLPAPER_RESTORE")) { restore(backups) }
        } message: { Text(L("CACHE_RESTORE_ALL_MESSAGE")) }
        .alert(L("COMMON_ERROR"), isPresented: Binding(get: { error != nil }, set: {
            if !$0 { error = nil }
        })) {
            Button(L("COMMON_OK")) { error = nil }
        } message: { Text(error ?? "") }
    }

    private func loadPreviews() async {
        let items = backups.filter { previews[$0.cacheFileName] == nil }
        guard !items.isEmpty else { return }
        let directory = history.backupsDirectory
        let order = settings.channelOrder
        let loaded = await Task.detached(priority: .userInitiated) {
            let service = WallpaperService(channelOrder: order)
            var images: [String: CGImage] = [:]
            for backup in items {
                if let image = service.previewImage(at: directory.appendingPathComponent(backup.backupFileName)) {
                    images[backup.cacheFileName] = image
                }
            }
            return images
        }.value
        previews.merge(loaded) { _, new in new }
    }

    private func restore(_ backups: [HistoryStore.OriginalBackup]) {
        let order = settings.channelOrder
        Task {
            do { try await edits.stageRestores(backups, channelOrder: order) }
            catch { self.error = error.localizedDescription }
        }
    }

    private func sourceLabel(_ backup: HistoryStore.OriginalBackup) -> String {
        switch backup.source {
        case .firstScan: return L("HISTORY_BACKUP_FIRST_SCAN")
        case .legacy: return LF("HISTORY_BACKUP_LEGACY", backup.sourceFileName ?? backup.backupFileName)
        case .recovered: return L("HISTORY_BACKUP_RECOVERED")
        }
    }
}
