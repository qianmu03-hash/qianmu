import SwiftUI
import Combine
import CoreGraphics
import PhotosUI
import UIKit

/// Cache photos are edited in place, but remain app-local until Apply.
@MainActor
struct CarPlayBrowserView: View {
    @EnvironmentObject private var history: HistoryStore
    @EnvironmentObject private var settings: SettingsStore
    @StateObject private var store = CarPlayBrowserStore.shared
    @StateObject private var edits = CacheEditStore.shared
    @StateObject private var locks = CacheLockStore.shared
    @State private var pickedItem: PhotosPickerItem?
    @State private var pickedTarget: WallpaperTarget?
    @State private var showPhotoPicker = false
    @State private var isPreparingCrop = false
    @State private var preparedCrop: PhotoCropRequest?
    @State private var cropSelection: PhotoCropRequest?
    @State private var isRespringing = false
    @State private var error: String?

    /// All cached files, filtered by nothing. The pairing record only names the
    /// current and previous wallpaper, so restricting the list to those would
    /// hide the rest of the generated caches. Ownership is reported beside each
    /// file instead of being used to hide it.
    private var currentFileNames: Set<String> {
        Set(store.targets.map(\.fileName)).union(edits.pending.map { $0.target.fileName })
    }

    private var currentPending: [CacheEditStore.PendingEdit] {
        edits.pending.filter { currentFileNames.contains($0.target.fileName) }
    }

    // Include a staged restore whose exact backed-up filename is absent.
    private var displayedTargets: [WallpaperTarget] {
        var targets = store.targets
        let known = Set(targets.map(\.path))
        for edit in edits.pending where !known.contains(edit.target.path) { targets.append(edit.target) }
        // Same filename prefix together, Light before Dark:
        // CARWallpaperBlue-Light, CARWallpaperBlue-Dark, ...
        return targets.sorted { a, b in
            let ka = nameKey(a.fileName), kb = nameKey(b.fileName)
            if ka.0 != kb.0 { return ka.0 < kb.0 }
            if ka.1 != kb.1 { return ka.1 < kb.1 }
            return a.fileName < b.fileName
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
                if store.isLoading || (!edits.isReady && edits.loadError == nil) { ProgressView(L("BROWSER_LOADING")) }
                if let loadError = edits.loadError { Text(loadError).font(.caption).foregroundStyle(.red) }
                if !store.isLoading && displayedTargets.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "photo.on.rectangle.angled")
                            .font(.system(size: 34)).foregroundStyle(.tertiary)
                        Text(L("BROWSER_WALLPAPER_CACHE_EMPTY"))
                            .multilineTextAlignment(.center).foregroundStyle(.secondary)
                    }.frame(maxWidth: .infinity).padding(.vertical, 18)
                }
                if !displayedTargets.isEmpty {
                    LazyVGrid(columns: [GridItem(.flexible(), spacing: 12),
                                        GridItem(.flexible(), spacing: 12)],
                              alignment: .leading, spacing: 16) {
                        ForEach(displayedTargets) { target in
                            CacheTargetRow(target: target, image: preview(for: target),
                                           pixelSize: pixelSize(for: target), status: status(for: target),
                                           statusIsPending: hasPending(target),
                                           canPick: canPick(target),
                                           canClear: hasPending(target) && edits.isReady && !edits.isWorking && !isPreparingCrop,
                                           locked: locks.isLocked(target.fileName),
                                           onPick: { pick(target) },
                                           onClear: { clear(target) }, onToggleLock: { toggleLock(target) })
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 12, leading: 16, bottom: 12, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                }
                if edits.isWorking || isPreparingCrop { ProgressView(L("COMMON_PLEASE_WAIT")) }
            } header: {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("\(L("BROWSER_TITLE")) \(displayedTargets.count)")
                        Spacer()
                        Button(L("CACHE_LOCK_ALL")) { setAllLocks(true) }
                            .buttonStyle(.bordered).controlSize(.small).tint(.red)
                            .disabled(displayedTargets.isEmpty || edits.isWorking)
                        Button(L("CACHE_UNLOCK_ALL")) { setAllLocks(false) }
                            .buttonStyle(.bordered).controlSize(.small).tint(.red)
                            .disabled(displayedTargets.isEmpty || edits.isWorking)
                    }.textCase(nil)
                    Text(LF("CACHE_LOCK_COUNT", lockedCount, displayedTargets.count - lockedCount))
                        .font(.caption)
                        .foregroundStyle(displayedTargets.count - lockedCount >= 6 ? Color.red : Color.secondary)
                        .textCase(nil)
                    Text(L("CACHE_EDIT_PICK_HINT"))
                        .font(.caption).foregroundStyle(.secondary).textCase(nil)
                    if displayedTargets.count < 12 {
                        Text(L("BROWSER_CACHE_HINT"))
                            .font(.caption).foregroundStyle(.secondary).textCase(nil)
                    }
                }
            }
        }
        .navigationTitle(L("ROOT_CARPLAY_WALLPAPER"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                if currentPending.isEmpty {
                    Button(L("BROWSER_RETRY")) { Task { await store.load(forceRefresh: true) } }
                        .disabled(edits.isWorking || store.isLoading || !edits.isReady || isPreparingCrop || preparedCrop != nil || cropSelection != nil)
                } else {
                    Button { apply() } label: {
                        Text(L("HISTORY_APPLY"))
                            .padding(.trailing, 6)
                            .overlay(alignment: .topTrailing) {
                                Text("\(currentPending.count)").font(.caption2.monospacedDigit())
                                    .padding(.horizontal, 5).padding(.vertical, 2)
                                    .background(Color.accentColor, in: Capsule()).foregroundStyle(.white)
                                    .offset(x: 10, y: -10)
                                    .allowsHitTesting(false)
                            }
                    }
                    .accessibilityLabel(LF("CACHE_APPLY_COUNT", currentPending.count))
                    .disabled(edits.isWorking || store.isLoading || !edits.isReady || isPreparingCrop || preparedCrop != nil || cropSelection != nil)
                }
            }
        }
        .task { await store.load() }
        .refreshable { if !edits.isWorking && !isPreparingCrop { await store.load(forceRefresh: true) } }
        .photosPicker(isPresented: $showPhotoPicker, selection: $pickedItem, matching: .images)
        .onChange(of: pickedItem) { item in
            guard let item, let target = pickedTarget else { return }
            prepareCrop(item: item, target: target, channelOrder: settings.channelOrder)
        }
        .onChange(of: showPhotoPicker) { presented in
            if !presented {
                if !isPreparingCrop && pickedItem == nil { pickedTarget = nil }
                Task { await Task.yield(); presentPreparedCrop() }
            }
        }
        .fullScreenCover(item: $cropSelection) { request in // sheet rubber-bands on pan-down
            PhotoCropView(image: request.preview, targetPixelSize: request.pixelSize,
                          customCropSize: settings.customCropSize,
                          onSaveCropSize: { settings.customCropSize = $0 }) { center, size in
                try await edits.stagePhoto(for: request.target, channelOrder: request.channelOrder,
                                           cropCenter: center, expectedPixelSize: request.pixelSize,
                                           outputPixelSize: size) { request.data }
            }
        }
        .fullScreenCover(isPresented: $isRespringing) { NeoSpringOverlay() }
        .alert(L("COMMON_ERROR"), isPresented: Binding(get: { error != nil || store.error != nil }, set: {
            if !$0 { error = nil; store.error = nil }
        })) {
            Button(L("COMMON_OK")) { error = nil; store.error = nil }
        } message: { Text(error ?? store.error ?? "") }
    }

    private func prepareCrop(item: PhotosPickerItem, target: WallpaperTarget,
                             channelOrder: CPBitmapTemplate.ChannelOrder) {
        guard !isPreparingCrop else { return }
        isPreparingCrop = true
        Task {
            defer { isPreparingCrop = false; pickedItem = nil; pickedTarget = nil }
            do {
                guard let data = try await item.loadTransferable(type: Data.self) else { throw CCError.renderFailed }
                let prepared = try await Task.detached(priority: .userInitiated) {
                    guard let preview = WallpaperService.photoPreview(data: data, maxPixelSize: 1600) else { throw CCError.renderFailed }
                    let size = try WallpaperService(channelOrder: channelOrder).targetPixelSize(for: target)
                    return (preview, size)
                }.value
                preparedCrop = PhotoCropRequest(target: target, data: data, preview: prepared.0,
                                                pixelSize: prepared.1, channelOrder: channelOrder)
                await Task.yield()
                presentPreparedCrop()
            } catch { self.error = error.localizedDescription }
        }
    }

    private func presentPreparedCrop() {
        guard !showPhotoPicker, let preparedCrop else { return }
        cropSelection = preparedCrop
        self.preparedCrop = nil
    }

    private func hasPending(_ target: WallpaperTarget) -> Bool {
        edits.pending.contains { $0.target.path == target.path }
    }

    private func preview(for target: WallpaperTarget) -> CGImage? {
        hasPending(target) ? edits.thumbnails[target.path] : store.thumbnails[target.path]
    }


    private func pixelSize(for target: WallpaperTarget) -> CGSize? {
        hasPending(target) ? edits.pixelSizes[target.path] : store.pixelSizes[target.path]
    }

    private func status(for target: WallpaperTarget) -> String? {
        if let edit = edits.pending.first(where: { $0.target.path == target.path }) {
            return edit.isRestore ? L("CACHE_EDIT_PENDING_RESTORE") : L("CACHE_EDIT_PENDING_REPLACE")
        }
        return nil
    }

    private func canPick(_ target: WallpaperTarget) -> Bool {
        !locks.isLocked(target.fileName)
            && edits.isReady && !edits.isWorking && !store.isLoading && !isPreparingCrop
            && !showPhotoPicker && preparedCrop == nil && cropSelection == nil
            && store.targets.contains(where: { $0.path == target.path })
            && !history.backupFailures.contains(target.fileName)
    }


    private func pick(_ target: WallpaperTarget) {
        guard canPick(target) else { return }
        pickedItem = nil
        pickedTarget = target
        showPhotoPicker = true
    }


    private func clear(_ target: WallpaperTarget) {
        Task {
            do { try await edits.clearPending(for: target) }
            catch { self.error = error.localizedDescription }
        }
    }

    private var lockedCount: Int {
        displayedTargets.filter { locks.isLocked($0.fileName) }.count
    }

    private func setAllLocks(_ locking: Bool) {
        let targets = displayedTargets.filter { locks.isLocked($0.fileName) != locking }
        Task {
            for target in targets {
                do {
                    try await edits.setCacheLock(target, locked: locking)
                    locks.setLocked(target.fileName, locked: locking)
                } catch { self.error = error.localizedDescription; break }
            }
        }
    }

    private func toggleLock(_ target: WallpaperTarget) {
        let locking = !locks.isLocked(target.fileName)
        Task {
            do {
                try await edits.setCacheLock(target, locked: locking)
                locks.setLocked(target.fileName, locked: locking)
            } catch { self.error = error.localizedDescription }
        }
    }

    private func apply() {
        Task {
            do {
                try await edits.applyPending(for: Set(currentPending.map { $0.target.path }))
                // Every successful file and its status are on disk already.
                isRespringing = true
            } catch { self.error = error.localizedDescription }
        }
    }

}

/// Full-width wallpaper preview card; tapping the preview picks a photo,
/// restore / clear stay as explicit buttons under it.
@MainActor
private struct CacheTargetRow: View {
    let target: WallpaperTarget
    let image: CGImage?
    let pixelSize: CGSize?
    let status: String?
    let statusIsPending: Bool
    let canPick: Bool
    let canClear: Bool
    let locked: Bool
    let onPick: () -> Void
    let onClear: () -> Void
    let onToggleLock: () -> Void

    var body: some View {
        let previewImage = image
        VStack(alignment: .leading, spacing: 6) {
            Color(uiColor: .tertiarySystemFill)
                .aspectRatio(16 / 9, contentMode: .fit)
                .frame(maxWidth: .infinity)
                .overlay {
                    if let previewImage {
                        Image(decorative: previewImage, scale: 1)
                            .resizable().scaledToFill()
                    } else {
                        VStack(spacing: 6) {
                            Image(systemName: "photo.badge.exclamationmark")
                                .font(.title3)
                            Text(L("BROWSER_PREVIEW_FAILED")).font(.caption)
                        }.foregroundStyle(.secondary)
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                }
                .overlay(alignment: .topTrailing) {
                    if locked {
                        Image(systemName: "lock.fill")
                            .font(.caption2.weight(.semibold)).foregroundStyle(.white)
                            .frame(width: 24, height: 24)
                            .background(Color.red, in: Circle())
                            .padding(8)
                    }
                }
                .overlay(alignment: .topLeading) {
                    if let status {
                        Text(status)
                            .font(.caption2.weight(.semibold)).foregroundStyle(.white)
                            .padding(.horizontal, 8).padding(.vertical, 4)
                            .background(statusIsPending ? Color.orange : Color.green, in: Capsule())
                            .padding(8)
                    }
                }
            .accessibilityLabel(LF("CACHE_EDIT_PICK_FILE", target.fileName))
            .overlay(alignment: .bottomLeading) {
                if statusIsPending {
                    Button(action: onClear) {
                        Image(systemName: "xmark")
                            .font(.footnote.weight(.semibold)).foregroundStyle(.white)
                            .frame(width: 32, height: 32)
                            .background(.black.opacity(0.45), in: Circle())
                            .padding(8)
                    }
                    .buttonStyle(.plain).disabled(!canClear)
                    .accessibilityLabel(L("CACHE_EDIT_CLEAR"))
                }
            }

            VStack(alignment: .leading, spacing: 1) {
                Text(target.fileName)
                    .font(.caption2.monospaced()).lineLimit(1).truncationMode(.tail)
                    .textSelection(.enabled)
                Text(metaText).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
            }

            HStack(spacing: 6) {
                Button(action: onToggleLock) {
                    Text(locked ? L("CACHE_UNLOCK") : L("CACHE_LOCK"))
                        .lineLimit(1).frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .tint(.red)
                Button(action: onPick) {
                    Text(L("BROWSER_REPLACE"))
                        .lineLimit(1).frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered).disabled(!canPick)
            }
            .font(.footnote)
            .controlSize(.regular)
            .buttonBorderShape(.roundedRectangle)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    private var metaText: String {
        pixelSize.map { "\(Int($0.width)) × \(Int($0.height))" } ?? "—"
    }
}

/// One session cache for the browser. Failed preview /
/// discovery results are cached too; only refresh/mutation retries them. Original
/// file bytes and full-size images never live in this store.
@MainActor
final class CarPlayBrowserStore: ObservableObject {
    static let shared = CarPlayBrowserStore()
    @Published private(set) var targets: [WallpaperTarget] = []
    @Published private(set) var thumbnails: [String: CGImage] = [:]
    @Published private(set) var pixelSizes: [String: CGSize] = [:]
    @Published private(set) var cacheDirectory: String?
    @Published var error: String?
    @Published private(set) var isLoading = false

    private var hasLoadedOnce = false
    private var loadTask: Task<Void, Never>?
    private var generation = 0
    private var completedGeneration = 0
    private var minimumGeneration = 1
    private var revision = 0
    private var isRefreshing = false
    private var pendingForceRefresh = false
    private var subscriptions: Set<AnyCancellable> = []

    private init() {
        NotificationCenter.default.publisher(for: .carCanvasCacheDidChange).receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self else { return }
                invalidate()
                Task { await self.load() }
            }.store(in: &subscriptions)
        NotificationCenter.default.publisher(for: UIApplication.didReceiveMemoryWarningNotification).receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                // Reload small images on next appearance, reusing the resolver
                // session result rather than doing another full discovery.
                self?.invalidate(keepTargets: true)
            }.store(in: &subscriptions)
    }

    private func invalidate(keepTargets: Bool = false) {
        revision += 1
        minimumGeneration = generation + 1
        hasLoadedOnce = false
        thumbnails = [:]
        pixelSizes = [:]
        error = nil
        if !keepTargets {
            targets = []; cacheDirectory = nil
        }
    }

    func load(forceRefresh: Bool = false) async {
        let requestedGeneration: Int
        if forceRefresh {
            pendingForceRefresh = true
            requestedGeneration = max(minimumGeneration, generation + (loadTask != nil && isRefreshing ? 0 : 1))
        } else {
            guard !hasLoadedOnce else { return }
            requestedGeneration = max(minimumGeneration, max(1, generation))
        }
        while completedGeneration < requestedGeneration {
            if let current = loadTask { await current.value }
            else { await startLoad(forceRefresh: forceRefresh).value }
        }
    }

    private struct Snapshot {
        let resolved: ContainerResolver.Resolved
        let thumbnails: [String: CGImage]
        let pixelSizes: [String: CGSize]
    }

    private func startLoad(forceRefresh: Bool) -> Task<Void, Never> {
        generation += 1
        let currentGeneration = generation, currentRevision = revision
        let channelOrder = SettingsStore.shared.channelOrder
        let refresh = forceRefresh || pendingForceRefresh
        pendingForceRefresh = false
        isRefreshing = refresh
        isLoading = true
        error = nil
        let task = Task { @MainActor in
            do {
                let snapshot = try await Task.detached(priority: .userInitiated) {
                    let resolved = try ContainerResolver().resolve(forceRefresh: refresh)
                    let service = WallpaperService(channelOrder: channelOrder)
                    var images: [String: CGImage] = [:]
                    var sizes: [String: CGSize] = [:]
                    // A serial loop bounds peak memory to one decoded original.
                    for target in resolved.files {
                        autoreleasepool {
                            if let image = service.previewImage(for: target, resolved: resolved,
                                                                onPixelSize: { sizes[target.path] = $0 }) { images[target.path] = image }
                        }
                    }
                    try CacheEditStore.shared.reconcile(with: resolved)
                    return Snapshot(resolved: resolved, thumbnails: images, pixelSizes: sizes)
                }.value
                if currentRevision == revision {
                    targets = snapshot.resolved.files
                    thumbnails = snapshot.thumbnails
                    pixelSizes = snapshot.pixelSizes
                    cacheDirectory = snapshot.resolved.cacheDirectory
                    hasLoadedOnce = true
                }
            } catch {
                if currentRevision == revision {
                    targets = []; thumbnails = [:]; pixelSizes = [:]; cacheDirectory = nil
                    self.error = error.localizedDescription
                    hasLoadedOnce = true
                }
            }
            completedGeneration = currentGeneration
            isLoading = false
            isRefreshing = false
            loadTask = nil
        }
        loadTask = task
        return task
    }
}
