import Foundation

/// Snapshot of which cache files carry the user-immutable flag.
///
/// A locked file cannot be overwritten by the system, so a wallpaper
/// replaced through CarCanvas stays replaced until the user unlocks it.
/// The disk side lives in `CacheLockFile`; this class only holds the
/// main-actor snapshot the UI reads.
@MainActor
final class CacheLockStore: ObservableObject {
    static let shared = CacheLockStore()

    /// Locked filenames observed at the last refresh.
    @Published var lockedFileNames: Set<String> = []

    private init() {}

    func isLocked(_ fileName: String) -> Bool {
        lockedFileNames.contains(fileName)
    }

    func setLocked(_ fileName: String, locked: Bool) {
        if locked { lockedFileNames.insert(fileName) }
        else { lockedFileNames.remove(fileName) }
    }

    func setAll(_ fileNames: Set<String>) {
        lockedFileNames = fileNames
    }
}

/// Disk side of the cache lock. These run inside a container scope on
/// whatever thread holds it, so they are deliberately not main-actor bound.
enum CacheLockFile {
    /// Reads the immutable flag of one cache file. Called inside a scope.
    static func readLocked(_ path: String) -> Bool? {
        let result = hd_file_flags(path)
        guard bool(result, "ok") else { return nil }
        return bool(result, "locked")
    }

    /// Sets the immutable flag of one cache file. Called inside a scope.
    /// Throws when the flag could not be applied or did not stick.
    static func apply(_ path: String, locked: Bool) throws {
        let result = hd_set_file_locked(path, locked)
        guard bool(result, "ok") else {
            let detail = string(result, "detail") ?? "unknown"
            CCLog.error("lock change failed for \(path): \(detail)")
            throw CCError.fileLockFailed((path as NSString).lastPathComponent, detail)
        }
    }

    private static func bool(_ dictionary: [String: Any], _ key: String) -> Bool {
        guard let value = dictionary[key] else { return false }
        if let number = value as? NSNumber { return number.boolValue }
        if let flag = value as? Bool { return flag }
        if let integer = value as? Int { return integer != 0 }
        return false
    }

    private static func string(_ dictionary: [String: Any], _ key: String) -> String? {
        dictionary[key] as? String
    }
}
