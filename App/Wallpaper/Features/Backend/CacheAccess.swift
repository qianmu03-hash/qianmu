import Foundation
import Darwin

/// Narrow bridge to the vendored hotd0g primitive (`Hotd0gShim`).
///
/// Final cache access requires a verified CarPlay container. Discovery may
/// briefly grant a trusted Application UUID candidate, but exposes only its
/// identifier. A consumed sandbox extension is process-wide, so only the
/// exact CarPlay container is ever bound for normal cache access. All scopes
/// are synchronous and serialized. No lock is held across an await.
final class CacheAccess {
    static let shared = CacheAccess()
    private init() {}

    private let accessLock = NSRecursiveLock()
    private static let extensionScopeKey = "CarCanvas.CacheAccess.extensionScope"

    /// Synchronous scopes never cross await, so this marker can prevent a
    /// callback from waiting on a resolver flight that needs its own lock.
    static var hasActiveExtensionOnCurrentThread: Bool {
        Thread.current.threadDictionary[extensionScopeKey] != nil
    }

    private struct ContainerIdentity: Equatable {
        let device: dev_t
        let inode: ino_t
    }
    private var verifiedContainers: [String: ContainerIdentity] = [:]
    /// Directories whose extension was consumed in this process.
    private var grantedDirectories: Set<String> = []

    struct IdentifierProbe {
        var identifier: String?
        var grantAttempted = false
        var grantSucceeded = false
        var error: String?
    }

    /// Fails closed on unsupported OS versions before touching any symbol.
    func preflight() throws {
        try WQCompatibility.requireSupported()
    }

    /// Grants a container directory through hotd0g. Containers live outside
    /// Library, so the shim resolves them through the PhotosFileProvider
    /// traversal; a token that does not open the target is refused there.
    private func grant(containerPath: String) throws {
        guard !CacheAccess.hasActiveExtensionOnCurrentThread else {
            throw NSError(domain: "CarCanvas.CacheAccess", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Nested CarPlay extension access."])
        }
        guard grantedDirectories.insert(containerPath).inserted else { return }

        // An external blobswap token covering this container lets every open
        // below it succeed without the hotd0g XPC chain.
        if SandboxTokenStore.hasTokenCoverage(for: containerPath) {
            if opensPath(containerPath) {
                CCLog.info("sandbox token covers container: \(containerPath)")
                return
            }
            grantedDirectories.remove(containerPath)
        }

        let result = hd_grant_path(containerPath)
        guard bool(result, "ok") else {
            grantedDirectories.remove(containerPath)
            let stage = string(result, "grantStage") ?? string(result, "stage") ?? "?"
            let detail = string(result, "detail") ?? "access was not granted"
            CCLog.error("hotd0g grant failed for \(containerPath) (stage \(stage)): \(detail)")
            throw CCError.accessFailed(-1)
        }
        CCLog.info("hotd0g granted container: \(containerPath)")
    }

    /// True when the target directory actually opens read-only under the
    /// current process extensions. A token whose scope does not reach the
    /// path leaves the caller to fall back to hotd0g.
    private func opensPath(_ path: String) -> Bool {
        let fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { return false }
        close(fd)
        return true
    }

    /// Identifier-only discovery. Callers supply paths from ContainerManager,
    /// LaunchServices or fsgetpath, never an editable UI path. A denied pre-stat
    /// may need a grant, but no identity file is read after it until lstat
    /// confirms a non-symlink directory and its captured inode still matches.
    func probeContainerIdentifier(_ path: String, mappedIdentifier: String? = nil) -> IdentifierProbe {
        accessLock.lock(); defer { accessLock.unlock() }
        var result = IdentifierProbe()
        do {
            try preflight()
            guard let candidate = WQWhitelist.canonicalContainerPath(path) else {
                throw CCError.outsideWhitelist(path)
            }
            let before = try containerIdentity(at: candidate, allowDenied: true)
            let observed = before == nil ? nil : CCContainerIdentifier(candidate)
            if let mappedIdentifier, let observed, mappedIdentifier != observed {
                throw CCError.outsideWhitelist(candidate)
            }
            if let before, let identifier = observed ?? mappedIdentifier {
                guard let after = try containerIdentity(at: candidate), before == after else {
                    throw CCError.outsideWhitelist(candidate)
                }
                result.identifier = identifier
                if identifier == WQWhitelist.carPlayWallpaperBundleID {
                    verifiedContainers[candidate] = after
                }
                return result
            }

            result.grantAttempted = true
            try grant(containerPath: candidate)
            Thread.current.threadDictionary[CacheAccess.extensionScopeKey] = true
            defer { Thread.current.threadDictionary.removeObject(forKey: CacheAccess.extensionScopeKey) }
            result.grantSucceeded = true
            guard let after = try containerIdentity(at: candidate),
                  before == nil || before == after else {
                throw CCError.outsideWhitelist(candidate)
            }
            var identifierDiagnostic: NSString?
            let grantedIdentifier = CCContainerIdentifierWithDiagnostic(candidate, &identifierDiagnostic)
            if grantedIdentifier == nil && mappedIdentifier == nil { result.error = identifierDiagnostic as String? }
            if let mappedIdentifier, let grantedIdentifier, mappedIdentifier != grantedIdentifier {
                throw CCError.outsideWhitelist(candidate)
            }
            result.identifier = grantedIdentifier ?? mappedIdentifier
            // Bind only the exact target to this directory identity. Other
            // candidates never become eligible for normal cache access.
            if result.identifier == WQWhitelist.carPlayWallpaperBundleID {
                guard try containerIdentity(at: candidate) == after else {
                    throw CCError.outsideWhitelist(candidate)
                }
                verifiedContainers[candidate] = after
            }
        } catch {
            result.identifier = nil
            result.error = error.localizedDescription
        }
        return result
    }

    private func containerIdentity(at path: String, allowDenied: Bool = false) throws -> ContainerIdentity? {
        var info = stat()
        guard lstat(path, &info) == 0 else {
            let code = errno
            if allowDenied && (code == EPERM || code == EACCES) { return nil }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code),
                          userInfo: [NSLocalizedDescriptionKey: "Container lstat failed (errno \(code)): \(String(cString: strerror(code)))"])
        }
        guard (info.st_mode & UInt16(S_IFMT)) == UInt16(S_IFDIR) else {
            throw CCError.outsideWhitelist(path)
        }
        return ContainerIdentity(device: info.st_dev, inode: info.st_ino)
    }

    /// Final access is available only after an exact CarPlay identity probe.
    /// Revalidate the directory inode before reading or writing; a stale
    /// cached path must never authorize a replacement container.
    func withAccess<T>(containerPath: String, _ body: () throws -> T) throws -> T {
        accessLock.lock(); defer { accessLock.unlock() }
        try preflight()
        guard WQWhitelist.isAllowedContainer(containerPath,
                                             identifier: WQWhitelist.carPlayWallpaperBundleID),
              let candidate = WQWhitelist.canonicalContainerPath(containerPath),
              let expected = verifiedContainers[candidate] else {
            throw CCError.outsideWhitelist(containerPath)
        }
        guard try containerIdentity(at: candidate) == expected else {
            throw CCError.outsideWhitelist(candidate)
        }
        if let identifier = CCContainerIdentifier(candidate),
           identifier != WQWhitelist.carPlayWallpaperBundleID {
            throw CCError.outsideWhitelist(candidate)
        }
        try grant(containerPath: candidate)
        Thread.current.threadDictionary[CacheAccess.extensionScopeKey] = true
        defer { Thread.current.threadDictionary.removeObject(forKey: CacheAccess.extensionScopeKey) }
        return try body()
    }

    // MARK: - Bridging helpers

    private func bool(_ dictionary: [String: Any], _ key: String) -> Bool {
        guard let value = dictionary[key] else { return false }
        if let number = value as? NSNumber { return number.boolValue }
        if let flag = value as? Bool { return flag }
        if let integer = value as? Int { return integer != 0 }
        return false
    }

    private func string(_ dictionary: [String: Any], _ key: String) -> String? {
        dictionary[key] as? String
    }
}
