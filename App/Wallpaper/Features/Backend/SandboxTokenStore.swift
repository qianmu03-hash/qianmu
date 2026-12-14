import Foundation
import Darwin

/// Persists and consumes sandbox-extension tokens issued by an external
/// activation helper (YangJiiii/blobswap, the "hotd0g" helper app).
///
/// The helper signs the container/media/library roots and returns persistent
/// token strings. CarCanvas consumes them once on import and again on every
/// launch; the resulting process-wide extensions let file access bypass the
/// hotd0g XPC chain, so the app runs with any Bundle ID on a certificate
/// whose single explicit App ID belongs to the helper instead.
enum SandboxTokenStore {
    private static let defaultsKey = "CarCanvas.sandboxTokens.v1"
    private static let lock = NSLock()
    private static var consumedRoots: Set<String> = []

    /// Root paths covered by successfully consumed tokens.
    static var activeTokenPaths: [String] {
        lock.lock(); defer { lock.unlock() }
        return consumedRoots.sorted()
    }

    static var savedTokenStrings: [String] {
        UserDefaults.standard.stringArray(forKey: defaultsKey) ?? []
    }

    /// Consumes any previously saved tokens on launch.
    @discardableResult
    static func consumeSavedTokens() -> [String] {
        let saved = savedTokenStrings
        guard !saved.isEmpty else { return [] }
        var okRoots: Set<String> = []
        for raw in saved {
            if hd_consume_token(raw) >= 0, let p = extractPath(from: raw) {
                okRoots.insert(normalizePath(p))
            }
        }
        lock.lock()
        consumedRoots.formUnion(okRoots)
        let all = consumedRoots.sorted()
        lock.unlock()
        return all
    }

    /// Whether a token already covers this path, so it can be opened directly.
    static func hasTokenCoverage(for path: String) -> Bool {
        let target = normalizePath(path)
        lock.lock(); let roots = consumedRoots; lock.unlock()
        for root in roots where target == root || target.hasPrefix(root + "/") {
            return true
        }
        return false
    }

    /// Imports one or more newline-separated token strings, consumes the valid
    /// ones immediately, and persists them.
    @discardableResult
    static func importTokens(_ raw: String) -> (consumed: Int, paths: [String]) {
        let candidates = raw
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        var valid = savedTokenStrings
        var consumedCount = 0
        var added: [String] = []

        for token in candidates {
            guard hd_consume_token(token) >= 0 else { continue }
            consumedCount += 1
            if let p = extractPath(from: token) {
                let norm = normalizePath(p)
                lock.lock(); consumedRoots.insert(norm); lock.unlock()
                added.append(norm)
            }
            if !valid.contains(token) { valid.append(token) }
        }
        if consumedCount > 0 {
            UserDefaults.standard.set(valid, forKey: defaultsKey)
        }
        return (consumedCount, added)
    }

    static func clearImportedTokens() {
        UserDefaults.standard.removeObject(forKey: defaultsKey)
        lock.lock(); consumedRoots.removeAll(); lock.unlock()
    }

    // MARK: - Helpers

    /// The last `;`-separated field of a token is the path it covers.
    private static func extractPath(from token: String) -> String? {
        guard let last = token.split(separator: ";").last else { return nil }
        let path = String(last).trimmingCharacters(in: .whitespacesAndNewlines)
        return path.hasPrefix("/") ? path : nil
    }

    private static func normalizePath(_ path: String) -> String {
        var p = path
        while p.count > 1 && p.hasSuffix("/") { p.removeLast() }
        if p.hasPrefix("/var/") { p = "/private" + p }
        return p
    }
}
