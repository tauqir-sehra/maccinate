import Foundation

/// A directory found to be world-writable (`o+w`) without the sticky bit (`0o1000`).
public struct WorldWritableFinding: Hashable, Sendable {
    public let path: String
    public let permissionsOctal: String

    public init(path: String, permissionsOctal: String) {
        self.path = path
        self.permissionsOctal = permissionsOctal
    }
}

/// Audits local filesystem permissions that could allow local privilege escalation or cross-account snooping.
///
/// Covers:
/// - `fs.world_writable_folders`: Bounded scan of sensitive system/application directories for `o+w` without sticky bit
/// - `fs.home_permissions`: Home directory (`~`) group/other visibility (`0755` vs `0700`)
public enum FilesystemChecks {
    /// macOS directories intentionally world-writable (protected by sticky bit `0o1000`).
    /// Always skipped so we never break system temporary or shared drop folders.
    public static let intentionalSharedPaths: Set<String> = [
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/private/var/tmp",
        "/Users/Shared",
        "/Library/Caches",
        "/Library/Application Support/CrashReporter"
    ]

    public static func runAll(
        roots: [String] = ["/Applications", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/usr/local", "/opt", "/etc"],
        homePath: String? = nil
    ) -> [CheckFinding] {
        [
            checkWorldWritableFolders(roots: roots),
            checkHomeDirectoryPermissions(homePath: homePath)
        ]
    }

    /// Walks the given roots up to `maxDepth` (skipping `.app` bundle interiors and symlinks) to find
    /// directories with the `other-write` bit (`0o002`) set and no sticky bit (`0o1000`).
    public static func scanWorldWritableDirectories(
        roots: [String],
        maxDepth: Int = 3,
        maxResults: Int = 40
    ) -> [WorldWritableFinding] {
        let fm = FileManager.default
        var results: [WorldWritableFinding] = []
        var visited: Set<String> = []

        func inspect(dirPath: String, depth: Int) {
            guard results.count < maxResults else { return }
            let standardized = (dirPath as NSString).standardizingPath
            guard !visited.contains(standardized) else { return }
            visited.insert(standardized)

            if intentionalSharedPaths.contains(standardized) { return }

            guard let attrs = try? fm.attributesOfItem(atPath: standardized),
                  let fileType = attrs[.type] as? FileAttributeType,
                  fileType == .typeDirectory,
                  let permsNum = attrs[.posixPermissions] as? NSNumber else {
                return
            }

            let mode = permsNum.intValue
            let isWorldWritable = (mode & 0o002) != 0
            let hasStickyBit = (mode & 0o1000) != 0

            if isWorldWritable && !hasStickyBit {
                results.append(WorldWritableFinding(
                    path: standardized,
                    permissionsOctal: String(format: "%04o", mode)
                ))
            }

            guard depth < maxDepth else { return }
            // Do not descend inside .app bundles to keep scan fast and avoid noise.
            if standardized.hasSuffix(".app") { return }

            guard let children = try? fm.contentsOfDirectory(atPath: standardized) else { return }
            for child in children.sorted() {
                if results.count >= maxResults { break }
                let childPath = (standardized as NSString).appendingPathComponent(child)
                if let childAttrs = try? fm.attributesOfItem(atPath: childPath),
                   let childType = childAttrs[.type] as? FileAttributeType,
                   childType == .typeDirectory {
                    inspect(dirPath: childPath, depth: depth + 1)
                }
            }
        }

        for root in roots {
            if fm.fileExists(atPath: root) {
                inspect(dirPath: root, depth: 0)
            }
        }

        return results
    }

    /// Generates per-directory `chmod o-w <path>` fixes (never recursive `chmod -R`) and excludes this check
    /// from blind batch auto-fix (`safeForBatchFix: false`) so users review the exact directory list first.
    public static func checkWorldWritableFolders(
        roots: [String] = ["/Applications", "/Library/LaunchDaemons", "/Library/LaunchAgents", "/usr/local", "/opt", "/etc"]
    ) -> CheckFinding {
        let hits = scanWorldWritableDirectories(roots: roots)
        let exposed = !hits.isEmpty

        let fixCmds = hits.prefix(25).map { hit in
            FixCommandSpec(executable: "/bin/chmod", arguments: ["o-w", hit.path], requiresAdmin: true)
        }
        let undoCmds = hits.prefix(25).map { hit in
            FixCommandSpec(executable: "/bin/chmod", arguments: [hit.permissionsOctal, hit.path], requiresAdmin: true)
        }

        let details: [String]
        if hits.isEmpty {
            details = [
                "Scanned sensitive system/application roots (depth ≤ 3): \(roots.joined(separator: ", ")).",
                "Zero world-writable (o+w without sticky bit) directories found."
            ]
        } else {
            details = hits.map { "\($0.path)  (mode \($0.permissionsOctal))" }
        }

        return CheckFinding(
            id: "fs.world_writable_folders",
            title: "World-Writable System & Application Folders",
            category: .filesystem,
            severity: .critical,
            axis: .security,
            status: exposed ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: false,
            currentValue: exposed ? "\(hits.count) world-writable folder(s) detected" : "No world-writable system/app folders found",
            recommendedValue: "No world-writable (o+w) folders outside sticky-bit shared paths (/tmp, /Users/Shared)",
            threatExplanation: "World-writable system, LaunchDaemon, or application folders let any unprivileged user or compromised background process swap binaries, inject dylibs, or plant persistent LaunchAgents to escalate privileges to root.",
            usabilityTradeoff: "Removing the 'other-write' (o-w) bit keeps owner and admin access intact while blocking unprivileged modification. Always review listed paths before applying.",
            details: details,
            fixCommands: fixCmds,
            undoCommands: undoCmds,
            undoDescription: "Restore previous permissions on \(fixCmds.count) folder(s)"
        )
    }

    /// Inspects POSIX permissions on the current user's home folder (`~`).
    /// Hardened when group and other bits (`0o077`) are clear (`0700`).
    public static func checkHomeDirectoryPermissions(homePath: String? = nil) -> CheckFinding {
        let path = homePath ?? FileManager.default.homeDirectoryForCurrentUser.path
        let attrs = try? FileManager.default.attributesOfItem(atPath: path)
        let mode = (attrs?[.posixPermissions] as? NSNumber)?.intValue ?? 0o755
        let octal = String(format: "%04o", mode)
        let hardened = (mode & 0o077) == 0

        return CheckFinding(
            id: "fs.home_permissions",
            title: "Home Folder Permissions (~)",
            category: .filesystem,
            severity: .low,
            highRiskSeverity: .medium,
            axis: .privacy,
            status: hardened ? .hardened : .exposed,
            fixMode: .autoUser,
            safeForBatchFix: false,
            currentValue: "\(path) has mode \(octal)",
            recommendedValue: "0700 (private to your user account only)",
            threatExplanation: "By default macOS sets home folders to 0755 or 0750, allowing other local users on the Mac to list top-level folders and custom dotfiles in your home directory.",
            usabilityTradeoff: "Setting 0700 blocks other local macOS accounts (and ~/Public Drop Box) from browsing your home folder. Single-user Macs normally see zero breakage.",
            details: [
                "Home path: \(path)",
                "Current POSIX mode: \(octal)"
            ],
            fixCommands: [
                FixCommandSpec(executable: "/bin/chmod", arguments: ["700", path], requiresAdmin: false)
            ],
            undoCommands: [
                FixCommandSpec(executable: "/bin/chmod", arguments: [octal, path], requiresAdmin: false)
            ],
            undoDescription: "Restore home directory permissions to \(octal)"
        )
    }
}
