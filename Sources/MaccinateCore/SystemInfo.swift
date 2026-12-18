import Foundation
import SQLite3

/// Deep-link URLs for macOS System Settings panes (macOS 13 Ventura through macOS 27+).
/// Where Apple changed extension bundle IDs between releases, `fallbackURLs` provides
/// graceful fallbacks so "Open System Settings" works across recent major macOS versions.
public enum SystemSettingsURL {
    public static let privacySecurity = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension"
    public static let fullDiskAccess = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles"
    public static let locationServices = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocationServices"
    public static let camera = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Camera"
    public static let microphone = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Microphone"
    public static let screenRecording = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_ScreenCapture"
    public static let accessibility = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Accessibility"
    public static let inputMonitoring = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_ListenEvent"
    public static let localNetwork = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_LocalNetwork"
    public static let analytics = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Analytics"
    public static let advertising = "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Advertising"
    public static let siri = "x-apple.systempreferences:com.apple.Siri-Settings.extension"
    public static let spotlight = "x-apple.systempreferences:com.apple.Spotlight-Settings.extension"
    public static let sharing = "x-apple.systempreferences:com.apple.Sharing-Settings.extension"
    public static let network = "x-apple.systempreferences:com.apple.Network-Settings.extension"
    public static let lockScreen = "x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension"
    public static let loginItems = "x-apple.systempreferences:com.apple.LoginItems-Settings.extension"
    public static let softwareUpdate = "x-apple.systempreferences:com.apple.Software-Update-Settings.extension"
    public static let appleAccount = "x-apple.systempreferences:com.apple.systempreferences.AppleIDSettings"
    public static let general = "x-apple.systempreferences:com.apple.General-Settings.extension"

    /// Alternate URLs tried in order if the primary extension URI fails on an older/newer macOS release.
    public static func fallbacks(for primary: String) -> [String] {
        switch primary {
        case siri:
            return ["x-apple.systempreferences:com.apple.Siri", "x-apple.systempreferences:com.apple.preference.siri"]
        case spotlight:
            return ["x-apple.systempreferences:com.apple.Spotlight", "x-apple.systempreferences:com.apple.preference.spotlight"]
        case lockScreen:
            return ["x-apple.systempreferences:com.apple.Lock", "x-apple.systempreferences:com.apple.preference.security"]
        case network:
            return ["x-apple.systempreferences:com.apple.Network", "x-apple.systempreferences:com.apple.preference.network"]
        default:
            return [privacySecurity]
        }
    }
}

/// Parsed macOS version and hardware capabilities used to adapt checks across macOS 13–27+.
public struct MacOSEnvironment: Sendable, Equatable {
    public let majorVersion: Int
    public let minorVersion: Int
    public let patchVersion: Int
    public let isAppleSilicon: Bool

    public init(majorVersion: Int, minorVersion: Int = 0, patchVersion: Int = 0, isAppleSilicon: Bool = true) {
        self.majorVersion = majorVersion
        self.minorVersion = minorVersion
        self.patchVersion = patchVersion
        self.isAppleSilicon = isAppleSilicon
    }

    public static func current() -> MacOSEnvironment {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let arm = true
        #else
        let arm = false
        #endif
        return MacOSEnvironment(
            majorVersion: v.majorVersion,
            minorVersion: v.minorVersion,
            patchVersion: v.patchVersion,
            isAppleSilicon: arm
        )
    }

    /// Apple Intelligence & Apple Intelligence Report shipped on macOS 15.1+ on Apple Silicon.
    public var supportsAppleIntelligence: Bool {
        isAppleSilicon && (majorVersion > 15 || (majorVersion == 15 && minorVersion >= 1))
    }

    /// Local Network TCC permission pane was introduced in macOS 15 Sequoia.
    public var supportsLocalNetworkTCC: Bool {
        majorVersion >= 15
    }

    /// OpenBSM `auditd` / `/etc/security/audit_control` was disabled by default starting in macOS 14 Sonoma.
    public var openBSMDisabledByDefault: Bool {
        majorVersion >= 14
    }

    /// USB/Thunderbolt "Allow accessories to connect" Secure Enclave control applies to Apple Silicon Macs on macOS 13+.
    public var supportsUSBAccessoryPrompt: Bool {
        isAppleSilicon && majorVersion >= 13
    }
}

/// Low-level macOS inspection helpers: OS metadata, Full Disk Access probing,
/// WAL-safe SQLite reading, plist parsing, and `defaults` command builders.
public enum SystemInfo {
    public static func macOSVersion(runner: CommandExecuting = LiveCommandRunner()) -> String {
        let ver = runner.run("/usr/bin/sw_vers", ["-productVersion"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let build = runner.run("/usr/bin/sw_vers", ["-buildVersion"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if ver.isEmpty {
            return ProcessInfo.processInfo.operatingSystemVersionString
        }
        return build.isEmpty ? "macOS \(ver)" : "macOS \(ver) (\(build))"
    }

    public static func architecture(runner: CommandExecuting = LiveCommandRunner()) -> String {
        let arch = runner.run("/usr/bin/uname", ["-m"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return arch.isEmpty ? "unknown" : arch
    }

    /// Probes whether the current process has Full Disk Access by performing a real read
    /// of the system or user TCC database (including WAL-safe snapshot reading).
    public static func hasFullDiskAccess() -> Bool {
        let systemTCC = "/Library/Application Support/com.apple.TCC/TCC.db"
        let userTCC = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/com.apple.TCC/TCC.db").path

        return canOpenSQLiteReadOnly(at: systemTCC) || canOpenSQLiteReadOnly(at: userTCC)
    }

    /// Opens a potentially WAL-mode, SIP-protected SQLite database safely for reading.
    ///
    /// Why we copy to a private temporary directory first:
    /// macOS's `TCC.db` uses SQLite WAL mode (`TCC.db-wal` / `TCC.db-shm`). Even when an app has
    /// Full Disk Access, macOS forbids writing or creating `-shm` files inside `com.apple.TCC/`,
    /// causing `SQLITE_OPEN_READONLY` directly against the live path to fail or miss uncheckpointed
    /// WAL rows. Copying `TCC.db` + `-wal` + `-shm` to a private `0700` temp directory lets SQLite
    /// cleanly replay the WAL and read 100% up-to-date permissions without ever touching or locking `tccd`.
    public static func withSQLiteReadOnly<T>(at path: String, _ body: (OpaquePointer) -> T?) -> T? {
        let fm = FileManager.default
        let expanded = (path as NSString).expandingTildeInPath
        guard fm.fileExists(atPath: expanded) else { return nil }

        // Strategy 1: Snapshot TCC.db (+ -wal / -shm) into a private 0700 temp folder.
        let tempDir = fm.temporaryDirectory.appendingPathComponent("maccinate-sql-\(UUID().uuidString)")
        if (try? fm.createDirectory(at: tempDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])) != nil {
            defer { try? fm.removeItem(at: tempDir) }
            let baseName = (expanded as NSString).lastPathComponent
            let destDB = tempDir.appendingPathComponent(baseName)
            if (try? fm.copyItem(atPath: expanded, toPath: destDB.path)) != nil {
                for suffix in ["-wal", "-shm"] {
                    let srcSidecar = expanded + suffix
                    if fm.fileExists(atPath: srcSidecar) {
                        try? fm.copyItem(atPath: srcSidecar, toPath: destDB.path + suffix)
                    }
                }
                var db: OpaquePointer?
                // Opening our private temp copy read-write lets SQLite replay any copied -wal safely.
                if sqlite3_open_v2(destDB.path, &db, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, let db {
                    defer { sqlite3_close(db) }
                    if let result = body(db) {
                        return result
                    }
                } else if db != nil {
                    sqlite3_close(db)
                }
            }
        }

        // Strategy 2: Fallback to direct URI immutable read-only open (never writes -shm).
        var db: OpaquePointer?
        let escaped = expanded.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? expanded
        let uri = "file:\(escaped)?mode=ro&immutable=1"
        guard sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil) == SQLITE_OK, let db else {
            if db != nil { sqlite3_close(db) }
            return nil
        }
        defer { sqlite3_close(db) }
        return body(db)
    }

    public static func canOpenSQLiteReadOnly(at path: String) -> Bool {
        let ok: Bool? = withSQLiteReadOnly(at: path) { db in
            var stmt: OpaquePointer?
            let prep = sqlite3_prepare_v2(db, "SELECT count(*) FROM access LIMIT 1;", -1, &stmt, nil)
            defer { if stmt != nil { sqlite3_finalize(stmt) } }
            return prep == SQLITE_OK
        }
        return ok ?? false
    }

    public static func readPlistDictionary(at path: String) -> [String: Any]? {
        let expanded = (path as NSString).expandingTildeInPath
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: expanded)) else {
            return nil
        }
        return (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any]
    }

    public static func readDefaultsBool(domain: String, key: String, runner: CommandExecuting) -> Bool? {
        let out = runner.run("/usr/bin/defaults", ["read", domain, key])
        guard out.succeeded else { return nil }
        let val = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if val == "1" || val == "true" || val == "yes" { return true }
        if val == "0" || val == "false" || val == "no" { return false }
        return nil
    }

    public static func readDefaultsInt(domain: String, key: String, runner: CommandExecuting) -> Int? {
        let out = runner.run("/usr/bin/defaults", ["read", domain, key])
        guard out.succeeded else { return nil }
        return Int(out.stdout.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    public static func readDefaultsString(domain: String, key: String, runner: CommandExecuting) -> String? {
        let out = runner.run("/usr/bin/defaults", ["read", domain, key])
        guard out.succeeded else { return nil }
        let val = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return val.isEmpty ? nil : val
    }

    public static func defaultsBoolCommand(
        domain: String,
        key: String,
        value: Bool,
        requiresAdmin: Bool = false
    ) -> FixCommandSpec {
        FixCommandSpec(
            executable: "/usr/bin/defaults",
            arguments: ["write", domain, key, "-bool", value ? "true" : "false"],
            requiresAdmin: requiresAdmin
        )
    }

    public static func defaultsIntCommand(
        domain: String,
        key: String,
        value: Int,
        requiresAdmin: Bool = false
    ) -> FixCommandSpec {
        FixCommandSpec(
            executable: "/usr/bin/defaults",
            arguments: ["write", domain, key, "-int", String(value)],
            requiresAdmin: requiresAdmin
        )
    }

    public static func defaultsStringCommand(
        domain: String,
        key: String,
        value: String,
        requiresAdmin: Bool = false
    ) -> FixCommandSpec {
        FixCommandSpec(
            executable: "/usr/bin/defaults",
            arguments: ["write", domain, key, "-string", value],
            requiresAdmin: requiresAdmin
        )
    }

    public static func defaultsDeleteCommand(
        domain: String,
        key: String,
        requiresAdmin: Bool = false
    ) -> FixCommandSpec {
        FixCommandSpec(
            executable: "/usr/bin/defaults",
            arguments: ["delete", domain, key],
            requiresAdmin: requiresAdmin
        )
    }
}
