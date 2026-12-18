import AppKit
import Foundation
import SQLite3

/// A single active permission grant parsed from macOS's TCC (`Transparency, Consent, and Control`) database.
public struct TCCGrant: Hashable, Sendable {
    public let service: String
    public let client: String
    public let authValue: Int32

    public init(service: String, client: String, authValue: Int32) {
        self.service = service
        self.client = client
        self.authValue = authValue
    }
}

/// Audits macOS Transparency, Consent, and Control (TCC) app permissions and Location Services.
///
/// How macOS stores TCC permissions:
/// - System-wide grants (Full Disk Access, Screen Recording, Accessibility, Input Monitoring) live in
///   `/Library/Application Support/com.apple.TCC/TCC.db`.
/// - Per-user grants (Camera, Microphone, Contacts, Photos, Calendar, Reminders, Bluetooth, Desktop/
///   Documents/Downloads folders) live in `~/Library/Application Support/com.apple.TCC/TCC.db`.
/// - Both databases use SQLite WAL mode and are protected by Full Disk Access; we read a private
///   WAL-safe snapshot of BOTH databases and merge results so nothing is missed across macOS 13–27+.
public enum TCCChecks {
    public static func runAll(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current(),
        systemTCCPath: String = "/Library/Application Support/com.apple.TCC/TCC.db",
        userTCCPath: String? = nil,
        hasFDA: Bool? = nil
    ) -> [CheckFinding] {
        let resolvedUserTCC = userTCCPath ?? FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/com.apple.TCC/TCC.db").path
        let fda = hasFDA ?? SystemInfo.hasFullDiskAccess()

        return [
            checkFullDiskAccessAudit(systemTCCPath: systemTCCPath, userTCCPath: resolvedUserTCC, hasFDA: fda),
            checkHighPrivilegeTCC(systemTCCPath: systemTCCPath, userTCCPath: resolvedUserTCC, hasFDA: fda),
            checkSensorTCC(userTCCPath: resolvedUserTCC, systemTCCPath: systemTCCPath, hasFDA: fda),
            checkLocationServices(runner: runner, hasFDA: fda),
            checkLocalNetworkAccess(environment: environment)
        ]
    }

    /// Queries granted clients from a single `TCC.db` using the WAL-safe snapshot reader.
    ///
    /// Supports both modern macOS schemas (`auth_value`: 2 = Allowed, 3 = Limited, 4 = Add-Only)
    /// and older schemas (`allowed = 1`) for broad macOS version compatibility.
    public static func queryGrantedClients(dbPath: String, services: [String]) -> [TCCGrant]? {
        SystemInfo.withSQLiteReadOnly(at: dbPath) { db in
            // Detect whether this TCC.db uses `auth_value` (macOS 10.15+) or legacy `allowed`.
            let hasAuthValue = tableHasColumn(db: db, table: "access", column: "auth_value")
            let authColumn = hasAuthValue ? "auth_value" : "allowed"
            let allowedCondition = hasAuthValue ? "auth_value IN (2, 3, 4)" : "allowed = 1"

            let placeholders = services.map { _ in "?" }.joined(separator: ",")
            let sql = "SELECT service, client, \(authColumn) FROM access WHERE \(allowedCondition) AND service IN (\(placeholders)) ORDER BY service, client;"

            var stmt: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else {
                return nil
            }
            defer { sqlite3_finalize(stmt) }

            let SQLITE_TRANSIENT = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
            for (idx, svc) in services.enumerated() {
                sqlite3_bind_text(stmt, Int32(idx + 1), svc, -1, SQLITE_TRANSIENT)
            }

            var grants: [TCCGrant] = []
            while sqlite3_step(stmt) == SQLITE_ROW {
                let serviceStr = sqlite3_column_text(stmt, 0).map { String(cString: $0) } ?? ""
                let clientStr = sqlite3_column_text(stmt, 1).map { String(cString: $0) } ?? ""
                let authVal = sqlite3_column_int(stmt, 2)
                grants.append(TCCGrant(service: serviceStr, client: clientStr, authValue: authVal))
            }
            return grants
        }
    }

    /// Queries both the user and system TCC databases and merges/deduplicates the granted rows.
    /// Returns `nil` only if neither database could be read.
    public static func queryCombinedGrants(paths: [String], services: [String]) -> [TCCGrant]? {
        var anyReadable = false
        var seen = Set<String>()
        var merged: [TCCGrant] = []

        for path in paths {
            if let rows = queryGrantedClients(dbPath: path, services: services) {
                anyReadable = true
                for row in rows {
                    let key = "\(row.service)|\(row.client)"
                    if seen.insert(key).inserted {
                        merged.append(row)
                    }
                }
            }
        }
        return anyReadable ? merged : nil
    }

    private static func tableHasColumn(db: OpaquePointer, table: String, column: String) -> Bool {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table));", -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return true
        }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let namePtr = sqlite3_column_text(stmt, 1), String(cString: namePtr) == column {
                return true
            }
        }
        return false
    }

    /// Resolves a bundle identifier (e.g. `us.zoom.xos`) or binary path into a friendly display name
    /// when the app is installed on this Mac, falling back gracefully to the raw identifier.
    public static func friendlyClientName(_ client: String) -> String {
        if client.hasPrefix("/") {
            let base = (client as NSString).lastPathComponent
            return "\(base) (\(client))"
        }
        if let appURL = NSWorkspace.shared.urlForApplication(withBundleIdentifier: client) {
            let appName = appURL.deletingPathExtension().lastPathComponent
            if appName.lowercased() != client.lowercased() {
                return "\(appName) (\(client))"
            }
        }
        return client
    }

    /// Audits `kTCCServiceSystemPolicyAllFiles` (Full Disk Access) across system & user TCC databases.
    public static func checkFullDiskAccessAudit(
        systemTCCPath: String,
        userTCCPath: String? = nil,
        hasFDA: Bool
    ) -> CheckFinding {
        let paths = [systemTCCPath, userTCCPath].compactMap { $0 }
        guard hasFDA, let grants = queryCombinedGrants(paths: paths, services: ["kTCCServiceSystemPolicyAllFiles"]) else {
            return CheckFinding(
                id: "tcc.full_disk_access",
                title: "Full Disk Access App Audit",
                category: .permissions,
                severity: .high,
                axis: .both,
                status: .needsFDA,
                fixMode: .guidedManual,
                currentValue: "Needs Full Disk Access to list apps automatically (or review manually in Settings)",
                recommendedValue: "Only strictly trusted backup or security apps should hold Full Disk Access",
                threatExplanation: "Any app with Full Disk Access can silently read your Mail, Messages, Safari history, and other apps' private files—bypassing macOS per-folder privacy prompts.",
                usabilityTradeoff: "Allowing Full Disk Access for Maccinate lets it list every other app with this permission automatically. Prefer not to grant it? You can still review the list manually in System Settings.",
                details: [
                    "macOS protects its app-permissions database so only apps you approve in Full Disk Access can inspect it."
                ],
                manualSteps: [
                    "Click 'Open Full Disk Access' below.",
                    "Review every app toggled On and turn Off any app you no longer use or trust.",
                    "Optionally toggle Maccinate On so it can list these apps automatically, then click Check Again (or click 'Mark as Done' if you reviewed them manually)."
                ],
                settingsURL: SystemSettingsURL.fullDiskAccess,
                settingsButtonLabel: "Open Full Disk Access"
            )
        }

        let clients = grants.map(\.client)
        let broadShells = clients.filter {
            let lower = $0.lowercased()
            return lower.contains("terminal") || lower.contains("iterm") || lower.contains("warp") || lower.contains("alacritty") || lower.contains("kitty") || lower.contains("ghostty")
        }

        let nonSelfClients = clients.filter { !$0.lowercased().contains("maccinate") }
        let status: CheckStatus
        if !broadShells.isEmpty || nonSelfClients.count > 4 {
            status = .exposed
        } else if nonSelfClients.isEmpty {
            status = .hardened
        } else {
            status = .manualReview
        }

        var details = clients.isEmpty
            ? ["No third-party apps currently hold Full Disk Access."]
            : clients.map { "Granted: \(friendlyClientName($0))" }
        if !broadShells.isEmpty {
            details.insert("Note: A command-line shell app (\(broadShells.map(friendlyClientName).joined(separator: ", "))) has Full Disk Access, which extends to any script run inside it.", at: 0)
        }

        return CheckFinding(
            id: "tcc.full_disk_access",
            title: "Full Disk Access App Audit",
            category: .permissions,
            severity: .high,
            axis: .both,
            status: status,
            fixMode: .guidedManual,
            currentValue: "\(clients.count) app(s) granted Full Disk Access",
            recommendedValue: "Minimal set of essential, trusted apps",
            threatExplanation: "Full Disk Access bypasses macOS per-folder privacy walls. Any over-privileged or compromised app on this list can read your Mail, Messages, Safari data, and private keys silently.",
            usabilityTradeoff: "Revoking Full Disk Access from apps that don't truly need it keeps everyday macOS usage completely intact.",
            details: details,
            manualSteps: [
                "Review the list of granted apps below.",
                "Click 'Open Full Disk Access' and toggle Off any app that doesn't truly need disk-wide access.",
                "Return here and click Check Again (or 'Mark as Done' once you're happy with the list)."
            ],
            settingsURL: SystemSettingsURL.fullDiskAccess,
            settingsButtonLabel: "Open Full Disk Access"
        )
    }

    /// Audits high-privilege control/capture permissions: Screen Recording, System Audio Recording,
    /// Accessibility, and Input Monitoring.
    public static func checkHighPrivilegeTCC(
        systemTCCPath: String,
        userTCCPath: String? = nil,
        hasFDA: Bool
    ) -> CheckFinding {
        let services = [
            "kTCCServiceScreenCapture",
            "kTCCServiceAudioCapture",
            "kTCCServiceAccessibility",
            "kTCCServiceListenEvent"
        ]
        let paths = [systemTCCPath, userTCCPath].compactMap { $0 }
        guard hasFDA, let grants = queryCombinedGrants(paths: paths, services: services) else {
            return CheckFinding(
                id: "tcc.screen_accessibility",
                title: "Screen Recording, Accessibility & Input Monitoring",
                category: .permissions,
                severity: .high,
                axis: .both,
                status: .needsFDA,
                fixMode: .guidedManual,
                currentValue: "Needs Full Disk Access to list apps automatically (or review in Settings)",
                recommendedValue: "Only actively used, trusted apps",
                threatExplanation: "Accessibility and Input Monitoring let apps observe keystrokes (including passwords) and simulate clicks; Screen Recording lets apps capture everything shown on your display.",
                usabilityTradeoff: "Only keep these enabled for apps you actively trust (e.g., video conferencing for screen sharing or window managers).",
                manualSteps: [
                    "Click 'Open Screen Recording' below and review Screen & System Audio Recording, Accessibility, and Input Monitoring under Privacy & Security.",
                    "Toggle Off any app you no longer use, then click 'Mark as Done' (or enable Full Disk Access for Maccinate to inspect automatically)."
                ],
                settingsURL: SystemSettingsURL.screenRecording,
                settingsButtonLabel: "Open Screen Recording"
            )
        }

        let readableName: (String) -> String = { svc in
            switch svc {
            case "kTCCServiceScreenCapture": return "Screen Recording"
            case "kTCCServiceAudioCapture": return "System Audio"
            case "kTCCServiceAccessibility": return "Accessibility"
            case "kTCCServiceListenEvent": return "Input Monitoring"
            default: return svc
            }
        }

        let details = grants.isEmpty
            ? ["No apps currently granted Screen Recording, System Audio, Accessibility, or Input Monitoring."]
            : grants.map { "[\(readableName($0.service))] \(friendlyClientName($0.client))" }

        let status: CheckStatus = grants.isEmpty ? .hardened : (grants.count >= 5 ? .exposed : .manualReview)

        return CheckFinding(
            id: "tcc.screen_accessibility",
            title: "Screen Recording, Accessibility & Input Monitoring",
            category: .permissions,
            severity: .high,
            axis: .both,
            status: status,
            fixMode: .guidedManual,
            currentValue: "\(grants.count) high-privilege permission grant(s) found",
            recommendedValue: "Only actively used, trusted apps",
            threatExplanation: "Screen Recording exposes passwords, banking tabs, and private chats; Accessibility and Input Monitoring can log keystrokes or click system prompts automatically.",
            usabilityTradeoff: "Revoking unused grants never hurts macOS; if a trusted app needs screen sharing later, macOS simply prompts you again.",
            details: details,
            manualSteps: [
                "Review the granted apps listed below.",
                "Open System Settings → Privacy & Security → Screen & System Audio Recording, Accessibility, and Input Monitoring.",
                "Toggle Off any app you no longer use or recognize, then click Check Again (or 'Mark as Done' once reviewed)."
            ],
            settingsURL: SystemSettingsURL.accessibility,
            settingsButtonLabel: "Open Accessibility Settings"
        )
    }

    /// Audits personal sensor and private-folder permissions across BOTH user and system `TCC.db` files:
    /// Camera, Microphone, Contacts, Photos, Calendar, Reminders, Bluetooth, and Desktop/Documents/Downloads/Volumes.
    public static func checkSensorTCC(
        userTCCPath: String,
        systemTCCPath: String = "/Library/Application Support/com.apple.TCC/TCC.db",
        hasFDA: Bool
    ) -> CheckFinding {
        let services = [
            "kTCCServiceCamera",
            "kTCCServiceMicrophone",
            "kTCCServiceAddressBook",
            "kTCCServicePhotos",
            "kTCCServicePhotosAdd",
            "kTCCServiceCalendar",
            "kTCCServiceReminders",
            "kTCCServiceBluetoothAlways",
            "kTCCServiceSystemPolicyDesktopFolder",
            "kTCCServiceSystemPolicyDocumentsFolder",
            "kTCCServiceSystemPolicyDownloadsFolder",
            "kTCCServiceSystemPolicyRemovableVolumes",
            "kTCCServiceSystemPolicyNetworkVolumes"
        ]

        guard hasFDA, let grants = queryCombinedGrants(paths: [userTCCPath, systemTCCPath], services: services) else {
            return CheckFinding(
                id: "tcc.sensors_files",
                title: "Camera, Microphone, Contacts, Photos & Folder Access",
                category: .permissions,
                severity: .medium,
                axis: .privacy,
                status: .needsFDA,
                fixMode: .guidedManual,
                currentValue: "Needs Full Disk Access to list apps automatically (or review in Settings)",
                recommendedValue: "Periodically revoke apps that no longer need camera, mic, or personal folder access",
                threatExplanation: "Apps granted Camera, Microphone, Contacts, Photos, Bluetooth, or Desktop/Documents access retain that permission indefinitely unless revoked.",
                usabilityTradeoff: "Revoking old permissions only means macOS will ask you again if you ever use that feature.",
                manualSteps: [
                    "Click 'Open Camera Permissions' below (and check Microphone, Contacts, Photos, and Files & Folders in Privacy & Security).",
                    "Toggle Off any app you no longer use, then click 'Mark as Done'."
                ],
                settingsURL: SystemSettingsURL.camera,
                settingsButtonLabel: "Open Camera Permissions"
            )
        }

        let label: (String) -> String = { svc in
            switch svc {
            case "kTCCServiceCamera": return "Camera"
            case "kTCCServiceMicrophone": return "Microphone"
            case "kTCCServiceAddressBook": return "Contacts"
            case "kTCCServicePhotos": return "Photos"
            case "kTCCServicePhotosAdd": return "Photos (Add Only)"
            case "kTCCServiceCalendar": return "Calendar"
            case "kTCCServiceReminders": return "Reminders"
            case "kTCCServiceBluetoothAlways": return "Bluetooth"
            case "kTCCServiceSystemPolicyDesktopFolder": return "Desktop Folder"
            case "kTCCServiceSystemPolicyDocumentsFolder": return "Documents Folder"
            case "kTCCServiceSystemPolicyDownloadsFolder": return "Downloads Folder"
            case "kTCCServiceSystemPolicyRemovableVolumes": return "Removable Volumes"
            case "kTCCServiceSystemPolicyNetworkVolumes": return "Network Volumes"
            default: return svc
            }
        }

        // Group counts by category for an at-a-glance summary, followed by every granted app.
        var details: [String] = []
        if grants.isEmpty {
            details = ["No apps currently have Camera, Microphone, Contacts, Photos, Calendar, Bluetooth, or personal folder grants."]
        } else {
            let grouped = Dictionary(grouping: grants, by: { label($0.service) })
            for categoryName in grouped.keys.sorted() {
                if let entries = grouped[categoryName] {
                    details.append("\(categoryName) (\(entries.count)):")
                    for entry in entries {
                        let scope = entry.authValue == 3 ? " [Limited]" : ""
                        details.append("  • \(friendlyClientName(entry.client))\(scope)")
                    }
                }
            }
        }

        let uniqueApps = Set(grants.map(\.client)).count
        return CheckFinding(
            id: "tcc.sensors_files",
            title: "Camera, Microphone, Contacts, Photos & Folder Access",
            category: .permissions,
            severity: .medium,
            axis: .privacy,
            status: grants.isEmpty ? .hardened : .manualReview,
            fixMode: .guidedManual,
            currentValue: grants.isEmpty
                ? "No active sensor or personal-folder grants"
                : "\(grants.count) permission(s) across \(uniqueApps) app(s)",
            recommendedValue: "Revoke apps that no longer need camera, mic, or folder access",
            threatExplanation: "Accumulated permissions allow background apps or compromised updaters to access personal documents, contacts, or sensors silently.",
            usabilityTradeoff: "None—trusted apps can be re-authorized anytime.",
            details: details,
            manualSteps: [
                "Inspect the grouped app list below for anything you no longer use.",
                "Click 'Open Privacy & Security' to revoke unneeded Camera, Microphone, Contacts, Photos, Bluetooth, or Files & Folders access.",
                "Click Check Again (or 'Mark as Done' once you've reviewed the list)."
            ],
            settingsURL: SystemSettingsURL.privacySecurity,
            settingsButtonLabel: "Open Privacy & Security"
        )
    }

    /// Checks global Location Services status from `locationd`'s ByHost preferences (when readable)
    /// and guides users to review per-app location grants and System Services (Significant Locations).
    public static func checkLocationServices(runner: CommandExecuting, hasFDA: Bool) -> CheckFinding {
        let dir = "/var/db/locationd/Library/Preferences/ByHost"
        var locationEnabled: Bool?
        if let files = try? FileManager.default.contentsOfDirectory(atPath: dir),
           let plistFile = files.first(where: { $0.hasPrefix("com.apple.locationd.") && $0.hasSuffix(".plist") }) {
            let fullPath = "\(dir)/\(plistFile)"
            if let dict = SystemInfo.readPlistDictionary(at: fullPath),
               let val = dict["LocationServicesEnabled"] as? NSNumber {
                locationEnabled = val.boolValue
            }
        }

        if locationEnabled == nil {
            let out = runner.run("/usr/bin/defaults", ["read", "/var/db/locationd/Library/Preferences/ByHost/com.apple.locationd", "LocationServicesEnabled"])
            if out.succeeded {
                let s = out.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                if s == "1" { locationEnabled = true }
                if s == "0" { locationEnabled = false }
            }
        }

        let status: CheckStatus
        let current: String
        switch locationEnabled {
        case .some(false):
            status = .hardened
            current = "Disabled globally"
        case .some(true):
            status = .manualReview
            current = "Enabled globally — review per-app & Significant Locations"
        case nil:
            status = hasFDA ? .manualReview : .needsFDA
            current = "Protected by locationd — review in System Settings"
        }

        return CheckFinding(
            id: "tcc.location_services",
            title: "Location Services & Significant Locations",
            category: .permissions,
            severity: .medium,
            highRiskSeverity: .high,
            axis: .privacy,
            status: status,
            fixMode: .guidedManual,
            currentValue: current,
            recommendedValue: "Restrict to essential apps and turn off Significant Locations & System Services analytics",
            threatExplanation: "Location Services triangulates your precise physical location using nearby Wi-Fi networks. Even when individual apps are off, 'System Services' can track Significant Locations, Location-Based Suggestions, and Product Improvement.",
            usabilityTradeoff: "Turning off Location Services globally disables Find My location reporting and automatic timezone updates; restricting per-app + System Services keeps Find My working while cutting tracking.",
            details: [
                "Also inspect System Services → Details inside Location Services for: Significant Locations, Suggestions & Search, Networking & Wireless, and Analytics."
            ],
            manualSteps: [
                "Click 'Open Location Services' below.",
                "Disable Location Services globally, OR toggle Off any apps that don't need your location.",
                "Scroll to the bottom, click System Services → Details…, and turn Off 'Significant Locations' and 'Suggestions & Search'.",
                "Click Check Again (or 'Mark as Done' once reviewed)."
            ],
            settingsURL: SystemSettingsURL.locationServices,
            settingsButtonLabel: "Open Location Services"
        )
    }

    /// Guides review of macOS 15+ Local Network Access permissions.
    /// On macOS 13–14, notes cleanly that the Local Network privacy gate was added in macOS 15 Sequoia.
    public static func checkLocalNetworkAccess(environment: MacOSEnvironment = .current()) -> CheckFinding {
        if !environment.supportsLocalNetworkTCC {
            return CheckFinding(
                id: "tcc.local_network",
                title: "Local Network Access Permissions",
                category: .permissions,
                severity: .low,
                axis: .privacy,
                status: .advisory,
                fixMode: .advisoryOnly,
                currentValue: "Not applicable on macOS \(environment.majorVersion) (introduced in macOS 15 Sequoia)",
                recommendedValue: "Available on macOS 15+",
                threatExplanation: "macOS 15 Sequoia added per-app Local Network permissions to prevent apps from scanning your home or office Wi-Fi devices.",
                usabilityTradeoff: "Upgrading to macOS 15+ enables this protection automatically."
            )
        }

        return CheckFinding(
            id: "tcc.local_network",
            title: "Local Network Access Permissions",
            category: .permissions,
            severity: .medium,
            axis: .privacy,
            status: .manualReview,
            fixMode: .guidedManual,
            currentValue: "Managed by macOS Network Extension policy (review in Settings)",
            recommendedValue: "Only allow apps that genuinely talk to LAN devices (printers, smart home, dev tools)",
            threatExplanation: "Apps with Local Network permission can scan your home or office Wi-Fi to fingerprint connected devices (smart TVs, phones, NAS boxes, routers) for tracking or lateral attacks.",
            usabilityTradeoff: "Revoking Local Network access from unrelated apps does not affect their normal internet access.",
            manualSteps: [
                "Click 'Open Local Network' below.",
                "Toggle Off any app that has no reason to communicate with other devices on your Wi-Fi/LAN.",
                "Click 'Mark as Done' once you've reviewed the list."
            ],
            settingsURL: SystemSettingsURL.localNetwork,
            settingsButtonLabel: "Open Local Network"
        )
    }
}
