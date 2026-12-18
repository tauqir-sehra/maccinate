import Foundation

/// Audits built-in browser safety/telemetry, Apple Continuity features, and captive portal behavior.
///
/// Covers:
/// - `apps.safari_privacy`: Safari sandboxed plist (`AutoOpenSafeDownloads`, `SuppressSearchSuggestions`,
///   `UniversalSearchEnabled`, `PreloadTopHit`) — requires Full Disk Access to read/write programmatically
/// - `apps.handoff`: Handoff & Universal Clipboard BLE/iCloud sync (`com.apple.coreservices.useractivityd`)
/// - `apps.captive_portal`: Captive Network Assistant automatic popup on untrusted Wi-Fi (`com.apple.captive.control`)
public enum AppContinuityChecks {
    public static func runAll(runner: CommandExecuting, hasFDA: Bool? = nil) -> [CheckFinding] {
        let fda = hasFDA ?? SystemInfo.hasFullDiskAccess()
        return [
            checkSafariPrivacy(runner: runner, hasFDA: fda),
            checkHandoff(runner: runner),
            checkCaptivePortal(runner: runner)
        ]
    }

    /// Reads Safari's sandboxed container plist (`~/Library/Containers/com.apple.Safari/.../com.apple.Safari.plist`).
    /// When Full Disk Access is not granted, gracefully provides step-by-step manual Safari instructions instead of failing.
    public static func checkSafariPrivacy(runner: CommandExecuting, hasFDA: Bool) -> CheckFinding {
        let safariPlist = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari.plist").path

        guard hasFDA, let dict = SystemInfo.readPlistDictionary(at: safariPlist) else {
            return CheckFinding(
                id: "apps.safari_privacy",
                title: "Safari Privacy (Auto-Open Safe Files & Search Suggestions)",
                category: .appsContinuity,
                severity: .medium,
                axis: .both,
                status: hasFDA ? .manualReview : .needsFDA,
                fixMode: .guidedManual,
                currentValue: hasFDA
                    ? "Safari preferences not found yet (Safari may not have been launched)"
                    : "Needs Full Disk Access to check automatically (or review in Safari Settings)",
                recommendedValue: "Disable Auto-Open Safe Files, Search Suggestions, Universal Search & Preload Top Hit",
                threatExplanation: "Safari's 'Open safe files after downloading' can automatically unpack malicious archives, while Search Suggestions & Preload Top Hit send keystrokes and pre-fetch pages (with cookies/IP) before you press Enter.",
                usabilityTradeoff: "Disabling auto-open and live suggestions keeps browsing snappy while stopping speculative tracking and drive-by archive execution.",
                manualSteps: [
                    "Open Safari → Settings (Cmd+,).",
                    "In General: uncheck 'Open \"safe\" files after downloading'.",
                    "In Search: uncheck 'Include search engine suggestions', 'Include Safari Suggestions', and 'Preload Top Hit in the background'.",
                    "In Privacy: ensure 'Prevent cross-site tracking' and 'Hide IP address from trackers' are enabled.",
                    "Click 'Mark as Done' once finished (or enable Full Disk Access for maccinate to inspect automatically)."
                ]
            )
        }

        let autoOpen = (dict["AutoOpenSafeDownloads"] as? NSNumber)?.boolValue ?? true
        let suppressSearch = (dict["SuppressSearchSuggestions"] as? NSNumber)?.boolValue ?? false
        let universalSearch = (dict["UniversalSearchEnabled"] as? NSNumber)?.boolValue ?? true
        let preloadTop = (dict["PreloadTopHit"] as? NSNumber)?.boolValue ?? true

        var issues: [String] = []
        if autoOpen { issues.append("Auto-open 'safe' downloads is ON") }
        if !suppressSearch { issues.append("Search engine suggestions are ON") }
        if universalSearch { issues.append("Safari/Apple Universal Search suggestions are ON") }
        if preloadTop { issues.append("Preload Top Hit in background is ON") }

        let exposed = !issues.isEmpty
        let fixCmds = [
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "AutoOpenSafeDownloads", value: false),
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "SuppressSearchSuggestions", value: true),
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "UniversalSearchEnabled", value: false),
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "PreloadTopHit", value: false)
        ]
        let undoCmds = [
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "AutoOpenSafeDownloads", value: autoOpen),
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "SuppressSearchSuggestions", value: suppressSearch),
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "UniversalSearchEnabled", value: universalSearch),
            SystemInfo.defaultsBoolCommand(domain: safariPlist, key: "PreloadTopHit", value: preloadTop)
        ]

        return CheckFinding(
            id: "apps.safari_privacy",
            title: "Safari Privacy (Auto-Open Safe Files & Search Suggestions)",
            category: .appsContinuity,
            severity: .medium,
            axis: .both,
            status: exposed ? .exposed : .hardened,
            fixMode: .autoUser,
            safeForBatchFix: true,
            currentValue: exposed ? "\(issues.count) Safari privacy/safety setting(s) exposed" : "Hardened",
            recommendedValue: "Auto-open disabled; live search suggestions & preload disabled",
            threatExplanation: "Safari's auto-open feature can immediately extract malicious downloaded archives, and live search/preload features transmit what you type to search engines and Apple before you even press Enter.",
            usabilityTradeoff: "You simply double-click downloaded ZIPs yourself, and Safari stops leaking partial address-bar keystrokes. Close & reopen Safari after applying.",
            details: exposed ? issues : ["AutoOpenSafeDownloads=false, SuppressSearchSuggestions=true, UniversalSearchEnabled=false, PreloadTopHit=false"],
            fixCommands: fixCmds,
            undoCommands: undoCmds,
            undoDescription: "Restore previous Safari privacy preferences"
        )
    }

    /// Reads ByHost Handoff keys (`ActivityAdvertisingAllowed`, `ActivityReceivingAllowed`) via `defaults -currentHost`.
    /// Marked `.advisory` in Balanced mode and elevated in High-Risk mode.
    public static func checkHandoff(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.coreservices.useractivityd"
        let out = runner.run("/usr/bin/defaults", ["-currentHost", "read", domain, "ActivityAdvertisingAllowed"])
        let recOut = runner.run("/usr/bin/defaults", ["-currentHost", "read", domain, "ActivityReceivingAllowed"])

        let adv = out.succeeded ? (out.stdout.trimmingCharacters(in: .whitespacesAndNewlines) != "0") : true
        let rec = recOut.succeeded ? (recOut.stdout.trimmingCharacters(in: .whitespacesAndNewlines) != "0") : true
        let enabled = adv || rec

        return CheckFinding(
            id: "apps.handoff",
            title: "Handoff & Universal Clipboard (Continuity)",
            category: .appsContinuity,
            severity: .low,
            highRiskSeverity: .medium,
            axis: .privacy,
            status: enabled ? .advisory : .hardened,
            fixMode: .autoUser,
            safeForBatchFix: false,
            currentValue: enabled ? "Enabled (BLE advertising/receiving active)" : "Disabled",
            recommendedValue: "Optional (Disable if you don't use Handoff/Universal Clipboard or want minimal BLE broadcasts)",
            threatExplanation: "Handoff and Universal Clipboard broadcast Bluetooth Low Energy continuity state and sync copied clipboard contents (potentially including passwords or sensitive text) across nearby Apple devices signed into your account.",
            usabilityTradeoff: "Turning this off stops copy-paste between iPhone and Mac and Handoff app handovers.",
            details: [
                "ActivityAdvertisingAllowed: \(adv)",
                "ActivityReceivingAllowed: \(rec)"
            ],
            settingsURL: SystemSettingsURL.general,
            settingsButtonLabel: "Open AirDrop & Handoff",
            fixCommands: [
                FixCommandSpec(executable: "/usr/bin/defaults", arguments: ["-currentHost", "write", domain, "ActivityAdvertisingAllowed", "-bool", "false"]),
                FixCommandSpec(executable: "/usr/bin/defaults", arguments: ["-currentHost", "write", domain, "ActivityReceivingAllowed", "-bool", "false"])
            ],
            undoCommands: [
                FixCommandSpec(executable: "/usr/bin/defaults", arguments: ["-currentHost", "write", domain, "ActivityAdvertisingAllowed", "-bool", adv ? "true" : "false"]),
                FixCommandSpec(executable: "/usr/bin/defaults", arguments: ["-currentHost", "write", domain, "ActivityReceivingAllowed", "-bool", rec ? "true" : "false"])
            ],
            undoDescription: "Restore previous Handoff settings"
        )
    }

    /// Reads `/Library/Preferences/SystemConfiguration/com.apple.captive.control → Active`.
    /// Disabling prevents macOS from automatically opening a stripped-down WebKit popup on rogue Wi-Fi networks.
    public static func checkCaptivePortal(runner: CommandExecuting) -> CheckFinding {
        let domain = "/Library/Preferences/SystemConfiguration/com.apple.captive.control"
        let active = SystemInfo.readDefaultsBool(domain: domain, key: "Active", runner: runner) ?? true

        return CheckFinding(
            id: "apps.captive_portal",
            title: "Captive Portal Auto-Popup (Captive Network Assistant)",
            category: .appsContinuity,
            severity: .low,
            axis: .security,
            status: active ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: false,
            currentValue: active ? "Enabled (default)" : "Disabled",
            recommendedValue: "Optional (Disable to prevent automatic untrusted Wi-Fi login popups)",
            threatExplanation: "Captive Network Assistant automatically loads unauthenticated web login pages on rogue or public Wi-Fi networks using a stripped-down WebKit view before your browser protections apply.",
            usabilityTradeoff: "If disabled, when joining hotel or airplane Wi-Fi you simply open Safari manually to sign into the captive portal.",
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: "Active", value: false, requiresAdmin: true)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: "Active", value: true, requiresAdmin: true)
            ],
            undoDescription: "Re-enable Captive Portal Auto-Popup"
        )
    }
}
