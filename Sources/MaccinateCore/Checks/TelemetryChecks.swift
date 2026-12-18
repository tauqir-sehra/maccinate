import Foundation

/// Audits macOS diagnostic telemetry, crash dump submission prompts, and Apple Personalized Advertising.
///
/// Covers:
/// - `telemetry.diagnostics`: System & third-party developer analytics (`DiagnosticMessagesHistory.plist` & `SubmitDiagInfo`)
/// - `telemetry.personalized_ads`: Apple ad targeting (`com.apple.AdLib → allowApplePersonalizedAdvertising`)
/// - `telemetry.crash_reporter`: CrashReporter auto-upload dialog (`com.apple.CrashReporter → DialogType`)
public enum TelemetryChecks {
    public static func runAll(runner: CommandExecuting) -> [CheckFinding] {
        [
            checkDiagnosticsTelemetry(runner: runner),
            checkPersonalizedAds(runner: runner),
            checkCrashReporter(runner: runner)
        ]
    }

    /// Reads both the modern `DiagnosticMessagesHistory.plist` (`AutoSubmit`, `ThirdPartyDataSubmit`)
    /// and legacy `com.apple.SubmitDiagInfo` (`AutoSubmit`) so fixes cover macOS 13 through 27+.
    public static func checkDiagnosticsTelemetry(runner: CommandExecuting) -> CheckFinding {
        let diagPlist = "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist"
        let autoSubmit = SystemInfo.readDefaultsBool(domain: diagPlist, key: "AutoSubmit", runner: runner) ?? false
        let thirdParty = SystemInfo.readDefaultsBool(domain: diagPlist, key: "ThirdPartyDataSubmit", runner: runner) ?? false
        let legacySubmit = SystemInfo.readDefaultsBool(domain: "/Library/Preferences/com.apple.SubmitDiagInfo", key: "AutoSubmit", runner: runner) ?? false

        let exposed = autoSubmit || thirdParty || legacySubmit

        return CheckFinding(
            id: "telemetry.diagnostics",
            title: "Share Mac Analytics & App Developer Telemetry",
            category: .telemetry,
            severity: .medium,
            axis: .privacy,
            status: exposed ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: exposed
                ? "Sharing enabled (AutoSubmit=\(autoSubmit), ThirdParty=\(thirdParty))"
                : "Disabled (AutoSubmit=false, ThirdParty=false)",
            recommendedValue: "Disabled",
            threatExplanation: "macOS periodically bundles diagnostic logs, app crash traces, hardware identifiers, and usage patterns and uploads them to Apple and third-party app developers.",
            usabilityTradeoff: "None. Your Mac functions identically with diagnostic uploads disabled.",
            details: [
                "DiagnosticMessagesHistory AutoSubmit: \(autoSubmit)",
                "DiagnosticMessagesHistory ThirdPartyDataSubmit: \(thirdParty)",
                "Legacy SubmitDiagInfo AutoSubmit: \(legacySubmit)"
            ],
            settingsURL: SystemSettingsURL.analytics,
            settingsButtonLabel: "Open Analytics & Improvements",
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: diagPlist, key: "AutoSubmit", value: false, requiresAdmin: true),
                SystemInfo.defaultsBoolCommand(domain: diagPlist, key: "ThirdPartyDataSubmit", value: false, requiresAdmin: true),
                SystemInfo.defaultsBoolCommand(domain: "/Library/Preferences/com.apple.SubmitDiagInfo", key: "AutoSubmit", value: false, requiresAdmin: true)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: diagPlist, key: "AutoSubmit", value: autoSubmit, requiresAdmin: true),
                SystemInfo.defaultsBoolCommand(domain: diagPlist, key: "ThirdPartyDataSubmit", value: thirdParty, requiresAdmin: true)
            ],
            undoDescription: "Restore previous Mac Analytics sharing flags"
        )
    }

    /// Reads `com.apple.AdLib → allowApplePersonalizedAdvertising` (defaults to `true` when unset).
    public static func checkPersonalizedAds(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.AdLib"
        let key = "allowApplePersonalizedAdvertising"
        let enabled = SystemInfo.readDefaultsBool(domain: domain, key: key, runner: runner) ?? true

        return CheckFinding(
            id: "telemetry.personalized_ads",
            title: "Apple Personalized Advertising",
            category: .telemetry,
            severity: .low,
            axis: .privacy,
            status: enabled ? .exposed : .hardened,
            fixMode: .autoUser,
            safeForBatchFix: true,
            currentValue: enabled ? "Enabled (Personalized Ads allowed)" : "Disabled",
            recommendedValue: "Disabled",
            threatExplanation: "Uses your App Store, Apple News, and Stocks activity plus account demographics to build an advertising profile and target ads across Apple services.",
            usabilityTradeoff: "You may still see the same number of ads in App Store/News, but they will not be targeted to your personal profile.",
            details: [
                "Checked preference: \(domain) → \(key)"
            ],
            settingsURL: SystemSettingsURL.advertising,
            settingsButtonLabel: "Open Apple Advertising",
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: false)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: true)
            ],
            undoDescription: "Re-enable Apple Personalized Advertising"
        )
    }

    /// Reads `com.apple.CrashReporter → DialogType`. Setting `none` suppresses accidental one-click crash uploads.
    public static func checkCrashReporter(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.CrashReporter"
        let key = "DialogType"
        let current = SystemInfo.readDefaultsString(domain: domain, key: key, runner: runner)
        let hardened = (current?.lowercased() == "none")

        let undoCmds: [FixCommandSpec] = current.map {
            [SystemInfo.defaultsStringCommand(domain: domain, key: key, value: $0)]
        } ?? [SystemInfo.defaultsDeleteCommand(domain: domain, key: key)]

        return CheckFinding(
            id: "telemetry.crash_reporter",
            title: "Crash Reporter Auto-Prompt",
            category: .telemetry,
            severity: .low,
            axis: .privacy,
            status: hardened ? .hardened : .exposed,
            fixMode: .autoUser,
            safeForBatchFix: true,
            currentValue: current ?? "Default (shows crash-submission dialog)",
            recommendedValue: "none (suppresses crash submission prompts)",
            threatExplanation: "Crash reports can contain memory snippets, file paths, and active state when an app crashes. Suppressing prompts prevents accidental one-click upload of crash dumps to Apple.",
            usabilityTradeoff: "Crash logs are still saved locally in Console.app if you ever need them for troubleshooting.",
            details: ["Checked preference: \(domain) → \(key)"],
            fixCommands: [
                SystemInfo.defaultsStringCommand(domain: domain, key: key, value: "none")
            ],
            undoCommands: undoCmds,
            undoDescription: "Restore previous CrashReporter dialog setting"
        )
    }
}
