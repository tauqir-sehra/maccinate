import Foundation

/// Audits Apple's search, assistant, and AI privacy surfaces across macOS 13–27+.
///
/// Covers:
/// - `ai.spotlight_improve_search`: Spotlight "Help Apple Improve Search" (`Search Queries Data Sharing Status`)
/// - `ai.siri_data_sharing`: "Improve Siri & Dictation" audio/transcript retention (`Siri Data Sharing Opt-In Status`)
/// - `ai.siri_enabled`: Global Ask Siri toggle (`Assistant Enabled`)
/// - `ai.spotlight_suggestions`: Live Look Up / Parsec internet query streaming (`LookupSuggestionsDisabled`)
/// - `ai.apple_intelligence`: Apple Intelligence opt-in (`com.apple.CloudSubscriptionFeatures.optIn`, macOS 15.1+ Apple Silicon)
/// - `ai.apple_intelligence_report`: Apple Intelligence Report activity log retention (macOS 15.1+ Apple Silicon)
/// - `ai.third_party_extensions`: External AI handoffs such as ChatGPT (macOS 15.2+ Apple Silicon)
public enum AISiriSearchChecks {
    public static func runAll(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current()
    ) -> [CheckFinding] {
        [
            checkSpotlightImproveSearch(runner: runner),
            checkSiriDataSharing(runner: runner),
            checkSiriEnabled(runner: runner),
            checkSpotlightSuggestions(runner: runner),
            checkAppleIntelligenceOptIn(runner: runner, environment: environment),
            checkAppleIntelligenceReport(runner: runner, environment: environment),
            checkAppleIntelligenceExtensions(runner: runner, environment: environment)
        ]
    }

    /// Checks `com.apple.assistant.support → "Search Queries Data Sharing Status"`.
    /// Apple encodes explicit opt-out as integer `2` (`1` = opted in; unset defaults to onboarding choice).
    public static func checkSpotlightImproveSearch(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.assistant.support"
        let key = "Search Queries Data Sharing Status"
        let statusVal = SystemInfo.readDefaultsInt(domain: domain, key: key, runner: runner)
        let optedOut = (statusVal == 2)

        let currentDesc: String
        switch statusVal {
        case 2: currentDesc = "Off (Opted out: value = 2)"
        case 1: currentDesc = "On (Sharing search queries: value = 1)"
        case .some(let v): currentDesc = "Set to \(v) (not opted out)"
        case nil: currentDesc = "Not explicitly disabled (macOS default may share queries)"
        }

        let undoCmds: [FixCommandSpec] = statusVal.map {
            [SystemInfo.defaultsIntCommand(domain: domain, key: key, value: $0)]
        } ?? [SystemInfo.defaultsDeleteCommand(domain: domain, key: key)]

        return CheckFinding(
            id: "ai.spotlight_improve_search",
            title: "Spotlight: \"Help Apple Improve Search\"",
            category: .aiSiriSearch,
            severity: .medium,
            highRiskSeverity: .high,
            axis: .privacy,
            status: optedOut ? .hardened : .exposed,
            fixMode: .autoUser,
            safeForBatchFix: true,
            currentValue: currentDesc,
            recommendedValue: "Off (Search Queries Data Sharing Status = 2)",
            threatExplanation: "When 'Help Apple Improve Search' is enabled, macOS can store and send search queries typed in Spotlight, Safari, Look Up, and #images—along with approximate location and context—to Apple to train and improve search models.",
            usabilityTradeoff: "Turning this off has zero impact on searching your local files, apps, or emails.",
            details: [
                "Checked preference: \(domain) → \"\(key)\"",
                "Note: On macOS 15+, Apple also mirrors this toggle inside System Settings → Spotlight. After auto-fixing, you can click 'Open Spotlight Settings' to confirm the UI switch is also Off."
            ],
            manualSteps: [
                "Click 'Fix Automatically' to write the opt-out preference.",
                "Optionally click 'Open Spotlight Settings', scroll to the bottom, and confirm 'Help Apple Improve Search' is toggled Off."
            ],
            settingsURL: SystemSettingsURL.spotlight,
            settingsButtonLabel: "Open Spotlight Settings",
            fixCommands: [
                SystemInfo.defaultsIntCommand(domain: domain, key: key, value: 2)
            ],
            undoCommands: undoCmds,
            undoDescription: "Restore previous Spotlight search sharing preference"
        )
    }

    /// Checks `com.apple.assistant.support → "Siri Data Sharing Opt-In Status"` (`2` = explicitly opted out).
    public static func checkSiriDataSharing(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.assistant.support"
        let key = "Siri Data Sharing Opt-In Status"
        let statusVal = SystemInfo.readDefaultsInt(domain: domain, key: key, runner: runner)
        let optedOut = (statusVal == 2)

        let currentDesc: String
        switch statusVal {
        case 2: currentDesc = "Off (Opted out: value = 2)"
        case 1: currentDesc = "On (Sharing Siri/Dictation audio & transcripts)"
        case .some(let v): currentDesc = "Set to \(v)"
        case nil: currentDesc = "Not explicitly opted out"
        }

        let undoCmds: [FixCommandSpec] = statusVal.map {
            [SystemInfo.defaultsIntCommand(domain: domain, key: key, value: $0)]
        } ?? [SystemInfo.defaultsDeleteCommand(domain: domain, key: key)]

        return CheckFinding(
            id: "ai.siri_data_sharing",
            title: "Siri & Dictation Data Sharing (\"Improve Siri\")",
            category: .aiSiriSearch,
            severity: .medium,
            highRiskSeverity: .high,
            axis: .privacy,
            status: optedOut ? .hardened : .exposed,
            fixMode: .autoUser,
            safeForBatchFix: true,
            currentValue: currentDesc,
            recommendedValue: "Off (Opt-In Status = 2)",
            threatExplanation: "Allows Apple to store and review audio recordings and transcripts of your Siri and Dictation interactions to improve speech recognition.",
            usabilityTradeoff: "Siri and Dictation continue to work normally if you keep them enabled—they simply stop opting you into audio/transcript retention.",
            details: [
                "Checked preference: \(domain) → \"\(key)\""
            ],
            manualSteps: [
                "Click 'Fix Automatically' to opt out locally.",
                "To also erase previously uploaded cloud history, open Apple Intelligence & Siri → Siri History → Delete Siri & Dictation History."
            ],
            settingsURL: SystemSettingsURL.siri,
            settingsButtonLabel: "Open Siri Settings",
            fixCommands: [
                SystemInfo.defaultsIntCommand(domain: domain, key: key, value: 2)
            ],
            undoCommands: undoCmds,
            undoDescription: "Restore previous Siri data sharing opt-in preference"
        )
    }

    /// Checks whether Ask Siri (`com.apple.assistant.support → "Assistant Enabled"`) is active.
    /// Kept out of one-click safe batch fix (`safeForBatchFix: false`) so users deliberately opt in to disabling Siri.
    public static func checkSiriEnabled(runner: CommandExecuting) -> CheckFinding {
        let domain = "com.apple.assistant.support"
        let key = "Assistant Enabled"
        let enabled = SystemInfo.readDefaultsBool(domain: domain, key: key, runner: runner) ?? true

        return CheckFinding(
            id: "ai.siri_enabled",
            title: "Ask Siri Active",
            category: .aiSiriSearch,
            severity: .medium,
            highRiskSeverity: .high,
            axis: .privacy,
            status: enabled ? .exposed : .hardened,
            fixMode: .autoUser,
            safeForBatchFix: false,
            currentValue: enabled ? "Enabled" : "Disabled",
            recommendedValue: "Disabled (if you do not rely on Siri)",
            threatExplanation: "Siri sends voice queries, device context, contacts/app names, and on-screen cues to Apple servers to fulfill requests and can trigger accidentally via hotwords or shortcuts.",
            usabilityTradeoff: "Disables voice assistant commands and 'Hey Siri' / 'Siri' listening on this Mac. Left unchecked in Batch Auto-Fix so you opt in deliberately.",
            details: [
                "Checked preference: \(domain) → \"\(key)\""
            ],
            manualSteps: [
                "Click 'Fix Automatically' to disable Ask Siri and hide the Siri menu bar icon.",
                "You can also verify Listen for Siri and Keyboard Shortcuts in System Settings → Apple Intelligence & Siri."
            ],
            settingsURL: SystemSettingsURL.siri,
            settingsButtonLabel: "Open Apple Intelligence & Siri",
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: false),
                SystemInfo.defaultsBoolCommand(domain: "com.apple.Siri", key: "StatusMenuVisible", value: false),
                SystemInfo.defaultsBoolCommand(domain: "com.apple.Siri", key: "UserHasDeclinedEnable", value: true)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: key, value: true),
                SystemInfo.defaultsBoolCommand(domain: "com.apple.Siri", key: "StatusMenuVisible", value: true)
            ],
            undoDescription: "Re-enable Ask Siri"
        )
    }

    /// Checks `com.apple.lookup.shared → LookupSuggestionsDisabled` to stop live Parsec/web search streaming.
    public static func checkSpotlightSuggestions(runner: CommandExecuting) -> CheckFinding {
        let lookupDisabled = SystemInfo.readDefaultsBool(
            domain: "com.apple.lookup.shared",
            key: "LookupSuggestionsDisabled",
            runner: runner
        ) ?? false

        return CheckFinding(
            id: "ai.spotlight_suggestions",
            title: "Spotlight & Look Up Internet Suggestions",
            category: .aiSiriSearch,
            severity: .medium,
            axis: .privacy,
            status: lookupDisabled ? .hardened : .exposed,
            fixMode: .autoUser,
            safeForBatchFix: true,
            currentValue: lookupDisabled ? "Lookup suggestions disabled" : "Internet/Siri suggestions enabled (default)",
            recommendedValue: "Disabled (local-only Spotlight search)",
            threatExplanation: "As you type into Spotlight or three-finger Look Up a word, macOS transmits keystrokes and queries to Apple's search servers (Parsec) to fetch live web, news, and Siri suggestions—even when you only meant to open a local file.",
            usabilityTradeoff: "Spotlight remains fast for local files, apps, calculator, and dictionary; it simply stops fetching live web results inside Spotlight.",
            details: [
                "Checked preference: com.apple.lookup.shared → LookupSuggestionsDisabled",
                "Also recommended: add private folders (e.g. tax docs, vaults) to Spotlight → Search Privacy."
            ],
            manualSteps: [
                "Click 'Fix Automatically' to disable Look Up internet suggestions.",
                "Optionally click 'Open Spotlight Settings' to uncheck 'Siri Suggestions' / 'Related Content' and add sensitive folders under Search Privacy."
            ],
            settingsURL: SystemSettingsURL.spotlight,
            settingsButtonLabel: "Open Spotlight Settings",
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: "com.apple.lookup.shared", key: "LookupSuggestionsDisabled", value: true)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: "com.apple.lookup.shared", key: "LookupSuggestionsDisabled", value: false)
            ],
            undoDescription: "Re-enable Look Up internet suggestions"
        )
    }

    /// Inspects `com.apple.CloudSubscriptionFeatures.optIn` for Apple Intelligence opt-in state.
    /// Automatically reports N/A (`.hardened`) on macOS 13–14 or Intel Macs where Apple Intelligence does not exist.
    public static func checkAppleIntelligenceOptIn(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current()
    ) -> CheckFinding {
        if !environment.supportsAppleIntelligence {
            return CheckFinding(
                id: "ai.apple_intelligence",
                title: "Apple Intelligence (On-Device & Private Cloud Compute)",
                category: .aiSiriSearch,
                severity: .medium,
                axis: .privacy,
                status: .hardened,
                fixMode: .advisoryOnly,
                currentValue: "Not applicable on this Mac (requires Apple Silicon + macOS 15.1+)",
                recommendedValue: "N/A on this OS/hardware",
                threatExplanation: "Apple Intelligence is only present on Apple Silicon Macs running macOS 15.1 Sequoia or newer.",
                usabilityTradeoff: "No action needed."
            )
        }

        let domain = "com.apple.CloudSubscriptionFeatures.optIn"
        let out = runner.run("/usr/bin/defaults", ["read", domain])

        var optInEnabled = false
        var detectedKeys: [String] = []
        if out.succeeded {
            for line in out.stdout.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.contains("= 1;") || trimmed.lowercased().contains("= true;") {
                    optInEnabled = true
                    detectedKeys.append(trimmed)
                } else if trimmed.contains("= 0;") || trimmed.lowercased().contains("= false;") {
                    detectedKeys.append(trimmed)
                }
            }
        }

        let status: CheckStatus = out.succeeded ? (optInEnabled ? .exposed : .hardened) : .manualReview
        let currentDesc: String
        if !out.succeeded {
            currentDesc = "Verify toggle in Apple Intelligence & Siri"
        } else if optInEnabled {
            currentDesc = "Apple Intelligence cloud/device opt-in active"
        } else {
            currentDesc = "Opted out in local preference domain"
        }

        return CheckFinding(
            id: "ai.apple_intelligence",
            title: "Apple Intelligence (On-Device & Private Cloud Compute)",
            category: .aiSiriSearch,
            severity: .medium,
            highRiskSeverity: .high,
            axis: .privacy,
            status: status,
            fixMode: .guidedManual,
            safeForBatchFix: false,
            currentValue: currentDesc,
            recommendedValue: "Review & disable if you do not want AI indexing/cloud processing",
            threatExplanation: "Apple Intelligence indexes local app context (Mail, Messages, Notes) and can route complex prompts to Apple's Private Cloud Compute servers. Even with PCC privacy protections, disabling Apple Intelligence eliminates local semantic indexing and off-device AI requests entirely.",
            usabilityTradeoff: "Disables Writing Tools, notification summaries, Genmoji, Image Playground, and enhanced Siri. Leave enabled (or Snooze) if you actively use these features.",
            details: detectedKeys.isEmpty
                ? ["Domain \(domain) has no explicit local flags on this Mac. macOS manages the Apple Intelligence toggle directly in System Settings."]
                : detectedKeys,
            manualSteps: [
                "Click 'Open Apple Intelligence & Siri' below.",
                "Toggle Apple Intelligence Off (or review which apps Apple Intelligence may learn from).",
                "Return here and click Check Again (or 'Mark as Done' once configured as you prefer)."
            ],
            settingsURL: SystemSettingsURL.siri,
            settingsButtonLabel: "Open Apple Intelligence & Siri"
        )
    }

    /// Surfaces the macOS 15.1+ Apple Intelligence Report (which retains transparency logs of Private Cloud Compute
    /// requests for 15 minutes or 7 days until set to Off). Marked N/A on macOS 13–14 / Intel.
    public static func checkAppleIntelligenceReport(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current()
    ) -> CheckFinding {
        if !environment.supportsAppleIntelligence {
            return CheckFinding(
                id: "ai.apple_intelligence_report",
                title: "Apple Intelligence Report (Activity Logging)",
                category: .aiSiriSearch,
                severity: .medium,
                axis: .privacy,
                status: .hardened,
                fixMode: .advisoryOnly,
                currentValue: "Not applicable on this Mac (requires Apple Silicon + macOS 15.1+)",
                recommendedValue: "N/A on this OS/hardware",
                threatExplanation: "Apple Intelligence Report only exists on Apple Silicon Macs running macOS 15.1 or newer.",
                usabilityTradeoff: "No action needed."
            )
        }

        let domain = "com.apple.CloudSubscriptionFeatures.optIn"
        let out = runner.run("/usr/bin/defaults", ["read", domain])
        let aiActive = out.succeeded && (out.stdout.contains("= 1;") || out.stdout.lowercased().contains("= true;"))

        return CheckFinding(
            id: "ai.apple_intelligence_report",
            title: "Apple Intelligence Report (Activity Logging)",
            category: .aiSiriSearch,
            severity: .medium,
            axis: .privacy,
            status: aiActive ? .manualReview : .advisory,
            fixMode: .guidedManual,
            currentValue: aiActive
                ? "Apple Intelligence active — verify Report Duration (defaults to Last 15 Minutes)"
                : "Verify Report Duration in Privacy & Security",
            recommendedValue: "Inspect exported JSON periodically, or set Report Duration to Off",
            threatExplanation: "The Apple Intelligence Report logs transparency records of requests sent to Private Cloud Compute (exportable as Apple_Intelligence_Report.json). Because it defaults to recording the last 15 minutes (or 7 days), sensitive prompt metadata can be retained locally unless turned Off.",
            usabilityTradeoff: "Setting Report Duration to Off stops local activity logging (you don't need it if Apple Intelligence is off).",
            details: [
                "Apple manages the Apple Intelligence Report duration inside protected Privacy & Security preferences that third-party apps cannot toggle silently.",
                "You can also click 'Export Activity' in that pane to audit exactly what data macOS sent to Private Cloud Compute."
            ],
            manualSteps: [
                "Click 'Open Privacy & Security' below.",
                "Scroll down and click Apple Intelligence Report.",
                "Optionally click Export Activity to inspect Apple_Intelligence_Report.json.",
                "Change Report Duration to Off if you do not want local AI request logs stored, then click 'Mark as Done'."
            ],
            settingsURL: SystemSettingsURL.privacySecurity,
            settingsButtonLabel: "Open Privacy & Security"
        )
    }

    /// Surfaces third-party AI extensions (such as ChatGPT integration) introduced with Apple Intelligence.
    public static func checkAppleIntelligenceExtensions(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current()
    ) -> CheckFinding {
        if !environment.supportsAppleIntelligence {
            return CheckFinding(
                id: "ai.third_party_extensions",
                title: "Apple Intelligence Third-Party Extensions (e.g. ChatGPT)",
                category: .aiSiriSearch,
                severity: .medium,
                axis: .privacy,
                status: .hardened,
                fixMode: .advisoryOnly,
                currentValue: "Not applicable on this Mac (requires Apple Silicon + macOS 15.1+)",
                recommendedValue: "N/A on this OS/hardware",
                threatExplanation: "Apple Intelligence external extensions only apply on Apple Silicon Macs running macOS 15.1+.",
                usabilityTradeoff: "No action needed."
            )
        }

        let out = runner.run("/usr/bin/defaults", ["read", "com.apple.Siri"])
        let mentionsExternal = out.stdout.lowercased().contains("chatgpt") || out.stdout.lowercased().contains("external")

        return CheckFinding(
            id: "ai.third_party_extensions",
            title: "Apple Intelligence Third-Party Extensions (e.g. ChatGPT)",
            category: .aiSiriSearch,
            severity: .medium,
            axis: .privacy,
            status: mentionsExternal ? .manualReview : .advisory,
            fixMode: .guidedManual,
            currentValue: mentionsExternal ? "External AI extension references detected — review settings" : "Verify Extensions are Off or require confirmation",
            recommendedValue: "Off, or 'Confirm Requests' enabled",
            threatExplanation: "Third-party AI extensions allow Siri and Writing Tools to forward prompts, documents, or screenshots outside Apple's ecosystem to external AI providers.",
            usabilityTradeoff: "Disabling removes one-click ChatGPT handoffs from Siri/Writing Tools without affecting normal browser access.",
            details: [
                "macOS stores extension authorization inside protected System Settings UI."
            ],
            manualSteps: [
                "Click 'Open Apple Intelligence & Siri' below.",
                "Click Extensions (or ChatGPT).",
                "Turn off 'Use ChatGPT' or ensure 'Confirm ChatGPT Requests' is enabled so nothing is ever sent silently, then click 'Mark as Done'."
            ],
            settingsURL: SystemSettingsURL.siri,
            settingsButtonLabel: "Open Apple Intelligence & Siri"
        )
    }
}
