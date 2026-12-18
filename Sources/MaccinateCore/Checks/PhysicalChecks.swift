import Foundation

/// Audits physical-access, lock-screen, power/wake, and hardware accessory attack vectors.
///
/// Covers:
/// - `physical.auto_login`: Automatic login bypass (`com.apple.loginwindow → autoLoginUser`)
/// - `physical.guest_account`: Passwordless Guest user account (`GuestEnabled`)
/// - `physical.password_hints`: Login screen password hints (`RetriesUntilHint`)
/// - `physical.wake_on_lan`: Wake for Network Access (`pmset -g custom → womp`)
/// - `physical.lock_screen`: Display sleep timeout and immediate lock screen password policy
/// - `physical.usb_accessories`: Apple Silicon USB/Thunderbolt accessory authorization prompt (macOS 13+)
public enum PhysicalChecks {
    public static func runAll(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current()
    ) -> [CheckFinding] {
        [
            checkAutoLogin(runner: runner),
            checkGuestAccount(runner: runner),
            checkPasswordHints(runner: runner),
            checkWakeForNetworkAccess(runner: runner),
            checkLockScreenPolicy(runner: runner),
            checkUSBAccessoriesPolicy(environment: environment)
        ]
    }

    /// Checks `/Library/Preferences/com.apple.loginwindow → autoLoginUser`.
    public static func checkAutoLogin(runner: CommandExecuting) -> CheckFinding {
        let domain = "/Library/Preferences/com.apple.loginwindow"
        let autoUser = SystemInfo.readDefaultsString(domain: domain, key: "autoLoginUser", runner: runner)
        let exposed = (autoUser != nil && !autoUser!.isEmpty)

        return CheckFinding(
            id: "physical.auto_login",
            title: "Automatic Login",
            category: .physical,
            severity: .high,
            axis: .security,
            status: exposed ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: exposed ? "Enabled for user '\(autoUser!)'" : "Disabled",
            recommendedValue: "Disabled",
            threatExplanation: "Automatic login bypasses your password whenever your Mac boots or restarts, giving anyone with brief physical access full access to your unlocked session.",
            usabilityTradeoff: "Requires entering your password or Touch ID when restarting your Mac.",
            fixCommands: [
                SystemInfo.defaultsDeleteCommand(domain: domain, key: "autoLoginUser", requiresAdmin: true)
            ],
            undoCommands: autoUser.map {
                [SystemInfo.defaultsStringCommand(domain: domain, key: "autoLoginUser", value: $0, requiresAdmin: true)]
            } ?? [],
            undoDescription: "Restore automatic login user"
        )
    }

    /// Checks `/Library/Preferences/com.apple.loginwindow → GuestEnabled`.
    public static func checkGuestAccount(runner: CommandExecuting) -> CheckFinding {
        let domain = "/Library/Preferences/com.apple.loginwindow"
        let guestOn = SystemInfo.readDefaultsBool(domain: domain, key: "GuestEnabled", runner: runner) ?? false

        return CheckFinding(
            id: "physical.guest_account",
            title: "Guest User Account",
            category: .physical,
            severity: .low,
            axis: .security,
            status: guestOn ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: guestOn ? "Enabled" : "Disabled",
            recommendedValue: "Disabled",
            threatExplanation: "Allows anyone with physical access to log into a local macOS session without a password, exposing local privilege-escalation vectors and world-readable files.",
            usabilityTradeoff: "None unless you intentionally lend your Mac to guests.",
            fixCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: "GuestEnabled", value: false, requiresAdmin: true)
            ],
            undoCommands: [
                SystemInfo.defaultsBoolCommand(domain: domain, key: "GuestEnabled", value: true, requiresAdmin: true)
            ],
            undoDescription: "Re-enable Guest account"
        )
    }

    /// Checks `/Library/Preferences/com.apple.loginwindow → RetriesUntilHint` (`0` = never display password hints).
    public static func checkPasswordHints(runner: CommandExecuting) -> CheckFinding {
        let domain = "/Library/Preferences/com.apple.loginwindow"
        let retries = SystemInfo.readDefaultsInt(domain: domain, key: "RetriesUntilHint", runner: runner) ?? 3
        let exposed = retries > 0

        return CheckFinding(
            id: "physical.password_hints",
            title: "Login Screen Password Hints",
            category: .physical,
            severity: .low,
            axis: .security,
            status: exposed ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: exposed ? "Shown after \(retries) failed attempt(s)" : "Disabled (0)",
            recommendedValue: "Disabled (RetriesUntilHint = 0)",
            threatExplanation: "Displaying password hints on the lock screen helps an unauthorized person with physical access guess your login password.",
            usabilityTradeoff: "None if you remember your password or store it in a password manager.",
            fixCommands: [
                SystemInfo.defaultsIntCommand(domain: domain, key: "RetriesUntilHint", value: 0, requiresAdmin: true)
            ],
            undoCommands: [
                SystemInfo.defaultsIntCommand(domain: domain, key: "RetriesUntilHint", value: retries, requiresAdmin: true)
            ],
            undoDescription: "Restore password hints after \(retries) retries"
        )
    }

    /// Parses `pmset -g custom` for `womp` (Wake on Magic Packet) across battery and AC power profiles.
    public static func checkWakeForNetworkAccess(runner: CommandExecuting) -> CheckFinding {
        let out = runner.run("/usr/bin/pmset", ["-g", "custom"])
        var wompEnabled = false
        var wompDetails: [String] = []
        for line in out.stdout.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("womp") {
                wompDetails.append(trimmed)
                let parts = trimmed.split(whereSeparator: { $0.isWhitespace })
                if parts.count >= 2 && parts[1] != "0" {
                    wompEnabled = true
                }
            }
        }

        return CheckFinding(
            id: "physical.wake_on_lan",
            title: "Wake for Network Access (Wake-on-LAN)",
            category: .physical,
            severity: .medium,
            axis: .security,
            status: wompEnabled ? .exposed : .hardened,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: wompEnabled ? "Enabled (womp = 1)" : "Disabled (womp = 0)",
            recommendedValue: "Disabled (womp = 0)",
            threatExplanation: "Wake for Network Access lets devices on the same network wake your sleeping Mac remotely, exposing network services even when you expect the machine to be asleep.",
            usabilityTradeoff: "You won't be able to wake your sleeping Mac remotely via magic packets; normal lid-open / keyboard wake is unaffected.",
            details: wompDetails.isEmpty ? ["pmset -g custom did not report active womp values."] : wompDetails,
            fixCommands: [
                FixCommandSpec(executable: "/usr/bin/pmset", arguments: ["-a", "womp", "0"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: "/usr/bin/pmset", arguments: ["-a", "womp", "1"], requiresAdmin: true)
            ],
            undoDescription: "Re-enable Wake for Network Access"
        )
    }

    /// Inspects `com.apple.screensaver` (`askForPassword`, `askForPasswordDelay`) and `pmset` `displaysleep`.
    /// Because macOS 13+ stores modern Lock Screen grace settings inside sysadminctl/Secure Enclave rather than
    /// legacy plist keys, falls back cleanly to `.manualReview` when no explicit relaxed values are detected.
    public static func checkLockScreenPolicy(runner: CommandExecuting) -> CheckFinding {
        let askPass = SystemInfo.readDefaultsInt(domain: "com.apple.screensaver", key: "askForPassword", runner: runner)
        let delay = SystemInfo.readDefaultsInt(domain: "com.apple.screensaver", key: "askForPasswordDelay", runner: runner)

        let out = runner.run("/usr/bin/pmset", ["-g", "custom"])
        var displaySleepValues: [Int] = []
        for line in out.stdout.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("displaysleep") {
                let parts = trimmed.split(whereSeparator: { $0.isWhitespace })
                if parts.count >= 2, let val = Int(parts[1]) {
                    displaySleepValues.append(val)
                }
            }
        }

        let longSleep = displaySleepValues.contains(where: { $0 == 0 || $0 > 15 })
        let delayedLock = (askPass == 0) || ((delay ?? 0) > 5)
        let exposed = longSleep || delayedLock

        var details: [String] = []
        if let askPass { details.append("askForPassword: \(askPass)") }
        if let delay { details.append("askForPasswordDelay: \(delay)s") }
        if !displaySleepValues.isEmpty {
            details.append("Display sleep timeout(s): \(displaySleepValues.map { $0 == 0 ? "Never" : "\($0) min" }.joined(separator: ", "))")
        }

        return CheckFinding(
            id: "physical.lock_screen",
            title: "Lock Screen Auto-Lock & Immediate Password",
            category: .physical,
            severity: .medium,
            axis: .security,
            status: exposed ? .exposed : (details.isEmpty ? .manualReview : .hardened),
            fixMode: .guidedManual,
            currentValue: exposed ? "Relaxed lock screen timeout or grace delay detected" : "Verify immediate password & ≤10 min display sleep",
            recommendedValue: "Display off ≤ 10 min; require password Immediately",
            threatExplanation: "A long display sleep timeout or password grace window lets a passerby use your unlocked Mac if you step away briefly.",
            usabilityTradeoff: "With Touch ID or Apple Watch unlock, requiring a password immediately takes less than a second.",
            details: details.isEmpty ? ["Modern macOS stores Lock Screen grace settings inside System Settings → Lock Screen."] : details,
            manualSteps: [
                "Click 'Open Lock Screen Settings' below.",
                "Set 'Turn display off on battery/power adapter when inactive' to 10 minutes or less.",
                "Set 'Require password after screen saver begins or display is turned off' to Immediately.",
                "Return here and click Check Again (or 'Mark as Done')."
            ],
            settingsURL: SystemSettingsURL.lockScreen,
            settingsButtonLabel: "Open Lock Screen Settings"
        )
    }

    /// Guides review of the Apple Silicon USB/Thunderbolt "Allow accessories to connect" setting (macOS 13+).
    /// Reports `.advisory` on Intel Macs where Apple does not provide this Secure Enclave prompt.
    public static func checkUSBAccessoriesPolicy(environment: MacOSEnvironment = .current()) -> CheckFinding {
        if !environment.supportsUSBAccessoryPrompt {
            return CheckFinding(
                id: "physical.usb_accessories",
                title: "USB & Thunderbolt \"Allow Accessories to Connect\"",
                category: .physical,
                severity: .low,
                axis: .security,
                status: .advisory,
                fixMode: .advisoryOnly,
                currentValue: "Hardware accessory prompt applies to Apple Silicon Macs (macOS 13+)",
                recommendedValue: "Avoid plugging unknown USB devices into unlocked/locked Intel Macs",
                threatExplanation: "Apple Silicon Macs include a Secure Enclave gate that prompts before new USB/Thunderbolt accessories can communicate.",
                usabilityTradeoff: "No setting toggle is available on Intel Macs."
            )
        }

        return CheckFinding(
            id: "physical.usb_accessories",
            title: "USB & Thunderbolt \"Allow Accessories to Connect\"",
            category: .physical,
            severity: .high,
            axis: .security,
            status: .manualReview,
            fixMode: .guidedManual,
            currentValue: "Verify accessory authorization policy in Privacy & Security",
            recommendedValue: "Ask Every Time (or Ask for New Accessories)",
            threatExplanation: "Setting 'Allow accessories to connect' to Always lets malicious USB-C cables, rogue docks, or BadUSB devices inject keystrokes or probe Thunderbolt/DMA interfaces while your Mac is locked.",
            usabilityTradeoff: "'Ask for New Accessories' remembers your trusted home dock/keyboard while blocking unknown USB devices automatically.",
            details: [
                "On Apple Silicon Macs, macOS enforces accessory authorization in the Secure Enclave / System Settings UI."
            ],
            manualSteps: [
                "Click 'Open Privacy & Security' below.",
                "Scroll to Security → 'Allow accessories to connect'.",
                "Choose 'Ask for New Accessories' (Balanced) or 'Ask Every Time' (High-Risk), then click 'Mark as Done'."
            ],
            settingsURL: SystemSettingsURL.privacySecurity,
            settingsButtonLabel: "Open Privacy & Security"
        )
    }
}
