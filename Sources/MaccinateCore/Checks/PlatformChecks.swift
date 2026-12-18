import Foundation

/// Audits core macOS platform, boot, code-signing, encryption, and high-assurance integrity controls.
///
/// Covers:
/// - `platform.sip`: System Integrity Protection (`csrutil status`)
/// - `platform.authenticated_root`: Sealed System Volume (`csrutil authenticated-root status`)
/// - `platform.filevault`: Full-disk encryption (`fdesetup status`)
/// - `platform.gatekeeper`: Signed/notarized app verification (`spctl --status`)
/// - `platform.software_updates`: Background security responses & XProtect updates (`com.apple.SoftwareUpdate`)
/// - `platform.lockdown_mode`: Zero-click spyware defense (`.GlobalPreferences` → `LDMGlobalEnabled`, macOS 13+)
public enum PlatformChecks {
    public static func runAll(runner: CommandExecuting) -> [CheckFinding] {
        [
            checkSIP(runner: runner),
            checkAuthenticatedRoot(runner: runner),
            checkFileVault(runner: runner),
            checkGatekeeper(runner: runner),
            checkSoftwareUpdates(runner: runner),
            checkLockdownMode(runner: runner)
        ]
    }

    /// Queries `/usr/bin/csrutil status`. SIP must be enabled in normal operation; disabling requires macOS Recovery.
    public static func checkSIP(runner: CommandExecuting) -> CheckFinding {
        let out = runner.run("/usr/bin/csrutil", ["status"])
        let text = out.combined.lowercased()
        let enabled = text.contains("enabled") && !text.contains("disabled")

        return CheckFinding(
            id: "platform.sip",
            title: "System Integrity Protection (SIP)",
            category: .platform,
            severity: .critical,
            axis: .security,
            status: enabled ? .hardened : .exposed,
            fixMode: .guidedManual,
            currentValue: out.combined.isEmpty ? "Unknown" : out.combined,
            recommendedValue: "Enabled",
            threatExplanation: "SIP prevents even root-level malware from tampering with core macOS system files, kernel extensions, and privacy protections. With SIP disabled, malware can silently bypass security boundaries.",
            usabilityTradeoff: "No downside for normal use. Only low-level kernel developers ever need SIP disabled.",
            details: [out.combined].filter { !$0.isEmpty },
            manualSteps: [
                "Shut down your Mac completely.",
                "On Apple Silicon: press and hold the Power button until 'Loading startup options' appears, then click Options → Continue. (On Intel: hold Cmd+R at startup.)",
                "Open Utilities → Terminal from the Recovery menu bar.",
                "Run: csrutil enable",
                "Restart your Mac normally, then click Check Again in Maccinate."
            ]
        )
    }

    /// Queries `/usr/bin/csrutil authenticated-root status` (macOS 11+ Sealed System Volume).
    /// Note: Only flags `.exposed` when `disabled` is explicitly reported; inaccessible/error output
    /// becomes `.manualReview` to avoid false-critical alarms in restricted environments.
    public static func checkAuthenticatedRoot(runner: CommandExecuting) -> CheckFinding {
        let out = runner.run("/usr/bin/csrutil", ["authenticated-root", "status"])
        let text = out.combined.lowercased()
        let enabled = text.contains("enabled") && !text.contains("disabled")
        let explicitlyDisabled = text.contains("disabled")
        let status: CheckStatus = enabled ? .hardened : (explicitlyDisabled ? .exposed : .manualReview)

        return CheckFinding(
            id: "platform.authenticated_root",
            title: "Sealed System Volume (Authenticated Root)",
            category: .platform,
            severity: .critical,
            axis: .security,
            status: status,
            fixMode: .guidedManual,
            currentValue: out.combined.isEmpty ? "Unknown" : out.combined,
            recommendedValue: "Enabled",
            threatExplanation: "Authenticated Root cryptographically verifies the macOS system volume at boot so tampering with OS binaries is immediately detected and blocked.",
            usabilityTradeoff: "None for standard usage.",
            details: [out.combined].filter { !$0.isEmpty },
            manualSteps: [
                "Boot into macOS Recovery.",
                "Open Utilities → Terminal.",
                "Run: csrutil authenticated-root enable",
                "Restart your Mac and click Check Again."
            ]
        )
    }

    /// Queries `/usr/bin/fdesetup status`. Distinguishes explicit "FileVault is Off" (`.exposed`)
    /// from an unreadable volume error (`.manualReview`).
    public static func checkFileVault(runner: CommandExecuting) -> CheckFinding {
        let out = runner.run("/usr/bin/fdesetup", ["status"])
        let text = out.combined.lowercased()
        let enabled = text.contains("filevault is on")
        let explicitlyOff = text.contains("filevault is off")
        let status: CheckStatus = enabled ? .hardened : (explicitlyOff ? .exposed : .manualReview)

        return CheckFinding(
            id: "platform.filevault",
            title: "FileVault Full-Disk Encryption",
            category: .platform,
            severity: .critical,
            axis: .both,
            status: status,
            fixMode: .guidedManual,
            currentValue: out.combined.isEmpty ? "Unknown" : out.combined,
            recommendedValue: "FileVault is On",
            threatExplanation: "Without FileVault, anyone who gains physical access to a lost or stolen Mac can read your files, photos, browser sessions, and keys directly from storage without your login password.",
            usabilityTradeoff: "Virtually zero performance impact on Apple Silicon (hardware AES encryption). Keep your Recovery Key safely backed up offline.",
            details: [out.combined].filter { !$0.isEmpty },
            manualSteps: [
                "Click 'Open Privacy & Security' below.",
                "Scroll down and click FileVault.",
                "Click Turn On and follow the prompts.",
                "Tip: For stronger privacy, save your Recovery Key offline (password manager or safe) rather than storing it in iCloud.",
                "Return here and click Check Again."
            ],
            settingsURL: SystemSettingsURL.privacySecurity,
            settingsButtonLabel: "Open Privacy & Security"
        )
    }

    /// Queries `/usr/sbin/spctl --status` for Gatekeeper code-signature assessment enforcement.
    public static func checkGatekeeper(runner: CommandExecuting) -> CheckFinding {
        let out = runner.run("/usr/sbin/spctl", ["--status"])
        let text = out.combined.lowercased()
        let enabled = text.contains("assessments enabled")

        return CheckFinding(
            id: "platform.gatekeeper",
            title: "Gatekeeper App Verification",
            category: .platform,
            severity: .critical,
            axis: .security,
            status: enabled ? .hardened : .exposed,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: out.combined.isEmpty ? "Unknown" : out.combined,
            recommendedValue: "assessments enabled",
            threatExplanation: "Gatekeeper verifies that downloaded apps are signed and notarized by Apple before they run, blocking unsigned trojans and drive-by malware installers.",
            usabilityTradeoff: "You can still intentionally allow a trusted unsigned app individually in System Settings → Privacy & Security.",
            details: [out.combined].filter { !$0.isEmpty },
            settingsURL: SystemSettingsURL.privacySecurity,
            settingsButtonLabel: "Open Privacy & Security",
            fixCommands: [
                FixCommandSpec(executable: "/usr/sbin/spctl", arguments: ["--master-enable"], requiresAdmin: true)
            ],
            undoCommands: [
                FixCommandSpec(executable: "/usr/sbin/spctl", arguments: ["--master-disable"], requiresAdmin: true)
            ],
            undoDescription: "Disable Gatekeeper assessments"
        )
    }

    /// Verifies all four automatic security & XProtect flags in `/Library/Preferences/com.apple.SoftwareUpdate`.
    /// Defaults to `true` when unset because macOS ships with automatic security data updates enabled by default.
    public static func checkSoftwareUpdates(runner: CommandExecuting) -> CheckFinding {
        let domain = "/Library/Preferences/com.apple.SoftwareUpdate"
        let autoCheck = SystemInfo.readDefaultsBool(domain: domain, key: "AutomaticCheckEnabled", runner: runner) ?? true
        let autoDownload = SystemInfo.readDefaultsBool(domain: domain, key: "AutomaticDownload", runner: runner) ?? true
        let criticalInstall = SystemInfo.readDefaultsBool(domain: domain, key: "CriticalUpdateInstall", runner: runner) ?? true
        let configData = SystemInfo.readDefaultsBool(domain: domain, key: "ConfigDataInstall", runner: runner) ?? true

        let allOn = autoCheck && autoDownload && criticalInstall && configData
        var details: [String] = [
            "AutomaticCheckEnabled: \(autoCheck)",
            "AutomaticDownload: \(autoDownload)",
            "CriticalUpdateInstall (Security Responses): \(criticalInstall)",
            "ConfigDataInstall (XProtect / MRT): \(configData)"
        ]
        if !allOn {
            details.append("One or more automatic security/XProtect update flags are disabled.")
        }

        let fixCmds = [
            SystemInfo.defaultsBoolCommand(domain: domain, key: "AutomaticCheckEnabled", value: true, requiresAdmin: true),
            SystemInfo.defaultsBoolCommand(domain: domain, key: "AutomaticDownload", value: true, requiresAdmin: true),
            SystemInfo.defaultsBoolCommand(domain: domain, key: "CriticalUpdateInstall", value: true, requiresAdmin: true),
            SystemInfo.defaultsBoolCommand(domain: domain, key: "ConfigDataInstall", value: true, requiresAdmin: true)
        ]

        let undoCmds = [
            SystemInfo.defaultsBoolCommand(domain: domain, key: "AutomaticCheckEnabled", value: autoCheck, requiresAdmin: true),
            SystemInfo.defaultsBoolCommand(domain: domain, key: "AutomaticDownload", value: autoDownload, requiresAdmin: true),
            SystemInfo.defaultsBoolCommand(domain: domain, key: "CriticalUpdateInstall", value: criticalInstall, requiresAdmin: true),
            SystemInfo.defaultsBoolCommand(domain: domain, key: "ConfigDataInstall", value: configData, requiresAdmin: true)
        ]

        return CheckFinding(
            id: "platform.software_updates",
            title: "Automatic Security & XProtect Updates",
            category: .platform,
            severity: .high,
            axis: .security,
            status: allOn ? .hardened : .exposed,
            fixMode: .autoAdmin,
            safeForBatchFix: true,
            currentValue: allOn ? "All security & XProtect auto-updates enabled" : "Some automatic security updates disabled",
            recommendedValue: "Automatic checks, downloads, XProtect & Background Security Improvements enabled",
            threatExplanation: "macOS delivers urgent zero-day fixes and XProtect malware signatures automatically in the background. Disabling these leaves your Mac vulnerable to actively exploited bugs.",
            usabilityTradeoff: "Background security/XProtect updates install silently without interrupting your work.",
            details: details,
            settingsURL: SystemSettingsURL.softwareUpdate,
            settingsButtonLabel: "Open Software Update",
            fixCommands: fixCmds,
            undoCommands: undoCmds,
            undoDescription: "Restore previous Software Update preferences"
        )
    }

    /// Reads `.GlobalPreferences → LDMGlobalEnabled` (available on macOS 13 Ventura and later).
    /// Marked `.advisory` in Balanced/Everyday profiles because Lockdown Mode breaks JIT JS and some attachments;
    /// elevated to `.exposed` (`.high`) in the High-Risk profile.
    public static func checkLockdownMode(runner: CommandExecuting) -> CheckFinding {
        let enabled = SystemInfo.readDefaultsBool(domain: ".GlobalPreferences", key: "LDMGlobalEnabled", runner: runner) ?? false

        return CheckFinding(
            id: "platform.lockdown_mode",
            title: "Lockdown Mode",
            category: .platform,
            severity: .advisory,
            highRiskSeverity: .high,
            axis: .security,
            status: enabled ? .hardened : .advisory,
            fixMode: .guidedManual,
            currentValue: enabled ? "Enabled (LDMGlobalEnabled = 1)" : "Off (standard mode)",
            recommendedValue: "Optional (Recommended for high-risk individuals)",
            threatExplanation: "Lockdown Mode dramatically shrinks the zero-click mercenary spyware attack surface by disabling JavaScript JIT compilation in Safari, blocking most Message attachments, restricting unknown FaceTime calls, and locking down USB/configuration profiles.",
            usabilityTradeoff: "Noticeable everyday impact: some websites load slower or lose features, shared photo albums/link previews are blocked, and wired accessories require unlocking your Mac. Best for journalists, activists, executives, or high-risk profiles.",
            details: [
                "Checked key: .GlobalPreferences → LDMGlobalEnabled",
                enabled ? "Lockdown Mode is active on this Mac." : "Lockdown Mode is currently disabled. Switch to the High-Risk profile if your threat model requires it."
            ],
            manualSteps: [
                "Click 'Open Privacy & Security' below.",
                "Scroll to the bottom and click Lockdown Mode.",
                "Review the feature restrictions and click Turn On Lockdown Mode.",
                "Your Mac will restart to apply Lockdown Mode. Reopen Maccinate to confirm."
            ],
            settingsURL: SystemSettingsURL.privacySecurity,
            settingsButtonLabel: "Open Privacy & Security"
        )
    }
}
