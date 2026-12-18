import Foundation

/// Audits modern macOS security auditing posture (`EndpointSecurity` vs. deprecated OpenBSM `audit_control`)
/// and local persistence locations (`LaunchAgents`, `LaunchDaemons`, and user `crontab`).
public enum AuditPersistChecks {
    public static func runAll(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current()
    ) -> [CheckFinding] {
        [
            checkEndpointSecurityVsAuditControl(runner: runner, environment: environment),
            checkPersistenceLaunchItems(runner: runner)
        ]
    }

    /// Inspects active EndpointSecurity system extensions (`systemextensionsctl list`) and `/usr/bin/eslogger`
    /// instead of pushing legacy OpenBSM `/etc/security/audit_control` changes.
    ///
    /// Context: Apple deprecated OpenBSM (`auditd` / `audit_control`) in macOS 11 and disabled it by default
    /// starting in macOS 14 Sonoma. Many legacy hardening apps still flag missing `audit_control` files or run
    /// unsafe `chmod`/`chown` scripts on them; maccinate reports accurate modern EndpointSecurity posture instead.
    public static func checkEndpointSecurityVsAuditControl(
        runner: CommandExecuting,
        environment: MacOSEnvironment = .current()
    ) -> CheckFinding {
        let sysExtOut = runner.run("/usr/bin/systemextensionsctl", ["list"])
        let esLoggerExists = FileManager.default.isExecutableFile(atPath: "/usr/bin/eslogger")
        let auditdRunning = runner.run("/bin/launchctl", ["print", "system/com.apple.auditd"]).succeeded
        let auditControlExists = FileManager.default.fileExists(atPath: "/etc/security/audit_control")

        let extLines = sysExtOut.stdout
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && ($0.contains("activated enabled") || $0.contains("endpoint_security")) }

        var details: [String] = []
        details.append(
            environment.openBSMDisabledByDefault
                ? "macOS \(environment.majorVersion) disables legacy OpenBSM auditing (/etc/security/audit_control) by default in favor of Apple's EndpointSecurity API."
                : "macOS \(environment.majorVersion) still includes deprecated OpenBSM auditing; Apple recommends EndpointSecurity API on modern macOS."
        )
        details.append("eslogger (Apple's built-in EndpointSecurity CLI) available: \(esLoggerExists ? "Yes (/usr/bin/eslogger)" : "No")")
        details.append("Legacy OpenBSM auditd running: \(auditdRunning ? "Yes" : "No") | /etc/security/audit_control present: \(auditControlExists ? "Yes" : "No")")

        if extLines.isEmpty {
            details.append("Active third-party EndpointSecurity system extensions: None detected.")
        } else {
            details.append("Detected system extension entries:")
            details.append(contentsOf: extLines.prefix(8))
        }

        let summary: String
        if !extLines.isEmpty {
            summary = "\(extLines.count) active system extension(s) detected; EndpointSecurity API ready"
        } else if auditdRunning {
            summary = "Legacy OpenBSM auditd is running (deprecated); no third-party EndpointSecurity monitor installed"
        } else {
            summary = "Modern macOS posture (OpenBSM disabled; EndpointSecurity API available, no third-party EDR)"
        }

        return CheckFinding(
            id: "audit.endpoint_security",
            title: "Security Auditing: EndpointSecurity API (vs. legacy audit_control)",
            category: .auditing,
            severity: .advisory,
            axis: .security,
            status: !extLines.isEmpty ? .hardened : .advisory,
            fixMode: .advisoryOnly,
            currentValue: summary,
            recommendedValue: "Use modern EndpointSecurity tools instead of re-enabling deprecated OpenBSM audit_control",
            threatExplanation: "Legacy hardening apps still flag missing /etc/security/audit_control files and attempt to re-enable deprecated OpenBSM auditing (which can even corrupt directory permissions if misconfigured). Modern macOS security telemetry relies on Apple's EndpointSecurity framework and Unified Logging.",
            usabilityTradeoff: "For personal Macs, macOS's built-in XProtect + Gatekeeper are solid; power users wanting real-time EndpointSecurity visibility can optionally install open-source tools like Objective-See's BlockBlock/LuLu or North Pole Security's Santa.",
            details: details,
            manualSteps: [
                "Do NOT follow outdated scripts telling you to force-enable /etc/security/audit_control.",
                "If you want real-time process/persistence monitoring via EndpointSecurity, consider lightweight open-source Mac security tools (e.g., BlockBlock, LuLu, or Santa).",
                "You can also review System Extensions in System Settings → General → Login Items & Extensions."
            ],
            settingsURL: SystemSettingsURL.loginItems,
            settingsButtonLabel: "Open Login Items & Extensions"
        )
    }

    /// Enumerates third-party persistence entries in `~/Library/LaunchAgents`, `/Library/LaunchAgents`,
    /// `/Library/LaunchDaemons`, and user `crontab -l`.
    public static func checkPersistenceLaunchItems(runner: CommandExecuting) -> CheckFinding {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let dirs: [(label: String, path: String)] = [
            ("User LaunchAgents", "\(home)/Library/LaunchAgents"),
            ("System LaunchAgents", "/Library/LaunchAgents"),
            ("System LaunchDaemons", "/Library/LaunchDaemons")
        ]

        var items: [String] = []
        for entry in dirs {
            if let files = try? fm.contentsOfDirectory(atPath: entry.path) {
                for file in files.filter({ $0.hasSuffix(".plist") }).sorted() {
                    items.append("[\(entry.label)] \(file)")
                }
            }
        }

        let cronOut = runner.run("/usr/bin/crontab", ["-l"])
        var cronLines: [String] = []
        if cronOut.succeeded {
            cronLines = cronOut.stdout
                .components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        }
        for line in cronLines {
            items.append("[User crontab] \(line)")
        }

        let status: CheckStatus
        if items.isEmpty {
            status = .hardened
        } else if items.count > 12 || !cronLines.isEmpty {
            status = .exposed
        } else {
            status = .manualReview
        }

        var details = items.isEmpty
            ? ["No third-party LaunchAgents, LaunchDaemons, or user cron jobs detected."]
            : Array(items.prefix(25))
        if items.count > 25 {
            details.append("… and \(items.count - 25) more background item(s).")
        }

        return CheckFinding(
            id: "audit.persistence",
            title: "Background Persistence (LaunchAgents, LaunchDaemons & Cron)",
            category: .auditing,
            severity: .high,
            axis: .security,
            status: status,
            fixMode: .guidedManual,
            currentValue: "\(items.count) third-party background item(s) found",
            recommendedValue: "Audit regularly and remove unrecognized updaters or background agents",
            threatExplanation: "LaunchAgents, LaunchDaemons, and cron jobs are the #1 persistence mechanism used by macOS malware, adware, and silent telemetry updaters to survive reboots.",
            usabilityTradeoff: "Disabling unknown or unused background items speeds up login and shrinks attack surface; keep items belonging to apps you intentionally rely on (like backups or VPNs).",
            details: details,
            manualSteps: [
                "Review the list of LaunchAgents, LaunchDaemons, and cron jobs below for anything you don't recognize.",
                "Click 'Open Login Items & Extensions' to disable unwanted apps allowed to run in the background.",
                "Return here and click Check Again (or 'Mark as Done' once reviewed)."
            ],
            settingsURL: SystemSettingsURL.loginItems,
            settingsButtonLabel: "Open Login Items & Extensions"
        )
    }
}
