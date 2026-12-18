import Foundation

/// Central orchestrator that runs all macOS privacy & security checks, ranks findings by risk/profile,
/// computes the 0–100 posture score (respecting user snoozes & manual check-offs), and exports reports.
public final class CheckRegistry: Sendable {
    private let runner: CommandExecuting
    private let environment: MacOSEnvironment

    public init(
        runner: CommandExecuting = LiveCommandRunner(),
        environment: MacOSEnvironment = .current()
    ) {
        self.runner = runner
        self.environment = environment
    }

    /// Executes every check across all 9 local domains.
    /// Keep `CHECKS_MANIFEST.md` updated whenever adding or renaming any check ID here.
    public func runAllChecks(hasFDA: Bool? = nil) -> [CheckFinding] {
        let resolvedFDA = hasFDA ?? SystemInfo.hasFullDiskAccess()
        var findings: [CheckFinding] = []
        findings.append(contentsOf: PlatformChecks.runAll(runner: runner))
        findings.append(contentsOf: AISiriSearchChecks.runAll(runner: runner, environment: environment))
        findings.append(contentsOf: TelemetryChecks.runAll(runner: runner))
        findings.append(contentsOf: TCCChecks.runAll(runner: runner, environment: environment, hasFDA: resolvedFDA))
        findings.append(contentsOf: NetworkChecks.runAll(runner: runner))
        findings.append(contentsOf: AuditPersistChecks.runAll(runner: runner, environment: environment))
        findings.append(contentsOf: FilesystemChecks.runAll())
        findings.append(contentsOf: PhysicalChecks.runAll(runner: runner, environment: environment))
        findings.append(contentsOf: AppContinuityChecks.runAll(runner: runner, hasFDA: resolvedFDA))
        return findings
    }

    /// Re-runs a single check by ID for instant "Check Again" feedback after applying a fix.
    public func runSingleCheck(id: String, hasFDA: Bool? = nil) -> CheckFinding? {
        let resolvedFDA = hasFDA ?? SystemInfo.hasFullDiskAccess()
        switch id {
        case "platform.sip": return PlatformChecks.checkSIP(runner: runner)
        case "platform.authenticated_root": return PlatformChecks.checkAuthenticatedRoot(runner: runner)
        case "platform.filevault": return PlatformChecks.checkFileVault(runner: runner)
        case "platform.gatekeeper": return PlatformChecks.checkGatekeeper(runner: runner)
        case "platform.software_updates": return PlatformChecks.checkSoftwareUpdates(runner: runner)
        case "platform.lockdown_mode": return PlatformChecks.checkLockdownMode(runner: runner)
        case "ai.spotlight_improve_search": return AISiriSearchChecks.checkSpotlightImproveSearch(runner: runner)
        case "ai.siri_data_sharing": return AISiriSearchChecks.checkSiriDataSharing(runner: runner)
        case "ai.siri_enabled": return AISiriSearchChecks.checkSiriEnabled(runner: runner)
        case "ai.spotlight_suggestions": return AISiriSearchChecks.checkSpotlightSuggestions(runner: runner)
        case "ai.apple_intelligence": return AISiriSearchChecks.checkAppleIntelligenceOptIn(runner: runner, environment: environment)
        case "ai.apple_intelligence_report": return AISiriSearchChecks.checkAppleIntelligenceReport(runner: runner, environment: environment)
        case "ai.third_party_extensions": return AISiriSearchChecks.checkAppleIntelligenceExtensions(runner: runner, environment: environment)
        case "telemetry.diagnostics": return TelemetryChecks.checkDiagnosticsTelemetry(runner: runner)
        case "telemetry.personalized_ads": return TelemetryChecks.checkPersonalizedAds(runner: runner)
        case "telemetry.crash_reporter": return TelemetryChecks.checkCrashReporter(runner: runner)
        case "tcc.full_disk_access", "tcc.screen_accessibility", "tcc.sensors_files", "tcc.location_services", "tcc.local_network":
            return TCCChecks.runAll(runner: runner, environment: environment, hasFDA: resolvedFDA).first(where: { $0.id == id })
        case "network.firewall": return NetworkChecks.checkFirewallEnabled(runner: runner)
        case "network.stealth_mode": return NetworkChecks.checkFirewallStealth(runner: runner)
        case "network.firewall_auto_signed": return NetworkChecks.checkFirewallAutoAllowSigned(runner: runner)
        case "network.ssh": return NetworkChecks.checkRemoteLoginSSH(runner: runner)
        case "network.remote_apple_events": return NetworkChecks.checkRemoteAppleEvents(runner: runner)
        case "network.file_sharing": return NetworkChecks.checkFileSharingSMB(runner: runner)
        case "network.screen_sharing_ard": return NetworkChecks.checkScreenSharingAndARD(runner: runner)
        case "network.printer_sharing": return NetworkChecks.checkPrinterSharing(runner: runner)
        case "network.airplay_receiver": return NetworkChecks.checkAirPlayReceiver(runner: runner)
        case "network.airdrop": return NetworkChecks.checkAirDropMode(runner: runner)
        case "network.bonjour": return NetworkChecks.checkBonjourMulticast(runner: runner)
        case "network.dns_encryption": return NetworkChecks.checkDNSEncryption(runner: runner)
        case "audit.endpoint_security": return AuditPersistChecks.checkEndpointSecurityVsAuditControl(runner: runner, environment: environment)
        case "audit.persistence": return AuditPersistChecks.checkPersistenceLaunchItems(runner: runner)
        case "fs.world_writable_folders": return FilesystemChecks.checkWorldWritableFolders()
        case "fs.home_permissions": return FilesystemChecks.checkHomeDirectoryPermissions()
        case "physical.auto_login": return PhysicalChecks.checkAutoLogin(runner: runner)
        case "physical.guest_account": return PhysicalChecks.checkGuestAccount(runner: runner)
        case "physical.password_hints": return PhysicalChecks.checkPasswordHints(runner: runner)
        case "physical.wake_on_lan": return PhysicalChecks.checkWakeForNetworkAccess(runner: runner)
        case "physical.lock_screen": return PhysicalChecks.checkLockScreenPolicy(runner: runner)
        case "physical.usb_accessories": return PhysicalChecks.checkUSBAccessoriesPolicy(environment: environment)
        case "apps.safari_privacy": return AppContinuityChecks.checkSafariPrivacy(runner: runner, hasFDA: resolvedFDA)
        case "apps.handoff": return AppContinuityChecks.checkHandoff(runner: runner)
        case "apps.captive_portal": return AppContinuityChecks.checkCaptivePortal(runner: runner)
        default:
            return runAllChecks(hasFDA: resolvedFDA).first(where: { $0.id == id })
        }
    }

    public func buildReport(
        profile: ThreatProfile = .balanced,
        hasFDA: Bool? = nil,
        userStates: [String: CheckUserState] = [:]
    ) -> ScanReport {
        let fda = hasFDA ?? SystemInfo.hasFullDiskAccess()
        let findings = Self.rankFindings(runAllChecks(hasFDA: fda), for: profile, userStates: userStates)
        let score = Self.computeScore(findings: findings, for: profile, userStates: userStates)
        return ScanReport(
            macOSVersion: SystemInfo.macOSVersion(runner: runner),
            architecture: SystemInfo.architecture(runner: runner),
            hasFullDiskAccess: fda,
            profile: profile,
            score: score,
            findings: findings,
            recommendations: RecommendationsCatalog.all
        )
    }

    /// Ranks findings highest-urgency first: Exposed → Needs FDA → Needs Review → Advisory → Protected.
    /// Snoozed items are gently pushed below active items (still visible, never deleted) so the view stays calm.
    public static func rankFindings(
        _ findings: [CheckFinding],
        for profile: ThreatProfile,
        userStates: [String: CheckUserState] = [:],
        now: Date = Date()
    ) -> [CheckFinding] {
        findings.sorted { lhs, rhs in
            let lhsState = userStates[lhs.id]
            let rhsState = userStates[rhs.id]
            let lhsSnoozed = lhsState?.isCurrentlySnoozed(now: now) ?? false
            let rhsSnoozed = rhsState?.isCurrentlySnoozed(now: now) ?? false

            let lhsStatus = lhs.effectiveStatus(for: profile, userState: lhsState)
            let rhsStatus = rhs.effectiveStatus(for: profile, userState: rhsState)

            // Active attention items come before snoozed items; protected items remain at the bottom.
            let lhsBucket = sortBucket(status: lhsStatus, isSnoozed: lhsSnoozed)
            let rhsBucket = sortBucket(status: rhsStatus, isSnoozed: rhsSnoozed)
            if lhsBucket != rhsBucket {
                return lhsBucket > rhsBucket
            }

            let lhsSev = lhs.effectiveSeverity(for: profile)
            let rhsSev = rhs.effectiveSeverity(for: profile)
            if lhsSev != rhsSev {
                return lhsSev > rhsSev
            }

            if profile == .everydayPrivacy && lhs.axis.includesPrivacy != rhs.axis.includesPrivacy {
                return lhs.axis.includesPrivacy
            }

            return lhs.title.localizedCaseInsensitiveCompare(rhs.title) == .orderedAscending
        }
    }

    private static func sortBucket(status: CheckStatus, isSnoozed: Bool) -> Int {
        if status == .hardened { return 0 }
        if isSnoozed { return 1 }
        switch status {
        case .exposed: return 6
        case .needsFDA: return 5
        case .manualReview: return 4
        case .advisory: return 3
        case .error: return 2
        case .hardened: return 0
        }
    }

    /// Computes a weighted 0–100 score.
    /// - Protected & manually checked-off items earn full credit.
    /// - Snoozed items are excluded from the denominator so consciously deferred items don't nag the score.
    public static func computeScore(
        findings: [CheckFinding],
        for profile: ThreatProfile,
        userStates: [String: CheckUserState] = [:],
        now: Date = Date()
    ) -> Int {
        var earned = 0.0
        var possible = 0.0
        for item in findings {
            let uState = userStates[item.id]
            let status = item.effectiveStatus(for: profile, userState: uState)
            if uState?.isCurrentlySnoozed(now: now) == true && status != .hardened {
                continue
            }
            let weight = Double(item.effectiveSeverity(for: profile).penaltyWeight)
            guard weight > 0 else { continue }
            switch status {
            case .hardened:
                possible += weight
                earned += weight
            case .exposed:
                possible += weight
            case .manualReview, .needsFDA:
                possible += weight * 0.5
                earned += weight * 0.25
            case .advisory, .error:
                break
            }
        }
        guard possible > 0 else { return 100 }
        return max(0, min(100, Int((earned / possible * 100.0).rounded())))
    }

    public static func exportJSON(_ report: ScanReport) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(report),
              let json = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return json
    }

    public static func exportMarkdown(_ report: ScanReport) -> String {
        let fmt = ISO8601DateFormatter()
        var lines: [String] = []
        lines.append("# Maccinate Privacy & Security Audit Report")
        lines.append("")
        lines.append("- **Generated:** \(fmt.string(from: report.generatedAt))")
        lines.append("- **System:** \(report.macOSVersion) (\(report.architecture))")
        lines.append("- **Threat Profile:** \(report.profile.rawValue)")
        lines.append("- **Full Disk Access:** \(report.hasFullDiskAccess ? "Granted" : "Not Granted (some app permission & Safari checks require manual review)")")
        lines.append("- **Score:** **\(report.score) / 100**")
        lines.append("")

        let exposed = report.findings.filter { $0.effectiveStatus(for: report.profile) == .exposed }
        let review = report.findings.filter {
            let st = $0.effectiveStatus(for: report.profile)
            return st == .manualReview || st == .needsFDA
        }
        let hardened = report.findings.filter { $0.effectiveStatus(for: report.profile) == .hardened }
        let advisory = report.findings.filter { $0.effectiveStatus(for: report.profile) == .advisory }

        lines.append("## Summary")
        lines.append("- Exposed: **\(exposed.count)**")
        lines.append("- Needs Review / Full Disk Access: **\(review.count)**")
        lines.append("- Protected: **\(hardened.count)**")
        lines.append("- Advisory: **\(advisory.count)**")
        lines.append("")

        lines.append("## Findings (Ranked by Risk)")
        lines.append("")
        lines.append("| Severity | Status | Axis | Check | Current Value | Fix Mode |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for item in report.findings {
            let sev = item.effectiveSeverity(for: report.profile).label
            let st = item.effectiveStatus(for: report.profile).rawValue
            let cur = item.currentValue.replacingOccurrences(of: "|", with: "/")
            lines.append("| \(sev) | \(st) | \(item.axis.rawValue) | \(item.title) | \(cur) | \(item.fixMode.rawValue) |")
        }

        if !exposed.isEmpty {
            lines.append("")
            lines.append("## Exposed Item Details & Suggested Actions")
            for item in exposed {
                lines.append("")
                lines.append("### [\(item.effectiveSeverity(for: report.profile).shortTag)] \(item.title)")
                lines.append("- **Axis:** \(item.axis.rawValue)")
                lines.append("- **Current:** \(item.currentValue)")
                lines.append("- **Recommended:** \(item.recommendedValue)")
                lines.append("- **Risk / Exposure:** \(item.threatExplanation)")
                lines.append("- **Usability Tradeoff:** \(item.usabilityTradeoff)")
                if !item.fixCommands.isEmpty {
                    lines.append("- **Auto-Fix Commands:**")
                    for cmd in item.fixCommands {
                        lines.append("  - `\(cmd.displayCommand)`")
                    }
                }
                if !item.manualSteps.isEmpty {
                    lines.append("- **Manual Steps:**")
                    for step in item.manualSteps {
                        lines.append("  1. \(step)")
                    }
                }
            }
        }

        lines.append("")
        lines.append("## Additional Recommendations (Unverifiable Locally)")
        for rec in report.recommendations {
            lines.append("- **[\(rec.severity.shortTag)] \(rec.title):** \(rec.whyItMatters)")
        }

        return lines.joined(separator: "\n") + "\n"
    }
}
