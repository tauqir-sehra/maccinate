import Foundation
import SQLite3
import Testing
@testable import MaccinateCore

final class MockCommandRunner: CommandExecuting, @unchecked Sendable {
    var responses: [String: CommandOutput] = [:]
    var recordedCalls: [(String, [String])] = []
    var recordedAdminBatches: [[FixCommandSpec]] = []
    var adminBatchResponse = CommandOutput(exitCode: 0, stdout: "ok", stderr: "")

    func stub(_ executable: String, _ args: [String], exitCode: Int32 = 0, stdout: String = "", stderr: String = "") {
        let key = ([executable] + args).joined(separator: " ")
        responses[key] = CommandOutput(exitCode: exitCode, stdout: stdout, stderr: stderr)
    }

    func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandOutput {
        recordedCalls.append((executable, arguments))
        let key = ([executable] + arguments).joined(separator: " ")
        if let match = responses[key] {
            return match
        }
        return CommandOutput(exitCode: 1, stdout: "", stderr: "not stubbed: \(key)")
    }

    func runAdminBatch(_ commands: [FixCommandSpec]) -> CommandOutput {
        recordedAdminBatches.append(commands)
        return adminBatchResponse
    }
}

@Suite("MaccinateCore Checks, Scoring, Filesystem, TCC WAL, Snooze & Manifest")
struct MaccinateCoreTests {
    @Test("Platform checks parse SIP, FileVault, Gatekeeper, and Lockdown Mode")
    func platformChecksParsing() {
        let mock = MockCommandRunner()
        mock.stub("/usr/bin/csrutil", ["status"], stdout: "System Integrity Protection status: enabled.")
        mock.stub("/usr/bin/csrutil", ["authenticated-root", "status"], stdout: "Authenticated Root status: enabled")
        mock.stub("/usr/bin/fdesetup", ["status"], stdout: "FileVault is Off.")
        mock.stub("/usr/sbin/spctl", ["--status"], stdout: "assessments disabled")
        mock.stub("/usr/bin/defaults", ["read", ".GlobalPreferences", "LDMGlobalEnabled"], stdout: "0")

        let sip = PlatformChecks.checkSIP(runner: mock)
        #expect(sip.status == .hardened)

        let fv = PlatformChecks.checkFileVault(runner: mock)
        #expect(fv.status == .exposed)
        #expect(fv.severity == .critical)

        let gk = PlatformChecks.checkGatekeeper(runner: mock)
        #expect(gk.status == .exposed)
        #expect(gk.fixMode == .autoAdmin)

        let lockdown = PlatformChecks.checkLockdownMode(runner: mock)
        #expect(lockdown.status == .advisory)
        #expect(lockdown.effectiveStatus(for: .balanced) == .advisory)
        #expect(lockdown.effectiveStatus(for: .highRisk) == .exposed)
        #expect(lockdown.effectiveSeverity(for: .highRisk) == .high)

        // Error output from fdesetup/csrutil should become manualReview, not false Critical Exposed
        let errMock = MockCommandRunner()
        errMock.stub("/usr/bin/fdesetup", ["status"], exitCode: 1, stderr: "Error: Unknown volume or device specifier: '/'.")
        errMock.stub("/usr/bin/csrutil", ["authenticated-root", "status"], exitCode: 1, stderr: "csrutil: No macOS installations found")
        #expect(PlatformChecks.checkFileVault(runner: errMock).status == .manualReview)
        #expect(PlatformChecks.checkAuthenticatedRoot(runner: errMock).status == .manualReview)
    }

    @Test("Spotlight Help Apple Improve Search and Siri checks")
    func spotlightImproveSearchAndSiriChecks() {
        let mock = MockCommandRunner()
        mock.stub("/usr/bin/defaults", ["read", "com.apple.assistant.support", "Search Queries Data Sharing Status"], stdout: "1")
        mock.stub("/usr/bin/defaults", ["read", "com.apple.assistant.support", "Siri Data Sharing Opt-In Status"], stdout: "2")
        mock.stub("/usr/bin/defaults", ["read", "com.apple.assistant.support", "Assistant Enabled"], stdout: "1")

        let search = AISiriSearchChecks.checkSpotlightImproveSearch(runner: mock)
        #expect(search.status == .exposed)
        #expect(search.fixMode == .autoUser)
        #expect(search.safeForBatchFix)
        #expect(search.fixCommands.first?.arguments == ["write", "com.apple.assistant.support", "Search Queries Data Sharing Status", "-int", "2"])

        let siriData = AISiriSearchChecks.checkSiriDataSharing(runner: mock)
        #expect(siriData.status == .hardened)

        let siriOn = AISiriSearchChecks.checkSiriEnabled(runner: mock)
        #expect(siriOn.status == .exposed)
        #expect(!siriOn.safeForBatchFix)
    }

    @Test("Multi-macOS version gating adapts Apple Intelligence, Local Network, and USB checks")
    func multiMacOSVersionGating() {
        let mock = MockCommandRunner()
        let venturaIntel = MacOSEnvironment(majorVersion: 13, minorVersion: 6, isAppleSilicon: false)
        let sequoiaArm = MacOSEnvironment(majorVersion: 15, minorVersion: 2, isAppleSilicon: true)

        #expect(!venturaIntel.supportsAppleIntelligence)
        #expect(!venturaIntel.supportsLocalNetworkTCC)
        #expect(!venturaIntel.openBSMDisabledByDefault)
        #expect(!venturaIntel.supportsUSBAccessoryPrompt)

        #expect(sequoiaArm.supportsAppleIntelligence)
        #expect(sequoiaArm.supportsLocalNetworkTCC)
        #expect(sequoiaArm.openBSMDisabledByDefault)
        #expect(sequoiaArm.supportsUSBAccessoryPrompt)

        let aiOld = AISiriSearchChecks.checkAppleIntelligenceOptIn(runner: mock, environment: venturaIntel)
        #expect(aiOld.status == .hardened)
        #expect(aiOld.currentValue.contains("Not applicable"))

        let localNetOld = TCCChecks.checkLocalNetworkAccess(environment: venturaIntel)
        #expect(localNetOld.status == .advisory)

        let usbIntel = PhysicalChecks.checkUSBAccessoriesPolicy(environment: venturaIntel)
        #expect(usbIntel.status == .advisory)
    }

    @Test("Network checks parse Firewall, Stealth Mode, CUPS, and AirDrop")
    func networkChecksParsing() {
        let mock = MockCommandRunner()
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        mock.stub(fw, ["--getglobalstate"], stdout: "Firewall is disabled. (State = 0)")
        mock.stub(fw, ["--getstealthmode"], stdout: "Stealth mode enabled")
        mock.stub("/usr/sbin/cupsctl", [], stdout: "_share_printers=1\n_debug_logging=0\n")
        mock.stub("/usr/bin/defaults", ["read", "com.apple.sharingd", "DiscoverableMode"], stdout: "Everyone")

        #expect(NetworkChecks.checkFirewallEnabled(runner: mock).status == .exposed)
        #expect(NetworkChecks.checkFirewallStealth(runner: mock).status == .hardened)
        #expect(NetworkChecks.checkPrinterSharing(runner: mock).status == .exposed)
        let airdrop = NetworkChecks.checkAirDropMode(runner: mock)
        #expect(airdrop.status == .exposed)
        #expect(airdrop.safeForBatchFix)
    }

    @Test("World-writable folder scanner flags non-sticky o+w dirs and skips sticky dirs")
    func worldWritableDirectoryScannerIgnoresStickyBit() throws {
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("maccinate-fs-test-\(UUID().uuidString)")
        let badDir = base.appendingPathComponent("bad_world_writable")
        let stickyDir = base.appendingPathComponent("sticky_shared")
        let safeDir = base.appendingPathComponent("safe_dir")

        try fm.createDirectory(at: badDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: stickyDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: safeDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: base) }

        try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: badDir.path)
        try fm.setAttributes([.posixPermissions: 0o1777], ofItemAtPath: stickyDir.path)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: safeDir.path)

        let hits = FilesystemChecks.scanWorldWritableDirectories(roots: [base.path])
        #expect(hits.count == 1)
        #expect(hits.first?.path == (badDir.path as NSString).standardizingPath)

        let finding = FilesystemChecks.checkWorldWritableFolders(roots: [base.path])
        #expect(finding.status == .exposed)
        #expect(finding.severity == .critical)
        #expect(finding.fixCommands.count == 1)
        #expect(finding.fixCommands.first?.arguments.first == "o-w")
    }

    @Test("TCC WAL-mode SQLite reader lists Camera, Microphone, Photos, and Folder apps cleanly")
    func tccWALModeCameraMicrophoneListing() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("maccinate-tcc-wal-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let userDB = dir.appendingPathComponent("user_TCC.db")
        let systemDB = dir.appendingPathComponent("system_TCC.db")

        var db: OpaquePointer?
        #expect(sqlite3_open(userDB.path, &db) == SQLITE_OK)
        let setupUserSQL = """
        PRAGMA journal_mode=WAL;
        CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER);
        INSERT INTO access VALUES ('kTCCServiceCamera', 'us.zoom.xos', 2);
        INSERT INTO access VALUES ('kTCCServiceMicrophone', 'com.tinyspeck.slackmacgap', 2);
        INSERT INTO access VALUES ('kTCCServicePhotos', 'com.example.editor', 3);
        INSERT INTO access VALUES ('kTCCServiceSystemPolicyDesktopFolder', 'com.example.sync', 2);
        INSERT INTO access VALUES ('kTCCServiceCamera', 'com.denied.cam', 0);
        """
        #expect(sqlite3_exec(db, setupUserSQL, nil, nil, nil) == SQLITE_OK)
        // Intentionally keep DB open while querying to simulate live tccd WAL writes!
        defer { sqlite3_close(db) }

        let sensorFinding = TCCChecks.checkSensorTCC(
            userTCCPath: userDB.path,
            systemTCCPath: systemDB.path,
            hasFDA: true
        )
        #expect(sensorFinding.status == .manualReview)
        #expect(sensorFinding.currentValue.contains("4 permission(s)"))
        let joinedDetails = sensorFinding.details.joined(separator: "\n")
        #expect(joinedDetails.contains("Camera"))
        #expect(joinedDetails.contains("us.zoom.xos"))
        #expect(joinedDetails.contains("Microphone"))
        #expect(joinedDetails.contains("com.tinyspeck.slackmacgap"))
        #expect(joinedDetails.contains("[Limited]"))
        #expect(joinedDetails.contains("Desktop Folder"))
        #expect(!joinedDetails.contains("com.denied.cam"))
    }

    @Test("TCC SQLite audit detects broad shell FDA and handles no-FDA gracefully")
    func tccSQLiteAuditDetectsShellFDA() throws {
        let dbURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("maccinate-tcc-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: dbURL) }

        var db: OpaquePointer?
        #expect(sqlite3_open(dbURL.path, &db) == SQLITE_OK)
        let createSQL = """
        CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER);
        INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.apple.Terminal', 2);
        INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.maccinate.app', 2);
        INSERT INTO access VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.denied.app', 0);
        """
        #expect(sqlite3_exec(db, createSQL, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let audit = TCCChecks.checkFullDiskAccessAudit(systemTCCPath: dbURL.path, hasFDA: true)
        #expect(audit.status == .exposed)
        #expect(audit.details.contains(where: { $0.contains("com.apple.Terminal") }))
        #expect(!audit.details.contains(where: { $0.contains("com.denied.app") }))

        let noFDA = TCCChecks.checkFullDiskAccessAudit(systemTCCPath: dbURL.path, hasFDA: false)
        #expect(noFDA.status == .needsFDA)
    }

    @Test("Snooze and Manual Check-Off persist, quiet ranking, and update score cleanly")
    func snoozeAndManualCheckOffBehavior() throws {
        let stateFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("maccinate-states-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: stateFile) }

        let store = CheckUserStateStore(fileURL: stateFile)
        let now = Date()
        let future = Calendar.current.date(byAdding: .day, value: 7, to: now)!
        let past = Calendar.current.date(byAdding: .day, value: -1, to: now)!

        let states: [String: CheckUserState] = [
            "network.firewall": CheckUserState(isSnoozed: true, snoozedUntil: future),
            "ai.spotlight_improve_search": CheckUserState(markedDoneAt: now),
            "expired.item": CheckUserState(isSnoozed: true, snoozedUntil: past)
        ]
        store.saveAll(states)
        let loaded = store.loadAll()

        #expect(loaded["network.firewall"]?.isCurrentlySnoozed(now: now) == true)
        #expect(loaded["expired.item"]?.isCurrentlySnoozed(now: now) == false)
        #expect(loaded["ai.spotlight_improve_search"]?.isMarkedDone == true)

        let mock = MockCommandRunner()
        mock.stub("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"], stdout: "Firewall is disabled. (State = 0)")
        mock.stub("/usr/bin/defaults", ["read", "com.apple.assistant.support", "Search Queries Data Sharing Status"], stdout: "1")
        mock.stub("/usr/bin/defaults", ["read", "com.apple.AdLib", "allowApplePersonalizedAdvertising"], stdout: "1")

        let fw = NetworkChecks.checkFirewallEnabled(runner: mock)
        let search = AISiriSearchChecks.checkSpotlightImproveSearch(runner: mock)
        let ads = TelemetryChecks.checkPersonalizedAds(runner: mock)

        let baseScore = CheckRegistry.computeScore(findings: [fw, search, ads], for: .balanced)
        let adjustedScore = CheckRegistry.computeScore(findings: [fw, search, ads], for: .balanced, userStates: loaded, now: now)
        #expect(adjustedScore > baseScore)

        // Snoozed firewall should still be present, ranked AFTER active exposed ads and BEFORE protected search
        let ranked = CheckRegistry.rankFindings([fw, search, ads], for: .balanced, userStates: loaded, now: now)
        #expect(ranked.map(\.id) == [ads.id, fw.id, search.id])
    }

    @Test("Batch fix consolidates admin calls and UndoStore reverts cleanly")
    func batchFixAndUndoStoreRoundTrip() throws {
        let undoFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("maccinate-undo-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: undoFile) }

        let mock = MockCommandRunner()
        mock.stub("/usr/bin/defaults", ["write", "com.apple.AdLib", "allowApplePersonalizedAdvertising", "-bool", "false"], exitCode: 0)
        mock.stub("/usr/bin/defaults", ["write", "com.apple.AdLib", "allowApplePersonalizedAdvertising", "-bool", "true"], exitCode: 0)

        let userFinding = TelemetryChecks.checkPersonalizedAds(runner: mock)
        let adminFinding = NetworkChecks.checkFirewallEnabled(runner: mock)

        let store = UndoStore(fileURL: undoFile)
        let executor = FixExecutor(runner: mock, undoStore: store)
        let outcome = executor.applyBatch([userFinding, adminFinding])

        #expect(outcome.succeeded.count == 2)
        #expect(outcome.failed.isEmpty)
        #expect(mock.recordedAdminBatches.count == 1)

        let records = store.loadAll()
        #expect(records.count == 2)

        let adRecord = try #require(store.latestActiveRecord(for: userFinding.id))
        let revertOut = executor.revert(adRecord)
        #expect(revertOut.succeeded)
        #expect(store.latestActiveRecord(for: userFinding.id) == nil)
    }

    @Test("Scoring, ranking, and JSON/Markdown report export")
    func scoringRankingAndExportFormats() {
        let mock = MockCommandRunner()
        let report = CheckRegistry(runner: mock).buildReport(profile: .balanced, hasFDA: false)
        #expect(report.findings.count == 46)
        #expect(report.recommendations.count == 10)
        #expect(report.score >= 0 && report.score <= 100)

        let json = CheckRegistry.exportJSON(report)
        #expect(json.contains("ai.spotlight_improve_search"))
        #expect(json.contains("audit.endpoint_security"))
        #expect(json.contains("platform.lockdown_mode"))

        let md = CheckRegistry.exportMarkdown(report)
        #expect(md.contains("# maccinate Privacy & Security Audit Report"))
        #expect(md.contains("Help Apple Improve Search"))
    }

    @Test("CHECKS_MANIFEST.md documents every registered check ID and recommendation ID")
    func manifestCoversEveryRegisteredCheckID() throws {
        // Locate CHECKS_MANIFEST.md relative to this test file's repo root.
        let testFileURL = URL(fileURLWithPath: #filePath)
        let repoRoot = testFileURL
            .deletingLastPathComponent() // MaccinateCoreTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repo root
        let manifestURL = repoRoot.appendingPathComponent("CHECKS_MANIFEST.md")
        let manifest = try String(contentsOf: manifestURL, encoding: .utf8)

        let mock = MockCommandRunner()
        let findings = CheckRegistry(runner: mock).runAllChecks(hasFDA: false)
        for item in findings {
            #expect(manifest.contains("`\(item.id)`"), "Missing check ID \(item.id) from CHECKS_MANIFEST.md")
        }
        for rec in RecommendationsCatalog.all {
            #expect(manifest.contains("`\(rec.id)`"), "Missing recommendation ID \(rec.id) from CHECKS_MANIFEST.md")
        }
    }
}
