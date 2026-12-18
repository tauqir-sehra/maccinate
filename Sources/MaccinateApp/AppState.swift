import AppKit
import Foundation
import MaccinateCore
import SwiftUI
import UniformTypeIdentifiers

/// Top-level navigation sections in the left sidebar.
public enum SidebarSection: String, CaseIterable, Identifiable {
    case actionNeeded = "Action Needed"
    case allChecks = "All Checks"
    case privacy = "Privacy & Telemetry"
    case security = "Security & Attack Surface"
    case permissions = "App Permissions (TCC)"
    case recommendations = "Recommendations"
    case undoHistory = "Undo History"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .actionNeeded: return "exclamationmark.shield"
        case .allChecks: return "list.bullet.rectangle"
        case .privacy: return "hand.raised.fill"
        case .security: return "lock.shield.fill"
        case .permissions: return "person.badge.shield.checkmark"
        case .recommendations: return "checklist"
        case .undoHistory: return "arrow.uturn.backward.circle"
        }
    }
}

public enum ExportFormat {
    case markdown
    case json
}

/// Main observable state container for the SwiftUI macOS app.
@MainActor
public final class AppState: ObservableObject {
    @Published public var selectedSection: SidebarSection = .actionNeeded
    @Published public var selectedProfile: ThreatProfile = .balanced {
        didSet {
            recomputeOrderAndScore()
        }
    }
    @Published public var searchText: String = ""
    @Published public var findings: [CheckFinding] = []
    @Published public var selectedFindingID: String?
    @Published public var recommendations: [RecommendationItem] = RecommendationsCatalog.all
    @Published public var completedRecommendations: Set<String> = []
    @Published public var undoRecords: [UndoRecord] = []
    @Published public var userStates: [String: CheckUserState] = [:]

    @Published public var score: Int = 100
    @Published public var macOSVersion: String = ""
    @Published public var architecture: String = ""
    @Published public var hasFullDiskAccess: Bool = false

    @Published public var isScanning: Bool = false
    @Published public var busyCheckID: String?
    @Published public var showBatchFixSheet: Bool = false
    @Published public var showFDALearnMoreSheet: Bool = false
    @Published public var batchSelectedIDs: Set<String> = []
    @Published public var expandedCommandCheckIDs: Set<String> = []
    @Published public var bannerMessage: String?
    @Published public var bannerIsError: Bool = false

    private let registry = CheckRegistry()
    private let undoStore = UndoStore()
    private let checklistStore = ChecklistStore()
    private let userStateStore = CheckUserStateStore()
    private let executor: FixExecutor

    public init() {
        self.executor = FixExecutor(runner: LiveCommandRunner(), undoStore: undoStore)
        self.completedRecommendations = checklistStore.loadCompletedIDs()
        self.undoRecords = undoStore.loadAll()
        self.userStates = userStateStore.loadAll()
        rescanAll()
    }

    public func userState(for checkID: String) -> CheckUserState {
        userStates[checkID] ?? CheckUserState()
    }

    public func isSnoozed(_ checkID: String) -> Bool {
        let st = userState(for: checkID)
        return st.isCurrentlySnoozed() && !st.isMarkedDone
    }

    public func isMarkedDone(_ checkID: String) -> Bool {
        userState(for: checkID).isMarkedDone
    }

    public func effectiveStatus(for finding: CheckFinding) -> CheckStatus {
        finding.effectiveStatus(for: selectedProfile, userState: userStates[finding.id])
    }

    /// Findings matching the active sidebar section and search query (both active and snoozed).
    public var filteredFindings: [CheckFinding] {
        let base: [CheckFinding]
        switch selectedSection {
        case .actionNeeded:
            // Keep snoozed attention items visible (quieted) so nothing disappears unexpectedly.
            base = findings.filter { item in
                let st = effectiveStatus(for: item)
                return st.needsAttention
            }
        case .allChecks:
            base = findings
        case .privacy:
            base = findings.filter { $0.axis.includesPrivacy }
        case .security:
            base = findings.filter { $0.axis.includesSecurity }
        case .permissions:
            base = findings.filter { $0.category == .permissions }
        case .recommendations, .undoHistory:
            base = []
        }

        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return base }
        return base.filter {
            $0.title.localizedCaseInsensitiveContains(query)
                || $0.threatExplanation.localizedCaseInsensitiveContains(query)
                || $0.currentValue.localizedCaseInsensitiveContains(query)
                || $0.category.rawValue.localizedCaseInsensitiveContains(query)
        }
    }

    /// Non-snoozed findings for the current view.
    public var activeFilteredFindings: [CheckFinding] {
        filteredFindings.filter { !isSnoozed($0.id) }
    }

    /// Quieted/snoozed findings for the current view, shown calmly below active items.
    public var snoozedFilteredFindings: [CheckFinding] {
        filteredFindings.filter { isSnoozed($0.id) }
    }

    public var selectedFinding: CheckFinding? {
        if let id = selectedFindingID, let match = findings.first(where: { $0.id == id }) {
            return match
        }
        return activeFilteredFindings.first ?? snoozedFilteredFindings.first
    }

    public var batchFixCandidates: [CheckFinding] {
        findings.filter { item in
            let st = effectiveStatus(for: item)
            return st == .exposed && !isSnoozed(item.id) && item.fixMode.isAutomatic && !item.fixCommands.isEmpty
        }
    }

    public func countForSection(_ section: SidebarSection) -> Int {
        switch section {
        case .actionNeeded:
            // Badge counts only active (unsnoozed, unchecked) attention items so snoozed items stay quiet.
            return findings.filter { effectiveStatus(for: $0).needsAttention && !isSnoozed($0.id) }.count
        case .allChecks:
            return findings.count
        case .privacy:
            return findings.filter { $0.axis.includesPrivacy && effectiveStatus(for: $0).needsAttention && !isSnoozed($0.id) }.count
        case .security:
            return findings.filter { $0.axis.includesSecurity && effectiveStatus(for: $0).needsAttention && !isSnoozed($0.id) }.count
        case .permissions:
            return findings.filter { $0.category == .permissions }.count
        case .recommendations:
            return max(0, recommendations.count - completedRecommendations.count)
        case .undoHistory:
            return undoRecords.filter { !$0.reverted }.count
        }
    }

    public func exposedCount(for severity: Severity) -> Int {
        findings.filter {
            effectiveStatus(for: $0) == .exposed
                && !isSnoozed($0.id)
                && $0.effectiveSeverity(for: selectedProfile) == severity
        }.count
    }

    public func snoozeCheck(id: String, title: String, duration: SnoozeDuration) {
        var st = userState(for: id)
        st.isSnoozed = true
        st.snoozedUntil = duration.targetDate()
        userStates[id] = st
        userStateStore.saveAll(userStates)
        recomputeOrderAndScore()
        let desc = duration == .indefinitely ? "quieted until you unsnooze it" : duration.rawValue.lowercased()
        showBanner("Snoozed '\(title)' (\(desc)). It remains visible under Snoozed.", isError: false)
    }

    public func unsnoozeCheck(id: String, title: String) {
        var st = userState(for: id)
        st.isSnoozed = false
        st.snoozedUntil = nil
        userStates[id] = st
        userStateStore.saveAll(userStates)
        recomputeOrderAndScore()
        showBanner("Unsnoozed '\(title)'.", isError: false)
    }

    public func toggleMarkedDone(id: String, title: String) {
        var st = userState(for: id)
        if st.isMarkedDone {
            st.markedDoneAt = nil
            userStates[id] = st
            userStateStore.saveAll(userStates)
            recomputeOrderAndScore()
            showBanner("Unchecked '\(title)'.", isError: false)
        } else {
            st.markedDoneAt = Date()
            st.isSnoozed = false
            st.snoozedUntil = nil
            userStates[id] = st
            userStateStore.saveAll(userStates)
            recomputeOrderAndScore()
            showBanner("Marked '\(title)' as done.", isError: false)
        }
    }

    public func rescanAll() {
        isScanning = true
        let registryRef = registry
        let profile = selectedProfile
        let statesSnapshot = userStates

        Task.detached(priority: .userInitiated) {
            let fda = SystemInfo.hasFullDiskAccess()
            let version = SystemInfo.macOSVersion()
            let arch = SystemInfo.architecture()
            let raw = registryRef.runAllChecks(hasFDA: fda)
            let ranked = CheckRegistry.rankFindings(raw, for: profile, userStates: statesSnapshot)
            let computedScore = CheckRegistry.computeScore(findings: ranked, for: profile, userStates: statesSnapshot)

            await MainActor.run { [weak self] in
                guard let self else { return }
                self.hasFullDiskAccess = fda
                self.macOSVersion = version
                self.architecture = arch
                self.findings = ranked
                self.score = computedScore
                self.undoRecords = self.undoStore.loadAll()
                self.isScanning = false
                if self.selectedFindingID == nil || !ranked.contains(where: { $0.id == self.selectedFindingID }) {
                    self.selectedFindingID = self.activeFilteredFindings.first?.id
                        ?? self.snoozedFilteredFindings.first?.id
                        ?? ranked.first?.id
                }
            }
        }
    }

    public func recheckSingle(id: String) {
        busyCheckID = id
        let registryRef = registry
        Task.detached(priority: .userInitiated) {
            let fda = SystemInfo.hasFullDiskAccess()
            let updated = registryRef.runSingleCheck(id: id, hasFDA: fda)
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.hasFullDiskAccess = fda
                if let updated, let idx = self.findings.firstIndex(where: { $0.id == id }) {
                    self.findings[idx] = updated
                    self.recomputeOrderAndScore()
                    self.showBanner(
                        self.effectiveStatus(for: updated) == .hardened
                            ? "Verified: \(updated.title) is Protected."
                            : "Re-checked \(updated.title): \(updated.currentValue)",
                        isError: false
                    )
                }
                self.busyCheckID = nil
            }
        }
    }

    public func applyFix(for finding: CheckFinding) {
        busyCheckID = finding.id
        let executorRef = executor
        let registryRef = registry
        Task.detached(priority: .userInitiated) {
            let result = executorRef.applyFix(for: finding)
            let fda = SystemInfo.hasFullDiskAccess()
            let refreshed = registryRef.runSingleCheck(id: finding.id, hasFDA: fda)
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.busyCheckID = nil
                self.undoRecords = self.undoStore.loadAll()
                if let refreshed, let idx = self.findings.firstIndex(where: { $0.id == finding.id }) {
                    self.findings[idx] = refreshed
                    self.recomputeOrderAndScore()
                }
                if result.succeeded {
                    self.showBanner("Fixed: \(finding.title) (Undo available)", isError: false)
                } else {
                    let msg = result.combined.isEmpty ? "Fix did not complete (exit \(result.exitCode))." : result.combined
                    self.showBanner("Could not fix \(finding.title): \(msg)", isError: true)
                }
            }
        }
    }

    public func applyBatchFix(_ selectedItems: [CheckFinding]) {
        guard !selectedItems.isEmpty else { return }
        isScanning = true
        let executorRef = executor
        let registryRef = registry
        let profile = selectedProfile
        let statesSnapshot = userStates
        Task.detached(priority: .userInitiated) {
            let outcome = executorRef.applyBatch(selectedItems)
            let fda = SystemInfo.hasFullDiskAccess()
            let raw = registryRef.runAllChecks(hasFDA: fda)
            let ranked = CheckRegistry.rankFindings(raw, for: profile, userStates: statesSnapshot)
            let computedScore = CheckRegistry.computeScore(findings: ranked, for: profile, userStates: statesSnapshot)

            await MainActor.run { [weak self] in
                guard let self else { return }
                self.findings = ranked
                self.score = computedScore
                self.undoRecords = self.undoStore.loadAll()
                self.isScanning = false
                if outcome.failed.isEmpty {
                    self.showBanner("Applied \(outcome.succeeded.count) fix(es) successfully. All changes can be undone.", isError: false)
                } else {
                    self.showBanner("Applied \(outcome.succeeded.count) fix(es); \(outcome.failed.count) failed or canceled.", isError: true)
                }
            }
        }
    }

    public func revertUndo(_ record: UndoRecord) {
        busyCheckID = record.checkID
        let executorRef = executor
        let registryRef = registry
        Task.detached(priority: .userInitiated) {
            let res = executorRef.revert(record)
            let fda = SystemInfo.hasFullDiskAccess()
            let refreshed = registryRef.runSingleCheck(id: record.checkID, hasFDA: fda)
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.busyCheckID = nil
                self.undoRecords = self.undoStore.loadAll()
                if let refreshed, let idx = self.findings.firstIndex(where: { $0.id == record.checkID }) {
                    self.findings[idx] = refreshed
                    self.recomputeOrderAndScore()
                }
                if res.succeeded {
                    self.showBanner("Reverted: \(record.checkTitle)", isError: false)
                } else {
                    self.showBanner("Undo failed: \(res.combined)", isError: true)
                }
            }
        }
    }

    public func latestUndoRecord(for checkID: String) -> UndoRecord? {
        undoRecords.first(where: { $0.checkID == checkID && !$0.reverted })
    }

    public func toggleRecommendation(_ id: String) {
        if completedRecommendations.contains(id) {
            completedRecommendations.remove(id)
        } else {
            completedRecommendations.insert(id)
        }
        checklistStore.saveCompletedIDs(completedRecommendations)
    }

    /// Opens the requested System Settings pane, automatically trying version-specific fallback URLs
    /// for compatibility across macOS 13 Ventura through macOS 27+.
    public func openSystemSettings(_ urlString: String) {
        let candidates = [urlString] + SystemSettingsURL.fallbacks(for: urlString)
        for candidate in candidates {
            if let url = URL(string: candidate), NSWorkspace.shared.open(url) {
                return
            }
        }
    }

    public func revealAppInFinder() {
        let bundleURL = Bundle.main.bundleURL
        NSWorkspace.shared.activateFileViewerSelecting([bundleURL])
    }

    public func exportReport(format: ExportFormat) {
        let report = ScanReport(
            macOSVersion: macOSVersion,
            architecture: architecture,
            hasFullDiskAccess: hasFullDiskAccess,
            profile: selectedProfile,
            score: score,
            findings: findings,
            recommendations: recommendations
        )

        let panel = NSSavePanel()
        let dateTag = ISO8601DateFormatter().string(from: Date()).prefix(10)
        switch format {
        case .markdown:
            panel.nameFieldStringValue = "maccinate-report-\(dateTag).md"
            panel.allowedContentTypes = [UTType(filenameExtension: "md") ?? .plainText]
        case .json:
            panel.nameFieldStringValue = "maccinate-report-\(dateTag).json"
            panel.allowedContentTypes = [.json]
        }

        guard panel.runModal() == .OK, let dest = panel.url else { return }
        let content = format == .markdown
            ? CheckRegistry.exportMarkdown(report)
            : CheckRegistry.exportJSON(report)
        do {
            try content.write(to: dest, atomically: true, encoding: .utf8)
            showBanner("Saved report to \(dest.lastPathComponent)", isError: false)
        } catch {
            showBanner("Could not save report: \(error.localizedDescription)", isError: true)
        }
    }

    private func recomputeOrderAndScore() {
        findings = CheckRegistry.rankFindings(findings, for: selectedProfile, userStates: userStates)
        score = CheckRegistry.computeScore(findings: findings, for: selectedProfile, userStates: userStates)
    }

    private func showBanner(_ message: String, isError: Bool) {
        bannerMessage = message
        bannerIsError = isError
    }
}
