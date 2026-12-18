import Foundation

/// Risk rank assigned to a privacy or security check.
/// Raw values sort from highest urgency (critical = 5) to informational (advisory = 1).
public enum Severity: Int, Codable, CaseIterable, Comparable, Sendable {
    case critical = 5
    case high = 4
    case medium = 3
    case low = 2
    case advisory = 1

    public static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    public var label: String {
        switch self {
        case .critical: return "Critical"
        case .high: return "High"
        case .medium: return "Medium"
        case .low: return "Low"
        case .advisory: return "Advisory"
        }
    }

    public var shortTag: String {
        switch self {
        case .critical: return "CRIT"
        case .high: return "HIGH"
        case .medium: return "MED"
        case .low: return "LOW"
        case .advisory: return "ADV"
        }
    }

    /// Relative weight used when computing the 0–100 overall posture score.
    public var penaltyWeight: Int {
        switch self {
        case .critical: return 16
        case .high: return 9
        case .medium: return 4
        case .low: return 2
        case .advisory: return 0
        }
    }
}

/// Primary concern dimension so users can filter strictly to Privacy or Security items.
public enum ConcernAxis: String, Codable, CaseIterable, Sendable {
    case privacy = "Privacy"
    case security = "Security"
    case both = "Privacy & Security"

    public var includesPrivacy: Bool {
        self == .privacy || self == .both
    }

    public var includesSecurity: Bool {
        self == .security || self == .both
    }
}

/// High-level attack surface / privacy domain grouping.
public enum CheckCategory: String, Codable, CaseIterable, Sendable {
    case platform = "Platform & Boot"
    case aiSiriSearch = "AI, Siri & Search"
    case telemetry = "Telemetry & Ads"
    case permissions = "App Permissions (TCC)"
    case network = "Network & Sharing"
    case auditing = "Auditing & Persistence"
    case filesystem = "Filesystem & Privileges"
    case physical = "Physical & Lock Screen"
    case appsContinuity = "Browser & Continuity"
}

/// Evaluation state returned by a single macOS check.
public enum CheckStatus: String, Codable, Sendable {
    case exposed = "Exposed"
    case hardened = "Protected"
    case manualReview = "Needs Review"
    case needsFDA = "Needs Full Disk Access"
    case advisory = "Advisory"
    case error = "Check Error"

    /// Returns true if the item normally appears in "Action Needed".
    public var needsAttention: Bool {
        switch self {
        case .exposed, .manualReview, .needsFDA:
            return true
        case .hardened, .advisory, .error:
            return false
        }
    }
}

/// How Maccinate can remediate a finding.
public enum FixMode: String, Codable, Sendable {
    /// Fixed automatically in the current user's preference domain (no password prompt).
    case autoUser = "Auto-Fix"
    /// Fixed automatically via macOS's native Admin Password / Touch ID authorization dialog.
    case autoAdmin = "Auto-Fix (Admin)"
    /// Protected by SIP/TCC/Secure Enclave; Maccinate opens System Settings with step-by-step guidance.
    case guidedManual = "Guided Settings"
    /// Contextual / educational posture check without a direct toggle.
    case advisoryOnly = "Informational"

    public var isAutomatic: Bool {
        self == .autoUser || self == .autoAdmin
    }

    public var requiresAdmin: Bool {
        self == .autoAdmin
    }
}

/// User-selectable threat profile that adjusts risk prioritization without hiding checks.
public enum ThreatProfile: String, Codable, CaseIterable, Identifiable, Sendable {
    case balanced = "Balanced Hardening"
    case everydayPrivacy = "Everyday Privacy"
    case highRisk = "High-Risk / Paranoid"

    public var id: String { rawValue }

    public var summary: String {
        switch self {
        case .balanced:
            return "Protects core macOS security and stops clear telemetry/data sharing while keeping everyday Apple features friendly."
        case .everydayPrivacy:
            return "Prioritizes telemetry, Siri/Spotlight/AI data sharing, ads, and app permissions while keeping security basics simple."
        case .highRisk:
            return "Maximum attack-surface reduction: elevates Lockdown Mode, strict AirDrop/Handoff/Bonjour lockouts, and zero-trust defaults."
        }
    }
}

/// Duration choices when a user wants to quiet ("snooze") a check without deleting it.
public enum SnoozeDuration: String, CaseIterable, Identifiable, Sendable {
    case sevenDays = "Snooze for 7 Days"
    case thirtyDays = "Snooze for 30 Days"
    case indefinitely = "Quiet Until I Unsnooze"

    public var id: String { rawValue }

    public func targetDate(from now: Date = Date()) -> Date? {
        switch self {
        case .sevenDays:
            return Calendar.current.date(byAdding: .day, value: 7, to: now)
        case .thirtyDays:
            return Calendar.current.date(byAdding: .day, value: 30, to: now)
        case .indefinitely:
            return nil
        }
    }
}

/// Per-check user state persisted locally so users can snooze items or check off manual actions.
public struct CheckUserState: Codable, Hashable, Sendable {
    /// When true, the check is snoozed (quieted in the UI until `snoozedUntil`, or indefinitely if nil).
    public var isSnoozed: Bool
    /// Optional expiration date for a timed snooze. Nil means snoozed until manually woken.
    public var snoozedUntil: Date?
    /// Timestamp when the user manually checked off this action as completed.
    public var markedDoneAt: Date?

    public init(isSnoozed: Bool = false, snoozedUntil: Date? = nil, markedDoneAt: Date? = nil) {
        self.isSnoozed = isSnoozed
        self.snoozedUntil = snoozedUntil
        self.markedDoneAt = markedDoneAt
    }

    /// True if the check is currently quieted (timed snooze has not yet expired, or indefinite).
    public func isCurrentlySnoozed(now: Date = Date()) -> Bool {
        guard isSnoozed else { return false }
        if let until = snoozedUntil {
            return until > now
        }
        return true
    }

    public var isMarkedDone: Bool {
        markedDoneAt != nil
    }
}

/// Immutable specification of a single shell command used for auto-fix or undo.
public struct FixCommandSpec: Codable, Hashable, Sendable {
    public let executable: String
    public let arguments: [String]
    public let requiresAdmin: Bool
    public let displayCommand: String

    public init(executable: String, arguments: [String], requiresAdmin: Bool = false) {
        self.executable = executable
        self.arguments = arguments
        self.requiresAdmin = requiresAdmin
        let escaped = ([executable] + arguments).map { ShellQuote.quote($0) }.joined(separator: " ")
        self.displayCommand = requiresAdmin ? "sudo \(escaped)" : escaped
    }
}

/// Backup entry stored before applying an automatic fix so the user can revert anytime.
public struct UndoRecord: Codable, Identifiable, Hashable, Sendable {
    public let id: UUID
    public let checkID: String
    public let checkTitle: String
    public let timestamp: Date
    public let description: String
    public let undoCommands: [FixCommandSpec]
    public var reverted: Bool

    public init(
        id: UUID = UUID(),
        checkID: String,
        checkTitle: String,
        timestamp: Date = Date(),
        description: String,
        undoCommands: [FixCommandSpec],
        reverted: Bool = false
    ) {
        self.id = id
        self.checkID = checkID
        self.checkTitle = checkTitle
        self.timestamp = timestamp
        self.description = description
        self.undoCommands = undoCommands
        self.reverted = reverted
    }
}

/// Result of running a single privacy or security check on the Mac.
public struct CheckFinding: Identifiable, Codable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let category: CheckCategory
    public let severity: Severity
    public let highRiskSeverity: Severity?
    public let axis: ConcernAxis
    public let status: CheckStatus
    public let fixMode: FixMode
    public let safeForBatchFix: Bool
    public let currentValue: String
    public let recommendedValue: String
    public let threatExplanation: String
    public let usabilityTradeoff: String
    public let details: [String]
    public let manualSteps: [String]
    public let settingsURL: String?
    public let settingsButtonLabel: String?
    public let fixCommands: [FixCommandSpec]
    public let undoCommands: [FixCommandSpec]
    public let undoDescription: String?

    public init(
        id: String,
        title: String,
        category: CheckCategory,
        severity: Severity,
        highRiskSeverity: Severity? = nil,
        axis: ConcernAxis,
        status: CheckStatus,
        fixMode: FixMode,
        safeForBatchFix: Bool = false,
        currentValue: String,
        recommendedValue: String,
        threatExplanation: String,
        usabilityTradeoff: String,
        details: [String] = [],
        manualSteps: [String] = [],
        settingsURL: String? = nil,
        settingsButtonLabel: String? = nil,
        fixCommands: [FixCommandSpec] = [],
        undoCommands: [FixCommandSpec] = [],
        undoDescription: String? = nil
    ) {
        self.id = id
        self.title = title
        self.category = category
        self.severity = severity
        self.highRiskSeverity = highRiskSeverity
        self.axis = axis
        self.status = status
        self.fixMode = fixMode
        self.safeForBatchFix = safeForBatchFix
        self.currentValue = currentValue
        self.recommendedValue = recommendedValue
        self.threatExplanation = threatExplanation
        self.usabilityTradeoff = usabilityTradeoff
        self.details = details
        self.manualSteps = manualSteps
        self.settingsURL = settingsURL
        self.settingsButtonLabel = settingsButtonLabel
        self.fixCommands = fixCommands
        self.undoCommands = undoCommands
        self.undoDescription = undoDescription
    }

    public func effectiveSeverity(for profile: ThreatProfile) -> Severity {
        switch profile {
        case .balanced:
            return severity
        case .everydayPrivacy:
            if axis == .privacy && severity == .low {
                return .medium
            }
            return severity
        case .highRisk:
            return highRiskSeverity ?? severity
        }
    }

    public func effectiveStatus(for profile: ThreatProfile, userState: CheckUserState? = nil) -> CheckStatus {
        if userState?.isMarkedDone == true {
            return .hardened
        }
        if profile == .highRisk, status == .advisory, let elevated = highRiskSeverity, elevated >= .medium {
            return .exposed
        }
        return status
    }
}

/// Tier C manual/cloud recommendation that macOS does not allow local apps to verify.
public struct RecommendationItem: Identifiable, Codable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let severity: Severity
    public let axis: ConcernAxis
    public let whyItMatters: String
    public let howToDoIt: [String]
    public let settingsURL: String?
    public let settingsLabel: String?

    public init(
        id: String,
        title: String,
        severity: Severity,
        axis: ConcernAxis,
        whyItMatters: String,
        howToDoIt: [String],
        settingsURL: String? = nil,
        settingsLabel: String? = nil
    ) {
        self.id = id
        self.title = title
        self.severity = severity
        self.axis = axis
        self.whyItMatters = whyItMatters
        self.howToDoIt = howToDoIt
        self.settingsURL = settingsURL
        self.settingsLabel = settingsLabel
    }
}

/// Full point-in-time audit report used for JSON and Markdown export.
public struct ScanReport: Codable, Sendable {
    public let generatedAt: Date
    public let macOSVersion: String
    public let architecture: String
    public let hasFullDiskAccess: Bool
    public let profile: ThreatProfile
    public let score: Int
    public let findings: [CheckFinding]
    public let recommendations: [RecommendationItem]

    public init(
        generatedAt: Date = Date(),
        macOSVersion: String,
        architecture: String,
        hasFullDiskAccess: Bool,
        profile: ThreatProfile,
        score: Int,
        findings: [CheckFinding],
        recommendations: [RecommendationItem]
    ) {
        self.generatedAt = generatedAt
        self.macOSVersion = macOSVersion
        self.architecture = architecture
        self.hasFullDiskAccess = hasFullDiskAccess
        self.profile = profile
        self.score = score
        self.findings = findings
        self.recommendations = recommendations
    }
}

/// Safe POSIX shell and AppleScript string escaping helpers.
public enum ShellQuote {
    public static func quote(_ value: String) -> String {
        if value.isEmpty { return "''" }
        let safeSet = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "/._-:@=+"))
        if value.unicodeScalars.allSatisfy({ safeSet.contains($0) }) {
            return value
        }
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public static func appleScriptEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }
}
