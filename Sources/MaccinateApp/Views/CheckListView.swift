import MaccinateCore
import SwiftUI

struct CheckListView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        VStack(spacing: 0) {
            if !state.hasFullDiskAccess {
                FDABanner()
                    .padding(10)
                Divider()
            }

            if state.isScanning && state.findings.isEmpty {
                ProgressView("Scanning your Mac’s privacy & security settings…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if state.filteredFindings.isEmpty {
                EmptyStateView(
                    title: state.selectedSection == .actionNeeded ? "All Clear!" : "No Matching Checks",
                    systemImage: state.selectedSection == .actionNeeded ? "checkmark.seal.fill" : "magnifyingglass",
                    description: state.selectedSection == .actionNeeded
                        ? "No active items need attention for the \(state.selectedProfile.rawValue) profile."
                        : "Try clearing your search query."
                )
            } else {
                List(selection: $state.selectedFindingID) {
                    if !state.activeFilteredFindings.isEmpty {
                        Section {
                            ForEach(state.activeFilteredFindings) { item in
                                rowWithContextMenu(item, isSnoozed: false)
                            }
                        }
                    }

                    // Snoozed items remain visible in a calm, muted section so they never vanish unexpectedly.
                    if !state.snoozedFilteredFindings.isEmpty {
                        Section {
                            ForEach(state.snoozedFilteredFindings) { item in
                                rowWithContextMenu(item, isSnoozed: true)
                            }
                        } header: {
                            HStack(spacing: 5) {
                                Image(systemName: "moon.zzz.fill")
                                Text("Snoozed (Quiet) · \(state.snoozedFilteredFindings.count)")
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        }
                    }
                }
                .listStyle(.inset)
            }
        }
        .searchable(text: $state.searchText, prompt: "Filter checks (e.g. Siri, Spotlight, Firewall)")
        .navigationTitle(state.selectedSection.rawValue)
    }

    private func rowWithContextMenu(_ item: CheckFinding, isSnoozed: Bool) -> some View {
        let uState = state.userState(for: item.id)
        return CheckRowView(
            finding: item,
            profile: state.selectedProfile,
            userState: uState,
            isSnoozed: isSnoozed,
            isBusy: state.busyCheckID == item.id
        )
        .tag(item.id)
        .contextMenu {
            if isSnoozed {
                Button("Wake / Unsnooze") {
                    state.unsnoozeCheck(id: item.id, title: item.title)
                }
            } else if !uState.isMarkedDone && state.effectiveStatus(for: item).needsAttention {
                Menu("Snooze (Quiet)") {
                    ForEach(SnoozeDuration.allCases) { duration in
                        Button(duration.rawValue) {
                            state.snoozeCheck(id: item.id, title: item.title, duration: duration)
                        }
                    }
                }
            }

            Button(uState.isMarkedDone ? "Undo Manual Check-Off" : "Mark as Done Manually") {
                state.toggleMarkedDone(id: item.id, title: item.title)
            }

            Divider()

            Button("Check Again") {
                state.recheckSingle(id: item.id)
            }
        }
    }
}

/// Friendly, everyday-user banner explaining the optional benefit of Full Disk Access with a "Learn more" guide.
private struct FDABanner: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "lock.doc.fill")
                    .foregroundStyle(.blue)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Optional: Enable Full Disk Access for deeper checks")
                        .font(.subheadline.weight(.semibold))
                    Text("Lets maccinate also list which apps have Camera, Microphone, Screen Recording, Location, and Safari privacy permissions.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            HStack(spacing: 8) {
                Button("Open Full Disk Access") {
                    state.openSystemSettings(SystemSettingsURL.fullDiskAccess)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Button("Reveal App") {
                    state.revealAppInFinder()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Re-Check") {
                    state.rescanAll()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()

                Button("Learn more") {
                    state.showFDALearnMoreSheet = true
                }
                .buttonStyle(.link)
                .controlSize(.small)
            }
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.blue.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.blue.opacity(0.22), lineWidth: 1))
    }
}

/// Plain-English explainer sheet describing why Full Disk Access is useful and how users can
/// check and fix those exact same permissions manually if they prefer not to grant Full Disk Access.
struct FDALearnMoreSheet: View {
    @EnvironmentObject private var state: AppState
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("About Full Disk Access in maccinate", systemImage: "hand.raised.circle.fill")
                    .font(.title3.weight(.bold))
                Spacer()
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("Why Full Disk Access is useful")
                            .font(.headline)
                        Text("maccinate already checks most of your Mac's security and privacy settings without any special permissions. However, macOS locks two sensitive privacy areas behind Full Disk Access: your Mac's app-permissions database (which apps can use your Camera, Microphone, Screen Recording, Accessibility, Contacts, Photos, and personal folders) and Safari's privacy settings.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 5) {
                        Text("What maccinate does (and never does)")
                            .font(.headline)
                        Text("• maccinate runs 100% locally on your Mac with zero network connections or analytics.\n• It only reads macOS's permission lists and Safari preference flags.\n• It never reads, indexes, or modifies your personal documents, emails, or photos.\n• You can turn Full Disk Access back off for maccinate anytime right after finishing your review.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 5) {
                        Text("Prefer not to grant it? Check manually instead")
                            .font(.headline)
                        Text("You can achieve the exact same privacy protections manually without granting Full Disk Access:")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 4) {
                            Text("1. Open System Settings → Privacy & Security.")
                            Text("2. Review Camera, Microphone, Screen & System Audio Recording, Accessibility, Full Disk Access, Location Services, and Files & Folders — toggle Off any app you don't recognize or need.")
                            Text("3. Open Safari → Settings (Cmd+,): in General uncheck 'Open \"safe\" files after downloading'; in Search uncheck search suggestions and Preload Top Hit.")
                            Text("4. Back in maccinate, click 'Mark as Done' on those checks to record that you've reviewed them.")
                        }
                        .font(.callout)
                        .padding(.leading, 4)
                    }
                }
            }

            Divider()

            HStack {
                Button("Open Privacy & Security") {
                    state.openSystemSettings(SystemSettingsURL.privacySecurity)
                }
                .buttonStyle(.bordered)

                Button("Open Full Disk Access") {
                    state.openSystemSettings(SystemSettingsURL.fullDiskAccess)
                }
                .buttonStyle(.borderedProminent)

                Spacer()

                Button("Done") {
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560, height: 470)
    }
}

struct CheckRowView: View {
    let finding: CheckFinding
    let profile: ThreatProfile
    let userState: CheckUserState
    let isSnoozed: Bool
    let isBusy: Bool

    private var effectiveSeverity: Severity {
        finding.effectiveSeverity(for: profile)
    }

    private var effectiveStatus: CheckStatus {
        finding.effectiveStatus(for: profile, userState: userState)
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            statusIcon
                .font(.title3)
                .frame(width: 22)
                .padding(.top, 2)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(finding.title)
                        .font(.body.weight(.medium))
                        .lineLimit(2)
                    Spacer(minLength: 4)
                    if isBusy {
                        ProgressView().controlSize(.small)
                    } else if isSnoozed {
                        TinyTag(text: snoozeLabel, color: .secondary)
                    } else {
                        SeverityBadge(severity: effectiveSeverity)
                    }
                }

                Text(finding.currentValue)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    TinyTag(text: finding.axis.rawValue, color: isSnoozed ? .secondary : (finding.axis == .privacy ? .purple : .indigo))
                    if userState.isMarkedDone {
                        TinyTag(text: "Checked Off", color: .green)
                    } else if !isSnoozed {
                        TinyTag(text: effectiveStatus.rawValue, color: statusColor)
                    }
                    if !isSnoozed && finding.fixMode.isAutomatic && effectiveStatus == .exposed {
                        TinyTag(text: finding.fixMode.requiresAdmin ? "Auto-Fix · Admin" : "Auto-Fix", color: .teal)
                    }
                }
            }
        }
        .padding(.vertical, 4)
        .opacity(isSnoozed ? 0.62 : 1.0)
    }

    private var snoozeLabel: String {
        if let until = userState.snoozedUntil {
            return "Snoozed until \(until.formatted(date: .abbreviated, time: .omitted))"
        }
        return "Snoozed"
    }

    private var statusColor: Color {
        switch effectiveStatus {
        case .exposed: return .red
        case .hardened: return .green
        case .manualReview: return .orange
        case .needsFDA: return .blue
        case .advisory: return .secondary
        case .error: return .red
        }
    }

    @ViewBuilder
    private var statusIcon: some View {
        if isSnoozed {
            Image(systemName: "moon.zzz.fill").foregroundStyle(.secondary)
        } else {
            switch effectiveStatus {
            case .exposed:
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.red)
            case .hardened:
                Image(systemName: "checkmark.shield.fill").foregroundStyle(.green)
            case .manualReview:
                Image(systemName: "slider.horizontal.3").foregroundStyle(.orange)
            case .needsFDA:
                Image(systemName: "lock.fill").foregroundStyle(.blue)
            case .advisory:
                Image(systemName: "info.circle.fill").foregroundStyle(.secondary)
            case .error:
                Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
            }
        }
    }
}

struct SeverityBadge: View {
    let severity: Severity

    private var color: Color {
        switch severity {
        case .critical: return .red
        case .high: return .orange
        case .medium: return .yellow
        case .low: return .blue
        case .advisory: return .secondary
        }
    }

    var body: some View {
        Text(severity.shortTag)
            .font(.caption2.weight(.bold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.2)))
            .foregroundStyle(severity == .medium ? Color.orange : color)
    }
}

struct TinyTag: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.caption2)
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(RoundedRectangle(cornerRadius: 4).fill(color.opacity(0.14)))
            .foregroundStyle(color)
    }
}
