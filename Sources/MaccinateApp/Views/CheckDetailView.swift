import MaccinateCore
import SwiftUI

struct CheckDetailView: View {
    @EnvironmentObject private var state: AppState
    let finding: CheckFinding

    private var uState: CheckUserState {
        state.userState(for: finding.id)
    }

    private var isSnoozed: Bool {
        state.isSnoozed(finding.id)
    }

    private var effectiveSeverity: Severity {
        finding.effectiveSeverity(for: state.selectedProfile)
    }

    private var effectiveStatus: CheckStatus {
        state.effectiveStatus(for: finding)
    }

    private var isBusy: Bool {
        state.busyCheckID == finding.id
    }

    private var commandsExpandedBinding: Binding<Bool> {
        Binding(
            get: { state.expandedCommandCheckIDs.contains(finding.id) },
            set: { expanded in
                if expanded {
                    state.expandedCommandCheckIDs.insert(finding.id)
                } else {
                    state.expandedCommandCheckIDs.remove(finding.id)
                }
            }
        )
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerSection
                actionCard
                evidenceCard
                infoCard(
                    title: "Why This Matters (Risk & Exposure)",
                    icon: "exclamationmark.shield",
                    iconColor: .orange,
                    text: finding.threatExplanation
                )
                infoCard(
                    title: "What Changes If You Turn It Off",
                    icon: "scale.3d",
                    iconColor: .blue,
                    text: finding.usabilityTradeoff
                )
            }
            .padding(22)
        }
        .background(Color(nsColor: .windowBackgroundColor))
    }

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                SeverityBadge(severity: effectiveSeverity)
                TinyTag(text: finding.axis.rawValue, color: finding.axis == .privacy ? .purple : .indigo)
                TinyTag(text: finding.category.rawValue, color: .secondary)
                Spacer()
                if isSnoozed {
                    Text("Snoozed (Quiet)")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(Color.secondary.opacity(0.16)))
                        .foregroundStyle(.secondary)
                } else {
                    Text(uState.isMarkedDone ? "Checked Off (Manual)" : effectiveStatus.rawValue)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(statusColor.opacity(0.18)))
                        .foregroundStyle(statusColor)
                }
            }

            Text(finding.title)
                .font(.title2.weight(.bold))
        }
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

    private var actionCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Recommended Action")
                    .font(.headline)
                Spacer()
                if isBusy {
                    ProgressView().controlSize(.small)
                }
            }

            // Quiet status callout when snoozed or manually checked off
            if isSnoozed {
                HStack(spacing: 8) {
                    Image(systemName: "moon.zzz.fill").foregroundStyle(.secondary)
                    Text(snoozeBannerText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Wake / Unsnooze") {
                        state.unsnoozeCheck(id: finding.id, title: finding.title)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.1)))
            } else if let doneDate = uState.markedDoneAt {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                    Text("You checked this off manually on \(doneDate.formatted(date: .abbreviated, time: .shortened)).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Undo Check-Off") {
                        state.toggleMarkedDone(id: finding.id, title: finding.title)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color.green.opacity(0.1)))
            }

            // Primary action buttons
            if finding.fixMode.isAutomatic && effectiveStatus != .hardened && !finding.fixCommands.isEmpty {
                HStack(spacing: 10) {
                    Button {
                        state.applyFix(for: finding)
                    } label: {
                        Label(
                            finding.fixMode.requiresAdmin ? "Fix Automatically (Admin / Touch ID)" : "Fix Automatically",
                            systemImage: finding.fixMode.requiresAdmin ? "lock.shield" : "bolt.shield"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isBusy)

                    if let url = finding.settingsURL {
                        Button(finding.settingsButtonLabel ?? "Open System Settings") {
                            state.openSystemSettings(url)
                        }
                        .buttonStyle(.bordered)
                    }

                    Button("Check Again") {
                        state.recheckSingle(id: finding.id)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isBusy)
                }

                DisclosureGroup("Preview Exact Command(s)", isExpanded: commandsExpandedBinding) {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(finding.fixCommands, id: \.self) { cmd in
                            Text(cmd.displayCommand)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(6)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
                        }
                    }
                    .padding(.top, 4)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            } else {
                HStack(spacing: 10) {
                    if let url = finding.settingsURL {
                        Button {
                            state.openSystemSettings(url)
                        } label: {
                            Label(finding.settingsButtonLabel ?? "Open System Settings", systemImage: "gearshape")
                        }
                        .buttonStyle(.borderedProminent)
                    }

                    if effectiveStatus == .needsFDA {
                        Button("Learn more") {
                            state.showFDALearnMoreSheet = true
                        }
                        .buttonStyle(.bordered)
                    }

                    Button {
                        state.recheckSingle(id: finding.id)
                    } label: {
                        Label("Check Again", systemImage: "arrow.clockwise")
                    }
                    .buttonStyle(.bordered)
                    .disabled(isBusy)
                }
            }

            // Calm user controls: Snooze (Quiet) & Manual Check-Off
            if effectiveStatus != .hardened || uState.isMarkedDone {
                Divider()
                HStack(spacing: 10) {
                    if !uState.isMarkedDone {
                        Button {
                            state.toggleMarkedDone(id: finding.id, title: finding.title)
                        } label: {
                            Label("Mark as Done", systemImage: "checkmark.circle")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help("Check off an action you've already completed manually")
                    }

                    if !isSnoozed && !uState.isMarkedDone && effectiveStatus.needsAttention {
                        Menu {
                            ForEach(SnoozeDuration.allCases) { duration in
                                Button(duration.rawValue) {
                                    state.snoozeCheck(id: finding.id, title: finding.title, duration: duration)
                                }
                            }
                        } label: {
                            Label("Snooze…", systemImage: "moon.zzz")
                        }
                        .controlSize(.small)
                        .help("Quiet this item without removing it from your list")
                    }

                    Spacer()
                }
            }

            if !finding.manualSteps.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text(finding.fixMode.isAutomatic ? "Optional Manual Verification" : "How to Fix Step-by-Step")
                        .font(.subheadline.weight(.semibold))
                        .padding(.top, 4)
                    ForEach(Array(finding.manualSteps.enumerated()), id: \.offset) { idx, step in
                        HStack(alignment: .top, spacing: 8) {
                            Text("\(idx + 1).")
                                .font(.callout.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .frame(width: 18, alignment: .trailing)
                            Text(step)
                                .font(.callout)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }

            if let undo = state.latestUndoRecord(for: finding.id) {
                Divider()
                HStack {
                    Image(systemName: "arrow.uturn.backward.circle.fill")
                        .foregroundStyle(.secondary)
                    Text("Previous setting backed up (\(undo.timestamp.formatted(date: .abbreviated, time: .shortened))).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Undo Fix") {
                        state.revertUndo(undo)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isBusy)
                }
            }
        }
        .padding(16)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.08), lineWidth: 1))
    }

    private var snoozeBannerText: String {
        if let until = uState.snoozedUntil {
            return "Quieted until \(until.formatted(date: .abbreviated, time: .omitted)). Still visible under Snoozed."
        }
        return "Quieted until you unsnooze it. Still visible under Snoozed."
    }

    private func infoCard(title: String, icon: String, iconColor: Color, text: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label(title, systemImage: icon)
                .font(.headline)
                .foregroundStyle(iconColor)
            Text(text)
                .font(.body)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.08), lineWidth: 1))
    }

    private var evidenceCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Detected State & Details")
                .font(.headline)

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 6) {
                GridRow {
                    Text("Current")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(finding.currentValue)
                        .font(.callout)
                        .textSelection(.enabled)
                }
                GridRow {
                    Text("Recommended")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Text(finding.recommendedValue)
                        .font(.callout)
                }
            }

            if !finding.details.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(finding.details.enumerated()), id: \.offset) { _, line in
                        Text(line.hasPrefix("  •") ? line : "• \(line)")
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 12).fill(Color(nsColor: .controlBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.primary.opacity(0.08), lineWidth: 1))
    }
}
