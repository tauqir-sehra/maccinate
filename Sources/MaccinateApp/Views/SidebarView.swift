import MaccinateCore
import SwiftUI

struct SidebarView: View {
    @EnvironmentObject private var state: AppState

    private var scoreColor: Color {
        if state.score >= 80 { return .green }
        if state.score >= 55 { return .orange }
        return .red
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 10) {
                ZStack {
                    Circle()
                        .stroke(Color.secondary.opacity(0.18), lineWidth: 10)
                    Circle()
                        .trim(from: 0, to: CGFloat(state.score) / 100.0)
                        .stroke(scoreColor, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                        .animation(.easeOut(duration: 0.4), value: state.score)
                    VStack(spacing: 1) {
                        Text("\(state.score)")
                            .font(.system(size: 28, weight: .bold, design: .rounded))
                            .foregroundStyle(scoreColor)
                        Text("SCORE")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(width: 92, height: 92)

                if !state.macOSVersion.isEmpty {
                    Text("\(state.macOSVersion) · \(state.architecture)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                HStack(spacing: 6) {
                    SeverityMiniPill(label: "C", count: state.exposedCount(for: .critical), color: .red)
                    SeverityMiniPill(label: "H", count: state.exposedCount(for: .high), color: .orange)
                    SeverityMiniPill(label: "M", count: state.exposedCount(for: .medium), color: .yellow)
                    SeverityMiniPill(label: "L", count: state.exposedCount(for: .low), color: .blue)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Threat Profile")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    Picker("Threat Profile", selection: $state.selectedProfile) {
                        ForEach(ThreatProfile.allCases) { profile in
                            Text(profile.rawValue).tag(profile)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 4)
            }
            .padding(14)

            Divider()

            List(SidebarSection.allCases, selection: $state.selectedSection) { section in
                HStack {
                    Label(section.rawValue, systemImage: section.systemImage)
                    Spacer()
                    let count = state.countForSection(section)
                    if count > 0 {
                        Text("\(count)")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(
                                Capsule().fill(
                                    section == .actionNeeded
                                        ? Color.red.opacity(0.18)
                                        : Color.secondary.opacity(0.16)
                                )
                            )
                            .foregroundStyle(section == .actionNeeded ? Color.red : Color.secondary)
                    }
                }
                .tag(section)
            }
            .listStyle(.sidebar)
        }
    }
}

private struct SeverityMiniPill: View {
    let label: String
    let count: Int
    let color: Color

    var body: some View {
        HStack(spacing: 3) {
            Text(label)
                .font(.caption2.weight(.bold))
            Text("\(count)")
                .font(.caption2.monospacedDigit())
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        .background(Capsule().fill(count > 0 ? color.opacity(0.2) : Color.secondary.opacity(0.1)))
        .foregroundStyle(count > 0 ? color : Color.secondary)
    }
}
