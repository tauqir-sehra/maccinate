import MaccinateCore
import SwiftUI

struct RecommendationsView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        List {
            Section {
                Text("macOS does not allow local apps to query iCloud account settings, backup encryption, or external browsers reliably. Use this checklist to cover those blind spots.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            ForEach(state.recommendations) { item in
                let done = state.completedRecommendations.contains(item.id)
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .top, spacing: 10) {
                        Button {
                            state.toggleRecommendation(item.id)
                        } label: {
                            Image(systemName: done ? "checkmark.circle.fill" : "circle")
                                .font(.title3)
                                .foregroundStyle(done ? Color.green : Color.secondary)
                        }
                        .buttonStyle(.plain)

                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 6) {
                                Text(item.title)
                                    .font(.body.weight(.semibold))
                                    .strikethrough(done, color: .secondary)
                                Spacer()
                                SeverityBadge(severity: item.severity)
                            }
                            Text(item.whyItMatters)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)

                            VStack(alignment: .leading, spacing: 2) {
                                ForEach(Array(item.howToDoIt.enumerated()), id: \.offset) { idx, step in
                                    Text("\(idx + 1). \(step)")
                                        .font(.caption)
                                        .foregroundStyle(.primary.opacity(0.85))
                                }
                            }
                            .padding(.top, 2)

                            if let url = item.settingsURL {
                                Button(item.settingsLabel ?? "Open System Settings") {
                                    state.openSystemSettings(url)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .padding(.top, 4)
                            }
                        }
                    }
                }
                .padding(.vertical, 6)
            }
        }
        .listStyle(.inset)
        .navigationTitle("Recommendations")
    }
}
