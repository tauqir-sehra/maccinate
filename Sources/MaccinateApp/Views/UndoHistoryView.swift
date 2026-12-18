import MaccinateCore
import SwiftUI

struct UndoHistoryView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        Group {
            if state.undoRecords.isEmpty {
                EmptyStateView(
                    title: "No Changes Recorded Yet",
                    systemImage: "arrow.uturn.backward.circle",
                    description: "Whenever you apply an automatic fix in maccinate, the previous state is backed up here so you can revert it anytime."
                )
            } else {
                List(state.undoRecords) { record in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: record.reverted ? "checkmark.circle" : "clock.arrow.circlepath")
                            .foregroundStyle(record.reverted ? Color.secondary : Color.blue)
                            .font(.title3)

                        VStack(alignment: .leading, spacing: 4) {
                            Text(record.checkTitle)
                                .font(.body.weight(.semibold))
                            Text(record.description)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(record.timestamp.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }

                        Spacer()

                        if record.reverted {
                            Text("Reverted")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            Button("Undo") {
                                state.revertUndo(record)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(state.busyCheckID == record.checkID)
                        }
                    }
                    .padding(.vertical, 4)
                }
                .listStyle(.inset)
            }
        }
        .navigationTitle("Undo History")
    }
}
