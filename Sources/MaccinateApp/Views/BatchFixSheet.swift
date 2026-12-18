import MaccinateCore
import SwiftUI

struct BatchFixSheet: View {
    @EnvironmentObject private var state: AppState
    @Environment(\.dismiss) private var dismiss

    private var candidates: [CheckFinding] {
        state.batchFixCandidates
    }

    private var selectedFindings: [CheckFinding] {
        candidates.filter { state.batchSelectedIDs.contains($0.id) }
    }

    private var requiresAdmin: Bool {
        selectedFindings.contains { $0.fixMode.requiresAdmin }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Review & Apply Automatic Fixes")
                        .font(.title3.weight(.bold))
                    Text("Safe, non-disruptive fixes are pre-selected. Disruptive changes (like disabling Siri, SSH, or modifying folder permissions) are unchecked by default until you opt in. Every change can be undone.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            List {
                ForEach(candidates) { item in
                    Toggle(isOn: binding(for: item.id)) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(item.title)
                                    .font(.body.weight(.medium))
                                SeverityBadge(severity: item.effectiveSeverity(for: state.selectedProfile))
                                if item.fixMode.requiresAdmin {
                                    TinyTag(text: "Admin", color: .orange)
                                }
                                if !item.safeForBatchFix {
                                    TinyTag(text: "Review Tradeoff", color: .purple)
                                }
                            }
                            Text(item.usabilityTradeoff)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                        .padding(.vertical, 2)
                    }
                    .toggleStyle(.checkbox)
                }
            }
            .listStyle(.bordered)
            .frame(minHeight: 280)

            HStack {
                Button("Select Safe Only") {
                    state.batchSelectedIDs = Set(candidates.filter(\.safeForBatchFix).map(\.id))
                }
                .buttonStyle(.bordered)

                Button("Select All") {
                    state.batchSelectedIDs = Set(candidates.map(\.id))
                }
                .buttonStyle(.bordered)

                Spacer()

                Button("Cancel") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Button {
                    let chosen = selectedFindings
                    dismiss()
                    state.applyBatchFix(chosen)
                } label: {
                    Text(
                        requiresAdmin
                            ? "Apply \(selectedFindings.count) Fix(es) (1 Admin Prompt)"
                            : "Apply \(selectedFindings.count) Fix(es)"
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(selectedFindings.isEmpty)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 640, height: 480)
        .onAppear {
            state.batchSelectedIDs = Set(candidates.filter(\.safeForBatchFix).map(\.id))
        }
    }

    private func binding(for id: String) -> Binding<Bool> {
        Binding(
            get: { state.batchSelectedIDs.contains(id) },
            set: { isOn in
                if isOn {
                    state.batchSelectedIDs.insert(id)
                } else {
                    state.batchSelectedIDs.remove(id)
                }
            }
        )
    }
}
