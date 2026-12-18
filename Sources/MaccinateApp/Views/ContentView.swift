import MaccinateCore
import SwiftUI

/// Reusable macOS 13+ empty-state view (replaces macOS 14-only `ContentUnavailableView`).
struct EmptyStateView: View {
    let title: String
    let systemImage: String
    let description: String

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: systemImage)
                .font(.system(size: 36))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.title3.weight(.semibold))
            Text(description)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 340)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct ContentView: View {
    @EnvironmentObject private var state: AppState

    var body: some View {
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 230, ideal: 255, max: 300)
        } content: {
            Group {
                switch state.selectedSection {
                case .recommendations:
                    RecommendationsView()
                case .undoHistory:
                    UndoHistoryView()
                default:
                    CheckListView()
                }
            }
            .navigationSplitViewColumnWidth(min: 330, ideal: 390, max: 490)
        } detail: {
            if state.selectedSection == .recommendations {
                EmptyStateView(
                    title: "Manual & Cloud Privacy Checklist",
                    systemImage: "cloud.fill",
                    description: "These items protect your iCloud account, backups, and external services that macOS does not allow local apps to query directly. Check each one off as you complete it."
                )
            } else if state.selectedSection == .undoHistory {
                EmptyStateView(
                    title: "Reversible Fixes",
                    systemImage: "arrow.uturn.backward.circle",
                    description: "Every automatic change maccinate makes is recorded before modifying your Mac so you can revert any individual fix at any time."
                )
            } else if let finding = state.selectedFinding {
                CheckDetailView(finding: finding)
            } else {
                EmptyStateView(
                    title: "Select a Check",
                    systemImage: "checkmark.shield",
                    description: "Choose any item from the list to inspect its privacy/security risk and recommended fix."
                )
            }
        }
        .safeAreaInset(edge: .bottom) {
            if let message = state.bannerMessage {
                HStack(spacing: 10) {
                    Image(systemName: state.bannerIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(state.bannerIsError ? Color.orange : Color.green)
                    Text(message)
                        .font(.callout)
                        .lineLimit(2)
                    Spacer()
                    Button("Dismiss") {
                        state.bannerMessage = nil
                    }
                    .buttonStyle(.borderless)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.regularMaterial)
                .overlay(Divider(), alignment: .top)
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    state.rescanAll()
                } label: {
                    Label("Rescan", systemImage: "arrow.clockwise")
                }
                .disabled(state.isScanning)
                .help("Re-run all macOS privacy & security checks")

                Button {
                    state.showBatchFixSheet = true
                } label: {
                    Label("Fix Safe Issues…", systemImage: "wand.and.stars")
                }
                .disabled(state.batchFixCandidates.isEmpty || state.isScanning)
                .help("Preview and apply safe automatic fixes")

                Menu {
                    Button("Export Markdown Report…") {
                        state.exportReport(format: .markdown)
                    }
                    Button("Export JSON Report…") {
                        state.exportReport(format: .json)
                    }
                } label: {
                    Label("Export", systemImage: "square.and.arrow.up")
                }
            }
        }
        .sheet(isPresented: $state.showBatchFixSheet) {
            BatchFixSheet()
                .environmentObject(state)
        }
        .sheet(isPresented: $state.showFDALearnMoreSheet) {
            FDALearnMoreSheet()
                .environmentObject(state)
        }
    }
}
