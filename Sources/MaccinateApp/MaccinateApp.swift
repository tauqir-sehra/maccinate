import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

@main
struct MaccinateApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var state = AppState()

    var body: some Scene {
        WindowGroup("Maccinate") {
            ContentView()
                .environmentObject(state)
                .frame(minWidth: 1020, minHeight: 680)
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("Scan") {
                Button("Rescan Mac") {
                    state.rescanAll()
                }
                .keyboardShortcut("r", modifiers: .command)

                Button("Fix Safe Issues…") {
                    state.showBatchFixSheet = true
                }
                .keyboardShortcut("f", modifiers: [.command, .shift])

                Divider()

                Button("Export Markdown Report…") {
                    state.exportReport(format: .markdown)
                }
                .keyboardShortcut("e", modifiers: .command)

                Button("Export JSON Report…") {
                    state.exportReport(format: .json)
                }
                .keyboardShortcut("e", modifiers: [.command, .shift])
            }
        }
    }
}
