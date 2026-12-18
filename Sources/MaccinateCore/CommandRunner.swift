import Foundation

public struct CommandOutput: Sendable, Equatable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    public init(exitCode: Int32, stdout: String, stderr: String) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
    }

    public var combined: String {
        [stdout, stderr]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "\n")
    }

    public var succeeded: Bool { exitCode == 0 }
}

public protocol CommandExecuting: Sendable {
    func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandOutput
    func runAdminBatch(_ commands: [FixCommandSpec]) -> CommandOutput
}

public extension CommandExecuting {
    func run(_ executable: String, _ arguments: [String]) -> CommandOutput {
        run(executable, arguments, timeout: 15)
    }
}

public struct LiveCommandRunner: CommandExecuting {
    public init() {}

    public func run(_ executable: String, _ arguments: [String], timeout: TimeInterval = 15) -> CommandOutput {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe
        process.standardInput = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            return CommandOutput(exitCode: -1, stdout: "", stderr: error.localizedDescription)
        }

        let deadline = Date().addingTimeInterval(timeout)
        let stdoutData = LockedData()
        let stderrData = LockedData()

        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            stdoutData.set(stdoutPipe.fileHandleForReading.readDataToEndOfFile())
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            stderrData.set(stderrPipe.fileHandleForReading.readDataToEndOfFile())
            group.leave()
        }

        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }

        if process.isRunning {
            process.terminate()
            Thread.sleep(forTimeInterval: 0.05)
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
            }
            return CommandOutput(exitCode: 124, stdout: "", stderr: "Command timed out after \(Int(timeout))s")
        }

        process.waitUntilExit()
        _ = group.wait(timeout: .now() + 2)

        let outStr = String(data: stdoutData.get(), encoding: .utf8) ?? ""
        let errStr = String(data: stderrData.get(), encoding: .utf8) ?? ""
        return CommandOutput(exitCode: process.terminationStatus, stdout: outStr, stderr: errStr)
    }

    public func runAdminBatch(_ commands: [FixCommandSpec]) -> CommandOutput {
        guard !commands.isEmpty else {
            return CommandOutput(exitCode: 0, stdout: "", stderr: "")
        }

        let shellLines = commands.map { spec -> String in
            ([spec.executable] + spec.arguments).map { ShellQuote.quote($0) }.joined(separator: " ")
        }
        let scriptBody = shellLines.joined(separator: " && ")
        let appleScript = "do shell script \"\(ShellQuote.appleScriptEscape(scriptBody))\" with administrator privileges"
        return run("/usr/bin/osascript", ["-e", appleScript], timeout: 120)
    }
}

private final class LockedData: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ newData: Data) {
        lock.lock()
        data = newData
        lock.unlock()
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}

public final class FixExecutor: Sendable {
    private let runner: CommandExecuting
    private let undoStore: UndoStore

    public init(runner: CommandExecuting = LiveCommandRunner(), undoStore: UndoStore = UndoStore()) {
        self.runner = runner
        self.undoStore = undoStore
    }

    public func applyFix(for finding: CheckFinding) -> CommandOutput {
        guard !finding.fixCommands.isEmpty else {
            return CommandOutput(exitCode: 1, stdout: "", stderr: "No automatic fix commands available for this item.")
        }

        let userCmds = finding.fixCommands.filter { !$0.requiresAdmin }
        let adminCmds = finding.fixCommands.filter { $0.requiresAdmin }

        for cmd in userCmds {
            let result = runner.run(cmd.executable, cmd.arguments, timeout: 20)
            if !result.succeeded {
                return result
            }
        }

        if !adminCmds.isEmpty {
            let result = runner.runAdminBatch(adminCmds)
            if !result.succeeded {
                return result
            }
        }

        if !finding.undoCommands.isEmpty {
            let record = UndoRecord(
                checkID: finding.id,
                checkTitle: finding.title,
                description: finding.undoDescription ?? "Restore previous value for \(finding.title)",
                undoCommands: finding.undoCommands
            )
            undoStore.append(record)
        }

        return CommandOutput(exitCode: 0, stdout: "Applied fix for \(finding.title)", stderr: "")
    }

    public func applyBatch(_ findings: [CheckFinding]) -> (succeeded: [String], failed: [(String, String)]) {
        var succeeded: [String] = []
        var failed: [(String, String)] = []

        var adminSpecs: [(finding: CheckFinding, commands: [FixCommandSpec])] = []

        for finding in findings {
            let userCmds = finding.fixCommands.filter { !$0.requiresAdmin }
            let adminCmds = finding.fixCommands.filter { $0.requiresAdmin }

            var userFailed = false
            for cmd in userCmds {
                let res = runner.run(cmd.executable, cmd.arguments, timeout: 20)
                if !res.succeeded {
                    failed.append((finding.title, res.combined.isEmpty ? "Exit code \(res.exitCode)" : res.combined))
                    userFailed = true
                    break
                }
            }
            if userFailed { continue }

            if adminCmds.isEmpty {
                recordUndoIfNeeded(for: finding)
                succeeded.append(finding.title)
            } else {
                adminSpecs.append((finding, adminCmds))
            }
        }

        if !adminSpecs.isEmpty {
            let allAdminCommands = adminSpecs.flatMap { $0.commands }
            let batchRes = runner.runAdminBatch(allAdminCommands)
            if batchRes.succeeded {
                for item in adminSpecs {
                    recordUndoIfNeeded(for: item.finding)
                    succeeded.append(item.finding.title)
                }
            } else {
                let message = batchRes.combined.isEmpty ? "Administrator authorization canceled or failed." : batchRes.combined
                for item in adminSpecs {
                    failed.append((item.finding.title, message))
                }
            }
        }

        return (succeeded, failed)
    }

    public func revert(_ record: UndoRecord) -> CommandOutput {
        let userCmds = record.undoCommands.filter { !$0.requiresAdmin }
        let adminCmds = record.undoCommands.filter { $0.requiresAdmin }

        for cmd in userCmds {
            let res = runner.run(cmd.executable, cmd.arguments, timeout: 20)
            if !res.succeeded { return res }
        }

        if !adminCmds.isEmpty {
            let res = runner.runAdminBatch(adminCmds)
            if !res.succeeded { return res }
        }

        undoStore.markReverted(id: record.id)
        return CommandOutput(exitCode: 0, stdout: "Reverted \(record.checkTitle)", stderr: "")
    }

    private func recordUndoIfNeeded(for finding: CheckFinding) {
        guard !finding.undoCommands.isEmpty else { return }
        undoStore.append(
            UndoRecord(
                checkID: finding.id,
                checkTitle: finding.title,
                description: finding.undoDescription ?? "Restore previous value for \(finding.title)",
                undoCommands: finding.undoCommands
            )
        )
    }
}

public final class UndoStore: Sendable {
    private let fileURL: URL

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
            self.fileURL = appSupport.appendingPathComponent("Maccinate/backups.json")
        }
    }

    public func loadAll() -> [UndoRecord] {
        guard let data = try? Data(contentsOf: fileURL) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([UndoRecord].self, from: data)) ?? []
    }

    public func append(_ record: UndoRecord) {
        var existing = loadAll()
        existing.insert(record, at: 0)
        save(existing)
    }

    public func markReverted(id: UUID) {
        var existing = loadAll()
        if let index = existing.firstIndex(where: { $0.id == id }) {
            existing[index].reverted = true
            save(existing)
        }
    }

    public func latestActiveRecord(for checkID: String) -> UndoRecord? {
        loadAll().first(where: { $0.checkID == checkID && !$0.reverted })
    }

    private func save(_ records: [UndoRecord]) {
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(records) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }
}

public final class ChecklistStore: Sendable {
    private let fileURL: URL

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
            self.fileURL = appSupport.appendingPathComponent("Maccinate/checklist.json")
        }
    }

    public func loadCompletedIDs() -> Set<String> {
        guard let data = try? Data(contentsOf: fileURL),
              let ids = try? JSONDecoder().decode([String].self, from: data) else {
            return []
        }
        return Set(ids)
    }

    public func saveCompletedIDs(_ ids: Set<String>) {
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(Array(ids).sorted()) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }
}

/// Persists per-check Snooze and Manual Check-Off states in Application Support.
public final class CheckUserStateStore: Sendable {
    private let fileURL: URL

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
            self.fileURL = appSupport.appendingPathComponent("Maccinate/check_states.json")
        }
    }

    public func loadAll() -> [String: CheckUserState] {
        guard let data = try? Data(contentsOf: fileURL) else { return [:] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([String: CheckUserState].self, from: data)) ?? [:]
    }

    public func saveAll(_ states: [String: CheckUserState]) {
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(states) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }
}
