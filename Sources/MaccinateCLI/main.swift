import Foundation
import MaccinateCore

enum CLIError: Error {
    case invalidArgument(String)
}

func printUsage() {
    print("""
    maccinate-cli — macOS Privacy & Security Scanner (shares MaccinateCore with maccinate.app)

    Usage:
      maccinate-cli [--scan] [--profile balanced|privacy|high-risk] [--json | --markdown]

    Options:
      --scan       Run full read-only privacy & security scan (default)
      --profile    Threat profile: balanced (default), privacy, high-risk
      --json       Output full report as JSON
      --markdown   Output full report as Markdown
      --help, -h   Show this help message
    """)
}

let args = Array(CommandLine.arguments.dropFirst())
var profile: ThreatProfile = .balanced
var outputMode = "text"

var i = 0
while i < args.count {
    switch args[i] {
    case "--help", "-h":
        printUsage()
        exit(0)
    case "--scan":
        break
    case "--json":
        outputMode = "json"
    case "--markdown", "--md":
        outputMode = "markdown"
    case "--profile":
        i += 1
        guard i < args.count else {
            fputs("Missing value for --profile\n", stderr)
            exit(2)
        }
        switch args[i].lowercased() {
        case "balanced": profile = .balanced
        case "privacy", "everyday": profile = .everydayPrivacy
        case "high-risk", "high", "paranoid": profile = .highRisk
        default:
            fputs("Unknown profile '\(args[i])'. Use balanced, privacy, or high-risk.\n", stderr)
            exit(2)
        }
    default:
        fputs("Unknown argument: \(args[i])\n", stderr)
        printUsage()
        exit(2)
    }
    i += 1
}

let registry = CheckRegistry()
let report = registry.buildReport(profile: profile)

switch outputMode {
case "json":
    print(CheckRegistry.exportJSON(report))
case "markdown":
    print(CheckRegistry.exportMarkdown(report))
default:
    print("maccinate Audit — \(report.macOSVersion) (\(report.architecture))")
    print("Profile: \(report.profile.rawValue) | Score: \(report.score)/100 | Full Disk Access: \(report.hasFullDiskAccess ? "Granted" : "Not Granted")")
    print(String(repeating: "-", count: 78))
    for item in report.findings {
        let sev = item.effectiveSeverity(for: report.profile).shortTag.padding(toLength: 4, withPad: " ", startingAt: 0)
        let st = item.effectiveStatus(for: report.profile).rawValue.padding(toLength: 22, withPad: " ", startingAt: 0)
        print("[\(sev)] [\(st)] \(item.title)")
        print("       \(item.currentValue)")
    }
    print(String(repeating: "-", count: 78))
    let exposed = report.findings.filter { $0.effectiveStatus(for: report.profile) == .exposed }.count
    let review = report.findings.filter {
        let s = $0.effectiveStatus(for: report.profile)
        return s == .manualReview || s == .needsFDA
    }.count
    let protected = report.findings.filter { $0.effectiveStatus(for: report.profile) == .hardened }.count
    print("Summary: \(exposed) Exposed · \(review) Needs Review/FDA · \(protected) Protected · \(report.recommendations.count) Cloud/Manual Recommendations")
}
