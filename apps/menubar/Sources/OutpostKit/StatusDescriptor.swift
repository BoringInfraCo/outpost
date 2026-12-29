import Foundation

/// Pure derivation of the menu bar item's presentation from a snapshot.
/// Priority (MENUBAR_APPLICATION_SPEC Level 1): unreachable/stale >
/// paused/stopped > high/critical findings > medium/low review > scanning >
/// completed with no findings. Monitoring, coverage, and severity are
/// orthogonal axes; partial coverage never renders as all-clear, and no
/// score is invented. Shape (not color alone) distinguishes states.
public struct StatusDescriptor: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case unknown          // daemon unreachable / stale cache only
        case paused           // monitoring paused (or background off + not scanning)
        case criticalOrHigh   // open critical/high findings
        case mediumOrLow      // open medium/low/info findings only
        case scanning         // scan running, no actionable findings above it
        case clear            // completed scan, no open findings, coverage complete
        case noFindingsDegraded // no open findings but coverage incomplete
    }

    public var kind: Kind
    public var symbolName: String
    public var badgeText: String?
    public var accessibleLabel: String
    public var detailText: String

    public static func derive(
        connected: Bool,
        hasCachedSnapshot: Bool,
        snapshotAgeSeconds: Double?,
        paused: Bool,
        scanning: Bool,
        openFindings: [FindingListItem],
        coverageComplete: Int,
        coverageTotal: Int,
        showCountBadge: Bool,
        authoritative: StatusCounts? = nil,
        coverageSummary: String? = nil,
        completed: Bool = true
    ) -> StatusDescriptor {
        let stale = (snapshotAgeSeconds ?? 0) > 120
        let coverageNote: String? = coverageTotal > 0 && coverageComplete < coverageTotal
            ? (coverageSummary ?? "\(coverageTotal - coverageComplete) of \(coverageTotal) checks incomplete")
            : nil

        if !connected || (hasCachedSnapshot && stale) {
            let cachedHigh = openFindings.filter { $0.severityValue == .critical || $0.severityValue == .high }.count
            var label = "Outpost: daemon unreachable"
            if cachedHigh > 0 {
                label += ", cached snapshot shows \(cachedHigh) high-severity finding\(cachedHigh == 1 ? "" : "s")"
            }
            return StatusDescriptor(
                kind: .unknown,
                symbolName: "shield.slash",
                badgeText: nil,
                accessibleLabel: label,
                detailText: "Status unknown — cached data may be stale."
            )
        }

        if paused {
            return StatusDescriptor(
                kind: .paused,
                symbolName: "pause.circle",
                badgeText: nil,
                accessibleLabel: "Outpost: monitoring paused",
                detailText: coverageNote.map { "Paused. \($0)." } ?? "Monitoring paused. Scheduled scans are off."
            )
        }

        let criticalOrHigh = openFindings.filter { $0.severityValue == .critical || $0.severityValue == .high }
        let highCount = authoritative?.severity.map { ($0["critical"] ?? 0) + ($0["high"] ?? 0) } ?? criticalOrHigh.count
        if highCount > 0 {
            let n = highCount
            return StatusDescriptor(
                kind: .criticalOrHigh,
                symbolName: "exclamationmark.shield",
                badgeText: showCountBadge ? "\(n)" : nil,
                accessibleLabel: "Outpost: \(n) high-severity finding\(n == 1 ? "" : "s") \(n == 1 ? "needs" : "need") attention",
                detailText: "\(n) high-severity finding\(n == 1 ? "" : "s") \(n == 1 ? "needs" : "need") attention." + (coverageNote.map { " \($0)." } ?? "")
            )
        }

        let reviewable = authoritative?.open ?? openFindings.count
        if reviewable > 0 {
            let n = reviewable
            return StatusDescriptor(
                kind: .mediumOrLow,
                symbolName: "shield.lefthalf.filled",
                badgeText: showCountBadge ? "\(n)" : nil,
                accessibleLabel: "Outpost: \(n) finding\(n == 1 ? "" : "s") to review",
                detailText: "\(n) finding\(n == 1 ? "" : "s") to review." + (coverageNote.map { " \($0)." } ?? "")
            )
        }

        if scanning {
            return StatusDescriptor(
                kind: .scanning,
                symbolName: "magnifyingglass",
                badgeText: nil,
                accessibleLabel: "Outpost: scan in progress",
                detailText: "Scan in progress."
            )
        }

        guard completed, coverageTotal > 0 else {
            return StatusDescriptor(kind: .unknown, symbolName: "shield.slash", badgeText: nil,
                accessibleLabel: "Outpost: results unknown", detailText: "No current completed scan. Results unknown.")
        }

        if let coverageNote {
            return StatusDescriptor(
                kind: .noFindingsDegraded,
                symbolName: "shield.slash",
                badgeText: nil,
                accessibleLabel: "Outpost: no findings in completed checks; \(coverageNote)",
                detailText: "No findings in completed checks. \(coverageNote)."
            )
        }

        return StatusDescriptor(
            kind: .clear,
            symbolName: "checkmark.shield",
            badgeText: nil,
            accessibleLabel: "Outpost: no findings in completed checks",
            detailText: "No findings in completed checks."
        )
    }
}
