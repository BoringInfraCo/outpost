import SwiftUI

/// Only running scans carry attempted counts. A stored scan's completed
/// collectors instead describe coverage and must never drive this panel.
struct ScanCard: View {
    let scan: ScanSummary
    let visible: Bool
    var frozenFrame: Int?
    var previewCaption: String?
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast

    static func progress(_ scan: ScanSummary) -> String? {
        guard scan.state == "running", scan.collectorCount > 0,
              (0...scan.collectorCount).contains(scan.completedCollectors) else { return nil }
        return String(localized: "\(scan.completedCollectors) of \(scan.collectorCount) checks run")
    }

    private var heading: some View {
        Text("Scanning your Mac")
            .font(.system(size: 15, weight: .bold)).tracking(-0.4)
            .foregroundStyle(OutpostTokens.textPrimary)
    }

    var body: some View {
        let progress = Self.progress(scan)
        // The IPC contract has no current collector identity. Never infer it
        // from completion order, previously committed rows or sweep phase.
        let caption = previewCaption ?? String(localized: "Checking your Mac…")
        let shape = RoundedRectangle(cornerRadius: 13, style: .continuous)
        VStack(alignment: .leading, spacing: 7) {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 6) {
                    heading.fixedSize()
                    Spacer(minLength: 0)
                    if let progress { Text(progress).monospacedDigit().fixedSize() }
                }
                VStack(alignment: .leading, spacing: 2) {
                    heading
                    if let progress { Text(progress).monospacedDigit() }
                }
            }
            .frame(minHeight: 18.5)
            ScanGrid(dark: scheme == .dark, animate: visible, frozenFrame: frozenFrame)
                .frame(maxWidth: .infinity).frame(height: 90)
                .accessibilityHidden(true)
            Text(caption).frame(minHeight: 15)
        }
        .font(.system(size: 12))
        .foregroundStyle(contrast == .increased ? OutpostTokens.textPrimary : OutpostTokens.textSecondary)
        .padding(.horizontal, 16).padding(.top, 13.5).padding(.bottom, 11.5)
        .frame(maxWidth: .infinity, minHeight: 166, alignment: .topLeading)
        .background(shape.fill(Color(light: 0xFFF4F7, dark: 0x342C35)))
        .overlay(shape.strokeBorder(contrast == .increased ? OutpostTokens.textSecondary : OutpostTokens.border))
        .accessibilityElement(children: .ignore)
        .accessibilityIdentifier("scan.progress")
        .accessibilityAddTraits(.isStaticText)
        // AppKit can omit AXValue on a grouped SwiftUI element. Keep all
        // meaningful status in the single spoken label, independent of ticks.
        .accessibilityLabel(Text([String(localized: "Scanning your Mac"), progress, caption]
            .compactMap { $0 }.joined(separator: ". ")))
    }
}
