import SwiftUI

/// Tower-identity tokens from BRAND.md. Color stays supplementary: severity
/// and state also carry text labels. System contrast settings take precedence
/// through semantic foreground styles where the host provides them.
public enum OutpostTokens {
    public static let canvas = Color(light: 0xFFFDFA, dark: 0x242327, lightAlpha: 0.97, darkAlpha: 0.98)
    public static let panel = Color(light: 0xFFFDFA, dark: 0x323136)
    public static let panelMuted = Color(light: 0xECE9E7, dark: 0x18181C)
    public static let textPrimary = Color(light: 0x222124, dark: 0xFAF6F4)
    public static let textSecondary = Color(light: 0x656367, dark: 0xC0B8C1)
    public static let border = Color(light: 0x241921, dark: 0xFFFFFF, lightAlpha: 0.10, darkAlpha: 0.13)
    public static let accent = Color(light: 0x38622B, dark: 0xDAED92)
    public static let accentOn = Color(light: 0x241D21, dark: 0x241D21)
    public static let criticalHigh = Color(light: 0xA52B39, dark: 0xFF9AA5)
    public static let medium = Color(light: 0x855000, dark: 0xFFC77A)
    public static let lowInfo = Color(light: 0x355D8C, dark: 0xA8C9F5)
    public static let unknown = Color(light: 0x6A625A, dark: 0xD1C3B1)
    public static let pinkSummary = Color(light: 0xFFD7E6, dark: 0x533749)
    public static let mintSummary = Color(light: 0xE9F3BE, dark: 0x3E482F)
    public static let information = Color(light: 0xC5EAFF, dark: 0x284355)
    public static let connected = Color(light: 0x38622B, dark: 0xDAED92)
    public static let actionPink = Color(light: 0xFBAACA, dark: 0xFBAACA)
    public static let actionText = Color(light: 0x241D21, dark: 0x241D21)
    public static let selection = Color(light: 0xFFFFFF, dark: 0x48474B)

    public static func color(for severity: Severity) -> Color {
        switch severity {
        case .critical, .high: return criticalHigh
        case .medium: return medium
        case .low: return accent
        case .info: return Color(light: 0x1F5F86, dark: 0xC5EAFF)
        case .unknown: return unknown
        }
    }

    public static func chipFill(for severity: Severity) -> Color {
        switch severity {
        case .low: return mintSummary
        case .info: return information
        case .medium: return Color(light: 0xF6E2B8, dark: 0x4A3A22)
        case .critical, .high: return Color(light: 0xF6D0D4, dark: 0x4A2A30)
        case .unknown: return panelMuted
        }
    }

    public static func color(for coverage: CoverageStatus) -> Color {
        switch coverage {
        case .complete: return accent
        case .partial: return medium
        case .denied: return criticalHigh
        case .unsupported, .error, .skipped, .unknown: return unknown
        }
    }
}

extension Color {
    /// Adaptive light/dark color from hex tokens (sRGB).
    init(light: UInt32, dark: UInt32, lightAlpha: CGFloat = 1, darkAlpha: CGFloat = 1) {
        self.init(NSColor(name: nil, dynamicProvider: { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let hex = isDark ? dark : light
            let alpha = isDark ? darkAlpha : lightAlpha
            return NSColor(
                srgbRed: CGFloat((hex >> 16) & 0xFF) / 255.0,
                green: CGFloat((hex >> 8) & 0xFF) / 255.0,
                blue: CGFloat(hex & 0xFF) / 255.0,
                alpha: alpha
            )
        }))
    }
}

public extension RelativeDateTimeFormatter {
    /// Compact "2m ago" style used in headers; falls back to absolute dates.
    static func outpostRelative(_ date: Date, now: Date = Date()) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .abbreviated
        return formatter.localizedString(for: date, relativeTo: now)
    }

    static func outpostAbsolute(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return formatter.string(from: date)
    }
}
