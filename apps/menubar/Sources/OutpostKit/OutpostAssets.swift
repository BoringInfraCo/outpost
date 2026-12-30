import AppKit
import SwiftUI

/// Bundled tower-identity artwork. Lookup never uses absolute source paths.
/// Packaged apps read Contents/Resources; SwiftPM reads the module bundle.
public enum OutpostAssets {
    public static let badge = "OutpostBadge"
    public static let statusTemplate = "OutpostStatusTemplate"
    public static let developerTools = "OutpostDeveloperTools"
    public static let editorExtensions = "OutpostEditorExtensions"
    public static let scanCoverage = "OutpostScanCoverage"
    public static let tower = "OutpostTower"
    public static let towerPink = "OutpostTowerPink"

    public static func nsImage(named name: String, template: Bool = false) -> NSImage? {
        if let image = NSImage(named: name) {
            image.isTemplate = template || image.isTemplate
            return image
        }
        for bundle in candidateBundles() {
            if let image = image(named: name, in: bundle) {
                image.isTemplate = template
                return image
            }
        }
        return nil
    }

    public static func image(named name: String, template: Bool = false) -> Image? {
        guard let nsImage = nsImage(named: name, template: template) else { return nil }
        return Image(nsImage: nsImage)
    }

    public static func illustrationName(for item: FindingListItem) -> String {
        illustrationName(ruleId: item.ruleId, title: item.title, summary: item.summary)
    }

    public static func illustrationName(ruleId: String, title: String, summary: String) -> String {
        let haystack = "\(ruleId) \(title) \(summary)".lowercased()
        if haystack.contains("editor") || haystack.contains("extension") || ruleId.hasPrefix("editor.") {
            return editorExtensions
        }
        if haystack.contains("coverage") || haystack.contains("scan") || haystack.contains(" uv")
            || haystack.contains("uv ") || ruleId.hasPrefix("coverage.") {
            return scanCoverage
        }
        if haystack.contains("node") || haystack.contains("tool") || haystack.contains("runtime")
            || haystack.contains("python") || ruleId.hasPrefix("toolchain.") || ruleId.hasPrefix("dev.") {
            return developerTools
        }
        return tower
    }

    public static func categoryLabel(for item: FindingListItem) -> String {
        let haystack = "\(item.ruleId) \(item.title) \(item.summary)".lowercased()
        if haystack.contains("visual studio") || haystack.contains("vscode") {
            return "Visual Studio Code"
        }
        if haystack.contains("python") || haystack.contains(" uv") || haystack.hasPrefix("uv") || haystack.contains("uv ") {
            return "Python tools"
        }
        switch illustrationName(for: item) {
        case developerTools: return "Developer tools"
        case editorExtensions: return "Editor extensions"
        case scanCoverage: return "Scan coverage"
        default: return "Outpost"
        }
    }

    public static func missingResourceNames() -> [String] {
        [badge, statusTemplate, developerTools, editorExtensions, scanCoverage, tower, towerPink]
            .filter { nsImage(named: $0) == nil }
    }

    private static func candidateBundles() -> [Bundle] {
        var bundles = [Bundle.main]
        #if SWIFT_PACKAGE
        // SwiftPM's generated accessor traps when neither its build folder nor
        // the adjacent CLI resource bundle exists. Installed apps use Resources.
        if Bundle.main.bundleURL.pathExtension != "app" {
            bundles.append(Bundle.module)
        }
        #endif
        if let url = Bundle.main.url(forResource: "Outpost_OutpostKit", withExtension: "bundle"),
           let nested = Bundle(url: url) {
            bundles.append(nested)
        }
        if let url = Bundle.main.resourceURL?.appendingPathComponent("Outpost_OutpostKit.bundle"),
           let nested = Bundle(url: url) {
            bundles.append(nested)
        }
        return bundles
    }

    private static func image(named name: String, in bundle: Bundle) -> NSImage? {
        let roots = [
            bundle.resourceURL,
            bundle.bundleURL,
            bundle.resourceURL?.appendingPathComponent("Assets.xcassets"),
            bundle.bundleURL.appendingPathComponent("Assets.xcassets"),
            bundle.bundleURL.appendingPathComponent("Resources/Assets.xcassets"),
        ].compactMap { $0 }

        let scale = NSScreen.main?.backingScaleFactor ?? 2
        let suffixes = scale >= 2 ? ["@2x", ""] : ["", "@2x"]
        for root in roots {
            for suffix in suffixes {
                let candidates = [
                    root.appendingPathComponent("\(name).imageset/\(name)\(suffix).png"),
                    root.appendingPathComponent("\(name)\(suffix).png"),
                    root.appendingPathComponent("\(name).png"),
                ]
                for url in candidates where FileManager.default.fileExists(atPath: url.path) {
                    if let image = NSImage(contentsOf: url) {
                        return image
                    }
                }
            }
        }
        return nil
    }
}

public struct OutpostArt: View {
    public var name: String
    public var width: CGFloat
    public var height: CGFloat? = nil

    public init(name: String, width: CGFloat, height: CGFloat? = nil) {
        self.name = name
        self.width = width
        self.height = height
    }

    public var body: some View {
        Group {
            if let image = OutpostAssets.image(named: name) {
                image
                    .interpolation(.none)
                    .resizable()
                    .aspectRatio(contentMode: .fit)
            } else {
                RoundedRectangle(cornerRadius: 4)
                    .fill(OutpostTokens.panelMuted)
            }
        }
        .frame(width: width, height: height ?? width)
        .accessibilityHidden(true)
    }
}
