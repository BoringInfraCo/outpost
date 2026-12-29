import Foundation

/// Presentation rows derived only from validated finding fields and
/// structured evidence. Missing values are omitted, never invented.
public enum FindingEvidence {
    public struct Row: Equatable, Sendable {
        public var label: String
        public var value: String
    }

    public static func rows(for finding: Finding, asset: Asset? = nil) -> [Row] {
        var rows: [Row] = []
        let parsed = parse(finding.evidenceRefs)
        let matched = asset.flatMap { candidate in
            finding.assetId == candidate.id ? candidate : nil
        }

        if let installed = parsed["installed"] ?? parsed["version"] ?? matched?.version, !installed.isEmpty {
            rows.append(Row(label: "Installed", value: installed))
        }
        if let managed = parsed["managed_by"] ?? parsed["managed by"] ?? matched?.source, !managed.isEmpty {
            rows.append(Row(label: "Managed by", value: managed))
        }
        if let location = parsed["location"] ?? parsed["path"] ?? matched?.locationLabel, !location.isEmpty {
            rows.append(Row(label: "Location", value: sanitize(location)))
        }

        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .full
        rows.append(Row(label: "Last observed", value: formatter.localizedString(for: finding.lastSeen.date, relativeTo: Date())))

        if rows.count == 1 {
            for ref in finding.evidenceRefs {
                let cleaned = sanitize(ref)
                if !cleaned.isEmpty {
                    rows.insert(Row(label: "Evidence", value: cleaned), at: rows.count - 1)
                }
            }
        }
        return rows
    }

    public static func sanitize(_ value: String) -> String {
        var text = value
        let home = NSHomeDirectory()
        if text.hasPrefix(home) {
            text = "~" + text.dropFirst(home.count)
        }
        return text
    }

    private static func parse(_ refs: [String]) -> [String: String] {
        var values: [String: String] = [:]
        let known = ["installed", "version", "managed_by", "managed by", "location", "path"]
        for ref in refs {
            let separators = ["=", ":"]
            for separator in separators {
                guard let index = ref.firstIndex(of: Character(separator)) else { continue }
                let key = ref[..<index].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let value = String(ref[ref.index(after: index)...]).trimmingCharacters(in: .whitespacesAndNewlines)
                if known.contains(key) && !value.isEmpty && values[key] == nil {
                    values[key] = value
                }
                break
            }
        }
        return values
    }
}
