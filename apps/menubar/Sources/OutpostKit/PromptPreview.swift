import Accessibility
import AppKit
import SwiftUI

/// A snapshot of exactly one record. Keep the text immutable from preview
/// through pasteboard write, even if the daemon refreshes in the meantime.
struct PromptPreview: Identifiable {
    let id = UUID()
    let text: String

    @MainActor
    func copy(to pasteboard: NSPasteboard) -> Bool {
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        return pasteboard.setString(text, forType: .string)
    }
}

struct PromptButton: View {
    let subject: String
    var prominent: Bool = false
    let build: () -> String
    @State private var preview: PromptPreview?

    var body: some View {
        Button {
            preview = PromptPreview(text: build())
        } label: {
            if prominent {
                HStack {
                    Text("Copy as prompt")
                        .font(.system(size: 13, weight: .semibold))
                    Spacer()
                    Text("⌥⌘C")
                        .font(.system(size: 12, weight: .medium))
                }
                .foregroundStyle(OutpostTokens.actionText)
                .padding(.horizontal, 14)
                .frame(maxWidth: .infinity)
                .frame(height: 36)
                .background(OutpostTokens.actionPink)
                .clipShape(RoundedRectangle(cornerRadius: 8))
            } else {
                Label("Copy as prompt…", systemImage: "doc.on.doc")
            }
        }
        .buttonStyle(.plain)
        .keyboardShortcut("c", modifiers: [.command, .option])
        .accessibilityLabel("Copy \(subject) as prompt")
        .accessibilityHint("Review the investigation prompt before copying.")
        .accessibilityIdentifier("\(subject).copyAsPrompt")
        .sheet(item: $preview) { item in
            PromptPreviewSheet(preview: item, subject: subject)
        }
    }
}

private struct PromptPreviewSheet: View {
    let preview: PromptPreview
    let subject: String
    @Environment(\.dismiss) private var dismiss
    @State private var copied: Bool?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("\(subject.capitalized) prompt")
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            Text("Review this snapshot before sharing. Copy puts the text on this Mac’s clipboard. Outpost does not contact an agent.")
                .foregroundStyle(OutpostTokens.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
            ScrollView {
                Text(verbatim: preview.text)
                    .font(.system(size: 12, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("prompt.preview")
                    .padding(12)
            }
            .frame(height: 340)
            .background(OutpostTokens.panel, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(OutpostTokens.border))
            HStack {
                if let copied {
                    Label(copied ? "Prompt copied" : "Copy failed. Try again.",
                          systemImage: copied ? "checkmark.circle" : "exclamationmark.triangle")
                        .foregroundStyle(copied ? OutpostTokens.accent : OutpostTokens.criticalHigh)
                        .accessibilityIdentifier("prompt.confirmation")
                }
                Spacer()
                Button("Close") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("prompt.close")
                Button("Copy prompt") {
                    let success = preview.copy(to: .general)
                    copied = success
                    AccessibilityNotification.Announcement(success ? "Prompt copied" : "Copy failed. Try again.").post()
                }
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("prompt.copy")
            }
        }
        .frame(width: 520)
        .padding(20)
        .foregroundStyle(OutpostTokens.textPrimary)
        .background(OutpostTokens.canvas)
    }
}

/// A selected event stays stable when newer events enter the activity list.
public struct ActivityDetailView: View {
    @ObservedObject private var store: OutpostStore
    private let event: Activity
    private let generation: UInt64?

    public init(store: OutpostStore, event: Activity, generation: UInt64?) {
        self.store = store
        self.event = event
        self.generation = generation
    }

    private var stale: Bool {
        guard let generation, generation == store.snapshot.generation,
              store.isConnected, !store.isStale, let fetched = store.snapshot.fetchedAt,
              store.now().timeIntervalSince(fetched) <= 120 else { return true }
        return !store.snapshot.activity.contains(event)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(event.kindDisplay)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            Text(RelativeDateTimeFormatter.outpostAbsolute(event.timestamp.date))
                .foregroundStyle(OutpostTokens.textSecondary)
            ScrollView {
                Text(verbatim: event.sanitizedSummary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(12)
            }
            .frame(minHeight: 80, idealHeight: 110)
            .background(OutpostTokens.panel, in: RoundedRectangle(cornerRadius: 8))
            if stale {
                Label("Cached activity may be stale.", systemImage: "clock")
                    .foregroundStyle(OutpostTokens.medium)
            }
            HStack {
                Spacer()
                PromptButton(subject: "activity") {
                    PromptBuilder.activity(event, stale: stale)
                }
            }
        }
        .padding(18)
        .frame(minWidth: 420, idealWidth: 500, minHeight: 240)
        .foregroundStyle(OutpostTokens.textPrimary)
        .background(OutpostTokens.canvas)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("activity.detail")
    }
}
