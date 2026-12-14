//
//  BulkAnalysisView.swift
//  SOC
//
//  Paste an email, report or log lines: extract every IOC, analyze them in bulk
//  and export a defanged Markdown/CSV report.
//

import SwiftUI
import AppKit
import UniformTypeIdentifiers

// MARK: - Model

struct BulkItem: Identifiable {
    enum Status { case pending, running, done }

    let id = UUID()
    let ioc: ExtractedIOC
    var isSelected = true
    var status: Status = .pending
    var verdict: ThreatLevel = .unknown
    var results: [AnalysisResult] = []
    var analyzedAt: Date?

    var failedCount: Int { results.filter { $0.threatLevel == .error }.count }
    var flaggedBy: [String] { results.filter { $0.threatLevel >= .suspicious }.map { $0.source } }
}

class BulkAnalysisModel: ObservableObject {
    static let shared = BulkAnalysisModel()
    static let maxItems = 100
    /// Pause between IOCs so free-tier API rate limits are not exhausted immediately.
    static let delayBetweenItems: UInt64 = 1_500_000_000

    @Published var text = ""
    @Published var items: [BulkItem] = []
    @Published var isRunning = false
    @Published var completed = 0
    @Published var totalToRun = 0
    @Published var truncated = false
    @Published var didExtract = false

    private var task: Task<Void, Never>?
    private var runID = UUID()

    var selectedCount: Int { items.filter { $0.isSelected }.count }
    var analyzedItems: [BulkItem] { items.filter { $0.status == .done } }

    func load(text: String) {
        self.text = text
        extract()
    }

    /// Loads IOCs that were already extracted elsewhere (e.g. from an email).
    func load(iocs: [ExtractedIOC]) {
        stop()
        text = iocs.map { $0.value }.joined(separator: "\n")
        truncated = iocs.count > Self.maxItems
        items = iocs.prefix(Self.maxItems).map { BulkItem(ioc: $0) }
        didExtract = true
    }

    func extract() {
        stop()
        let found = IOCExtractor.extract(from: text, limit: Self.maxItems + 1)
        truncated = found.count > Self.maxItems
        items = found.prefix(Self.maxItems).map { BulkItem(ioc: $0) }
        didExtract = true
    }

    func clear() {
        stop()
        text = ""
        items = []
        truncated = false
        didExtract = false
    }

    func setAllSelected(_ selected: Bool) {
        for i in items.indices { items[i].isSelected = selected }
    }

    func start() {
        guard !isRunning else { return }
        let ids = items.filter { $0.isSelected }.map { $0.id }
        guard !ids.isEmpty else { return }

        for i in items.indices where items[i].isSelected {
            items[i].status = .pending
            items[i].results = []
            items[i].verdict = .unknown
        }
        isRunning = true
        completed = 0
        totalToRun = ids.count

        let run = UUID()
        runID = run
        let delay = Self.delayBetweenItems

        task = Task { [weak self] in
            var previousWasCached = true
            for id in ids {
                if Task.isCancelled { break }
                // Pause only after real queries; cached results cost no API quota.
                if !previousWasCached { try? await Task.sleep(nanoseconds: delay) }
                if Task.isCancelled { break }
                guard let self = self else { return }

                let value: String? = await MainActor.run(body: {
                    guard let idx = self.items.firstIndex(where: { $0.id == id }) else { return nil }
                    self.items[idx].status = .running
                    return self.items[idx].ioc.value
                })
                guard let value = value else { continue }

                // A dedicated analyzer instance so the single-IOC tab is not affected.
                let analyzer = IOCAnalyzerService()
                await analyzer.analyzeIOC(value)

                previousWasCached = await MainActor.run { analyzer.cachedAt != nil }
                await MainActor.run {
                    if let idx = self.items.firstIndex(where: { $0.id == id }) {
                        self.items[idx].results = analyzer.results
                        self.items[idx].verdict = analyzer.overallThreatLevel
                        self.items[idx].status = .done
                        self.items[idx].analyzedAt = Date()
                    }
                    self.completed += 1
                }
            }
            guard let model = self else { return }
            await MainActor.run {
                if model.runID == run { model.isRunning = false }
            }
        }
    }

    func stop() {
        task?.cancel()
        task = nil
        runID = UUID()
        isRunning = false
        for i in items.indices where items[i].status == .running {
            items[i].status = .pending
        }
    }
}

// MARK: - Report

enum BulkReport {

    static func markdown(_ items: [BulkItem]) -> String {
        var lines: [String] = [
            "# IOC Enrichment Report",
            "",
            "Generated \(timestamp(Date())) with SOC Enrich Tool. IOC values are defanged.",
            "",
            "| IOC | Type | Verdict | Flagged by | Failed sources |",
            "|-----|------|---------|------------|----------------|"
        ]
        for item in items {
            let flagged = item.flaggedBy.isEmpty ? "-" : item.flaggedBy.joined(separator: ", ")
            lines.append("| `\(escapePipes(InputValidator.defang(item.ioc.value)))` | \(item.ioc.type.displayName) | **\(item.verdict.rawString.uppercased())** | \(escapePipes(flagged)) | \(item.failedCount) |")
        }
        lines.append("")
        lines.append("## Details")
        for item in items {
            lines.append("")
            lines.append("### `\(InputValidator.defang(item.ioc.value))` — \(item.verdict.rawString.capitalized)")
            for result in item.results {
                let details = result.details
                    .split(separator: "\n")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty }
                    .joined(separator: "; ")
                lines.append("- **\(result.source)** (\(result.threatLevel.rawString)): \(details)")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func csv(_ items: [BulkItem]) -> String {
        var rows = [["ioc_defanged", "type", "verdict", "flagged_by", "failed_sources", "analyzed_at"]]
        for item in items {
            rows.append([
                InputValidator.defang(item.ioc.value),
                item.ioc.type.displayName,
                item.verdict.rawString,
                item.flaggedBy.joined(separator: "; "),
                String(item.failedCount),
                item.analyzedAt.map(timestamp) ?? ""
            ])
        }
        return rows.map { $0.map(csvField).joined(separator: ",") }.joined(separator: "\n") + "\n"
    }

    private static func timestamp(_ date: Date) -> String {
        ISO8601DateFormatter().string(from: date)
    }

    private static func escapePipes(_ s: String) -> String {
        s.replacingOccurrences(of: "|", with: "\\|")
    }

    /// Quotes CSV fields and neutralizes spreadsheet formula injection.
    private static func csvField(_ value: String) -> String {
        var v = value
        if let first = v.first, "=+-@".contains(first) { v = "'" + v }
        if v.contains(",") || v.contains("\"") || v.contains("\n") || v.contains(";") {
            v = "\"" + v.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return v
    }
}

// MARK: - View

struct BulkAnalysisView: View {
    let lang: AppLanguage
    @ObservedObject private var model = BulkAnalysisModel.shared
    @State private var expanded: Set<UUID> = []
    @State private var toast: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                inputCard
                if !model.items.isEmpty {
                    resultsCard
                } else if model.didExtract {
                    Label(L10n.get(.noIOCsFound, for: lang), systemImage: "magnifyingglass")
                        .font(.callout)
                        .foregroundColor(.secondary)
                        .padding(.horizontal, 4)
                }
            }
            .padding(20)
        }
        .overlay(alignment: .bottom) {
            if let toast = toast {
                Label(toast, systemImage: "checkmark.circle.fill")
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .background(Color(NSColor.controlBackgroundColor))
                    .cornerRadius(8)
                    .shadow(radius: 4)
                    .padding(.bottom, 12)
                    .transition(.opacity)
            }
        }
    }

    // MARK: Input

    private var inputCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L10n.get(.bulkTitle, for: lang)).font(.headline)
            Text(L10n.get(.bulkDesc, for: lang))
                .font(.caption).foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            ZStack(alignment: .topLeading) {
                TextEditor(text: $model.text)
                    .font(.system(.body, design: .monospaced))
                    .frame(minHeight: 140, maxHeight: 220)
                if model.text.isEmpty {
                    Text(L10n.get(.bulkPlaceholder, for: lang))
                        .font(.system(.body, design: .monospaced))
                        .foregroundColor(.secondary)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .allowsHitTesting(false)
                }
            }
            .padding(4)
            .background(Color(NSColor.textBackgroundColor))
            .cornerRadius(8)
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.secondary.opacity(0.3), lineWidth: 1))

            HStack(spacing: 10) {
                Button {
                    model.extract()
                    expanded = []
                } label: {
                    Label(L10n.get(.extract, for: lang), systemImage: "text.magnifyingglass")
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.isRunning)

                Button {
                    if let clip = NSPasteboard.general.string(forType: .string) {
                        model.load(text: clip)
                        expanded = []
                    }
                } label: {
                    Label(L10n.get(.pasteClipboard, for: lang), systemImage: "doc.on.clipboard")
                }
                .disabled(model.isRunning)

                Spacer()

                Button(L10n.get(.clear, for: lang)) {
                    model.clear()
                    expanded = []
                }
                .buttonStyle(.borderless)
                .disabled(model.text.isEmpty && model.items.isEmpty)
            }
        }
        .padding(16)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(12)
    }

    // MARK: Results

    private var resultsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("\(model.items.count) \(L10n.get(.iocsFound, for: lang))").font(.headline)
                Text(typeBreakdown).font(.caption).foregroundColor(.secondary)
                Spacer()
                Button(L10n.get(.selectAll, for: lang)) { model.setAllSelected(true) }
                    .buttonStyle(.borderless).disabled(model.isRunning)
                Button(L10n.get(.selectNone, for: lang)) { model.setAllSelected(false) }
                    .buttonStyle(.borderless).disabled(model.isRunning)
            }

            if model.truncated {
                Text(L10n.get(.truncatedNote, for: lang)).font(.caption).foregroundColor(.orange)
            }

            VStack(spacing: 6) {
                ForEach($model.items) { $item in
                    row(for: $item)
                }
            }

            actionBar

            Text(L10n.get(.rateLimitNote, for: lang))
                .font(.caption2).foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(12)
    }

    private var typeBreakdown: String {
        let counts = Dictionary(grouping: model.items, by: { $0.ioc.type }).mapValues { $0.count }
        return ArtifactType.allCases
            .compactMap { type in counts[type].map { "\($0) \(type.displayName)" } }
            .joined(separator: " · ")
    }

    private func row(for item: Binding<BulkItem>) -> some View {
        let value = item.wrappedValue
        let isExpanded = expanded.contains(value.id)

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Toggle("", isOn: item.isSelected)
                    .labelsHidden()
                    .toggleStyle(.checkbox)
                    .disabled(model.isRunning)

                Text(value.ioc.isURL ? "URL" : value.ioc.type.displayName)
                    .font(.caption2).fontWeight(.semibold)
                    .foregroundColor(.white)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(typeColor(value.ioc.type))
                    .cornerRadius(4)

                Text(value.ioc.value)
                    .font(.system(.callout, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)

                Spacer()

                statusView(value)

                if value.status == .done {
                    Button {
                        if isExpanded { expanded.remove(value.id) } else { expanded.insert(value.id) }
                    } label: {
                        Image(systemName: isExpanded ? "chevron.up" : "chevron.down").foregroundColor(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }

            if isExpanded {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(value.results) { result in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: result.threatLevel.icon)
                                .foregroundColor(result.threatLevel.color)
                                .frame(width: 16)
                            Text(result.source).font(.caption).fontWeight(.semibold)
                            Text(result.details.split(separator: "\n").first.map(String.init) ?? "")
                                .font(.caption).foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                }
                .padding(.leading, 30)
            }
        }
        .padding(8)
        .background(Color(NSColor.windowBackgroundColor))
        .cornerRadius(8)
    }

    @ViewBuilder
    private func statusView(_ item: BulkItem) -> some View {
        switch item.status {
        case .pending:
            Text(L10n.get(.pending, for: lang)).font(.caption).foregroundColor(.secondary)
        case .running:
            ProgressView().scaleEffect(0.5).frame(width: 16, height: 16)
        case .done:
            HStack(spacing: 4) {
                Image(systemName: item.verdict.icon)
                Text(item.verdict.name(for: lang))
            }
            .font(.caption).fontWeight(.semibold)
            .foregroundColor(.white)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(item.verdict.color)
            .cornerRadius(6)
        }
    }

    private var actionBar: some View {
        HStack(spacing: 12) {
            if model.isRunning {
                ProgressView(value: Double(model.completed), total: Double(max(model.totalToRun, 1)))
                    .frame(maxWidth: 200)
                Text("\(model.completed)/\(model.totalToRun)").font(.caption).monospacedDigit()
                Button(L10n.get(.stop, for: lang)) { model.stop() }
            } else {
                Button {
                    expanded = []
                    model.start()
                } label: {
                    Label("\(L10n.get(.analyzeSelected, for: lang)) (\(model.selectedCount))", systemImage: "bolt.shield")
                }
                .buttonStyle(.borderedProminent)
                .disabled(model.selectedCount == 0)
            }

            Spacer()

            Menu {
                Button(L10n.get(.copyMarkdown, for: lang)) { copy(BulkReport.markdown(model.analyzedItems)) }
                Button(L10n.get(.copyCSV, for: lang)) { copy(BulkReport.csv(model.analyzedItems)) }
                Divider()
                Button(L10n.get(.saveMarkdown, for: lang)) { save(BulkReport.markdown(model.analyzedItems), fileExtension: "md") }
                Button(L10n.get(.saveCSV, for: lang)) { save(BulkReport.csv(model.analyzedItems), fileExtension: "csv") }
            } label: {
                Label(L10n.get(.exportReport, for: lang), systemImage: "square.and.arrow.up")
            }
            .fixedSize()
            .disabled(model.analyzedItems.isEmpty || model.isRunning)
        }
    }

    // MARK: Helpers

    private func typeColor(_ type: ArtifactType) -> Color {
        switch type {
        case .ip: return .blue
        case .domain: return .green
        case .sha: return .orange
        case .asn: return .indigo
        case .mail: return .purple
        }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        showToast(L10n.get(.copied, for: lang))
    }

    private func save(_ text: String, fileExtension: String) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "ioc-report.\(fileExtension)"
        if let type = UTType(filenameExtension: fileExtension) {
            panel.allowedContentTypes = [type]
        }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            NSSound.beep()
        }
    }

    private func showToast(_ message: String) {
        withAnimation { toast = message }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            withAnimation { toast = nil }
        }
    }
}
