//
//  EmailAnalysisView.swift
//  SOC
//
//  Drop a .eml file (or paste the raw source) to get a phishing triage report:
//  authentication, Received path, signals, attachments, links, and one click to
//  analyze every IOC in bulk.
//

import SwiftUI
import AppKit
import UniformTypeIdentifiers

// MARK: - Model

class EmailAnalysisModel: ObservableObject {
    static let shared = EmailAnalysisModel()

    enum LoadError { case notAnEmail, outlookMsg, unreadable }

    @Published var report: EmailReport?
    @Published var sourceName = ""
    @Published var loadError: LoadError?

    func load(data: Data, name: String) {
        if name.lowercased().hasSuffix(".msg") {
            report = nil
            loadError = .outlookMsg
            return
        }
        show(EmailParser.parse(data: data), name: name)
    }

    func load(text: String, name: String) {
        show(EmailParser.parse(text: text), name: name)
    }

    func clear() {
        report = nil
        sourceName = ""
        loadError = nil
    }

    private func show(_ parsed: EmailReport, name: String) {
        if parsed.from == nil && parsed.received.isEmpty && parsed.subject.isEmpty {
            report = nil
            loadError = .notAnEmail
        } else {
            report = parsed
            sourceName = name
            loadError = nil
        }
    }
}

// MARK: - View

struct EmailAnalysisView: View {
    let lang: AppLanguage
    /// Sends the email's IOCs to the Bulk tab and starts the analysis.
    let onAnalyzeIOCs: ([ExtractedIOC]) -> Void

    @ObservedObject private var model = EmailAnalysisModel.shared
    @State private var isDropTargeted = false
    @State private var toast: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                inputCard
                if let error = model.loadError {
                    Label(errorText(error), systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundColor(.orange)
                }
                if let report = model.report {
                    verdictCard(report)
                    headersCard(report)
                    signalsCard(report)
                    if !report.received.isEmpty { receivedCard(report) }
                    if !report.attachments.isEmpty { attachmentsCard(report) }
                    if !report.links.isEmpty { linksCard(report) }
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
            }
        }
    }

    // MARK: Input

    private var inputCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L10n.get(.emailTitle, for: lang)).font(.headline)
            Text(L10n.get(.emailDesc, for: lang))
                .font(.caption).foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            VStack(spacing: 10) {
                Image(systemName: "envelope.open")
                    .font(.system(size: 30))
                    .foregroundColor(isDropTargeted ? .accentColor : .secondary)
                Text(model.report == nil ? L10n.get(.dropEml, for: lang) : model.sourceName)
                    .font(.callout)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 10) {
                    Button(L10n.get(.chooseFile, for: lang), action: chooseFile)
                    Button(L10n.get(.pasteSource, for: lang)) {
                        if let text = NSPasteboard.general.string(forType: .string) {
                            model.load(text: text, name: L10n.get(.pasteSource, for: lang))
                        }
                    }
                    if model.report != nil {
                        Button(L10n.get(.clear, for: lang)) { model.clear() }
                            .buttonStyle(.borderless)
                    }
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 18)
            .background(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(style: StrokeStyle(lineWidth: 1.5, dash: [6]))
                    .foregroundColor(isDropTargeted ? .accentColor : Color.secondary.opacity(0.4))
            )
            .onDrop(of: [UTType.fileURL], isTargeted: $isDropTargeted, perform: handleDrop)
        }
        .padding(16)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(12)
    }

    // MARK: Report cards

    private func verdictCard(_ report: EmailReport) -> some View {
        let style = riskStyle(report.risk)
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 14) {
                Image(systemName: style.icon)
                    .font(.system(size: 40))
                    .foregroundColor(style.color)
                VStack(alignment: .leading, spacing: 3) {
                    Text(style.title).font(.title2).fontWeight(.bold).foregroundColor(style.color)
                    Text(report.subject.isEmpty ? "(no subject)" : report.subject)
                        .font(.callout)
                        .lineLimit(2)
                    Text("\(report.signals.filter { $0.severity >= .medium }.count) \(L10n.get(.signals, for: lang).lowercased()) · \(report.iocs.count) IOC")
                        .font(.caption).foregroundColor(.secondary)
                }
                Spacer()
            }
            HStack(spacing: 10) {
                Button {
                    onAnalyzeIOCs(report.iocs)
                } label: {
                    Label("\(L10n.get(.analyzeIOCs, for: lang)) (\(min(report.iocs.count, BulkAnalysisModel.maxItems)))", systemImage: "bolt.shield")
                }
                .buttonStyle(.borderedProminent)
                .disabled(report.iocs.isEmpty)

                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(report.markdown(), forType: .string)
                    showToast(L10n.get(.copied, for: lang))
                } label: {
                    Label(L10n.get(.copyReport, for: lang), systemImage: "doc.on.doc")
                }
            }
        }
        .padding(16)
        .background(style.color.opacity(0.08))
        .cornerRadius(12)
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(style.color.opacity(0.3), lineWidth: 1.5))
    }

    private func headersCard(_ report: EmailReport) -> some View {
        card(title: L10n.get(.headers, for: lang), icon: "envelope") {
            VStack(alignment: .leading, spacing: 6) {
                headerRow("From", report.from?.display)
                headerRow("Reply-To", report.replyTo?.display)
                headerRow("Return-Path", report.returnPath)
                headerRow("To", report.to.isEmpty ? nil : report.to.joined(separator: ", "))
                headerRow("Date", report.date.isEmpty ? nil : report.date)
                headerRow(L10n.get(.originatingIP, for: lang), report.originatingIP)

                HStack(spacing: 8) {
                    authChip("SPF", report.auth.spf)
                    authChip("DKIM", report.auth.dkim)
                    authChip("DMARC", report.auth.dmarc)
                }
                .padding(.top, 4)
            }
        }
    }

    private func signalsCard(_ report: EmailReport) -> some View {
        card(title: L10n.get(.signals, for: lang), icon: "exclamationmark.triangle") {
            VStack(alignment: .leading, spacing: 8) {
                if report.signals.isEmpty {
                    Text(L10n.get(.riskNone, for: lang)).font(.callout).foregroundColor(.secondary)
                }
                ForEach(report.signals.sorted { $0.severity > $1.severity }) { signal in
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: severityIcon(signal.severity))
                            .foregroundColor(severityColor(signal.severity))
                            .frame(width: 16)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(signal.title).font(.callout).fontWeight(.semibold)
                            Text(signal.detail)
                                .font(.caption).foregroundColor(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    }
                }
            }
        }
    }

    private func receivedCard(_ report: EmailReport) -> some View {
        card(title: L10n.get(.receivedPath, for: lang), icon: "point.3.connected.trianglepath.dotted") {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Array(report.received.enumerated()), id: \.element.id) { index, hop in
                    HStack(alignment: .top, spacing: 8) {
                        Text("\(index + 1)")
                            .font(.caption2).fontWeight(.bold)
                            .frame(width: 18, height: 18)
                            .background(Circle().fill(hop.ip == report.originatingIP && hop.ip != nil ? Color.orange.opacity(0.3) : Color.secondary.opacity(0.15)))
                        VStack(alignment: .leading, spacing: 1) {
                            Text("\(hop.from)\(hop.ip.map { "  [\($0)]" } ?? "")")
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                            Text("→ \(hop.by) · \(hop.date)")
                                .font(.caption2).foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                }
            }
        }
    }

    private func attachmentsCard(_ report: EmailReport) -> some View {
        card(title: L10n.get(.attachments, for: lang), icon: "paperclip") {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(report.attachments) { attachment in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(attachment.filename)  ·  \(attachment.contentType)  ·  \(ByteCountFormatter.string(fromByteCount: Int64(attachment.size), countStyle: .file))")
                            .font(.callout)
                        HStack(spacing: 6) {
                            Text("SHA-256 \(attachment.sha256)")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(.secondary)
                                .textSelection(.enabled)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(attachment.sha256, forType: .string)
                                showToast(L10n.get(.copied, for: lang))
                            } label: {
                                Image(systemName: "doc.on.doc").font(.caption)
                            }
                            .buttonStyle(.plain)
                            .foregroundColor(.blue)
                        }
                    }
                }
            }
        }
    }

    private func linksCard(_ report: EmailReport) -> some View {
        card(title: "\(L10n.get(.links, for: lang)) (\(report.links.count))", icon: "link") {
            VStack(alignment: .leading, spacing: 5) {
                ForEach(report.links.prefix(25)) { link in
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: link.mismatched ? "exclamationmark.triangle.fill" : "link")
                            .font(.caption)
                            .foregroundColor(link.mismatched ? .red : .secondary)
                            .frame(width: 14)
                        VStack(alignment: .leading, spacing: 1) {
                            // Defanged on purpose: these links are not meant to be clicked
                            Text(InputValidator.defang(link.url))
                                .font(.system(.caption, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                            if link.mismatched, let text = link.text {
                                Text("\"\(text)\"")
                                    .font(.caption2).foregroundColor(.red)
                                    .lineLimit(1)
                            }
                        }
                    }
                }
                if report.links.count > 25 {
                    Text("+\(report.links.count - 25)…").font(.caption2).foregroundColor(.secondary)
                }
            }
        }
    }

    // MARK: Building blocks

    private func card<Content: View>(title: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon).font(.headline)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(12)
    }

    @ViewBuilder
    private func headerRow(_ label: String, _ value: String?) -> some View {
        if let value = value, !value.isEmpty {
            HStack(alignment: .top, spacing: 8) {
                Text(label)
                    .font(.caption).foregroundColor(.secondary)
                    .frame(width: 100, alignment: .leading)
                Text(value)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func authChip(_ name: String, _ result: AuthResult) -> some View {
        let color: Color
        switch result {
        case .pass: color = .green
        case .fail, .permerror: color = .red
        case .softfail, .neutral, .none, .temperror: color = .orange
        case .missing: color = .gray
        }
        return Text("\(name): \(result.rawValue)")
            .font(.caption).fontWeight(.semibold)
            .foregroundColor(.white)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(color)
            .cornerRadius(6)
    }

    private func riskStyle(_ risk: SignalSeverity) -> (title: String, icon: String, color: Color) {
        switch risk {
        case .high: return (L10n.get(.riskHigh, for: lang), "xmark.shield.fill", .red)
        case .medium: return (L10n.get(.riskMedium, for: lang), "exclamationmark.triangle.fill", .orange)
        case .low: return (L10n.get(.riskLow, for: lang), "exclamationmark.circle.fill", .yellow)
        case .info: return (L10n.get(.riskNone, for: lang), "checkmark.shield", .blue)
        }
    }

    private func severityIcon(_ severity: SignalSeverity) -> String {
        switch severity {
        case .high: return "xmark.octagon.fill"
        case .medium: return "exclamationmark.triangle.fill"
        case .low: return "exclamationmark.circle"
        case .info: return "info.circle"
        }
    }

    private func severityColor(_ severity: SignalSeverity) -> Color {
        switch severity {
        case .high: return .red
        case .medium: return .orange
        case .low: return .yellow
        case .info: return .blue
        }
    }

    private func errorText(_ error: EmailAnalysisModel.LoadError) -> String {
        switch error {
        case .notAnEmail: return L10n.get(.notAnEmail, for: lang)
        case .outlookMsg: return L10n.get(.msgUnsupported, for: lang)
        case .unreadable: return L10n.get(.unreadableFile, for: lang)
        }
    }

    // MARK: Actions

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        var types: [UTType] = [.emailMessage, .plainText, .data]
        if let eml = UTType(filenameExtension: "eml") { types.insert(eml, at: 0) }
        panel.allowedContentTypes = types
        guard panel.runModal() == .OK, let url = panel.url else { return }
        load(url)
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first else { return false }
        _ = provider.loadObject(ofClass: URL.self) { url, _ in
            guard let url = url else { return }
            DispatchQueue.main.async { load(url) }
        }
        return true
    }

    private func load(_ url: URL) {
        guard let data = try? Data(contentsOf: url) else {
            model.report = nil
            model.loadError = .unreadable
            return
        }
        model.load(data: data, name: url.lastPathComponent)
    }

    private func showToast(_ message: String) {
        withAnimation { toast = message }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            withAnimation { toast = nil }
        }
    }
}
