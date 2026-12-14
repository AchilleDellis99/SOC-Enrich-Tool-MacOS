//
//  LookupView.swift
//  SOC
//
//  Enhanced version with validation, auto-detection, and history
//

import SwiftUI
import AppKit

struct LookupView: View {
    @ObservedObject var popoverState: PopoverState
    @ObservedObject private var localization = LocalizationManager.shared
    @ObservedObject private var historyManager = SearchHistoryManager.shared
    @ObservedObject private var serviceManager = ServiceManager.shared
    @ObservedObject private var analyzer = IOCAnalyzerService.shared
    @ObservedObject private var hotKeys = HotKeyManager.shared
    @State private var launchAtLogin = LaunchAtLogin.isEnabled
    /// Normalized IOC whose quick verdict is shown in the popover; nil hides the preview.
    @State private var previewValue: String?
    
    @State private var input: String = ""
    @AppStorage("openInBackground") private var openInBackground = true
    @AppStorage("prefillFromClipboard") private var prefillFromClipboard = true
    @State private var lastSearchType: String = ""
    @State private var validationResult: ValidationResult = .empty
    @State private var showingHistory = false
    /// Type whose service list is shown; nil when the picker is closed.
    @State private var servicePickerType: ArtifactType?
    @State private var isSearching = false
    
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            // Header
            headerView
            
            Divider()
            
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Input Section with Validation
                    inputSection
                    
                    // Validation Feedback
                    validationFeedback
                    
                    // Quick verdict preview
                    previewCard
                    
                    // Search Buttons, or the service list for the chosen type.
                    // Inline rather than a sheet: a sheet on the popover stays stuck
                    // when the popover closes because the browser came to the front.
                    if let type = servicePickerType {
                        ServicePickerView(
                            type: type,
                            value: InputValidator.normalize(input),
                            openInBackground: openInBackground,
                            onOpenAll: {
                                servicePickerType = nil
                                performSearch(type: type)
                            },
                            onOpenOne: { recordSearch(type: type, sourcesCount: 1) },
                            onClose: { servicePickerType = nil }
                        )
                        .id(type) // fresh "opened" state per type
                    } else {
                        searchButtonsSection
                    }
                }
            }
            
            Divider()
            
            // Settings
            settingsSection
            
            // Footer
            footerView
        }
        .padding(20)
        .frame(width: 400, height: 600)
        .background(Color(NSColor.windowBackgroundColor))
        .onChange(of: popoverState.shouldRefresh) { _ in
            loadClipboardIfNeeded()
        }
        .onChange(of: input) { newValue in
            validationResult = InputValidator.validate(newValue)
            if InputValidator.normalize(newValue) != previewValue { previewValue = nil }
            servicePickerType = nil
            lastSearchType = ""
        }
        .sheet(isPresented: $showingHistory) {
            HistoryView(onSelect: { record in
                input = record.value
                showingHistory = false
            })
        }
    }
    
    // MARK: - Header
    private var headerView: some View {
        HStack(spacing: 12) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.title2)
                .foregroundStyle(.blue)
            
            VStack(alignment: .leading, spacing: 2) {
                Text(localization.getString(.appTitle))
                    .font(.headline)
                Text(localization.getString(.appSubtitle))
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            
            Spacer()
            
            // History Button
            Button(action: { showingHistory = true }) {
                Image(systemName: "clock.arrow.circlepath")
                    .font(.body)
                    .foregroundColor(.secondary)
            }
            .buttonStyle(.plain)
            .help(localization.getString(.historyTitle))
            
            // Settings Button
            Button(action: openServiceSettings) {
                Image(systemName: "gearshape.fill")
                    .font(.body)
                    .foregroundColor(.secondary)
            }
            .buttonStyle(.plain)
            .help(localization.getString(.servicesManagement))
            
            // Language Button
            Button(action: openLanguageSettings) {
                HStack(spacing: 6) {
                    Image(systemName: "globe")
                        .font(.body)
                    Text(localization.currentLanguage.flag)
                        .font(.body)
                }
                .foregroundColor(.secondary)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(Color.gray.opacity(0.15))
                .cornerRadius(6)
            }
            .buttonStyle(.plain)
            .help("Change language / Cambia lingua")
            
            // Quit Button
            Button(action: quitApp) {
                Image(systemName: "xmark.circle.fill")
                    .font(.title3)
                    .foregroundColor(.secondary)
            }
            .buttonStyle(.plain)
            .help(localization.getString(.quitButton))
        }
    }
    
    // MARK: - Input Section
    private var inputSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(localization.getString(.inputLabel))
                    .font(.caption)
                    .foregroundColor(.secondary)
                
                Spacer()
                
                // Auto-detect badge
                if case .valid(let type) = validationResult {
                    HStack(spacing: 4) {
                        Image(systemName: "wand.and.stars")
                            .font(.caption2)
                        Text("Auto: \(type.displayName)")
                            .font(.caption2)
                    }
                    .foregroundColor(.blue)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Color.blue.opacity(0.1))
                    .cornerRadius(4)
                }
                
                // Refresh Button
                Button(action: loadClipboardIfNeeded) {
                    HStack(spacing: 4) {
                        Image(systemName: "doc.on.clipboard")
                            .font(.caption)
                        Text(localization.getString(.refreshButton))
                            .font(.caption2)
                    }
                    .foregroundColor(.blue)
                }
                .buttonStyle(.plain)
                .help(localization.getString(.refreshButton))
            }
            
            HStack(spacing: 8) {
                TextField(localization.getString(.inputPlaceholder), text: $input)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .onAppear {
                        loadClipboardIfNeeded()
                    }
                    .onSubmit {
                        performAutoSearch()
                    }
                
                if !input.isEmpty {
                    Button(action: { input = "" }) {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundColor(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help(localization.getString(.clearButton))
                }
            }
            
            if !lastSearchType.isEmpty {
                HStack(spacing: 4) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundColor(.green)
                        .font(.caption)
                    Text("\(localization.getString(.lastSearch)): \(lastSearchType)")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    
                    Spacer()
                    
                    Text("\(serviceManager.getEnabledServices(for: validationResult.detectedType ?? .ip).count) \(localization.getString(.enabledServices))")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            }
        }
    }
    
    // MARK: - Validation Feedback
    
    @ViewBuilder
    private var validationFeedback: some View {
        if case .invalid(let message) = validationResult, !input.isEmpty {
            HStack(spacing: 6) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundColor(.orange)
                
                Text(message)
                    .font(.caption)
                    .foregroundColor(.orange)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Color.orange.opacity(0.1))
            .cornerRadius(6)
        }
    }
    
    // MARK: - Search Buttons
    private var searchButtonsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(localization.getString(.searchTitle))
                    .font(.subheadline)
                    .fontWeight(.medium)
                
                Spacer()
                
                // Auto-search button
                if validationResult.isValid {
                    Button(action: performAutoSearch) {
                        HStack(spacing: 4) {
                            Image(systemName: "wand.and.stars.inverse")
                                .font(.caption)
                            Text(L10n.get(.analyze, for: localization.currentLanguage))
                                .font(.caption)
                                .fontWeight(.medium)
                        }
                        .foregroundColor(.white)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            LinearGradient(
                                colors: [.blue, .purple],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .cornerRadius(6)
                    }
                    .buttonStyle(.plain)
                    .help(L10n.get(.analyzeInAppHint, for: localization.currentLanguage))
                }
            }
            
            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    SearchButton(
                        title: localization.getString(.ipButton),
                        icon: "network",
                        color: .blue,
                        isEnabled: validationResult.isValid || input.isEmpty,
                        serviceCount: serviceManager.getEnabledServices(for: .ip).count
                    ) {
                        showServicePicker(.ip)
                    }
                    
                    SearchButton(
                        title: localization.getString(.domainButton),
                        icon: "globe",
                        color: .green,
                        isEnabled: validationResult.isValid || input.isEmpty,
                        serviceCount: serviceManager.getEnabledServices(for: .domain).count
                    ) {
                        showServicePicker(.domain)
                    }
                }
                
                HStack(spacing: 8) {
                    SearchButton(
                        title: localization.getString(.shaButton),
                        icon: "number.square",
                        color: .orange,
                        isEnabled: validationResult.isValid || input.isEmpty,
                        serviceCount: serviceManager.getEnabledServices(for: .sha).count
                    ) {
                        showServicePicker(.sha)
                    }
                    
                    SearchButton(
                        title: localization.getString(.mxButton),
                        icon: "envelope",
                        color: .purple,
                        isEnabled: validationResult.isValid || input.isEmpty,
                        serviceCount: serviceManager.getEnabledServices(for: .mail).count
                    ) {
                        showServicePicker(.mail)
                    }
                }
                
                SearchButton(
                    title: localization.getString(.asnButton),
                    icon: "building.2",
                    color: .indigo,
                    isEnabled: validationResult.isValid || input.isEmpty,
                    serviceCount: serviceManager.getEnabledServices(for: .asn).count
                ) {
                    showServicePicker(.asn)
                }
            }
        }
    }
    
    // MARK: - Settings
    private var settingsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Open Full App Button
            Button(action: openIOCAnalyzer) {
                HStack(spacing: 8) {
                    Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                        .font(.body)
                    
                    VStack(alignment: .leading, spacing: 2) {
                        Text(localization.getString(.openFullApp))
                            .font(.subheadline)
                            .fontWeight(.semibold)
                        Text(localization.getString(.openFullAppDesc))
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    
                    Spacer()
                    
                    Image(systemName: "arrow.up.right.square")
                        .font(.body)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .padding(.horizontal, 12)
                .background(
                    LinearGradient(
                        colors: [.blue.opacity(0.15), .purple.opacity(0.15)],
                        startPoint: .leading,
                        endPoint: .trailing
                    )
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(
                            LinearGradient(
                                colors: [.blue.opacity(0.4), .purple.opacity(0.4)],
                                startPoint: .leading,
                                endPoint: .trailing
                            ),
                            lineWidth: 1
                        )
                )
                .cornerRadius(8)
            }
            .buttonStyle(.plain)
            
            Divider()
                .padding(.vertical, 4)
            
            // Settings toggles
            Toggle(isOn: $openInBackground) {
                HStack(spacing: 6) {
                    Image(systemName: "safari")
                        .foregroundColor(.blue)
                    Text(localization.getString(.openBackground))
                }
            }
            .toggleStyle(.checkbox)
            
            Toggle(isOn: $prefillFromClipboard) {
                HStack(spacing: 6) {
                    Image(systemName: "doc.on.clipboard")
                        .foregroundColor(.orange)
                    Text(localization.getString(.prefillClipboard))
                }
            }
            .toggleStyle(.checkbox)
            
            HStack {
                Toggle(isOn: Binding(
                    get: { launchAtLogin },
                    set: { launchAtLogin = LaunchAtLogin.set($0) }
                )) {
                    HStack(spacing: 6) {
                        Image(systemName: "power")
                            .foregroundColor(.green)
                        Text(L10n.get(.launchAtLogin, for: localization.currentLanguage))
                    }
                }
                .toggleStyle(.checkbox)
                
                Spacer()
                
                Picker(selection: $hotKeys.selectedID) {
                    ForEach(HotKeyManager.options) { option in
                        Text(option.display).tag(option.id)
                    }
                    Text(L10n.get(.off, for: localization.currentLanguage)).tag(HotKeyManager.offID)
                } label: {
                    Image(systemName: "keyboard")
                }
                .pickerStyle(.menu)
                .fixedSize()
                .help(L10n.get(.globalShortcut, for: localization.currentLanguage))
            }
        }
        .font(.subheadline)
    }
    
    // MARK: - Footer
    private var footerView: some View {
        HStack {
            Text(localization.getString(.footerVersion))
                .font(.caption2)
                .foregroundColor(.secondary)
            
            Spacer()
            
            Text(localization.getString(.footerTitle))
                .font(.caption2)
                .foregroundColor(.secondary)
        }
    }
    
    // MARK: - Functions
    
    private func loadClipboardIfNeeded() {
        guard prefillFromClipboard else { return }
        
        if let clipboardString = NSPasteboard.general.string(forType: .string) {
            let cleaned = clipboardString.trimmingCharacters(in: .whitespacesAndNewlines)
            // Only prefill values that look like an IOC (avoids pasting arbitrary clipboard text)
            if !cleaned.isEmpty && cleaned.count < 500 && InputValidator.validate(cleaned).isValid {
                if input != cleaned {
                    input = cleaned
                    lastSearchType = ""
                }
            }
        }
    }
    
    /// Enter / "Analyze": quick verdict inside the popover, no browser tabs.
    /// Uses the shared analyzer, so "Details" shows the same results without re-querying.
    private func performAutoSearch() {
        let value = InputValidator.normalize(input)
        guard validationResult.isValid, !value.isEmpty, !analyzer.isAnalyzing else {
            NSSound.beep()
            return
        }
        previewValue = value
        Task { await analyzer.analyzeIOC(value) }
    }
    
    // MARK: - Quick Verdict Preview
    
    @ViewBuilder
    private var previewCard: some View {
        if let value = previewValue, analyzer.analyzedValue == value {
            let lang = localization.currentLanguage
            let verdict = analyzer.overallThreatLevel
            let accent = analyzer.isAnalyzing ? Color.gray : verdict.color
            
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(L10n.get(.quickVerdict, for: lang))
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Spacer()
                    Button { previewValue = nil } label: {
                        Image(systemName: "xmark").font(.caption)
                    }
                    .buttonStyle(.plain)
                    .foregroundColor(.secondary)
                }
                
                if analyzer.isAnalyzing {
                    HStack(spacing: 8) {
                        ProgressView().scaleEffect(0.6).frame(width: 16, height: 16)
                        Text(analyzer.currentTask)
                            .font(.caption)
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                    }
                    ProgressView(value: analyzer.analysisProgress)
                } else {
                    HStack(spacing: 10) {
                        Image(systemName: verdict.icon)
                            .font(.title2)
                            .foregroundColor(verdict.color)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verdict.name(for: lang))
                                .font(.headline)
                                .foregroundColor(verdict.color)
                            Text(previewSummary(lang))
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                        Spacer()
                        Button(L10n.get(.details, for: lang)) {
                            IOCAnalyzerWindowController.show(withInput: value)
                        }
                        .controlSize(.small)
                    }
                    
                    ForEach(previewResults) { result in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: result.threatLevel.icon)
                                .font(.caption)
                                .foregroundColor(result.threatLevel.color)
                                .frame(width: 14)
                            Text(result.source)
                                .font(.caption)
                                .fontWeight(.semibold)
                            Text(result.details.split(separator: "\n").first.map(String.init) ?? "")
                                .font(.caption)
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                }
            }
            .padding(10)
            .background(RoundedRectangle(cornerRadius: 8).fill(accent.opacity(0.08)))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(accent.opacity(0.3), lineWidth: 1))
        }
    }
    
    /// The most relevant results first (malicious → suspicious → clean → unknown → info → error).
    private var previewResults: [AnalysisResult] {
        Array(analyzer.results.sorted { $0.threatLevel > $1.threatLevel }.prefix(4))
    }
    
    private func previewSummary(_ lang: AppLanguage) -> String {
        let failed = analyzer.results.filter { $0.threatLevel == .error }.count
        var text = "\(analyzer.results.count - failed) \(L10n.get(.sourcesAnalyzed, for: lang))"
        if failed > 0 { text += " · \(failed) \(L10n.get(.sourcesFailed, for: lang))" }
        if analyzer.cachedAt != nil { text += " · cache" }
        return text
    }
    
    /// Type buttons: show the list of services so the user opens only the ones needed.
    private func showServicePicker(_ type: ArtifactType) {
        guard validationResult.isValid, !InputValidator.normalize(input).isEmpty else {
            NSSound.beep()
            return
        }
        servicePickerType = type
    }
    
    private func recordSearch(type: ArtifactType, sourcesCount: Int) {
        let value = InputValidator.normalize(input)
        lastSearchType = type.displayName
        historyManager.addSearch(value: value, type: type)
        IOCAnalyzerHistoryManager.shared.addRecord(
            value: value,
            type: type.displayName,
            verdict: "unknown", // Popover doesn't do full analysis
            sourcesCount: sourcesCount,
            source: "popover"
        )
    }
    
    private func performSearch(type: ArtifactType) {
        // Refanged value (hxxp://evil[.]com -> http://evil.com); the Resolver derives the per-type lookup value.
        let trimmedInput = InputValidator.normalize(input)
        guard !trimmedInput.isEmpty else { return }
        
        // Validate before searching
        let validation = InputValidator.validate(trimmedInput)
        guard validation.isValid else {
            // Show validation error
            NSSound.beep()
            return
        }
        
        isSearching = true
        
        let urls = Resolver.urls(for: type, value: trimmedInput, all: true)
        
        guard !urls.isEmpty else {
            // No services enabled
            NSSound.beep()
            isSearching = false
            return
        }
        
        for url in urls {
            if openInBackground {
                openURLInBackground(url)
            } else {
                NSWorkspace.shared.open(url)
            }
        }
        
        recordSearch(type: type, sourcesCount: urls.count)
        
        // Haptic feedback
        NSHapticFeedbackManager.defaultPerformer.perform(.generic, performanceTime: .default)
        
        isSearching = false
    }
    
    private func openURLInBackground(_ url: URL) {
        LinkOpener.open(url, inBackground: true)
    }
    
    private func quitApp() {
        NSApplication.shared.terminate(nil)
    }
    
    private func openLanguageSettings() {
        LanguageSettingsWindowController.show()
    }
    
    private func openServiceSettings() {
        ServiceSettingsWindowController.show()
    }
    
    private func openIOCAnalyzer() {
        // Pass current input to IOC Analyzer and show with Dock icon
        IOCAnalyzerWindowController.show(withInput: input)
    }
}

// MARK: - Search Button Component

struct SearchButton: View {
    let title: String
    let icon: String
    let color: Color
    let isEnabled: Bool
    let serviceCount: Int
    let action: () -> Void
    
    @State private var isHovering = false
    @ObservedObject private var localization = LocalizationManager.shared
    
    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: icon)
                    .font(.body)
                    .frame(width: 20)
                
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline)
                        .fontWeight(.medium)
                    
                    Text("\(serviceCount) \(localization.getString(.enabledServices))")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                
                Spacer()
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .padding(.horizontal, 12)
            .background(
                RoundedRectangle(cornerRadius: 8)
                    .fill(isEnabled ? color.opacity(isHovering ? 0.15 : 0.1) : Color.gray.opacity(0.05))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(
                        isEnabled ? color.opacity(isHovering ? 0.5 : 0.3) : Color.gray.opacity(0.2),
                        lineWidth: 1
                    )
            )
        }
        .buttonStyle(.plain)
        .disabled(!isEnabled)
        .onHover { hovering in
            withAnimation(.easeInOut(duration: 0.15)) {
                isHovering = hovering
            }
        }
    }
}

// MARK: - History View

struct HistoryView: View {
    @ObservedObject private var historyManager = SearchHistoryManager.shared
    @ObservedObject private var localization = LocalizationManager.shared
    @Environment(\.dismiss) private var dismiss
    @State private var searchQuery = ""
    @State private var showExportSuccess = false
    @State private var exportMessage = ""
    
    let onSelect: (SearchRecord) -> Void
    
    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(localization.getString(.historyTitle))
                        .font(.title2)
                        .fontWeight(.semibold)
                    
                    Text("\(historyManager.searches.count) \(localization.getString(.noSearches).lowercased())")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                
                Spacer()
                
                Button(action: { dismiss() }) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.title3)
                        .foregroundColor(.secondary)
                }
                .buttonStyle(.plain)
            }
            .padding()
            
            Divider()
            
            // Search field
            HStack {
                Image(systemName: "magnifyingglass")
                    .foregroundColor(.secondary)
                
                TextField(localization.getString(.searchHistoryPlaceholder), text: $searchQuery)
                    .textFieldStyle(.plain)
                
                if !searchQuery.isEmpty {
                    Button(action: { searchQuery = "" }) {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundColor(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding()
            .background(Color(NSColor.controlBackgroundColor))
            
            Divider()
            
            // History list
            ScrollView {
                LazyVStack(spacing: 8) {
                    let filtered = historyManager.searchHistory(query: searchQuery)
                    
                    if filtered.isEmpty {
                        emptyStateView
                    } else {
                        ForEach(filtered) { record in
                            HistoryRow(record: record) {
                                onSelect(record)
                            } onDelete: {
                                historyManager.deleteSearch(record)
                            }
                        }
                    }
                }
                .padding()
            }
            
            Divider()
            
            // Footer
            HStack {
                // Export Menu
                Menu {
                    Button(localization.getString(.exportCSV)) {
                        exportCSV()
                    }
                    Button(localization.getString(.exportJSON)) {
                        exportJSON()
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "square.and.arrow.up")
                        Text(localization.getString(.exportButton))
                    }
                }
                .buttonStyle(.borderless)
                .disabled(historyManager.searches.isEmpty)
                
                Button(localization.getString(.clearAllButton)) {
                    historyManager.clearHistory()
                }
                .buttonStyle(.borderless)
                .disabled(historyManager.searches.isEmpty)
                
                Spacer()
                
                Button(localization.getString(.closeButton)) {
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
            }
            .padding()
        }
        .frame(width: 500, height: 600)
        .background(Color(NSColor.windowBackgroundColor))
        .overlay(
            // Success badge
            Group {
                if showExportSuccess {
                    VStack {
                        Spacer()
                        HStack {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundColor(.green)
                            Text(exportMessage)
                                .foregroundColor(.primary)
                        }
                        .padding()
                        .background(Color(NSColor.controlBackgroundColor))
                        .cornerRadius(10)
                        .shadow(radius: 5)
                        .padding(.bottom, 20)
                    }
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
        )
    }
    
    private var emptyStateView: some View {
        VStack(spacing: 12) {
            Image(systemName: "clock.arrow.circlepath")
                .font(.system(size: 48))
                .foregroundColor(.secondary)
            
            Text(searchQuery.isEmpty ? localization.getString(.noSearches) : localization.getString(.noResults))
                .font(.headline)
                .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
    }
    
    // MARK: - Export Functions
    
    private func exportCSV() {
        let csv = historyManager.exportToCSV()
        historyManager.copyToClipboard(content: csv)
        
        // Mostra badge di successo
        withAnimation {
            exportMessage = localization.getString(.csvCopied)
            showExportSuccess = true
        }
        
        // Nascondi dopo 2 secondi
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            withAnimation {
                showExportSuccess = false
            }
        }
    }
    
    private func exportJSON() {
        guard let json = historyManager.exportToJSON() else {
            NSSound.beep()
            return
        }
        
        historyManager.copyToClipboard(content: json)
        
        // Mostra badge di successo
        withAnimation {
            exportMessage = localization.getString(.jsonCopied)
            showExportSuccess = true
        }
        
        // Nascondi dopo 2 secondi
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            withAnimation {
                showExportSuccess = false
            }
        }
    }
}

// MARK: - History Row

struct HistoryRow: View {
    let record: SearchRecord
    let onSelect: () -> Void
    let onDelete: () -> Void
    
    @State private var isHovering = false
    
    var body: some View {
        HStack(spacing: 12) {
            // Type Badge
            Text(record.displayType)
                .font(.caption2)
                .fontWeight(.semibold)
                .foregroundColor(.white)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(typeColor)
                .cornerRadius(6)
            
            // Value
            VStack(alignment: .leading, spacing: 2) {
                Text(record.value)
                    .font(.body)
                    .fontWeight(.medium)
                    .lineLimit(1)
                
                Text(record.timeAgo)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            
            Spacer()
            
            // Actions
            if isHovering {
                Button(action: onDelete) {
                    Image(systemName: "trash")
                        .foregroundColor(.red)
                }
                .buttonStyle(.plain)
                .help(LocalizationManager.shared.getString(.deleteButton))
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(isHovering ? Color.secondary.opacity(0.05) : Color.clear)
        )
        .onHover { hovering in
            withAnimation(.easeInOut(duration: 0.15)) {
                isHovering = hovering
            }
        }
        .onTapGesture {
            onSelect()
        }
    }
    
    private var typeColor: Color {
        switch record.type {
        case .ip: return .blue
        case .domain: return .green
        case .sha: return .orange
        case .asn: return .indigo
        case .mail: return .purple
        }
    }
}

// MARK: - Service Picker

/// Lists the enabled services for one IOC type so the user opens only the ones needed.
struct ServicePickerView: View {
    let type: ArtifactType
    let value: String
    /// When true, links open without bringing the browser forward, so the popover stays open.
    let openInBackground: Bool
    let onOpenAll: () -> Void
    let onOpenOne: () -> Void
    let onClose: () -> Void
    
    @ObservedObject private var localization = LocalizationManager.shared
    @State private var opened: Set<String> = []
    
    private var lang: AppLanguage { localization.currentLanguage }
    private var links: [ServiceLink] { Resolver.links(for: type, value: value) }
    
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(L10n.get(.chooseService, for: lang)) · \(type.displayName)")
                        .font(.headline)
                    Text(InputValidator.lookupValue(for: type, from: value))
                        .font(.system(.caption, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Button(action: onClose) {
                    Image(systemName: "xmark.circle.fill").font(.title3).foregroundColor(.secondary)
                }
                .buttonStyle(.plain)
            }
            
            Divider()
            
            if links.isEmpty {
                Text(L10n.get(.noServicesEnabled, for: lang))
                    .font(.callout).foregroundColor(.secondary)
            } else {
                VStack(spacing: 6) {
                        ForEach(links) { link in
                            Button {
                                LinkOpener.open(link.url, inBackground: openInBackground)
                                if opened.isEmpty { onOpenOne() }
                                opened.insert(link.service.id)
                            } label: {
                                HStack {
                                    Image(systemName: opened.contains(link.service.id) ? "checkmark.circle.fill" : "arrow.up.right.square")
                                        .foregroundColor(opened.contains(link.service.id) ? .green : .blue)
                                        .frame(width: 18)
                                    Text(link.service.name)
                                    Spacer()
                                    Text(link.url.host ?? "")
                                        .font(.caption2).foregroundColor(.secondary)
                                }
                                .padding(.horizontal, 10).padding(.vertical, 8)
                                .background(RoundedRectangle(cornerRadius: 6).fill(Color.secondary.opacity(0.08)))
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                }
            }
            
            Divider()
            
            HStack {
                Button(localization.getString(.closeButton), action: onClose)
                Spacer()
                Button("\(L10n.get(.openAll, for: lang)) (\(links.count))", action: onOpenAll)
                    .disabled(links.isEmpty)
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.05)))
    }
}

/// Opens a URL in the user's default browser, optionally without bringing it to the front.
enum LinkOpener {
    static func open(_ url: URL, inBackground: Bool) {
        guard inBackground, let browser = NSWorkspace.shared.urlForApplication(toOpen: url) else {
            NSWorkspace.shared.open(url)
            return
        }
        let config = NSWorkspace.OpenConfiguration()
        config.activates = false
        NSWorkspace.shared.open([url], withApplicationAt: browser, configuration: config) { _, _ in }
    }
}

// MARK: - Preview

#Preview {
    LookupView(popoverState: PopoverState())
        .frame(width: 400, height: 800)
}
