//
//  QuickActions.swift
//  SOC
//
//  Entry points that work from any app: a global hotkey (analyze the clipboard)
//  and a macOS Services menu item (right-click → Services → Enrich with SOC Enrich Tool).
//

import AppKit
import Carbon
import ServiceManagement

// MARK: - Analyzer Router

/// Opens the IOC Analyzer for some text: a single IOC is analyzed right away,
/// text containing several IOCs goes to the Bulk tab.
final class AnalyzerRouter: ObservableObject {
    static let shared = AnalyzerRouter()

    enum Mode { case single, bulk, email }

    struct Request: Equatable {
        let id = UUID()
        let text: String
        let mode: Mode
        let autoRun: Bool
    }

    @Published var request: Request?

    private init() {}

    func route(text: String) {
        // A raw email (e.g. Gmail "Show original") goes to the Email tab.
        if EmailParser.looksLikeRawEmail(text) {
            open(Request(text: text, mode: .email, autoRun: false))
            return
        }
        let iocs = IOCExtractor.extract(from: text)
        guard !iocs.isEmpty else {
            NSSound.beep()
            return
        }
        if iocs.count == 1 {
            open(Request(text: iocs[0].value, mode: .single, autoRun: true))
        } else {
            open(Request(text: text, mode: .bulk, autoRun: false))
        }
    }

    func analyzeClipboard() {
        guard let text = NSPasteboard.general.string(forType: .string), !text.isEmpty else {
            NSSound.beep()
            return
        }
        route(text: text)
    }

    func open(_ request: Request) {
        self.request = request
        IOCAnalyzerWindowController.present()
    }
}

// MARK: - Services Menu

/// Registered as `NSApp.servicesProvider`; the selector matches `NSMessage` in Info.plist.
final class ServicesProvider: NSObject {
    @objc func enrichSelection(_ pboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        guard let text = pboard.string(forType: .string), !text.isEmpty else {
            error.pointee = "No text selected" as NSString
            return
        }
        DispatchQueue.main.async {
            AnalyzerRouter.shared.route(text: text)
        }
    }
}

// MARK: - Hotkey Preferences

/// The user's choice of global shortcut (a few safe presets, or off), persisted and applied live.
final class HotKeyManager: ObservableObject {
    static let shared = HotKeyManager()

    struct Option: Identifiable, Hashable {
        let id: String
        let display: String
        let keyCode: UInt32
        let modifiers: UInt32
    }

    static let offID = "off"
    static let options: [Option] = [
        Option(id: "ctrl-opt-cmd-e", display: "⌃⌥⌘E", keyCode: UInt32(kVK_ANSI_E), modifiers: UInt32(controlKey | optionKey | cmdKey)),
        Option(id: "ctrl-opt-cmd-i", display: "⌃⌥⌘I", keyCode: UInt32(kVK_ANSI_I), modifiers: UInt32(controlKey | optionKey | cmdKey)),
        Option(id: "opt-shift-cmd-e", display: "⌥⇧⌘E", keyCode: UInt32(kVK_ANSI_E), modifiers: UInt32(optionKey | shiftKey | cmdKey)),
        Option(id: "ctrl-shift-space", display: "⌃⇧Space", keyCode: UInt32(kVK_Space), modifiers: UInt32(controlKey | shiftKey))
    ]

    @Published var selectedID: String {
        didSet {
            UserDefaults.standard.set(selectedID, forKey: "globalHotKey")
            register()
        }
    }

    private var hotKey: GlobalHotKey?

    var selected: Option? { Self.options.first { $0.id == selectedID } }
    var displayString: String { selected?.display ?? "—" }

    private init() {
        selectedID = UserDefaults.standard.string(forKey: "globalHotKey") ?? Self.options[0].id
    }

    /// (Re)registers the selected shortcut; the previous one is released first.
    func register() {
        hotKey = nil
        guard let option = selected else { return }
        hotKey = GlobalHotKey(keyCode: option.keyCode, modifiers: option.modifiers) {
            AnalyzerRouter.shared.analyzeClipboard()
        }
    }
}

// MARK: - Launch at Login

enum LaunchAtLogin {
    static var isEnabled: Bool {
        SMAppService.mainApp.status == .enabled
    }

    /// Returns the resulting state. When macOS needs the user's approval, opens Login Items settings.
    @discardableResult
    static func set(_ enabled: Bool) -> Bool {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            NSSound.beep()
        }
        if enabled && SMAppService.mainApp.status == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
        }
        return isEnabled
    }
}

// MARK: - Global Hotkey

/// System-wide hotkey through the Carbon Event Manager. It works inside the App Sandbox
/// and needs no Accessibility permission.
final class GlobalHotKey {
    private var hotKeyRef: EventHotKeyRef?
    private var handlerRef: EventHandlerRef?
    private let action: () -> Void

    init(keyCode: UInt32, modifiers: UInt32, action: @escaping () -> Void) {
        self.action = action

        var eventType = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        let context = Unmanaged.passUnretained(self).toOpaque()
        _ = InstallEventHandler(GetApplicationEventTarget(), { _, _, userData -> OSStatus in
            guard let userData = userData else { return OSStatus(eventNotHandledErr) }
            let hotKey = Unmanaged<GlobalHotKey>.fromOpaque(userData).takeUnretainedValue()
            DispatchQueue.main.async { hotKey.action() }
            return OSStatus(noErr)
        }, 1, &eventType, context, &handlerRef)

        let hotKeyID = EventHotKeyID(signature: OSType(0x534F_4345), id: 1) // 'SOCE'
        _ = RegisterEventHotKey(keyCode, modifiers, hotKeyID, GetApplicationEventTarget(), 0, &hotKeyRef)
    }

    deinit {
        if let hotKeyRef = hotKeyRef { _ = UnregisterEventHotKey(hotKeyRef) }
        if let handlerRef = handlerRef { _ = RemoveEventHandler(handlerRef) }
    }
}
