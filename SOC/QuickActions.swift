//
//  QuickActions.swift
//  SOC
//
//  Entry points that work from any app: a global hotkey (analyze the clipboard)
//  and a macOS Services menu item (right-click → Services → Enrich with SOC Enrich Tool).
//

import AppKit
import Carbon

// MARK: - Analyzer Router

/// Opens the IOC Analyzer for some text: a single IOC is analyzed right away,
/// text containing several IOCs goes to the Bulk tab.
final class AnalyzerRouter: ObservableObject {
    static let shared = AnalyzerRouter()

    enum Mode { case single, bulk }

    struct Request: Equatable {
        let id = UUID()
        let text: String
        let mode: Mode
        let autoRun: Bool
    }

    @Published var request: Request?

    private init() {}

    func route(text: String) {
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

// MARK: - Global Hotkey

/// System-wide hotkey through the Carbon Event Manager. It works inside the App Sandbox
/// and needs no Accessibility permission.
final class GlobalHotKey {
    private var hotKeyRef: EventHotKeyRef?
    private var handlerRef: EventHandlerRef?
    private let action: () -> Void

    /// ⌃⌥⌘E
    static let defaultKeyCode = UInt32(kVK_ANSI_E)
    static let defaultModifiers = UInt32(cmdKey | optionKey | controlKey)
    static let displayString = "⌃⌥⌘E"

    init(keyCode: UInt32 = GlobalHotKey.defaultKeyCode,
         modifiers: UInt32 = GlobalHotKey.defaultModifiers,
         action: @escaping () -> Void) {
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
