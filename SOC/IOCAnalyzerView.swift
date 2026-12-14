//
//  IOCAnalyzerView.swift
//  SOC
//
//  Full IOC Analysis with free APIs - v3.2
//

import SwiftUI
import AppKit

// MARK: - Window Controller

class IOCAnalyzerWindowController: NSWindowController, NSWindowDelegate {
    static var sharedInstance: IOCAnalyzerWindowController?
    
    convenience init() {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 750, height: 650),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered, defer: false
        )
        window.title = "IOC Analyzer"
        window.center()
        window.contentView = NSHostingView(rootView: IOCAnalyzerView())
        window.isReleasedWhenClosed = false
        window.minSize = NSSize(width: 650, height: 550)
        self.init(window: window)
        window.delegate = self
    }
    
    /// Opens the analyzer prefilled with `input` (no automatic analysis).
    static func show(withInput input: String = "") {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            AnalyzerRouter.shared.request = AnalyzerRouter.Request(text: trimmed, mode: .single, autoRun: false)
        }
        present()
    }
    
    /// Shows the analyzer window; pending `AnalyzerRouter` requests are picked up by the view.
    static func present() {
        // Enter traditional mode
        AppModeManager.shared.enterTraditionalMode()
        
        if sharedInstance == nil {
            sharedInstance = IOCAnalyzerWindowController()
        }
        
        sharedInstance?.showWindow(nil)
        sharedInstance?.window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
    
    // Called when window is closed
    func windowWillClose(_ notification: Notification) {
        // Exit traditional mode and return to menu bar only
        AppModeManager.shared.exitTraditionalMode()
    }
}

// MARK: - Localized Strings

struct L10n {
    static func get(_ key: Key, for lang: AppLanguage) -> String {
        return strings[lang]?[key] ?? strings[.english]![key]!
    }
    
    enum Key {
        case title, subtitle, enterIOC, detected, analyze, analyzing, clearResults
        case apiKeys, apiKeysConfig, apiKeysInfo, getKey, freeAPIs, done
        case overallVerdict, sourcesAnalyzed, analysisResults, urlRedirectChain
        case limitedRequests, clean, suspicious, malicious, unknown
        case pasteClipboard, requestsDay, viewOn
        case info, error, sourcesFailed, inconclusiveHint
        case directResolution, directResolutionDesc, privacyNote, abuseChDesc
        case bulk, bulkTitle, bulkDesc, bulkPlaceholder, extract, clear, iocsFound, noIOCsFound
        case analyzeSelected, stop, exportReport, copyMarkdown, copyCSV, saveMarkdown, saveCSV
        case copied, rateLimitNote, truncatedNote, selectAll, selectNone, pending, hotkeyHint
        case analyzeInAppHint, chooseService, openAll, noServicesEnabled
        case quickVerdict, details
        case email, emailTitle, emailDesc, dropEml, chooseFile, pasteSource, notAnEmail, msgUnsupported, unreadableFile
        case riskHigh, riskMedium, riskLow, riskNone, analyzeIOCs, copyReport, headers, originatingIP
        case signals, receivedPath, attachments, links
        case cachedResult, refresh, clearCache, launchAtLogin, globalShortcut, off
    }
    
    static let strings: [AppLanguage: [Key: String]] = [
        .english: [
            .title: "IOC Analyzer", .subtitle: "Threat Intelligence Analysis",
            .enterIOC: "Enter IOC to analyze", .detected: "Detected",
            .analyze: "Analyze IOC", .analyzing: "Analyzing...",
            .clearResults: "Clear Results", .apiKeys: "API Keys",
            .apiKeysConfig: "API Keys Configuration",
            .apiKeysInfo: "Add API keys for additional threat intelligence. All APIs offer free tiers.",
            .getKey: "Get Key", .freeAPIs: "Free APIs (No Key Required)",
            .done: "Done", .overallVerdict: "Overall Verdict",
            .sourcesAnalyzed: "sources analyzed", .analysisResults: "Analysis Results",
            .urlRedirectChain: "URL Redirect Chain",
            .limitedRequests: "Free tier APIs • Limited requests per day",
            .clean: "Clean", .suspicious: "Suspicious", .malicious: "Malicious",
            .unknown: "Unknown", .pasteClipboard: "Paste from clipboard",
            .requestsDay: "requests/day free", .viewOn: "View on",
            .info: "Info", .error: "Error", .sourcesFailed: "failed",
            .inconclusiveHint: "No source returned a reputation verdict. Add API keys or check the sources manually.",
            .directResolution: "Resolve short URLs directly",
            .directResolutionDesc: "Follows redirects with HEAD requests from your own IP. This contacts the remote (possibly attacker-controlled) server and may alert it.",
            .privacyNote: "Privacy: the IOC Analyzer sends the analyzed value to the services listed here (IPInfo, Shodan InternetDB, RDAP, HackerTarget, Google DNS, abuse.ch, RIPEstat and, with keys, VirusTotal, AbuseIPDB, OTX). Do not submit internal hostnames or sensitive data.",
            .abuseChDesc: "URLhaus, MalwareBazaar, ThreatFox (free Auth-Key)",
            .bulk: "Bulk", .bulkTitle: "Extract IOCs from text",
            .bulkDesc: "Paste a suspicious email, a threat report or log lines: IOCs are extracted (defanged ones too), de-duplicated and analyzed in one go.",
            .bulkPlaceholder: "Paste text here...", .extract: "Extract IOCs", .clear: "Clear",
            .iocsFound: "IOCs found", .noIOCsFound: "No IOCs found in the text.",
            .analyzeSelected: "Analyze selected", .stop: "Stop", .exportReport: "Export report",
            .copyMarkdown: "Copy as Markdown", .copyCSV: "Copy as CSV",
            .saveMarkdown: "Save Markdown…", .saveCSV: "Save CSV…", .copied: "Copied to clipboard",
            .rateLimitNote: "IOCs are analyzed one at a time with a short pause to respect free-tier rate limits. Exported reports contain defanged values.",
            .truncatedNote: "Only the first 100 IOCs are shown.",
            .selectAll: "All", .selectNone: "None", .pending: "Pending",
            .analyzeInAppHint: "Quick verdict right here, without opening browser tabs (⏎)",
            .quickVerdict: "Quick verdict", .details: "Details",
            .email: "Email", .emailTitle: "Analyze a suspicious email",
            .emailDesc: "Drop a .eml file (Mail: File → Save As → Raw Message Source; Outlook: save or drag as .eml) or paste the original source (Gmail: ⋮ → Show original). Nothing is sent anywhere until you analyze the IOCs.",
            .dropEml: "Drop a .eml file here", .chooseFile: "Choose file…", .pasteSource: "Paste source",
            .notAnEmail: "This does not look like an email: no headers found.",
            .msgUnsupported: "Outlook .msg files are not supported: save the message as .eml and try again.",
            .unreadableFile: "The file could not be read.",
            .riskHigh: "Probable phishing", .riskMedium: "Suspicious", .riskLow: "Some red flags", .riskNone: "No strong signals",
            .analyzeIOCs: "Analyze IOCs", .copyReport: "Copy report", .headers: "Headers",
            .originatingIP: "Originating IP", .signals: "Signals", .receivedPath: "Received path (origin first)",
            .attachments: "Attachments", .links: "Links",
            .cachedResult: "Cached result from", .refresh: "Refresh", .clearCache: "Clear cache",
            .launchAtLogin: "Open at login", .globalShortcut: "Global shortcut", .off: "Off",
            .chooseService: "Open a service", .openAll: "Open all", .noServicesEnabled: "No services enabled for this type.",
            .hotkeyHint: "Tip: copy an IOC or a whole email anywhere and press {hotkey}, or right-click selected text → Services → Enrich with SOC Enrich Tool."
        ],
        .italian: [
            .title: "IOC Analyzer", .subtitle: "Analisi Threat Intelligence",
            .enterIOC: "Inserisci IOC da analizzare", .detected: "Rilevato",
            .analyze: "Analizza IOC", .analyzing: "Analisi in corso...",
            .clearResults: "Cancella Risultati", .apiKeys: "Chiavi API",
            .apiKeysConfig: "Configurazione Chiavi API",
            .apiKeysInfo: "Aggiungi le chiavi API per ulteriori fonti di intelligence. Tutte le API offrono tier gratuiti.",
            .getKey: "Ottieni Chiave", .freeAPIs: "API Gratuite (Senza Chiave)",
            .done: "Fatto", .overallVerdict: "Verdetto Complessivo",
            .sourcesAnalyzed: "fonti analizzate", .analysisResults: "Risultati Analisi",
            .urlRedirectChain: "Catena Redirect URL",
            .limitedRequests: "API gratuite • Richieste limitate al giorno",
            .clean: "Pulito", .suspicious: "Sospetto", .malicious: "Malevolo",
            .unknown: "Sconosciuto", .pasteClipboard: "Incolla da appunti",
            .requestsDay: "richieste/giorno gratis", .viewOn: "Vedi su",
            .info: "Info", .error: "Errore", .sourcesFailed: "fallite",
            .inconclusiveHint: "Nessuna fonte ha fornito un verdetto di reputazione. Aggiungi le chiavi API o verifica manualmente.",
            .directResolution: "Risolvi direttamente gli URL brevi",
            .directResolutionDesc: "Segue i redirect con richieste HEAD dal tuo IP. Contatta il server remoto (potenzialmente dell'attaccante) e può allertarlo.",
            .privacyNote: "Privacy: IOC Analyzer invia il valore analizzato ai servizi elencati qui (IPInfo, Shodan InternetDB, RDAP, HackerTarget, Google DNS, abuse.ch, RIPEstat e, con le chiavi, VirusTotal, AbuseIPDB, OTX). Non inserire hostname interni o dati sensibili.",
            .abuseChDesc: "URLhaus, MalwareBazaar, ThreatFox (Auth-Key gratuita)",
            .bulk: "Bulk", .bulkTitle: "Estrai IOC da un testo",
            .bulkDesc: "Incolla un'email sospetta, un report o righe di log: gli IOC vengono estratti (anche quelli defanged), deduplicati e analizzati in blocco.",
            .bulkPlaceholder: "Incolla qui il testo...", .extract: "Estrai IOC", .clear: "Pulisci",
            .iocsFound: "IOC trovati", .noIOCsFound: "Nessun IOC trovato nel testo.",
            .analyzeSelected: "Analizza selezionati", .stop: "Interrompi", .exportReport: "Esporta report",
            .copyMarkdown: "Copia come Markdown", .copyCSV: "Copia come CSV",
            .saveMarkdown: "Salva Markdown…", .saveCSV: "Salva CSV…", .copied: "Copiato negli appunti",
            .rateLimitNote: "Gli IOC vengono analizzati uno alla volta con una breve pausa, per rispettare i limiti delle API gratuite. I report esportati contengono valori defanged.",
            .truncatedNote: "Vengono mostrati solo i primi 100 IOC.",
            .selectAll: "Tutti", .selectNone: "Nessuno", .pending: "In attesa",
            .analyzeInAppHint: "Verdetto rapido qui, senza aprire schede del browser (⏎)",
            .quickVerdict: "Verdetto rapido", .details: "Dettagli",
            .email: "Email", .emailTitle: "Analizza un'email sospetta",
            .emailDesc: "Trascina un file .eml (Mail: Archivio → Salva come → Sorgente messaggio; Outlook: salva o trascina come .eml) oppure incolla il sorgente originale (Gmail: ⋮ → Mostra originale). Nulla viene inviato finché non analizzi gli IOC.",
            .dropEml: "Trascina qui un file .eml", .chooseFile: "Scegli file…", .pasteSource: "Incolla sorgente",
            .notAnEmail: "Non sembra un'email: nessun header trovato.",
            .msgUnsupported: "I file .msg di Outlook non sono supportati: salva il messaggio come .eml e riprova.",
            .unreadableFile: "Impossibile leggere il file.",
            .riskHigh: "Probabile phishing", .riskMedium: "Sospetta", .riskLow: "Qualche campanello d'allarme", .riskNone: "Nessun segnale forte",
            .analyzeIOCs: "Analizza IOC", .copyReport: "Copia report", .headers: "Header",
            .originatingIP: "IP di origine", .signals: "Segnali", .receivedPath: "Percorso Received (dall'origine)",
            .attachments: "Allegati", .links: "Link",
            .cachedResult: "Risultato in cache di", .refresh: "Aggiorna", .clearCache: "Svuota cache",
            .launchAtLogin: "Apri al login", .globalShortcut: "Scorciatoia globale", .off: "Disattivata",
            .chooseService: "Apri un servizio", .openAll: "Apri tutti", .noServicesEnabled: "Nessun servizio attivo per questo tipo.",
            .hotkeyHint: "Suggerimento: copia un IOC o un'intera email da qualsiasi app e premi {hotkey}, oppure tasto destro sul testo selezionato → Servizi → Enrich with SOC Enrich Tool."
        ],
        .spanish: [
            .title: "IOC Analyzer", .subtitle: "Análisis de Inteligencia de Amenazas",
            .enterIOC: "Ingrese IOC para analizar", .detected: "Detectado",
            .analyze: "Analizar IOC", .analyzing: "Analizando...",
            .clearResults: "Limpiar Resultados", .apiKeys: "Claves API",
            .apiKeysConfig: "Configuración de Claves API",
            .apiKeysInfo: "Agregue claves API para fuentes adicionales. Todas ofrecen niveles gratuitos.",
            .getKey: "Obtener Clave", .freeAPIs: "APIs Gratuitas (Sin Clave)",
            .done: "Hecho", .overallVerdict: "Veredicto General",
            .sourcesAnalyzed: "fuentes analizadas", .analysisResults: "Resultados del Análisis",
            .urlRedirectChain: "Cadena de Redirección URL",
            .limitedRequests: "APIs gratuitas • Solicitudes limitadas por día",
            .clean: "Limpio", .suspicious: "Sospechoso", .malicious: "Malicioso",
            .unknown: "Desconocido", .pasteClipboard: "Pegar del portapapeles",
            .requestsDay: "solicitudes/día gratis", .viewOn: "Ver en"
        ],
        .german: [
            .title: "IOC Analyzer", .subtitle: "Bedrohungsanalyse",
            .enterIOC: "IOC zur Analyse eingeben", .detected: "Erkannt",
            .analyze: "IOC Analysieren", .analyzing: "Analyse läuft...",
            .clearResults: "Ergebnisse löschen", .apiKeys: "API-Schlüssel",
            .apiKeysConfig: "API-Schlüssel Konfiguration",
            .apiKeysInfo: "Fügen Sie API-Schlüssel hinzu. Alle APIs bieten kostenlose Stufen.",
            .getKey: "Schlüssel holen", .freeAPIs: "Kostenlose APIs (Kein Schlüssel)",
            .done: "Fertig", .overallVerdict: "Gesamturteil",
            .sourcesAnalyzed: "Quellen analysiert", .analysisResults: "Analyseergebnisse",
            .urlRedirectChain: "URL-Weiterleitungskette",
            .limitedRequests: "Kostenlose APIs • Begrenzte Anfragen pro Tag",
            .clean: "Sauber", .suspicious: "Verdächtig", .malicious: "Bösartig",
            .unknown: "Unbekannt", .pasteClipboard: "Aus Zwischenablage einfügen",
            .requestsDay: "Anfragen/Tag kostenlos", .viewOn: "Ansehen auf"
        ],
        .french: [
            .title: "IOC Analyzer", .subtitle: "Analyse de Renseignement sur les Menaces",
            .enterIOC: "Entrez l'IOC à analyser", .detected: "Détecté",
            .analyze: "Analyser IOC", .analyzing: "Analyse en cours...",
            .clearResults: "Effacer les Résultats", .apiKeys: "Clés API",
            .apiKeysConfig: "Configuration des Clés API",
            .apiKeysInfo: "Ajoutez des clés API pour des sources supplémentaires. Toutes offrent des niveaux gratuits.",
            .getKey: "Obtenir Clé", .freeAPIs: "APIs Gratuites (Sans Clé)",
            .done: "Terminé", .overallVerdict: "Verdict Global",
            .sourcesAnalyzed: "sources analysées", .analysisResults: "Résultats de l'Analyse",
            .urlRedirectChain: "Chaîne de Redirection URL",
            .limitedRequests: "APIs gratuites • Requêtes limitées par jour",
            .clean: "Propre", .suspicious: "Suspect", .malicious: "Malveillant",
            .unknown: "Inconnu", .pasteClipboard: "Coller du presse-papiers",
            .requestsDay: "requêtes/jour gratuites", .viewOn: "Voir sur"
        ],
        .portuguese: [
            .title: "IOC Analyzer", .subtitle: "Análise de Inteligência de Ameaças",
            .enterIOC: "Insira IOC para analisar", .detected: "Detectado",
            .analyze: "Analisar IOC", .analyzing: "Analisando...",
            .clearResults: "Limpar Resultados", .apiKeys: "Chaves API",
            .apiKeysConfig: "Configuração de Chaves API",
            .apiKeysInfo: "Adicione chaves API para fontes adicionais. Todas oferecem níveis gratuitos.",
            .getKey: "Obter Chave", .freeAPIs: "APIs Gratuitas (Sem Chave)",
            .done: "Concluído", .overallVerdict: "Veredicto Geral",
            .sourcesAnalyzed: "fontes analisadas", .analysisResults: "Resultados da Análise",
            .urlRedirectChain: "Cadeia de Redirecionamento URL",
            .limitedRequests: "APIs gratuitas • Solicitações limitadas por dia",
            .clean: "Limpo", .suspicious: "Suspeito", .malicious: "Malicioso",
            .unknown: "Desconhecido", .pasteClipboard: "Colar da área de transferência",
            .requestsDay: "solicitações/dia grátis", .viewOn: "Ver em"
        ],
        .russian: [
            .title: "IOC Analyzer", .subtitle: "Анализ угроз",
            .enterIOC: "Введите IOC для анализа", .detected: "Обнаружено",
            .analyze: "Анализировать", .analyzing: "Анализ...",
            .clearResults: "Очистить", .apiKeys: "API ключи",
            .apiKeysConfig: "Настройка API ключей",
            .apiKeysInfo: "Добавьте API ключи для дополнительных источников. Все API имеют бесплатные уровни.",
            .getKey: "Получить ключ", .freeAPIs: "Бесплатные API (Без ключа)",
            .done: "Готово", .overallVerdict: "Общий вердикт",
            .sourcesAnalyzed: "источников", .analysisResults: "Результаты анализа",
            .urlRedirectChain: "Цепочка перенаправлений",
            .limitedRequests: "Бесплатные API • Ограниченные запросы в день",
            .clean: "Чисто", .suspicious: "Подозрительно", .malicious: "Вредоносно",
            .unknown: "Неизвестно", .pasteClipboard: "Вставить из буфера",
            .requestsDay: "запросов/день", .viewOn: "Смотреть на"
        ],
        .chinese: [
            .title: "IOC 分析器", .subtitle: "威胁情报分析",
            .enterIOC: "输入要分析的IOC", .detected: "已检测",
            .analyze: "分析IOC", .analyzing: "分析中...",
            .clearResults: "清除结果", .apiKeys: "API密钥",
            .apiKeysConfig: "API密钥配置",
            .apiKeysInfo: "添加API密钥以获取更多威胁情报。所有API都提供免费套餐。",
            .getKey: "获取密钥", .freeAPIs: "免费API（无需密钥）",
            .done: "完成", .overallVerdict: "综合判定",
            .sourcesAnalyzed: "个来源已分析", .analysisResults: "分析结果",
            .urlRedirectChain: "URL重定向链",
            .limitedRequests: "免费API • 每日请求有限",
            .clean: "安全", .suspicious: "可疑", .malicious: "恶意",
            .unknown: "未知", .pasteClipboard: "从剪贴板粘贴",
            .requestsDay: "请求/天", .viewOn: "查看"
        ],
        .japanese: [
            .title: "IOC アナライザー", .subtitle: "脅威インテリジェンス分析",
            .enterIOC: "分析するIOCを入力", .detected: "検出済み",
            .analyze: "IOCを分析", .analyzing: "分析中...",
            .clearResults: "結果をクリア", .apiKeys: "APIキー",
            .apiKeysConfig: "APIキー設定",
            .apiKeysInfo: "追加の脅威情報源のためにAPIキーを追加。すべて無料枠があります。",
            .getKey: "キーを取得", .freeAPIs: "無料API（キー不要）",
            .done: "完了", .overallVerdict: "総合判定",
            .sourcesAnalyzed: "ソースを分析", .analysisResults: "分析結果",
            .urlRedirectChain: "URLリダイレクトチェーン",
            .limitedRequests: "無料API • 1日のリクエスト数に制限",
            .clean: "安全", .suspicious: "疑わしい", .malicious: "悪意あり",
            .unknown: "不明", .pasteClipboard: "クリップボードから貼り付け",
            .requestsDay: "リクエスト/日", .viewOn: "表示"
        ],
        .korean: [
            .title: "IOC 분석기", .subtitle: "위협 인텔리전스 분석",
            .enterIOC: "분석할 IOC 입력", .detected: "감지됨",
            .analyze: "IOC 분석", .analyzing: "분석 중...",
            .clearResults: "결과 지우기", .apiKeys: "API 키",
            .apiKeysConfig: "API 키 설정",
            .apiKeysInfo: "추가 위협 정보 소스를 위해 API 키를 추가하세요. 모두 무료 티어가 있습니다.",
            .getKey: "키 받기", .freeAPIs: "무료 API (키 불필요)",
            .done: "완료", .overallVerdict: "종합 판정",
            .sourcesAnalyzed: "개 소스 분석됨", .analysisResults: "분석 결과",
            .urlRedirectChain: "URL 리다이렉트 체인",
            .limitedRequests: "무료 API • 일일 요청 제한",
            .clean: "안전", .suspicious: "의심스러움", .malicious: "악성",
            .unknown: "알 수 없음", .pasteClipboard: "클립보드에서 붙여넣기",
            .requestsDay: "요청/일", .viewOn: "보기"
        ],
        .arabic: [
            .title: "محلل IOC", .subtitle: "تحليل استخبارات التهديدات",
            .enterIOC: "أدخل IOC للتحليل", .detected: "تم الكشف",
            .analyze: "تحليل IOC", .analyzing: "جاري التحليل...",
            .clearResults: "مسح النتائج", .apiKeys: "مفاتيح API",
            .apiKeysConfig: "تكوين مفاتيح API",
            .apiKeysInfo: "أضف مفاتيح API لمصادر إضافية. جميعها توفر مستويات مجانية.",
            .getKey: "احصل على مفتاح", .freeAPIs: "APIs مجانية (بدون مفتاح)",
            .done: "تم", .overallVerdict: "الحكم العام",
            .sourcesAnalyzed: "مصادر تم تحليلها", .analysisResults: "نتائج التحليل",
            .urlRedirectChain: "سلسلة إعادة توجيه URL",
            .limitedRequests: "APIs مجانية • طلبات محدودة يومياً",
            .clean: "نظيف", .suspicious: "مشبوه", .malicious: "ضار",
            .unknown: "غير معروف", .pasteClipboard: "لصق من الحافظة",
            .requestsDay: "طلبات/يوم", .viewOn: "عرض على"
        ],
        .hindi: [
            .title: "IOC विश्लेषक", .subtitle: "खतरा इंटेलिजेंस विश्लेषण",
            .enterIOC: "विश्लेषण के लिए IOC दर्ज करें", .detected: "पता चला",
            .analyze: "IOC विश्लेषण", .analyzing: "विश्लेषण हो रहा है...",
            .clearResults: "परिणाम साफ़ करें", .apiKeys: "API कुंजियाँ",
            .apiKeysConfig: "API कुंजी विन्यास",
            .apiKeysInfo: "अतिरिक्त स्रोतों के लिए API कुंजियाँ जोड़ें। सभी मुफ्त टियर प्रदान करती हैं।",
            .getKey: "कुंजी प्राप्त करें", .freeAPIs: "मुफ्त APIs (कुंजी की आवश्यकता नहीं)",
            .done: "हो गया", .overallVerdict: "समग्र निर्णय",
            .sourcesAnalyzed: "स्रोत विश्लेषित", .analysisResults: "विश्लेषण परिणाम",
            .urlRedirectChain: "URL रीडायरेक्ट श्रृंखला",
            .limitedRequests: "मुफ्त APIs • प्रतिदिन सीमित अनुरोध",
            .clean: "सुरक्षित", .suspicious: "संदिग्ध", .malicious: "दुर्भावनापूर्ण",
            .unknown: "अज्ञात", .pasteClipboard: "क्लिपबोर्ड से चिपकाएँ",
            .requestsDay: "अनुरोध/दिन", .viewOn: "देखें"
        ],
        .greek: [
            .title: "IOC Αναλυτής", .subtitle: "Ανάλυση Πληροφοριών Απειλών",
            .enterIOC: "Εισάγετε IOC για ανάλυση", .detected: "Ανιχνεύθηκε",
            .analyze: "Ανάλυση IOC", .analyzing: "Ανάλυση...",
            .clearResults: "Καθαρισμός", .apiKeys: "Κλειδιά API",
            .apiKeysConfig: "Ρύθμιση Κλειδιών API",
            .apiKeysInfo: "Προσθέστε κλειδιά API για επιπλέον πηγές. Όλα προσφέρουν δωρεάν επίπεδα.",
            .getKey: "Λήψη Κλειδιού", .freeAPIs: "Δωρεάν APIs (Χωρίς Κλειδί)",
            .done: "Τέλος", .overallVerdict: "Συνολική Ετυμηγορία",
            .sourcesAnalyzed: "πηγές αναλύθηκαν", .analysisResults: "Αποτελέσματα",
            .urlRedirectChain: "Αλυσίδα Ανακατεύθυνσης",
            .limitedRequests: "Δωρεάν APIs • Περιορισμένα αιτήματα",
            .clean: "Καθαρό", .suspicious: "Ύποπτο", .malicious: "Κακόβουλο",
            .unknown: "Άγνωστο", .pasteClipboard: "Επικόλληση από πρόχειρο",
            .requestsDay: "αιτήματα/ημέρα", .viewOn: "Προβολή σε"
        ]
    ]
}

// MARK: - Threat Level

/// Verdict of a single source. `info` and `error` results never raise the overall verdict:
/// informational data (geo, DNS, heuristics with no findings) is not evidence of safety, and a
/// failed query must never be shown as "clean".
enum ThreatLevel: Int, Comparable {
    case error = -2, info = -1, unknown = 0, clean = 1, suspicious = 2, malicious = 3
    
    static func < (lhs: ThreatLevel, rhs: ThreatLevel) -> Bool { lhs.rawValue < rhs.rawValue }
    
    /// Overall verdict: the worst reputation verdict, or `unknown` when no source gave one.
    static func overall(of results: [AnalysisResult]) -> ThreatLevel {
        max(.unknown, results.map { $0.threatLevel }.max() ?? .unknown)
    }
    
    var color: Color {
        switch self {
        case .error: return .pink
        case .info: return .blue
        case .unknown: return .gray
        case .clean: return .green
        case .suspicious: return .orange
        case .malicious: return .red
        }
    }
    
    var icon: String {
        switch self {
        case .error: return "exclamationmark.octagon.fill"
        case .info: return "info.circle.fill"
        case .unknown: return "questionmark.circle.fill"
        case .clean: return "checkmark.shield.fill"
        case .suspicious: return "exclamationmark.triangle.fill"
        case .malicious: return "xmark.shield.fill"
        }
    }
    
    func name(for lang: AppLanguage) -> String {
        switch self {
        case .error: return L10n.get(.error, for: lang)
        case .info: return L10n.get(.info, for: lang)
        case .unknown: return L10n.get(.unknown, for: lang)
        case .clean: return L10n.get(.clean, for: lang)
        case .suspicious: return L10n.get(.suspicious, for: lang)
        case .malicious: return L10n.get(.malicious, for: lang)
        }
    }
    
    var rawString: String {
        switch self {
        case .error: return "error"
        case .info: return "info"
        case .unknown: return "unknown"
        case .clean: return "clean"
        case .suspicious: return "suspicious"
        case .malicious: return "malicious"
        }
    }
}

// MARK: - Models

struct AnalysisResult: Identifiable {
    let id = UUID()
    let source: String
    let sourceIcon: String
    let threatLevel: ThreatLevel
    let details: String
    let link: String?
    let timestamp = Date()
    
    init(source: String, sourceIcon: String, threatLevel: ThreatLevel, details: String, link: String? = nil) {
        self.source = source
        self.sourceIcon = sourceIcon
        self.threatLevel = threatLevel
        self.details = details
        self.link = link
    }
}

struct UnshortenerResult {
    let originalURL: String
    let finalURL: String
    let redirectChain: [String]
    let threatLevel: ThreatLevel
}

// MARK: - API Keys Manager

/// API keys are stored in the macOS Keychain. Keys saved in plain text by earlier versions
/// (UserDefaults) are migrated on first launch and removed from UserDefaults.
class APIKeysManager: ObservableObject {
    static let shared = APIKeysManager()
    
    private enum Account {
        static let virusTotal = "vtAPIKey"
        static let abuseIPDB = "abuseIPDBAPIKey"
        static let otx = "otxAPIKey"
        static let abuseCh = "abuseChAuthKey"
    }
    
    @Published var virusTotalAPIKey: String {
        didSet { KeychainStore.set(virusTotalAPIKey, for: Account.virusTotal) }
    }
    @Published var abuseIPDBAPIKey: String {
        didSet { KeychainStore.set(abuseIPDBAPIKey, for: Account.abuseIPDB) }
    }
    @Published var alienVaultOTXAPIKey: String {
        didSet { KeychainStore.set(alienVaultOTXAPIKey, for: Account.otx) }
    }
    /// abuse.ch Auth-Key, used for URLhaus and MalwareBazaar.
    @Published var abuseChAuthKey: String {
        didSet { KeychainStore.set(abuseChAuthKey, for: Account.abuseCh) }
    }
    /// Resolving a short URL means contacting the (possibly attacker-controlled) server from the
    /// analyst's own IP, so it is opt-in.
    @Published var allowDirectURLResolution: Bool {
        didSet { UserDefaults.standard.set(allowDirectURLResolution, forKey: "allowDirectURLResolution") }
    }
    
    private init() {
        func load(_ account: String) -> String {
            KeychainStore.migrateFromUserDefaults(key: account) ?? KeychainStore.string(for: account) ?? ""
        }
        virusTotalAPIKey = load(Account.virusTotal)
        abuseIPDBAPIKey = load(Account.abuseIPDB)
        alienVaultOTXAPIKey = load(Account.otx)
        abuseChAuthKey = load(Account.abuseCh)
        allowDirectURLResolution = UserDefaults.standard.bool(forKey: "allowDirectURLResolution")
    }
}

// MARK: - Analysis Cache

/// In-memory cache of recent analyses, so re-analyzing an IOC (single or bulk) does not
/// spend free-tier API quota. Results with failed sources are not cached.
final class AnalysisCache {
    static let shared = AnalysisCache()
    static let lifetime: TimeInterval = 6 * 60 * 60
    
    struct Entry {
        let results: [AnalysisResult]
        let date: Date
    }
    
    private var entries: [String: Entry] = [:]
    private let lock = NSLock()
    
    /// The key includes which API keys are configured: adding a key must trigger fresh queries.
    static func key(for value: String, apiKeys: APIKeysManager) -> String {
        let configured = [apiKeys.virusTotalAPIKey, apiKeys.abuseIPDBAPIKey, apiKeys.alienVaultOTXAPIKey, apiKeys.abuseChAuthKey]
            .map { $0.isEmpty ? "0" : "1" }
            .joined()
        return "\(value.lowercased())|\(configured)|\(apiKeys.allowDirectURLResolution ? 1 : 0)"
    }
    
    func entry(for key: String) -> Entry? {
        lock.lock()
        defer { lock.unlock() }
        guard let entry = entries[key] else { return nil }
        guard Date().timeIntervalSince(entry.date) < Self.lifetime else {
            entries[key] = nil
            return nil
        }
        return entry
    }
    
    func store(_ results: [AnalysisResult], for key: String) {
        guard !results.isEmpty, !results.contains(where: { $0.threatLevel == .error }) else { return }
        lock.lock()
        defer { lock.unlock() }
        entries[key] = Entry(results: results, date: Date())
    }
    
    func clear() {
        lock.lock()
        defer { lock.unlock() }
        entries.removeAll()
    }
}

// MARK: - HTTP Helpers

private struct HTTPStatusError: LocalizedError {
    let status: Int
    
    var errorDescription: String? {
        switch status {
        case 401, 403: return "HTTP \(status): missing or invalid API key"
        case 404: return "HTTP 404: not found"
        case 429: return "HTTP 429: rate limit exceeded"
        default: return "HTTP \(status)"
        }
    }
}

private struct APIStatusError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

// MARK: - IOC Analyzer Service

class IOCAnalyzerService: ObservableObject {
    static let shared = IOCAnalyzerService()
    
    @Published var isAnalyzing = false
    @Published var results: [AnalysisResult] = []
    @Published var overallThreatLevel: ThreatLevel = .unknown
    @Published var unshortenerResult: UnshortenerResult?
    @Published var analysisProgress: Double = 0
    @Published var currentTask: String = ""
    /// Normalized value of the IOC the current `results` belong to.
    @Published private(set) var analyzedValue: String = ""
    /// Set when the current results come from `AnalysisCache` instead of fresh queries.
    @Published private(set) var cachedAt: Date?
    
    private let apiKeys = APIKeysManager.shared
    private let urlShorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly", "bit.do", "tiny.cc", "j.mp", "ad.fly", "shorturl.at", "rb.gy", "cutt.ly", "t.ly"]
    private let abuseChHint = "abuse.ch APIs (URLhaus, MalwareBazaar, ThreatFox) require a free Auth-Key (auth.abuse.ch). Add it under API Keys."
    
    func analyzeIOC(_ input: String, useCache: Bool = true) async {
        let normalized = InputValidator.normalize(input)
        await MainActor.run {
            analyzedValue = normalized
            cachedAt = nil
            isAnalyzing = true
            results = []
            overallThreatLevel = .unknown
            unshortenerResult = nil
            analysisProgress = 0
            currentTask = "Detecting IOC type..."
        }
        
        let validation = InputValidator.validate(normalized)
        
        guard validation.isValid, let iocType = validation.detectedType else {
            await MainActor.run {
                results.append(AnalysisResult(source: "Validation", sourceIcon: "exclamationmark.triangle", threatLevel: .error, details: InputValidator.unrecognizedFormatMessage))
                isAnalyzing = false
            }
            return
        }
        
        let value = InputValidator.lookupValue(for: iocType, from: normalized)
        
        // Same IOC analyzed recently with the same configuration: reuse the results.
        let cacheKey = AnalysisCache.key(for: normalized, apiKeys: apiKeys)
        if useCache, let cached = AnalysisCache.shared.entry(for: cacheKey) {
            await MainActor.run {
                results = cached.results
                overallThreatLevel = ThreatLevel.overall(of: cached.results)
                cachedAt = cached.date
                isAnalyzing = false
                analysisProgress = 1.0
                IOCAnalyzerHistoryManager.shared.addRecord(
                    value: normalized,
                    type: iocType.displayName,
                    verdict: overallThreatLevel.rawString,
                    sourcesCount: cached.results.filter { $0.threatLevel != .error }.count,
                    source: "analyzer"
                )
            }
            return
        }
        
        // Shortened URL: resolving it contacts the remote server, so only do it when allowed.
        if iocType == .domain, isShortener(value) {
            if apiKeys.allowDirectURLResolution {
                await unshortenURL(normalized)
            } else {
                await append(AnalysisResult(source: "URL Unshortener", sourceIcon: "link", threatLevel: .info, details: "Short URL detected (\(value)).\nDirect resolution is disabled: it would contact the remote server from your IP and may alert the attacker.\nEnable it under API Keys if your OPSEC allows it, or use a sandbox/proxy."))
            }
        }
        
        switch iocType {
        case .ip: await analyzeIP(value)
        case .domain: await analyzeDomain(value)
        case .sha: await analyzeHash(value)
        case .mail: await analyzeEmail(normalized)
        case .asn: await analyzeASN(value)
        }
        
        await MainActor.run {
            overallThreatLevel = ThreatLevel.overall(of: results)
            isAnalyzing = false
            analysisProgress = 1.0
            AnalysisCache.shared.store(results, for: cacheKey)
            
            IOCAnalyzerHistoryManager.shared.addRecord(
                value: normalized,
                type: iocType.displayName,
                verdict: overallThreatLevel.rawString,
                sourcesCount: results.filter { $0.threatLevel != .error }.count,
                source: "analyzer"
            )
        }
    }
    
    private func isShortener(_ host: String) -> Bool {
        urlShorteners.contains { host == $0 || host.hasSuffix(".\($0)") }
    }
    
    // MARK: - Helpers
    
    private func fetchJSON(_ request: URLRequest) async throws -> [String: Any] {
        var request = request
        request.timeoutInterval = 20
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw HTTPStatusError(status: http.statusCode)
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw URLError(.cannotParseResponse)
        }
        return json
    }
    
    private func fetchJSON(_ url: URL) async throws -> [String: Any] {
        try await fetchJSON(URLRequest(url: url))
    }
    
    private func append(_ result: AnalysisResult) async {
        await MainActor.run { results.append(result) }
    }
    
    private func appendError(source: String, icon: String, error: Error, hint: String? = nil) async {
        var details = "Query failed: \(error.localizedDescription)\nThis source did not contribute to the verdict."
        if let hint = hint { details += "\n\(hint)" }
        await append(AnalysisResult(source: source, sourceIcon: icon, threatLevel: .error, details: details))
    }
    
    private func formBody(_ fields: [String: String]) -> Data? {
        var components = URLComponents()
        components.queryItems = fields.map { URLQueryItem(name: $0.key, value: $0.value) }
        return components.percentEncodedQuery?.data(using: .utf8)
    }
    
    // MARK: - URL Unshortener
    
    private func unshortenURL(_ urlString: String) async {
        var url = urlString
        if !url.lowercased().hasPrefix("http") { url = "https://\(url)" }
        guard let startURL = URL(string: url) else { return }
        
        var chain: [String] = [url]
        var currentURL = startURL
        var maxRedirects = 10
        
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        let session = URLSession(configuration: config, delegate: RedirectBlocker(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        
        while maxRedirects > 0 {
            maxRedirects -= 1
            var request = URLRequest(url: currentURL)
            request.httpMethod = "HEAD"
            request.timeoutInterval = 10
            
            do {
                let (_, response) = try await session.data(for: request)
                if let http = response as? HTTPURLResponse, (300...399).contains(http.statusCode),
                   let location = http.value(forHTTPHeaderField: "Location"),
                   let nextURL = URL(string: location, relativeTo: currentURL)?.absoluteURL {
                    chain.append(nextURL.absoluteString)
                    currentURL = nextURL
                } else { break }
            } catch {
                await appendError(source: "URL Unshortener", icon: "link", error: error)
                break
            }
        }
        
        let finalURL = chain.last ?? url
        await MainActor.run {
            unshortenerResult = UnshortenerResult(originalURL: url, finalURL: finalURL, redirectChain: chain, threatLevel: .unknown)
            if chain.count > 1 {
                results.append(AnalysisResult(source: "URL Unshortener", sourceIcon: "link", threatLevel: .info, details: "Resolved \(chain.count - 1) redirect(s).\nFinal: \(finalURL)\nAnalyze the final URL separately."))
            }
        }
    }
    
    // MARK: - IP Analysis
    
    private func analyzeIP(_ ip: String) async {
        let isIPv6 = ip.contains(":")
        
        // IPInfo (geolocation, informational)
        await MainActor.run { currentTask = "Querying IPInfo..."; analysisProgress = 0.1 }
        if let url = URL(string: "https://ipinfo.io/\(ip)/json") {
            do {
                let json = try await fetchJSON(url)
                var details = "IP: \(ip)\nCity: \(json["city"] ?? "N/A")\nRegion: \(json["region"] ?? "N/A")\nCountry: \(json["country"] ?? "N/A")\nOrg: \(json["org"] ?? "N/A")"
                if json["bogon"] as? Bool == true { details += "\nPrivate / reserved (bogon) address" }
                await append(AnalysisResult(source: "IPInfo", sourceIcon: "globe", threatLevel: .info, details: details, link: "https://ipinfo.io/\(ip)"))
            } catch {
                await appendError(source: "IPInfo", icon: "globe", error: error)
            }
        }
        
        // HackerTarget ASN (informational)
        if !isIPv6 {
            await MainActor.run { currentTask = "Querying ASN..."; analysisProgress = 0.2 }
            if let url = URL(string: "https://api.hackertarget.com/aslookup/?q=\(ip)") {
                do {
                    var request = URLRequest(url: url)
                    request.timeoutInterval = 20
                    let (data, response) = try await URLSession.shared.data(for: request)
                    if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                        throw HTTPStatusError(status: http.statusCode)
                    }
                    let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    // HackerTarget returns plain-text errors (e.g. "API count exceeded") with HTTP 200.
                    let lower = text.lowercased()
                    if text.isEmpty || lower.contains("error") || lower.contains("api count") {
                        throw APIStatusError(message: text.isEmpty ? "Empty response" : text)
                    }
                    // Format: "ip","asn","prefix","org"
                    let parts = text.split(separator: ",").map { $0.replacingOccurrences(of: "\"", with: "") }
                    let asn = parts.count >= 4 ? parts[1] : (parts.first ?? "N/A")
                    let org = parts.count >= 4 ? parts.dropFirst(3).joined(separator: ",") : parts.dropFirst().joined(separator: ",")
                    await append(AnalysisResult(source: "ASN Lookup", sourceIcon: "building.2", threatLevel: .info, details: "ASN: \(asn)\nOrg: \(org)", link: "https://bgp.he.net/ip/\(ip)"))
                } catch {
                    await appendError(source: "ASN Lookup", icon: "building.2", error: error)
                }
            }
        }
        
        // Shodan InternetDB (open ports, CVEs, tags; free, IPv4 only)
        if !isIPv6 {
            await MainActor.run { currentTask = "Querying Shodan InternetDB..."; analysisProgress = 0.3 }
            await queryInternetDB(ip)
        }
        
        // AbuseIPDB
        if !apiKeys.abuseIPDBAPIKey.isEmpty {
            await MainActor.run { currentTask = "Querying AbuseIPDB..."; analysisProgress = 0.4 }
            var components = URLComponents(string: "https://api.abuseipdb.com/api/v2/check")
            components?.queryItems = [URLQueryItem(name: "ipAddress", value: ip), URLQueryItem(name: "maxAgeInDays", value: "90")]
            if let url = components?.url {
                var request = URLRequest(url: url)
                request.setValue(apiKeys.abuseIPDBAPIKey, forHTTPHeaderField: "Key")
                request.setValue("application/json", forHTTPHeaderField: "Accept")
                do {
                    let json = try await fetchJSON(request)
                    guard let d = json["data"] as? [String: Any] else { throw URLError(.cannotParseResponse) }
                    let score = d["abuseConfidenceScore"] as? Int ?? 0
                    let reports = d["totalReports"] as? Int ?? 0
                    let threat: ThreatLevel
                    if score >= 75 { threat = .malicious }
                    else if score >= 25 { threat = .suspicious }
                    else if reports == 0 { threat = .unknown }
                    else { threat = .clean }
                    await append(AnalysisResult(source: "AbuseIPDB", sourceIcon: "exclamationmark.shield", threatLevel: threat, details: "Abuse Score: \(score)%\nReports: \(reports)\nCountry: \(d["countryCode"] ?? "N/A")\nISP: \(d["isp"] ?? "N/A")", link: "https://www.abuseipdb.com/check/\(ip)"))
                } catch {
                    await appendError(source: "AbuseIPDB", icon: "exclamationmark.shield", error: error)
                }
            }
        }
        
        // VirusTotal
        if !apiKeys.virusTotalAPIKey.isEmpty {
            await MainActor.run { currentTask = "Querying VirusTotal..."; analysisProgress = 0.6 }
            await queryVirusTotal(ip, type: "ip_addresses", linkType: "ip-address")
        }
        
        // AlienVault OTX
        if !apiKeys.alienVaultOTXAPIKey.isEmpty {
            await MainActor.run { currentTask = "Querying AlienVault OTX..."; analysisProgress = 0.75 }
            await queryOTX(ip, type: isIPv6 ? "IPv6" : "IPv4", linkType: "ip")
        }
        
        // URLhaus + ThreatFox
        await MainActor.run { currentTask = "Querying URLhaus..."; analysisProgress = 0.85 }
        await queryURLhaus(ip)
        await MainActor.run { currentTask = "Querying ThreatFox..."; analysisProgress = 0.95 }
        await queryThreatFox(ip, isHash: false)
    }
    
    // MARK: - Domain Analysis
    
    private func analyzeDomain(_ domain: String) async {
        // DNS Records
        await MainActor.run { currentTask = "Querying DNS..."; analysisProgress = 0.1 }
        await queryDNS(domain)
        
        // Domain age (RDAP)
        await MainActor.run { currentTask = "Querying RDAP (domain age)..."; analysisProgress = 0.25 }
        await queryRDAP(domain)
        
        // VirusTotal
        if !apiKeys.virusTotalAPIKey.isEmpty {
            await MainActor.run { currentTask = "Querying VirusTotal..."; analysisProgress = 0.4 }
            await queryVirusTotal(domain, type: "domains", linkType: "domain")
        }
        
        // AlienVault OTX
        if !apiKeys.alienVaultOTXAPIKey.isEmpty {
            await MainActor.run { currentTask = "Querying AlienVault OTX..."; analysisProgress = 0.6 }
            await queryOTX(domain, type: "domain", linkType: "domain")
        }
        
        // URLhaus
        await MainActor.run { currentTask = "Querying URLhaus..."; analysisProgress = 0.75 }
        await queryURLhaus(domain)
        await MainActor.run { currentTask = "Querying ThreatFox..."; analysisProgress = 0.85 }
        await queryThreatFox(domain, isHash: false)
        
        // Heuristics
        await MainActor.run { analysisProgress = 0.9 }
        await analyzeDomainHeuristics(domain)
    }
    
    private func queryDNS(_ domain: String) async {
        var mx = "None", spf = "Not found", dmarc = "Not found"
        var failures: [String] = []
        var notes: [String] = []
        
        func resolve(_ name: String, _ type: String) async -> [[String: Any]]? {
            var components = URLComponents(string: "https://dns.google/resolve")
            components?.queryItems = [URLQueryItem(name: "name", value: name), URLQueryItem(name: "type", value: type)]
            guard let url = components?.url else { return nil }
            do {
                let json = try await fetchJSON(url)
                if json["Status"] as? Int == 3, name == domain, type == "MX" {
                    notes.append("Domain does not exist (NXDOMAIN)")
                }
                return json["Answer"] as? [[String: Any]] ?? []
            } catch {
                failures.append("\(type) \(name): \(error.localizedDescription)")
                return nil
            }
        }
        
        if let answers = await resolve(domain, "MX"),
           let first = answers.first(where: { ($0["type"] as? Int) == 15 }) {
            mx = first["data"] as? String ?? "None"
        }
        if let answers = await resolve(domain, "TXT"),
           let txt = answers.compactMap({ $0["data"] as? String }).first(where: { $0.lowercased().contains("v=spf1") }) {
            spf = txt.count > 60 ? String(txt.prefix(60)) + "..." : txt
        }
        if let answers = await resolve("_dmarc.\(domain)", "TXT"),
           let txt = answers.compactMap({ $0["data"] as? String }).first(where: { $0.lowercased().contains("v=dmarc1") }) {
            dmarc = txt.count > 60 ? String(txt.prefix(60)) + "..." : txt
        }
        
        if failures.count == 3 {
            await appendError(source: "DNS Records", icon: "envelope", error: APIStatusError(message: failures.joined(separator: "; ")))
            return
        }
        var details = "Domain: \(domain)\nMX: \(mx)\nSPF: \(spf)\nDMARC: \(dmarc)"
        if !notes.isEmpty { details += "\n" + notes.joined(separator: "\n") }
        if !failures.isEmpty { details += "\nPartial failure: " + failures.joined(separator: "; ") }
        await append(AnalysisResult(source: "DNS Records", sourceIcon: "envelope", threatLevel: .info, details: details, link: "https://mxtoolbox.com/SuperTool.aspx?action=mx%3a\(domain)"))
    }
    
    private func analyzeDomainHeuristics(_ domain: String) async {
        var threat: ThreatLevel = .info
        var findings: [String] = []
        
        let badTLDs = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "buzz"]
        let tld = domain.components(separatedBy: ".").last?.lowercased() ?? ""
        if badTLDs.contains(tld) {
            threat = .suspicious
            findings.append("⚠️ Suspicious TLD: .\(tld)")
        }
        
        if domain.count > 50 {
            threat = max(threat, .suspicious)
            findings.append("⚠️ Unusually long domain")
        }
        
        if domain.lowercased().split(separator: ".").contains(where: { $0.hasPrefix("xn--") }) {
            threat = max(threat, .suspicious)
            findings.append("⚠️ Punycode (IDN) label: check for homoglyph impersonation")
        }
        
        let keywords = ["login", "secure", "verify", "bank", "paypal", "account"]
        for kw in keywords {
            if domain.lowercased().contains(kw) {
                threat = max(threat, .suspicious)
                findings.append("⚠️ Suspicious keyword: \(kw)")
                break
            }
        }
        
        if findings.isEmpty { findings.append("No heuristic red flags (heuristics alone cannot clear an IOC)") }
        
        await append(AnalysisResult(source: "Domain Heuristics", sourceIcon: "magnifyingglass", threatLevel: threat, details: findings.joined(separator: "\n")))
    }
    
    // MARK: - Hash Analysis
    
    private func analyzeHash(_ hash: String) async {
        if !apiKeys.virusTotalAPIKey.isEmpty {
            await MainActor.run { currentTask = "Querying VirusTotal..."; analysisProgress = 0.3 }
            await queryVirusTotal(hash, type: "files", linkType: "file")
        }
        
        if !apiKeys.alienVaultOTXAPIKey.isEmpty {
            await MainActor.run { currentTask = "Querying AlienVault OTX..."; analysisProgress = 0.5 }
            await queryOTX(hash, type: "file", linkType: "file")
        }
        
        await MainActor.run { currentTask = "Querying MalwareBazaar..."; analysisProgress = 0.7 }
        await queryMalwareBazaar(hash)
        await MainActor.run { currentTask = "Querying ThreatFox..."; analysisProgress = 0.9 }
        await queryThreatFox(hash, isHash: true)
    }
    
    private func queryMalwareBazaar(_ hash: String) async {
        guard let url = URL(string: "https://mb-api.abuse.ch/api/v1/") else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        if !apiKeys.abuseChAuthKey.isEmpty { request.setValue(apiKeys.abuseChAuthKey, forHTTPHeaderField: "Auth-Key") }
        request.httpBody = formBody(["query": "get_info", "hash": hash])
        
        do {
            let json = try await fetchJSON(request)
            let status = json["query_status"] as? String ?? ""
            switch status {
            case "ok":
                let m = (json["data"] as? [[String: Any]])?.first ?? [:]
                let sig = m["signature"] as? String ?? "Unknown"
                let name = m["file_name"] as? String ?? "Unknown"
                let tags = (m["tags"] as? [String])?.joined(separator: ", ") ?? ""
                let sha256 = m["sha256_hash"] as? String ?? hash
                await append(AnalysisResult(source: "MalwareBazaar", sourceIcon: "ladybug", threatLevel: .malicious, details: "🚨 MALWARE FOUND\nSignature: \(sig)\nFile: \(name)\nTags: \(tags)", link: "https://bazaar.abuse.ch/sample/\(sha256)/"))
            case "hash_not_found", "no_results":
                await append(AnalysisResult(source: "MalwareBazaar", sourceIcon: "ladybug", threatLevel: .unknown, details: "Not found in MalwareBazaar (absence is not evidence of safety)"))
            default:
                throw APIStatusError(message: "query_status: \(status.isEmpty ? "unexpected response" : status)")
            }
        } catch {
            await appendError(source: "MalwareBazaar", icon: "ladybug", error: error, hint: apiKeys.abuseChAuthKey.isEmpty ? abuseChHint : nil)
        }
    }
    
    // MARK: - Email Analysis
    
    private func analyzeEmail(_ email: String) async {
        let domain = InputValidator.lookupValue(for: .mail, from: email)
        
        await analyzeDomain(domain)
        
        var threat: ThreatLevel = .info
        var findings: [String] = []
        
        let disposable = ["tempmail", "throwaway", "guerrillamail", "10minutemail", "mailinator", "yopmail"]
        if disposable.contains(where: { domain.contains($0) }) {
            threat = .suspicious
            findings.append("⚠️ Disposable email service")
        }
        
        if findings.isEmpty { findings.append("No heuristic red flags for this address") }
        
        await append(AnalysisResult(source: "Email Heuristics", sourceIcon: "envelope.badge", threatLevel: threat, details: findings.joined(separator: "\n")))
    }
    
    // MARK: - ASN Analysis
    
    private func analyzeASN(_ asn: String) async {
        await MainActor.run { currentTask = "Querying RIPEstat..."; analysisProgress = 0.5 }
        
        guard let url = URL(string: "https://stat.ripe.net/data/as-overview/data.json?resource=AS\(asn)") else { return }
        do {
            let json = try await fetchJSON(url)
            let d = json["data"] as? [String: Any] ?? [:]
            guard let holder = d["holder"] as? String, !holder.isEmpty else {
                await append(AnalysisResult(source: "RIPEstat", sourceIcon: "building.2", threatLevel: .unknown, details: "AS\(asn) not found", link: "https://stat.ripe.net/AS\(asn)"))
                return
            }
            let announced = (d["announced"] as? Bool).map { $0 ? "Yes" : "No" } ?? "N/A"
            await append(AnalysisResult(source: "RIPEstat", sourceIcon: "building.2", threatLevel: .info, details: "ASN: AS\(asn)\nHolder: \(holder)\nAnnounced: \(announced)", link: "https://stat.ripe.net/AS\(asn)"))
        } catch {
            await appendError(source: "RIPEstat", icon: "building.2", error: error)
        }
    }
    
    // MARK: - Free Sources (no API key)
    
    /// Shodan InternetDB: open ports, known CVEs and Shodan tags for an IPv4 address.
    private func queryInternetDB(_ ip: String) async {
        guard let url = URL(string: "https://internetdb.shodan.io/\(ip)") else { return }
        let link = "https://www.shodan.io/host/\(ip)"
        do {
            let json = try await fetchJSON(url)
            let ports = (json["ports"] as? [Int] ?? []).sorted()
            let vulns = json["vulns"] as? [String] ?? []
            let tags = json["tags"] as? [String] ?? []
            let hostnames = json["hostnames"] as? [String] ?? []
            
            // Tags Shodan assigns to hosts acting maliciously; others (cloud, vpn, tor...) are context
            let badTags = Set(["c2", "malware", "compromised", "doublepulsar"])
            let flagged = tags.filter { badTags.contains($0.lowercased()) }
            
            var details = "Open ports: \(ports.isEmpty ? "none seen" : ports.map(String.init).joined(separator: ", "))"
            if !tags.isEmpty { details += "\nTags: \(tags.joined(separator: ", "))" }
            if !hostnames.isEmpty { details += "\nHostnames: \(hostnames.prefix(5).joined(separator: ", "))" }
            if !vulns.isEmpty {
                details += "\nKnown CVEs (\(vulns.count)): \(vulns.prefix(8).joined(separator: ", "))\(vulns.count > 8 ? "..." : "")"
            }
            let threat: ThreatLevel = flagged.isEmpty ? .info : .malicious
            if !flagged.isEmpty { details = "🚨 Shodan tags: \(flagged.joined(separator: ", "))\n" + details }
            await append(AnalysisResult(source: "Shodan InternetDB", sourceIcon: "server.rack", threatLevel: threat, details: details, link: link))
        } catch let error as HTTPStatusError where error.status == 404 {
            await append(AnalysisResult(source: "Shodan InternetDB", sourceIcon: "server.rack", threatLevel: .info, details: "No data in Shodan InternetDB", link: link))
        } catch {
            await appendError(source: "Shodan InternetDB", icon: "server.rack", error: error)
        }
    }
    
    /// Domain registration date via RDAP. Newly registered domains are a strong phishing signal.
    private func queryRDAP(_ domain: String) async {
        let registered = InputValidator.registrableDomain(domain)
        guard let url = URL(string: "https://rdap.org/domain/\(registered)") else { return }
        var request = URLRequest(url: url)
        request.setValue("application/rdap+json, application/json", forHTTPHeaderField: "Accept")
        let link = "https://lookup.icann.org/en/lookup?name=\(registered)"
        
        do {
            let json = try await fetchJSON(request)
            let events = json["events"] as? [[String: Any]] ?? []
            func date(of action: String) -> Date? {
                guard let raw = events.first(where: { ($0["eventAction"] as? String) == action })?["eventDate"] as? String else { return nil }
                return Self.parseISO8601(raw)
            }
            guard let created = date(of: "registration") else {
                await append(AnalysisResult(source: "Domain Age (RDAP)", sourceIcon: "calendar", threatLevel: .info, details: "Domain: \(registered)\nRegistration date not published", link: link))
                return
            }
            let days = max(0, Calendar.current.dateComponents([.day], from: created, to: Date()).day ?? 0)
            let formatter = DateFormatter()
            formatter.dateStyle = .medium
            var details = "Domain: \(registered)\nRegistered: \(formatter.string(from: created)) (\(Self.describeAge(days: days)))"
            if let expires = date(of: "expiration") { details += "\nExpires: \(formatter.string(from: expires))" }
            
            let threat: ThreatLevel
            if days < 30 {
                threat = .suspicious
                details = "⚠️ Newly registered domain (\(days) days old)\n" + details
            } else {
                threat = .info
            }
            await append(AnalysisResult(source: "Domain Age (RDAP)", sourceIcon: "calendar", threatLevel: threat, details: details, link: link))
        } catch let error as HTTPStatusError where error.status == 404 {
            await append(AnalysisResult(source: "Domain Age (RDAP)", sourceIcon: "calendar", threatLevel: .info, details: "Domain: \(registered)\nNo RDAP record (not registered, or the TLD does not support RDAP)", link: link))
        } catch {
            await appendError(source: "Domain Age (RDAP)", icon: "calendar", error: error)
        }
    }
    
    private static func parseISO8601(_ raw: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        if let date = formatter.date(from: raw) { return date }
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.date(from: raw)
    }
    
    private static func describeAge(days: Int) -> String {
        if days < 60 { return "\(days) days ago" }
        if days < 730 { return "\(days / 30) months ago" }
        return "\(days / 365) years ago"
    }
    
    /// ThreatFox (abuse.ch): maps IOCs to malware families and C2 infrastructure.
    private func queryThreatFox(_ value: String, isHash: Bool) async {
        guard let url = URL(string: "https://threatfox-api.abuse.ch/api/v1/") else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if !apiKeys.abuseChAuthKey.isEmpty { request.setValue(apiKeys.abuseChAuthKey, forHTTPHeaderField: "Auth-Key") }
        let body: [String: String] = isHash
            ? ["query": "search_hash", "hash": value]
            : ["query": "search_ioc", "search_term": value]
        request.httpBody = try? JSONSerialization.data(withJSONObject: body)
        let link = "https://threatfox.abuse.ch/browse.php?search=ioc%3A\(value)"
        
        do {
            let json = try await fetchJSON(request)
            let status = json["query_status"] as? String ?? ""
            switch status {
            case "ok":
                let entries = json["data"] as? [[String: Any]] ?? []
                let families = Array(Set(entries.compactMap { $0["malware_printable"] as? String })).sorted()
                let threatTypes = Array(Set(entries.compactMap { $0["threat_type"] as? String })).sorted()
                let firstSeen = entries.compactMap { $0["first_seen"] as? String }.sorted().first ?? "N/A"
                await append(AnalysisResult(source: "ThreatFox", sourceIcon: "flame", threatLevel: .malicious, details: "🚨 Listed in ThreatFox (\(entries.count) entries)\nMalware: \(families.isEmpty ? "N/A" : families.joined(separator: ", "))\nThreat type: \(threatTypes.isEmpty ? "N/A" : threatTypes.joined(separator: ", "))\nFirst seen: \(firstSeen)", link: link))
            case "no_result", "no_results":
                await append(AnalysisResult(source: "ThreatFox", sourceIcon: "flame", threatLevel: .unknown, details: "Not listed in ThreatFox (absence is not evidence of safety)"))
            default:
                throw APIStatusError(message: "query_status: \(status.isEmpty ? "unexpected response" : status)")
            }
        } catch {
            await appendError(source: "ThreatFox", icon: "flame", error: error, hint: apiKeys.abuseChAuthKey.isEmpty ? abuseChHint : nil)
        }
    }
    
    // MARK: - Shared Queries
    
    private func queryVirusTotal(_ value: String, type: String, linkType: String) async {
        guard let url = URL(string: "https://www.virustotal.com/api/v3/\(type)/\(value)") else { return }
        var request = URLRequest(url: url)
        request.setValue(apiKeys.virusTotalAPIKey, forHTTPHeaderField: "x-apikey")
        let link = "https://www.virustotal.com/gui/\(linkType)/\(value)"
        
        do {
            let json = try await fetchJSON(request)
            guard let d = json["data"] as? [String: Any],
                  let attr = d["attributes"] as? [String: Any],
                  let stats = attr["last_analysis_stats"] as? [String: Int] else {
                throw URLError(.cannotParseResponse)
            }
            let mal = stats["malicious"] ?? 0
            let sus = stats["suspicious"] ?? 0
            let clean = stats["harmless"] ?? 0
            let undet = stats["undetected"] ?? 0
            let threat: ThreatLevel
            if mal >= 5 { threat = .malicious }
            else if mal >= 1 || sus >= 3 { threat = .suspicious }
            else if mal + sus + clean + undet == 0 { threat = .unknown }
            else { threat = .clean }
            await append(AnalysisResult(source: "VirusTotal", sourceIcon: "shield.checkerboard", threatLevel: threat, details: "🔴 Malicious: \(mal)\n🟠 Suspicious: \(sus)\n🟢 Clean: \(clean)\n⚪ Undetected: \(undet)", link: link))
        } catch let error as HTTPStatusError where error.status == 404 {
            await append(AnalysisResult(source: "VirusTotal", sourceIcon: "shield.checkerboard", threatLevel: .unknown, details: "Not found on VirusTotal", link: link))
        } catch {
            await appendError(source: "VirusTotal", icon: "shield.checkerboard", error: error)
        }
    }
    
    private func queryOTX(_ value: String, type: String, linkType: String) async {
        let endpoint = "https://otx.alienvault.com/api/v1/indicators/\(type)/\(value)/general"
        guard let url = URL(string: endpoint) else { return }
        var request = URLRequest(url: url)
        request.setValue(apiKeys.alienVaultOTXAPIKey, forHTTPHeaderField: "X-OTX-API-KEY")
        let link = "https://otx.alienvault.com/indicator/\(linkType)/\(value)"
        
        do {
            let json = try await fetchJSON(request)
            let pulses = (json["pulse_info"] as? [String: Any])?["count"] as? Int ?? 0
            let validations = (json["validation"] as? [[String: Any]] ?? []).compactMap { $0["name"] as? String }
            let threat: ThreatLevel
            var note = ""
            if !validations.isEmpty {
                // OTX allowlist (e.g. popular domains, public DNS): pulses are mostly references, not detections
                threat = .clean
                note = "\nAllowlisted by OTX: \(validations.joined(separator: ", "))"
            } else if pulses > 10 {
                threat = .malicious
            } else if pulses > 5 {
                threat = .suspicious
            } else {
                threat = .unknown
                note = pulses == 0 ? "\nNo OTX pulses" : "\nFew pulses: review them manually"
            }
            await append(AnalysisResult(source: "AlienVault OTX", sourceIcon: "ant", threatLevel: threat, details: "Threat Pulses: \(pulses)\nCountry: \(json["country_name"] ?? "N/A")\(note)", link: link))
        } catch {
            await appendError(source: "AlienVault OTX", icon: "ant", error: error)
        }
    }
    
    private func queryURLhaus(_ value: String) async {
        guard let url = URL(string: "https://urlhaus-api.abuse.ch/v1/host/") else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        if !apiKeys.abuseChAuthKey.isEmpty { request.setValue(apiKeys.abuseChAuthKey, forHTTPHeaderField: "Auth-Key") }
        request.httpBody = formBody(["host": value])
        let link = "https://urlhaus.abuse.ch/host/\(value)/"
        
        do {
            let json = try await fetchJSON(request)
            let status = json["query_status"] as? String ?? ""
            switch status {
            case "ok":
                let urls = json["urls"] as? [[String: Any]] ?? []
                let count = Int("\(json["url_count"] ?? urls.count)") ?? urls.count
                let online = urls.filter { $0["url_status"] as? String == "online" }.count
                // Hosts with only historical (offline) URLs are often compromised or shared platforms
                let threat: ThreatLevel = online > 0 ? .malicious : .suspicious
                await append(AnalysisResult(source: "URLhaus", sourceIcon: "link.badge.plus", threatLevel: threat, details: "Malicious URLs: \(count)\nCurrently online: \(online)", link: link))
            case "no_results":
                await append(AnalysisResult(source: "URLhaus", sourceIcon: "link.badge.plus", threatLevel: .unknown, details: "Not listed in URLhaus (absence is not evidence of safety)"))
            default:
                throw APIStatusError(message: "query_status: \(status.isEmpty ? "unexpected response" : status)")
            }
        } catch {
            await appendError(source: "URLhaus", icon: "link.badge.plus", error: error, hint: apiKeys.abuseChAuthKey.isEmpty ? abuseChHint : nil)
        }
    }
}

class RedirectBlocker: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

// MARK: - Main View

struct IOCAnalyzerView: View {
    @StateObject private var analyzer = IOCAnalyzerService.shared
    @StateObject private var apiKeys = APIKeysManager.shared
    @ObservedObject private var localization = LocalizationManager.shared
    @ObservedObject private var hotKeys = HotKeyManager.shared
    
    @State private var input: String = ""
    @State private var showingAPISettings = false
    @State private var validationResult: ValidationResult = .empty
    @State private var selectedTab: Int = 0
    
    private var lang: AppLanguage { localization.currentLanguage }
    
    var body: some View {
        VStack(spacing: 0) {
            headerView
            Divider()
            
            // Tab Bar
            HStack(spacing: 0) {
                TabButton(title: L10n.get(.analyze, for: lang), icon: "magnifyingglass", isSelected: selectedTab == 0) {
                    selectedTab = 0
                }
                TabButton(title: L10n.get(.bulk, for: lang), icon: "list.bullet.rectangle", isSelected: selectedTab == 1) {
                    selectedTab = 1
                }
                TabButton(title: L10n.get(.email, for: lang), icon: "envelope.open", isSelected: selectedTab == 2) {
                    selectedTab = 2
                }
                TabButton(title: DashboardL10n.get(.dashboard, for: lang), icon: "chart.bar.fill", isSelected: selectedTab == 3) {
                    selectedTab = 3
                }
                TabButton(title: DashboardL10n.get(.history, for: lang), icon: "clock.arrow.circlepath", isSelected: selectedTab == 4) {
                    selectedTab = 4
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color(NSColor.controlBackgroundColor).opacity(0.5))
            
            Divider()
            
            // Tab Content
            switch selectedTab {
            case 0:
                analyzerTabContent
            case 1:
                BulkAnalysisView(lang: lang)
            case 2:
                EmailAnalysisView(lang: lang) { iocs in
                    BulkAnalysisModel.shared.load(iocs: iocs)
                    selectedTab = 1
                    BulkAnalysisModel.shared.start()
                }
            case 3:
                DashboardView()
            case 4:
                HistoryListView()
            default:
                analyzerTabContent
            }
            
            Divider()
            footerView
        }
        .background(Color(NSColor.windowBackgroundColor))
        .sheet(isPresented: $showingAPISettings) { APISettingsSheet(lang: lang) }
        .onChange(of: input) { newValue in
            // Remove newlines and validate
            let cleaned = newValue.replacingOccurrences(of: "\n", with: "").replacingOccurrences(of: "\r", with: "")
            if cleaned != newValue {
                input = cleaned
            }
            validationResult = InputValidator.validate(cleaned)
        }
        .onReceive(AnalyzerRouter.shared.$request) { request in
            guard let request = request else { return }
            DispatchQueue.main.async { AnalyzerRouter.shared.request = nil }
            handle(request)
        }
        .onAppear {
            // Fallback to the clipboard when nothing was handed over
            guard input.isEmpty, AnalyzerRouter.shared.request == nil,
                  let clip = NSPasteboard.general.string(forType: .string) else { return }
            let cleaned = sanitize(clip)
            if cleaned.count < 500, InputValidator.validate(cleaned).isValid {
                input = cleaned
                validationResult = InputValidator.validate(cleaned)
            }
        }
    }
    
    // MARK: - Analyzer Tab Content
    
    private var analyzerTabContent: some View {
        ScrollView {
            VStack(spacing: 20) {
                inputSection
                
                if let unshort = analyzer.unshortenerResult, unshort.redirectChain.count > 1 {
                    unshortenerView(unshort)
                }
                
                if analyzer.isAnalyzing {
                    ProgressView(value: analyzer.analysisProgress) {
                        Text(analyzer.currentTask).font(.caption).foregroundColor(.secondary)
                    }
                    .padding(16)
                    .background(Color(NSColor.controlBackgroundColor))
                    .cornerRadius(12)
                }
                
                if !analyzer.isAnalyzing && !analyzer.results.isEmpty {
                    verdictView
                }
                
                if !analyzer.results.isEmpty {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(L10n.get(.analysisResults, for: lang)).font(.headline)
                        ForEach(analyzer.results) { result in
                            ResultCard(result: result, lang: lang)
                        }
                    }
                }
            }
            .padding(20)
        }
    }
    
    private var headerView: some View {
        HStack(spacing: 12) {
            Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                .font(.title)
                .foregroundStyle(LinearGradient(colors: [.blue, .purple], startPoint: .topLeading, endPoint: .bottomTrailing))
            
            VStack(alignment: .leading, spacing: 2) {
                Text(L10n.get(.title, for: lang)).font(.title2).fontWeight(.bold)
                Text(L10n.get(.subtitle, for: lang)).font(.caption).foregroundColor(.secondary)
            }
            
            Spacer()
            
            Button { showingAPISettings = true } label: {
                HStack(spacing: 4) {
                    Image(systemName: "key.fill")
                    Text(L10n.get(.apiKeys, for: lang))
                }
                .font(.caption)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color.blue.opacity(0.1))
                .cornerRadius(6)
            }
            .buttonStyle(.plain)
        }
        .padding(20)
    }
    
    private var inputSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(L10n.get(.enterIOC, for: lang)).font(.headline)
                Spacer()
                if case .valid(let type) = validationResult {
                    Text("\(L10n.get(.detected, for: lang)): \(InputValidator.isURL(InputValidator.normalize(input)) ? "URL → " : "")\(type.displayName)")
                        .font(.caption2)
                        .foregroundColor(.blue)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color.blue.opacity(0.1))
                        .cornerRadius(6)
                }
            }
            
            HStack(spacing: 12) {
                TextField("IP, Domain, URL, Hash (MD5/SHA-1/SHA-256), Email, ASN", text: $input)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .onSubmit { startAnalysis() }
                
                if !input.isEmpty {
                    Button { input = "" } label: {
                        Image(systemName: "xmark.circle.fill").foregroundColor(.secondary)
                    }
                    .buttonStyle(.plain)
                }
                
                Button {
                    if let clip = NSPasteboard.general.string(forType: .string) {
                        let cleaned = clip
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                            .replacingOccurrences(of: "\n", with: "")
                            .replacingOccurrences(of: "\r", with: "")
                        input = cleaned
                        validationResult = InputValidator.validate(cleaned)
                    }
                } label: {
                    Image(systemName: "doc.on.clipboard").foregroundColor(.blue)
                }
                .buttonStyle(.plain)
                .help(L10n.get(.pasteClipboard, for: lang))
            }
            
            Button { startAnalysis() } label: {
                HStack {
                    if analyzer.isAnalyzing {
                        ProgressView().scaleEffect(0.7).frame(width: 16, height: 16)
                    } else {
                        Image(systemName: "magnifyingglass.circle.fill")
                    }
                    Text(analyzer.isAnalyzing ? L10n.get(.analyzing, for: lang) : L10n.get(.analyze, for: lang))
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .background(LinearGradient(colors: validationResult.isValid ? [.blue, .purple] : [.gray], startPoint: .leading, endPoint: .trailing))
                .foregroundColor(.white)
                .cornerRadius(10)
            }
            .buttonStyle(.plain)
            .disabled(!validationResult.isValid || analyzer.isAnalyzing)
            
            // API Status
            HStack(spacing: 16) {
                ForEach([("VirusTotal", apiKeys.virusTotalAPIKey), ("AbuseIPDB", apiKeys.abuseIPDBAPIKey), ("OTX", apiKeys.alienVaultOTXAPIKey), ("abuse.ch", apiKeys.abuseChAuthKey)], id: \.0) { name, key in
                    HStack(spacing: 4) {
                        Circle().fill(key.isEmpty ? Color.red : Color.green).frame(width: 8, height: 8)
                        Text(name).font(.caption).foregroundColor(.secondary)
                    }
                }
                HStack(spacing: 4) {
                    Circle().fill(Color.green).frame(width: 8, height: 8)
                    Text("Free APIs").font(.caption).foregroundColor(.secondary)
                }
                Spacer()
            }
            
            Label(L10n.get(.hotkeyHint, for: lang).replacingOccurrences(of: "{hotkey}", with: hotKeys.displayString), systemImage: "keyboard")
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(12)
    }
    
    private func unshortenerView(_ result: UnshortenerResult) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(systemName: "link.badge.plus").foregroundColor(.blue)
                Text(L10n.get(.urlRedirectChain, for: lang)).font(.headline)
            }
            
            ForEach(Array(result.redirectChain.enumerated()), id: \.offset) { index, url in
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: index < result.redirectChain.count - 1 ? "\(index + 1).circle.fill" : "flag.checkered")
                        .foregroundColor(index < result.redirectChain.count - 1 ? .blue : .green)
                    Text(url)
                        .font(.system(.caption, design: .monospaced))
                        .lineLimit(2)
                    Spacer()
                }
            }
        }
        .padding(16)
        .background(Color.blue.opacity(0.05))
        .cornerRadius(12)
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.blue.opacity(0.2), lineWidth: 1))
    }
    
    private var verdictView: some View {
        HStack(spacing: 16) {
            Image(systemName: analyzer.overallThreatLevel.icon)
                .font(.system(size: 48))
                .foregroundColor(analyzer.overallThreatLevel.color)
            
            VStack(alignment: .leading, spacing: 4) {
                Text(L10n.get(.overallVerdict, for: lang)).font(.caption).foregroundColor(.secondary)
                Text(analyzer.overallThreatLevel.name(for: lang))
                    .font(.title).fontWeight(.bold).foregroundColor(analyzer.overallThreatLevel.color)
                Text(sourcesSummary)
                    .font(.caption).foregroundColor(.secondary)
                if analyzer.overallThreatLevel == .unknown {
                    Text(L10n.get(.inconclusiveHint, for: lang))
                        .font(.caption2).foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let cachedAt = analyzer.cachedAt {
                    HStack(spacing: 6) {
                        Image(systemName: "clock.arrow.circlepath")
                        Text("\(L10n.get(.cachedResult, for: lang)) \(RelativeDateTimeFormatter().localizedString(for: cachedAt, relativeTo: Date()))")
                        Button(L10n.get(.refresh, for: lang)) {
                            let value = analyzer.analyzedValue
                            Task { await analyzer.analyzeIOC(value, useCache: false) }
                        }
                        .buttonStyle(.borderless)
                    }
                    .font(.caption2)
                    .foregroundColor(.secondary)
                }
            }
            Spacer()
        }
        .padding(20)
        .background(analyzer.overallThreatLevel.color.opacity(0.1))
        .cornerRadius(12)
        .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(analyzer.overallThreatLevel.color.opacity(0.3), lineWidth: 2))
    }
    
    private var sourcesSummary: String {
        let failed = analyzer.results.filter { $0.threatLevel == .error }.count
        var text = "\(analyzer.results.count - failed) \(L10n.get(.sourcesAnalyzed, for: lang))"
        if failed > 0 { text += " · \(failed) \(L10n.get(.sourcesFailed, for: lang))" }
        return text
    }
    
    private var footerView: some View {
        HStack {
            Text(L10n.get(.limitedRequests, for: lang)).font(.caption2).foregroundColor(.secondary)
            Spacer()
            Button(L10n.get(.clearResults, for: lang)) {
                analyzer.results.removeAll()
                analyzer.overallThreatLevel = .unknown
                analyzer.unshortenerResult = nil
            }
            .buttonStyle(.borderless)
            .disabled(analyzer.results.isEmpty)
        }
        .padding(16)
    }
    
    private func sanitize(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
    }
    
    private func handle(_ request: AnalyzerRouter.Request) {
        switch request.mode {
        case .single:
            let value = sanitize(request.text)
            let validation = InputValidator.validate(value)
            selectedTab = 0
            input = value
            validationResult = validation
            if request.autoRun, validation.isValid, !analyzer.isAnalyzing {
                Task { await analyzer.analyzeIOC(value) }
            }
        case .bulk:
            selectedTab = 1
            BulkAnalysisModel.shared.load(text: request.text)
        case .email:
            selectedTab = 2
            EmailAnalysisModel.shared.load(text: request.text, name: L10n.get(.pasteSource, for: lang))
        }
    }
    
    private func startAnalysis() {
        guard validationResult.isValid, !analyzer.isAnalyzing else { return }
        Task { await analyzer.analyzeIOC(input) }
    }
}

// MARK: - Result Card

struct ResultCard: View {
    let result: AnalysisResult
    let lang: AppLanguage
    @State private var isExpanded = true
    
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button { withAnimation { isExpanded.toggle() } } label: {
                HStack(spacing: 12) {
                    Image(systemName: result.sourceIcon)
                        .font(.title3)
                        .foregroundColor(result.threatLevel.color)
                        .frame(width: 24)
                    Text(result.source).font(.headline)
                    Spacer()
                    HStack(spacing: 4) {
                        Image(systemName: result.threatLevel.icon)
                        Text(result.threatLevel.name(for: lang))
                    }
                    .font(.caption).fontWeight(.semibold)
                    .foregroundColor(.white)
                    .padding(.horizontal, 10).padding(.vertical, 4)
                    .background(result.threatLevel.color)
                    .cornerRadius(6)
                    Image(systemName: isExpanded ? "chevron.up" : "chevron.down").foregroundColor(.secondary)
                }
                .padding(12)
            }
            .buttonStyle(.plain)
            
            if isExpanded {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    Text(result.details)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundColor(.secondary)
                    
                    if let link = result.link {
                        Button {
                            if let url = URL(string: link) { NSWorkspace.shared.open(url) }
                        } label: {
                            HStack {
                                Image(systemName: "arrow.up.right.square")
                                Text("\(L10n.get(.viewOn, for: lang)) \(result.source)")
                            }
                            .font(.caption).foregroundColor(.blue)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(10)
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(result.threatLevel.color.opacity(0.3), lineWidth: 1))
    }
}

// MARK: - API Settings Sheet

struct APISettingsSheet: View {
    let lang: AppLanguage
    @Environment(\.dismiss) private var dismiss
    @StateObject private var apiKeys = APIKeysManager.shared
    
    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(L10n.get(.apiKeysConfig, for: lang)).font(.title2).fontWeight(.bold)
                Spacer()
                Button { dismiss() } label: {
                    Image(systemName: "xmark.circle.fill").font(.title3).foregroundColor(.secondary)
                }
                .buttonStyle(.plain)
            }
            .padding(20)
            
            Divider()
            
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    HStack(spacing: 12) {
                        Image(systemName: "info.circle.fill").foregroundColor(.blue)
                        Text(L10n.get(.apiKeysInfo, for: lang)).font(.caption).foregroundColor(.secondary)
                    }
                    .padding(12)
                    .background(Color.blue.opacity(0.1))
                    .cornerRadius(8)
                    
                    APIKeyRow(title: "VirusTotal", desc: "500 \(L10n.get(.requestsDay, for: lang))", url: "https://www.virustotal.com/gui/join-us", icon: "shield.checkerboard", key: $apiKeys.virusTotalAPIKey, lang: lang)
                    APIKeyRow(title: "AbuseIPDB", desc: "1,000 \(L10n.get(.requestsDay, for: lang))", url: "https://www.abuseipdb.com/register", icon: "exclamationmark.shield", key: $apiKeys.abuseIPDBAPIKey, lang: lang)
                    APIKeyRow(title: "AlienVault OTX", desc: "10,000 \(L10n.get(.requestsDay, for: lang))", url: "https://otx.alienvault.com/api", icon: "ant", key: $apiKeys.alienVaultOTXAPIKey, lang: lang)
                    APIKeyRow(title: "abuse.ch", desc: L10n.get(.abuseChDesc, for: lang), url: "https://auth.abuse.ch/", icon: "ladybug", key: $apiKeys.abuseChAuthKey, lang: lang)
                    
                    VStack(alignment: .leading, spacing: 6) {
                        Toggle(L10n.get(.directResolution, for: lang), isOn: $apiKeys.allowDirectURLResolution)
                            .toggleStyle(.switch)
                            .font(.headline)
                        Text(L10n.get(.directResolutionDesc, for: lang))
                            .font(.caption).foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(16)
                    .background(Color.orange.opacity(0.08))
                    .cornerRadius(10)
                    
                    VStack(alignment: .leading, spacing: 8) {
                        Text(L10n.get(.freeAPIs, for: lang)).font(.headline)
                        HStack(spacing: 8) {
                            ForEach(["IPInfo", "Shodan InternetDB", "RDAP", "RIPEstat", "HackerTarget", "Google DNS"], id: \.self) { api in
                                Text(api).font(.caption2).padding(.horizontal, 8).padding(.vertical, 4).background(Color.green.opacity(0.1)).cornerRadius(4)
                            }
                        }
                    }
                    
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "hand.raised.fill").foregroundColor(.orange)
                        Text(L10n.get(.privacyNote, for: lang))
                            .font(.caption).foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(20)
            }
            
            Divider()
            
            HStack {
                Button(L10n.get(.clearCache, for: lang)) { AnalysisCache.shared.clear() }
                    .buttonStyle(.borderless)
                Spacer()
                Button(L10n.get(.done, for: lang)) { dismiss() }.buttonStyle(.borderedProminent)
            }
            .padding(16)
        }
        .frame(width: 580, height: 680)
    }
}

struct APIKeyRow: View {
    let title: String
    let desc: String
    let url: String
    let icon: String
    @Binding var key: String
    let lang: AppLanguage
    @State private var showKey = false
    
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: icon).foregroundColor(.blue)
                Text(title).font(.headline)
                Spacer()
                Circle().fill(key.isEmpty ? Color.red : Color.green).frame(width: 10, height: 10)
            }
            Text(desc).font(.caption).foregroundColor(.secondary)
            HStack(spacing: 8) {
                Group {
                    if showKey {
                        TextField("API Key", text: $key)
                    } else {
                        SecureField("API Key", text: $key)
                    }
                }
                .textFieldStyle(.roundedBorder)
                .font(.system(.body, design: .monospaced))
                
                Button { showKey.toggle() } label: {
                    Image(systemName: showKey ? "eye.slash" : "eye").foregroundColor(.secondary)
                }
                .buttonStyle(.plain)
                
                Button(L10n.get(.getKey, for: lang)) {
                    if let link = URL(string: url) { NSWorkspace.shared.open(link) }
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(16)
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(10)
    }
}

// MARK: - Tab Button

struct TabButton: View {
    let title: String
    let icon: String
    let isSelected: Bool
    let action: () -> Void
    
    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption)
                Text(title)
                    .font(.caption)
                    .fontWeight(isSelected ? .semibold : .regular)
            }
            .foregroundColor(isSelected ? .white : .primary)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(
                isSelected ?
                LinearGradient(colors: [.blue, .purple], startPoint: .leading, endPoint: .trailing) :
                LinearGradient(colors: [Color(NSColor.controlBackgroundColor)], startPoint: .leading, endPoint: .trailing)
            )
            .cornerRadius(8)
        }
        .buttonStyle(.plain)
    }
}

#Preview {
    IOCAnalyzerView().frame(width: 750, height: 700)
}
