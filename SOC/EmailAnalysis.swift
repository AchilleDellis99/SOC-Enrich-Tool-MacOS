//
//  EmailAnalysis.swift
//  SOC
//
//  Parses a raw email (.eml / "show original") and builds a phishing triage report:
//  authentication results, Received path, links, attachment hashes, phishing signals
//  and the IOCs to send to bulk analysis.
//  Foundation-only: also compiled into the SOCTests unit-test target.
//

import Foundation
import CryptoKit

// MARK: - Model

struct EmailAddress: Equatable {
    let name: String
    let address: String

    var domain: String {
        address.split(separator: "@").last.map { String($0).lowercased() } ?? ""
    }

    var display: String {
        name.isEmpty ? address : "\(name) <\(address)>"
    }
}

struct EmailAttachment: Identifiable {
    let id = UUID()
    let filename: String
    let contentType: String
    let size: Int
    let sha256: String
}

struct ReceivedHop: Identifiable {
    let id = UUID()
    let from: String
    let ip: String?
    let by: String
    let date: String
}

enum AuthResult: String {
    case pass, fail, softfail, neutral, none, temperror, permerror, missing

    init(token: String) {
        switch token.lowercased() {
        case "pass", "bestguesspass": self = .pass
        case "fail", "hardfail": self = .fail
        case "softfail": self = .softfail
        case "none": self = .none
        case "temperror": self = .temperror
        case "permerror": self = .permerror
        default: self = .neutral
        }
    }
}

struct AuthSummary {
    var spf: AuthResult = .missing
    var dkim: AuthResult = .missing
    var dmarc: AuthResult = .missing
}

enum SignalSeverity: Int, Comparable {
    case info = 0, low, medium, high

    static func < (lhs: SignalSeverity, rhs: SignalSeverity) -> Bool { lhs.rawValue < rhs.rawValue }
}

struct EmailSignal: Identifiable {
    let id = UUID()
    let severity: SignalSeverity
    let title: String
    let detail: String
}

struct EmailLink: Identifiable {
    let id = UUID()
    let url: String
    let text: String?
    let mismatched: Bool
}

struct EmailReport {
    var subject = ""
    var from: EmailAddress?
    var replyTo: EmailAddress?
    var returnPath: String?
    var to: [String] = []
    var date = ""
    var messageID = ""
    var auth = AuthSummary()
    /// Received hops, origin first.
    var received: [ReceivedHop] = []
    var originatingIP: String?
    var links: [EmailLink] = []
    var attachments: [EmailAttachment] = []
    var signals: [EmailSignal] = []
    var iocs: [ExtractedIOC] = []

    /// Highest signal severity; `.info` means no red flag was found.
    var risk: SignalSeverity {
        signals.map { $0.severity }.max() ?? .info
    }

    /// Markdown triage note with defanged values, ready for a ticket.
    func markdown() -> String {
        var lines: [String] = ["# Email Triage Report", ""]
        lines.append("- **Subject:** \(subject.isEmpty ? "(none)" : subject)")
        lines.append("- **From:** \(from.map { InputValidator.defang($0.display) } ?? "(missing)")")
        if let replyTo = replyTo { lines.append("- **Reply-To:** \(InputValidator.defang(replyTo.display))") }
        if let returnPath = returnPath { lines.append("- **Return-Path:** \(InputValidator.defang(returnPath))") }
        if !date.isEmpty { lines.append("- **Date:** \(date)") }
        if let ip = originatingIP { lines.append("- **Originating IP:** \(InputValidator.defang(ip))") }
        lines.append("- **SPF / DKIM / DMARC:** \(auth.spf.rawValue) / \(auth.dkim.rawValue) / \(auth.dmarc.rawValue)")
        lines.append("")
        lines.append("## Signals")
        for signal in signals.sorted(by: { $0.severity > $1.severity }) {
            lines.append("- [\(String(describing: signal.severity).uppercased())] **\(signal.title)**: \(InputValidator.defang(signal.detail))")
        }
        if !received.isEmpty {
            lines.append("")
            lines.append("## Received path (origin first)")
            for (index, hop) in received.enumerated() {
                let ip = hop.ip.map { " [\(InputValidator.defang($0))]" } ?? ""
                lines.append("\(index + 1). \(InputValidator.defang(hop.from))\(ip) → \(InputValidator.defang(hop.by)) — \(hop.date)")
            }
        }
        if !attachments.isEmpty {
            lines.append("")
            lines.append("## Attachments")
            for attachment in attachments {
                lines.append("- `\(attachment.filename)` (\(attachment.contentType), \(attachment.size) bytes) SHA-256 `\(attachment.sha256)`")
            }
        }
        if !links.isEmpty {
            lines.append("")
            lines.append("## Links")
            for link in links.prefix(30) {
                lines.append("- \(link.mismatched ? "⚠️ " : "")`\(InputValidator.defang(link.url))`")
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }
}

// MARK: - Parser

enum EmailParser {

    private struct Part {
        var headers: [(name: String, value: String)]
        var body: String

        func header(_ name: String) -> String? {
            headers.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
        }

        func allHeaders(named name: String) -> [String] {
            headers.filter { $0.name.caseInsensitiveCompare(name) == .orderedSame }.map { $0.value }
        }
    }

    /// True when pasted text looks like a raw message with headers (e.g. Gmail "Show original").
    static func looksLikeRawEmail(_ text: String) -> Bool {
        let head = "\n" + text.prefix(30_000).lowercased().replacingOccurrences(of: "\r\n", with: "\n")
        let markers = ["\nreceived:", "\nfrom:", "\nsubject:", "\nmessage-id:", "\ndate:", "\nmime-version:", "\nreturn-path:"]
        return markers.filter { head.contains($0) }.count >= 3
    }

    static func parse(data: Data) -> EmailReport {
        if let text = String(data: data, encoding: .utf8) {
            return parse(text: text, encoding: .utf8)
        }
        // ISO Latin 1 maps every byte, so binary 8-bit parts survive the round trip.
        return parse(text: String(data: data, encoding: .isoLatin1) ?? "", encoding: .isoLatin1)
    }

    static func parse(text raw: String, encoding: String.Encoding = .utf8) -> EmailReport {
        let text = raw.replacingOccurrences(of: "\r\n", with: "\n")
        let root = parsePart(text)
        var report = EmailReport()

        // Headers
        report.subject = decodeEncodedWords(root.header("Subject") ?? "")
        report.from = root.header("From").map { parseAddress(decodeEncodedWords($0)) }
        report.replyTo = root.header("Reply-To").map { parseAddress(decodeEncodedWords($0)) }
        if let returnPath = root.header("Return-Path") {
            let cleaned = returnPath.trimmingCharacters(in: CharacterSet(charactersIn: "<> "))
            report.returnPath = cleaned.isEmpty ? nil : cleaned
        }
        report.to = (root.header("To") ?? "")
            .split(separator: ",")
            .map { decodeEncodedWords($0.trimmingCharacters(in: .whitespaces)) }
            .filter { !$0.isEmpty }
        report.date = root.header("Date") ?? ""
        report.messageID = root.header("Message-ID") ?? ""
        report.auth = parseAuthentication(root)
        report.received = root.allHeaders(named: "Received").reversed().map(parseReceived)
        report.originatingIP = originatingIP(root, hops: report.received)

        // Body parts and attachments
        var plainBodies: [String] = []
        var htmlBodies: [String] = []
        var attachments: [EmailAttachment] = []
        walk(root, encoding: encoding, plain: &plainBodies, html: &htmlBodies, attachments: &attachments)
        report.attachments = attachments
        report.links = extractLinks(plain: plainBodies, html: htmlBodies)

        report.signals = signals(for: report)
        report.iocs = iocs(for: report, plain: plainBodies, html: htmlBodies)
        return report
    }

    // MARK: Structure

    private static func parsePart(_ text: String) -> Part {
        if text.hasPrefix("\n") {
            return Part(headers: [], body: String(text.dropFirst()))
        }
        let split = text.range(of: "\n\n")
        let headerBlock = split.map { String(text[..<$0.lowerBound]) } ?? text
        let body = split.map { String(text[$0.upperBound...]) } ?? ""

        var headers: [(name: String, value: String)] = []
        for line in headerBlock.split(separator: "\n", omittingEmptySubsequences: false) {
            if let first = line.first, first == " " || first == "\t", !headers.isEmpty {
                headers[headers.count - 1].value += " " + line.trimmingCharacters(in: .whitespaces)
            } else if let colon = line.firstIndex(of: ":") {
                let name = line[..<colon].trimmingCharacters(in: .whitespaces)
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if !name.isEmpty, !name.contains(" ") {
                    headers.append((name: name, value: value))
                }
            }
        }
        return Part(headers: headers, body: body)
    }

    /// "text/html; charset=utf-8; name=\"a.html\"" -> ("text/html", ["charset": "utf-8", "name": "a.html"])
    static func parseParameters(_ value: String) -> (main: String, params: [String: String]) {
        var pieces = value.split(separator: ";", omittingEmptySubsequences: true).map { $0.trimmingCharacters(in: .whitespaces) }
        let main = pieces.isEmpty ? "" : pieces.removeFirst().lowercased()
        var params: [String: String] = [:]
        for piece in pieces {
            guard let eq = piece.firstIndex(of: "=") else { continue }
            let key = piece[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            var val = piece[piece.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if val.hasPrefix("\""), val.hasSuffix("\""), val.count >= 2 { val = String(val.dropFirst().dropLast()) }
            if key.hasSuffix("*") {
                // RFC 2231: filename*=utf-8''na%20me.pdf
                let plain = String(key.dropLast())
                let encoded = val.components(separatedBy: "''").last ?? val
                params[plain] = encoded.removingPercentEncoding ?? encoded
            } else if params[key] == nil {
                params[key] = val
            }
        }
        return (main, params)
    }

    private static func walk(_ part: Part, encoding: String.Encoding,
                             plain: inout [String], html: inout [String], attachments: inout [EmailAttachment]) {
        let contentType = parseParameters(part.header("Content-Type") ?? "text/plain")
        let disposition = parseParameters(part.header("Content-Disposition") ?? "")

        if contentType.main.hasPrefix("multipart/"), let boundary = contentType.params["boundary"], !boundary.isEmpty {
            for child in splitMultipart(part.body, boundary: boundary) {
                walk(child, encoding: encoding, plain: &plain, html: &html, attachments: &attachments)
            }
            return
        }

        let data = decodeBody(part.body, transferEncoding: part.header("Content-Transfer-Encoding"), encoding: encoding)
        let filename = (disposition.params["filename"] ?? contentType.params["name"]).map { decodeEncodedWords($0) }

        if filename != nil || disposition.main == "attachment" {
            let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            attachments.append(EmailAttachment(
                filename: filename ?? "unnamed",
                contentType: contentType.main.isEmpty ? "application/octet-stream" : contentType.main,
                size: data.count,
                sha256: digest))
            return
        }

        let charset = contentType.params["charset"].map(stringEncoding(forCharset:)) ?? encoding
        let text = String(data: data, encoding: charset) ?? String(data: data, encoding: .isoLatin1) ?? ""
        if contentType.main == "text/html" {
            html.append(text)
        } else if contentType.main.isEmpty || contentType.main == "text/plain" {
            plain.append(text)
        }
    }

    private static func splitMultipart(_ body: String, boundary: String) -> [Part] {
        var chunks = body.components(separatedBy: "--" + boundary)
        guard chunks.count > 1 else { return [] }
        chunks.removeFirst() // preamble
        var parts: [Part] = []
        for chunk in chunks {
            if chunk.hasPrefix("--") { break } // closing delimiter
            var content = chunk
            // Rest of the delimiter line (transport padding), then the part itself
            if let newline = content.firstIndex(of: "\n") {
                content = String(content[content.index(after: newline)...])
            }
            if content.hasSuffix("\n") { content.removeLast() }
            parts.append(parsePart(content))
        }
        return parts
    }

    private static func decodeBody(_ body: String, transferEncoding: String?, encoding: String.Encoding) -> Data {
        switch (transferEncoding ?? "").lowercased().trimmingCharacters(in: .whitespaces) {
        case "base64":
            let compact = body.components(separatedBy: .whitespacesAndNewlines).joined()
            return Data(base64Encoded: compact, options: .ignoreUnknownCharacters) ?? Data()
        case "quoted-printable":
            return decodeQuotedPrintable(body)
        default:
            return body.data(using: encoding) ?? Data(body.utf8)
        }
    }

    static func decodeQuotedPrintable(_ text: String) -> Data {
        var bytes: [UInt8] = []
        let lines = text.components(separatedBy: "\n")
        for (index, line) in lines.enumerated() {
            var chars = Array(line.utf8)
            var softBreak = false
            if chars.last == UInt8(ascii: "=") {
                softBreak = true
                chars.removeLast()
            }
            var i = 0
            while i < chars.count {
                if chars[i] == UInt8(ascii: "="), i + 2 < chars.count,
                   let hex = String(bytes: chars[(i + 1)...(i + 2)], encoding: .ascii),
                   let value = UInt8(hex, radix: 16) {
                    bytes.append(value)
                    i += 3
                } else {
                    bytes.append(chars[i])
                    i += 1
                }
            }
            if !softBreak && index < lines.count - 1 {
                bytes.append(UInt8(ascii: "\n"))
            }
        }
        return Data(bytes)
    }

    // MARK: Header values

    /// Decodes RFC 2047 encoded words: =?utf-8?B?...?= and =?iso-8859-1?Q?...?=
    static func decodeEncodedWords(_ value: String) -> String {
        let joined = value.replacingOccurrences(of: "\\?=\\s+=\\?", with: "?==?", options: .regularExpression)
        guard let regex = try? NSRegularExpression(pattern: "=\\?([^?]+)\\?([bBqQ])\\?([^?]*)\\?=") else { return value }
        let result = NSMutableString(string: joined)
        let source = joined as NSString
        let matches = regex.matches(in: joined, range: NSRange(location: 0, length: source.length))
        // Replace from the end so earlier ranges stay valid.
        for match in matches.reversed() {
            let charset = stringEncoding(forCharset: source.substring(with: match.range(at: 1)))
            let mode = source.substring(with: match.range(at: 2)).lowercased()
            let payload = source.substring(with: match.range(at: 3))
            let data: Data?
            if mode == "b" {
                data = Data(base64Encoded: payload, options: .ignoreUnknownCharacters)
            } else {
                data = decodeQuotedPrintable(payload.replacingOccurrences(of: "_", with: " "))
            }
            if let data = data, let decoded = String(data: data, encoding: charset) {
                result.replaceCharacters(in: match.range, with: decoded)
            }
        }
        return result as String
    }

    static func stringEncoding(forCharset name: String) -> String.Encoding {
        let cfEncoding = CFStringConvertIANACharSetNameToEncoding(name.trimmingCharacters(in: .whitespaces) as CFString)
        guard cfEncoding != kCFStringEncodingInvalidId else { return .utf8 }
        return String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(cfEncoding))
    }

    /// "\"PayPal Service\" <service@paypa1.com>" -> name "PayPal Service", address "service@paypa1.com"
    static func parseAddress(_ value: String) -> EmailAddress {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        if let open = trimmed.lastIndex(of: "<"), let close = trimmed.lastIndex(of: ">"), open < close {
            let address = String(trimmed[trimmed.index(after: open)..<close]).trimmingCharacters(in: .whitespaces)
            let name = String(trimmed[..<open])
                .trimmingCharacters(in: .whitespaces)
                .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            return EmailAddress(name: name, address: address)
        }
        return EmailAddress(name: "", address: trimmed)
    }

    private static func parseAuthentication(_ root: Part) -> AuthSummary {
        var summary = AuthSummary()
        // The topmost Authentication-Results header is added by the receiving server.
        let results = root.allHeaders(named: "Authentication-Results").first ?? root.allHeaders(named: "ARC-Authentication-Results").first ?? ""
        if let regex = try? NSRegularExpression(pattern: "\\b(spf|dkim|dmarc)\\s*=\\s*([a-zA-Z]+)", options: .caseInsensitive) {
            for match in regex.matches(in: results, range: NSRange(results.startIndex..., in: results)) {
                guard let methodRange = Range(match.range(at: 1), in: results),
                      let valueRange = Range(match.range(at: 2), in: results) else { continue }
                let result = AuthResult(token: String(results[valueRange]))
                switch results[methodRange].lowercased() {
                case "spf" where summary.spf == .missing: summary.spf = result
                case "dkim" where summary.dkim == .missing: summary.dkim = result
                case "dmarc" where summary.dmarc == .missing: summary.dmarc = result
                default: break
                }
            }
        }
        if summary.spf == .missing, let receivedSPF = root.header("Received-SPF"),
           let token = receivedSPF.split(separator: " ").first {
            summary.spf = AuthResult(token: String(token))
        }
        return summary
    }

    private static func parseReceived(_ value: String) -> ReceivedHop {
        func firstGroup(_ pattern: String) -> String? {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: .caseInsensitive),
                  let match = regex.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)),
                  let range = Range(match.range(at: 1), in: value) else { return nil }
            return String(value[range])
        }
        let date = value.components(separatedBy: ";").last.map { $0.trimmingCharacters(in: .whitespaces) } ?? ""
        let from = firstGroup("\\bfrom\\s+([^\\s;()]+)") ?? "unknown"
        let by = firstGroup("\\bby\\s+([^\\s;()]+)") ?? "unknown"

        // The connecting IP is the one the receiving server recorded in brackets in the "from" clause.
        let fromClause = value.components(separatedBy: " by ").first ?? value
        var ip: String?
        if let regex = try? NSRegularExpression(pattern: "\\[(?:IPv6:)?([0-9a-fA-F:.]+)\\]") {
            for match in regex.matches(in: fromClause, range: NSRange(fromClause.startIndex..., in: fromClause)) {
                if let range = Range(match.range(at: 1), in: fromClause), InputValidator.isValidIP(String(fromClause[range])) {
                    ip = String(fromClause[range])
                    break
                }
            }
        }
        if ip == nil, let regex = try? NSRegularExpression(pattern: "\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b") {
            for match in regex.matches(in: fromClause, range: NSRange(fromClause.startIndex..., in: fromClause)) {
                if let range = Range(match.range(at: 1), in: fromClause), InputValidator.isValidIPv4(String(fromClause[range])) {
                    ip = String(fromClause[range])
                    break
                }
            }
        }
        return ReceivedHop(from: from, ip: ip, by: by, date: date)
    }

    private static func originatingIP(_ root: Part, hops: [ReceivedHop]) -> String? {
        for name in ["X-Originating-IP", "X-Sender-IP", "X-Real-IP"] {
            if let value = root.header(name) {
                let ip = value.trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
                if InputValidator.isValidIP(ip), !isPrivateIP(ip) { return ip }
            }
        }
        return hops.compactMap { $0.ip }.first { !isPrivateIP($0) }
    }

    static func isPrivateIP(_ ip: String) -> Bool {
        if InputValidator.isValidIPv4(ip) {
            let o = ip.split(separator: ".").compactMap { Int($0) }
            guard o.count == 4 else { return true }
            return o[0] == 10 || o[0] == 127 || o[0] == 0
                || (o[0] == 172 && (16...31).contains(o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 100 && (64...127).contains(o[1]))
        }
        let lower = ip.lowercased()
        return lower == "::1" || lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("fe80")
    }

    // MARK: Links

    private static func extractLinks(plain: [String], html: [String]) -> [EmailLink] {
        var links: [EmailLink] = []
        var seen = Set<String>()

        let anchorPattern = "<a\\s[^>]*?href\\s*=\\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>"
        if let regex = try? NSRegularExpression(pattern: anchorPattern, options: [.caseInsensitive, .dotMatchesLineSeparators]) {
            for body in html {
                for match in regex.matches(in: body, range: NSRange(body.startIndex..., in: body)) {
                    guard let hrefRange = Range(match.range(at: 1), in: body),
                          let textRange = Range(match.range(at: 2), in: body) else { continue }
                    let href = decodeEntities(String(body[hrefRange])).trimmingCharacters(in: .whitespaces)
                    guard href.lowercased().hasPrefix("http"), seen.insert(href).inserted else { continue }
                    let text = decodeEntities(stripTags(String(body[textRange])))
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    links.append(EmailLink(url: href, text: text.isEmpty ? nil : text, mismatched: isMismatched(href: href, text: text)))
                }
            }
        }

        let texts = plain + html.map { decodeEntities(stripTags($0)) }
        for text in texts {
            for ioc in IOCExtractor.extract(from: text) where ioc.value.contains("://") {
                if seen.insert(ioc.value).inserted {
                    links.append(EmailLink(url: ioc.value, text: nil, mismatched: false))
                }
            }
        }
        return links
    }

    /// Visible text that looks like a URL/domain but points somewhere else.
    private static func isMismatched(href: String, text: String) -> Bool {
        let candidate = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !candidate.contains(" "), candidate.contains("."),
              let hrefHost = InputValidator.host(fromURL: href) else { return false }
        let textHost = InputValidator.host(fromURL: candidate) ?? candidate
        guard InputValidator.isValidDomain(textHost) || InputValidator.isValidIP(textHost) else { return false }
        return InputValidator.registrableDomain(textHost) != InputValidator.registrableDomain(hrefHost)
    }

    private static func stripTags(_ html: String) -> String {
        html.replacingOccurrences(of: "<[^>]+>", with: " ", options: .regularExpression)
    }

    private static func decodeEntities(_ text: String) -> String {
        [("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#39;", "'"), ("&#x27;", "'"), ("&nbsp;", " ")]
            .reduce(text) { $0.replacingOccurrences(of: $1.0, with: $1.1) }
    }

    // MARK: Signals

    static let brands = [
        "paypal", "microsoft", "office365", "outlook", "apple", "icloud", "amazon", "google", "gmail",
        "netflix", "dhl", "fedex", "posteitaliane", "poste", "intesa", "unicredit", "bancoposta",
        "docusign", "adobe", "dropbox", "linkedin", "facebook", "instagram", "whatsapp", "inps",
        "agenziaentrate", "nexi", "aruba", "binance", "coinbase", "wetransfer", "sharepoint", "onedrive"
    ]

    static let dangerousExtensions: Set<String> = [
        "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk",
        "msi", "jar", "one", "html", "htm", "shtml", "svg", "docm", "xlsm", "pptm", "xll", "iso", "img", "vhd", "vhdx"
    ]

    static let archiveExtensions: Set<String> = ["zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj"]

    static let shorteners: Set<String> = [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly", "t.ly", "shorturl.at", "tiny.cc"
    ]

    private static func signals(for report: EmailReport) -> [EmailSignal] {
        var signals: [EmailSignal] = []
        let fromDomain = report.from.map { InputValidator.registrableDomain($0.domain) } ?? ""

        // Authentication
        let auth = report.auth
        if auth.spf == .missing && auth.dkim == .missing && auth.dmarc == .missing {
            signals.append(EmailSignal(severity: .info, title: "No authentication results",
                                       detail: "The message has no Authentication-Results header. Export the original from the recipient's mailbox to see SPF/DKIM/DMARC."))
        } else {
            for (name, result) in [("SPF", auth.spf), ("DKIM", auth.dkim), ("DMARC", auth.dmarc)] {
                switch result {
                case .fail, .permerror:
                    signals.append(EmailSignal(severity: .high, title: "\(name) \(result.rawValue)", detail: "The sender failed \(name) verification."))
                case .softfail:
                    signals.append(EmailSignal(severity: .medium, title: "\(name) softfail", detail: "The sending server is not authorized by the domain's SPF policy."))
                case .none, .missing, .neutral, .temperror:
                    signals.append(EmailSignal(severity: .low, title: "\(name) \(result.rawValue)", detail: "\(name) did not pass."))
                case .pass:
                    break
                }
            }
        }

        // Reply-To / Return-Path
        if let replyTo = report.replyTo, !fromDomain.isEmpty {
            let replyDomain = InputValidator.registrableDomain(replyTo.domain)
            if !replyDomain.isEmpty, replyDomain != fromDomain {
                signals.append(EmailSignal(severity: .medium, title: "Reply-To differs from sender",
                                           detail: "Replies go to \(replyTo.address), not to \(fromDomain)."))
            }
        }
        if let returnPath = report.returnPath, !fromDomain.isEmpty {
            let bounceDomain = InputValidator.registrableDomain(EmailAddress(name: "", address: returnPath).domain)
            if !bounceDomain.isEmpty, bounceDomain != fromDomain {
                signals.append(EmailSignal(severity: .low, title: "Return-Path differs from sender",
                                           detail: "Bounces go to \(bounceDomain) (common for mailing services, suspicious otherwise)."))
            }
        }

        // Display name impersonation
        if let from = report.from, !from.name.isEmpty {
            let name = from.name.lowercased()
            let compactName = name.filter { $0.isLetter || $0.isNumber }
            let compactDomain = fromDomain.filter { $0.isLetter || $0.isNumber }
            if let brand = brands.first(where: { compactName.contains($0) }), !compactDomain.contains(brand) {
                signals.append(EmailSignal(severity: .high, title: "Display name impersonation",
                                           detail: "The display name mentions \"\(brand)\" but the message comes from \(from.domain)."))
            }
            if let embedded = IOCExtractor.extract(from: from.name).first(where: { $0.type == .mail }),
               embedded.value.lowercased() != from.address.lowercased() {
                signals.append(EmailSignal(severity: .high, title: "Spoofed address in display name",
                                           detail: "The display name shows \(embedded.value) but the real sender is \(from.address)."))
            }
        }

        // Links
        let mismatched = report.links.filter { $0.mismatched }
        if let first = mismatched.first {
            signals.append(EmailSignal(severity: .high, title: "Link text does not match destination",
                                       detail: "\(mismatched.count) link(s) show one address but open another, e.g. \"\(first.text ?? "")\" → \(first.url)"))
        }
        let ipLinks = report.links.filter { link in InputValidator.host(fromURL: link.url).map(InputValidator.isValidIP) ?? false }
        if let first = ipLinks.first {
            signals.append(EmailSignal(severity: .medium, title: "Link to a raw IP address", detail: first.url))
        }
        let shortLinks = report.links.filter { link in
            guard let host = InputValidator.host(fromURL: link.url)?.lowercased() else { return false }
            return shorteners.contains(host)
        }
        if let first = shortLinks.first {
            signals.append(EmailSignal(severity: .low, title: "Shortened link", detail: first.url))
        }

        // Attachments
        for attachment in report.attachments {
            let parts = attachment.filename.lowercased().split(separator: ".").map(String.init)
            guard let ext = parts.last, parts.count > 1 else { continue }
            if parts.count > 2, !dangerousExtensions.contains(parts[parts.count - 2]),
               dangerousExtensions.contains(ext) {
                signals.append(EmailSignal(severity: .high, title: "Double extension attachment",
                                           detail: "\(attachment.filename) hides an executable/script extension."))
            } else if dangerousExtensions.contains(ext) {
                signals.append(EmailSignal(severity: .high, title: "Dangerous attachment type",
                                           detail: "\(attachment.filename) (.\(ext)) can run code or host a phishing page."))
            } else if archiveExtensions.contains(ext) {
                signals.append(EmailSignal(severity: .medium, title: "Archive attachment",
                                           detail: "\(attachment.filename): archives are often used to bypass filters."))
            }
        }

        // Subject pressure
        let urgency = ["urgent", "verify", "suspended", "password", "invoice", "payment", "unusual sign-in", "action required",
                       "urgente", "verifica", "sospes", "fattura", "pagamento", "scadenza", "bloccat"]
        let subject = report.subject.lowercased()
        if let word = urgency.first(where: { subject.contains($0) }) {
            signals.append(EmailSignal(severity: .low, title: "Pressure wording in subject", detail: "Subject contains \"\(word)\"."))
        }

        return signals
    }

    // MARK: IOCs

    private static func iocs(for report: EmailReport, plain: [String], html: [String]) -> [ExtractedIOC] {
        var result: [ExtractedIOC] = []
        var seen = Set<String>()
        func add(_ ioc: ExtractedIOC?) {
            guard let ioc = ioc else { return }
            let key = "\(ioc.type.rawValue)|\(InputValidator.lookupValue(for: ioc.type, from: ioc.value))"
            if seen.insert(key).inserted { result.append(ioc) }
        }

        if let ip = report.originatingIP { add(ExtractedIOC(value: ip, type: .ip)) }
        if let from = report.from, InputValidator.isValidEmail(from.address) {
            add(ExtractedIOC(value: from.address, type: .mail))
            add(ExtractedIOC(value: from.domain, type: .domain))
        }
        if let replyTo = report.replyTo, InputValidator.isValidEmail(replyTo.address) {
            add(ExtractedIOC(value: replyTo.domain, type: .domain))
        }
        for attachment in report.attachments {
            add(ExtractedIOC(value: attachment.sha256, type: .sha))
        }
        for link in report.links {
            add(IOCExtractor.classify(link.url))
        }
        let texts = plain + html.map { decodeEntities(stripTags($0)) }
        for text in texts {
            IOCExtractor.extract(from: text).forEach { add($0) }
        }
        return result
    }
}
