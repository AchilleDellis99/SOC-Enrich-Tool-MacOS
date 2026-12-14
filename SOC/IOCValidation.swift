//
//  IOCValidation.swift
//  SOC
//
//  IOC normalization (refang), type detection and lookup-value extraction.
//  Foundation-only: also compiled into the SOCTests unit-test target.
//

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Artifact Type

enum ArtifactType: String, Codable, CaseIterable {
    case ip
    case domain
    /// File hash: MD5, SHA-1 or SHA-256. The raw value stays "sha" so saved history keeps decoding.
    case sha
    case asn
    case mail

    var displayName: String {
        switch self {
        case .ip: return "IP"
        case .domain: return "Domain"
        case .sha: return "Hash"
        case .asn: return "ASN"
        case .mail: return "Email"
        }
    }
}

enum HashKind: String {
    case md5 = "MD5"
    case sha1 = "SHA-1"
    case sha256 = "SHA-256"
}

// MARK: - Validation Result

enum ValidationResult: Equatable {
    case valid(ArtifactType)
    case invalid(String)
    case empty

    var isValid: Bool {
        if case .valid = self { return true }
        return false
    }

    var errorMessage: String? {
        if case .invalid(let message) = self { return message }
        return nil
    }

    var detectedType: ArtifactType? {
        if case .valid(let type) = self { return type }
        return nil
    }
}

// MARK: - Input Validator

enum InputValidator {

    static let unrecognizedFormatMessage = "Unrecognized format. Expected IP, domain, URL, hash (MD5/SHA-1/SHA-256), email or ASN."

    // MARK: Normalization

    /// Undoes the common "defanging" conventions used in threat reports
    /// (hxxp://, evil[.]com, 1.2.3[.]4, user[@]domain, [:]).
    static func refang(_ input: String) -> String {
        var s = input
        let replacements: [(String, String)] = [
            ("hxxps://", "https://"), ("hxxp://", "http://"),
            ("hxxps[://]", "https://"), ("hxxp[://]", "http://"),
            ("[://]", "://"), ("[:]", ":"),
            ("[.]", "."), ("(.)", "."), ("{.}", "."),
            ("[dot]", "."), ("(dot)", "."), ("{dot}", "."),
            ("[@]", "@"), ("[at]", "@"), ("(at)", "@"), ("{at}", "@")
        ]
        for (defanged, fanged) in replacements {
            s = s.replacingOccurrences(of: defanged, with: fanged, options: .caseInsensitive)
        }
        return s
    }

    /// Makes an IOC safe to paste in tickets and reports (http -> hxxp, . -> [.], @ -> [@]).
    static func defang(_ input: String) -> String {
        var s = input
        for (scheme, defanged) in [("https://", "hxxps://"), ("http://", "hxxp://")] {
            if s.lowercased().hasPrefix(scheme) {
                s = defanged + s.dropFirst(scheme.count)
            }
        }
        return s.replacingOccurrences(of: ".", with: "[.]").replacingOccurrences(of: "@", with: "[@]")
    }

    /// Trims whitespace, strips wrapping quotes/brackets and refangs the input.
    static func normalize(_ input: String) -> String {
        var s = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let wrappers: [(Character, Character)] = [("\"", "\""), ("'", "'"), ("`", "`"), ("<", ">")]
        for (opening, closing) in wrappers where s.count >= 2 && s.first == opening && s.last == closing {
            s = String(s.dropFirst().dropLast())
        }
        s = refang(s).trimmingCharacters(in: .whitespacesAndNewlines)
        // Fully-qualified names ("example.com.") are the same domain.
        if s.hasSuffix(".") && !s.contains("/") {
            s = String(s.dropLast())
        }
        return s
    }

    // MARK: Validation

    static func validate(_ input: String) -> ValidationResult {
        let normalized = normalize(input)
        guard !normalized.isEmpty else { return .empty }
        if let type = detectType(normalized) {
            return .valid(type)
        }
        return .invalid(unrecognizedFormatMessage)
    }

    /// Detects the artifact type of an already normalized value.
    /// A URL is classified by its host (IP or domain).
    static func detectType(_ input: String) -> ArtifactType? {
        if isValidIP(input) { return .ip }
        if hashKind(input) != nil { return .sha }
        if isValidASN(input) { return .asn }
        if isValidEmail(input) { return .mail }
        if isURL(input), let host = host(fromURL: input) {
            if isValidIP(host) { return .ip }
            if isValidDomain(host) { return .domain }
            return nil
        }
        if isValidDomain(input) { return .domain }
        return nil
    }

    /// The value to send to a lookup service of the given type, derived from raw user input:
    /// URLs are reduced to their host, emails to their domain for MX/domain lookups,
    /// ASNs lose the "AS" prefix and hashes/domains are lowercased.
    static func lookupValue(for type: ArtifactType, from input: String) -> String {
        let value = normalize(input)
        switch type {
        case .ip:
            if isURL(value), let host = host(fromURL: value) { return host }
            return value
        case .domain, .mail:
            if isValidEmail(value), let domain = value.split(separator: "@").last {
                return String(domain).lowercased()
            }
            if isURL(value), let host = host(fromURL: value) { return host.lowercased() }
            return value.lowercased()
        case .sha:
            return value.lowercased()
        case .asn:
            return value.uppercased().hasPrefix("AS") ? String(value.dropFirst(2)) : value
        }
    }

    // MARK: IP

    static func isValidIP(_ input: String) -> Bool {
        isValidIPv4(input) || isValidIPv6(input)
    }

    static func isValidIPv4(_ input: String) -> Bool {
        let parts = input.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard (1...3).contains(part.count),
                  part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let value = Int(part), value <= 255 else { return false }
            return String(value) == part // rejects leading zeros such as "01"
        }
    }

    static func isValidIPv6(_ input: String) -> Bool {
        guard input.contains(":") else { return false }
        var address = in6_addr()
        return input.withCString { inet_pton(AF_INET6, $0, &address) } == 1
    }

    // MARK: Domain

    static func isValidDomain(_ input: String) -> Bool {
        let domain = input.lowercased()
        guard domain.count <= 253, domain.allSatisfy({ $0.isASCII }) else { return false }
        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, let tld = labels.last else { return false }

        let labelChars = Set("abcdefghijklmnopqrstuvwxyz0123456789-_")
        for label in labels {
            guard (1...63).contains(label.count),
                  label.allSatisfy({ labelChars.contains($0) }),
                  label.first != "-", label.last != "-" else { return false }
        }

        // TLD: letters only, or an IDN (punycode) TLD.
        let isAlphaTLD = tld.count >= 2 && tld.allSatisfy { $0.isLetter }
        let isPunycodeTLD = tld.hasPrefix("xn--") && tld.count > 4
        return isAlphaTLD || isPunycodeTLD
    }

    // MARK: URL

    static func isURL(_ input: String) -> Bool {
        if input.range(of: "^[a-zA-Z][a-zA-Z0-9+.-]*://", options: .regularExpression) != nil {
            return true
        }
        // Scheme-less URL such as "bit.ly/abc" or "1.2.3.4/path"
        guard let slash = input.firstIndex(of: "/"), slash != input.startIndex else { return false }
        let authority = String(input[..<slash])
        let hostPart = authority.split(separator: ":").first.map(String.init) ?? authority
        return isValidDomain(hostPart) || isValidIPv4(hostPart)
    }

    static func host(fromURL input: String) -> String? {
        let withScheme = input.contains("://") ? input : "http://\(input)"
        guard let host = URLComponents(string: withScheme)?.host, !host.isEmpty else { return nil }
        return host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    }

    // MARK: Hash

    static func hashKind(_ input: String) -> HashKind? {
        guard input.allSatisfy({ $0.isHexDigit }) else { return nil }
        switch input.count {
        case 32: return .md5
        case 40: return .sha1
        case 64: return .sha256
        default: return nil
        }
    }

    // MARK: ASN

    static func isValidASN(_ input: String) -> Bool {
        let upper = input.uppercased()
        let digits = upper.hasPrefix("AS") ? String(upper.dropFirst(2)) : upper
        guard !digits.isEmpty, digits.count <= 10,
              digits.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = UInt32(digits) else { return false }
        return value > 0
    }

    // MARK: Email

    static func isValidEmail(_ input: String) -> Bool {
        let parts = input.split(separator: "@", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, parts[0].count <= 64 else { return false }
        let localPattern = "^[A-Za-z0-9._%+-]+$"
        guard String(parts[0]).range(of: localPattern, options: .regularExpression) != nil else { return false }
        return isValidDomain(String(parts[1]))
    }

    // MARK: Batch

    static func validateBatch(_ input: String) -> [(String, ValidationResult)] {
        input.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .map { ($0, validate($0)) }
    }
}

// MARK: - Registrable Domain

extension InputValidator {
    /// Common multi-label public suffixes. Not a full Public Suffix List, but enough to
    /// query RDAP for the registered name instead of a subdomain.
    static let multiLabelSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.jp", "ne.jp", "or.jp", "co.nz", "org.nz", "co.za", "co.in", "co.kr", "co.il",
        "com.br", "com.cn", "com.mx", "com.ar", "com.tr", "com.sg", "com.hk", "com.tw", "com.my", "com.ua"
    ]

    /// "login.evil.example.co.uk" -> "example.co.uk"
    static func registrableDomain(_ domain: String) -> String {
        let labels = domain.lowercased().split(separator: ".").map(String.init)
        guard labels.count > 2 else { return labels.joined(separator: ".") }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        let take = multiLabelSuffixes.contains(lastTwo) ? 3 : 2
        return labels.suffix(take).joined(separator: ".")
    }
}

// MARK: - IOC Extraction

/// An IOC found in free text. `value` is refanged; URLs are kept whole.
struct ExtractedIOC: Hashable {
    let value: String
    let type: ArtifactType

    var isURL: Bool { InputValidator.isURL(value) }
}

/// Extracts IOCs from free text (emails, reports, logs), refanging and de-duplicating them.
enum IOCExtractor {

    /// Tokens such as "report.pdf" or "node.js" look like domains; ignore them unless they are part of a URL.
    static let fileExtensions: Set<String> = [
        "exe", "dll", "sys", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "lnk", "jar",
        "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "conf",
        "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf", "odt",
        "zip", "rar", "7z", "gz", "tar", "iso", "img", "dmg", "pkg",
        "png", "jpg", "jpeg", "gif", "bmp", "svg", "html", "htm", "php", "asp", "aspx", "jsp",
        "py", "rb", "pl", "swift", "java", "cpp", "h", "plist", "eml", "msg"
    ]

    private static let separators = CharacterSet.whitespacesAndNewlines
        .union(CharacterSet(charactersIn: "\"'<>()[]{}|,;`^"))
    private static let edgePunctuation = CharacterSet(charactersIn: ".,;:!?*")

    static func extract(from text: String, limit: Int = 500) -> [ExtractedIOC] {
        let refanged = InputValidator.refang(text)
        var seen = Set<String>()
        var found: [ExtractedIOC] = []

        for token in refanged.components(separatedBy: separators) where !token.isEmpty {
            guard let ioc = candidates(from: token).lazy.compactMap(classify).first else { continue }
            let key = "\(ioc.type.rawValue)|\(InputValidator.lookupValue(for: ioc.type, from: ioc.value))"
            if seen.insert(key).inserted {
                found.append(ioc)
                if found.count >= limit { break }
            }
        }
        return found
    }

    /// The token itself, then sub-parts for forms like "url=http://...", "sha256:<hash>" or "1.2.3.4:443".
    static func candidates(from token: String) -> [String] {
        var result: [String] = []
        func add(_ s: String) {
            let trimmed = s.trimmingCharacters(in: edgePunctuation)
            if !trimmed.isEmpty, !result.contains(trimmed) { result.append(trimmed) }
        }
        if let range = token.range(of: "://") {
            // Start the URL at its scheme ("href=https://..." -> "https://...")
            var start = range.lowerBound
            while start > token.startIndex {
                let previous = token.index(before: start)
                guard token[previous].isLetter else { break }
                start = previous
            }
            add(String(token[start...]))
            return result
        }
        add(token)
        if token.contains("=") { token.split(separator: "=").forEach { add(String($0)) } }
        if token.contains(":") { token.split(separator: ":").forEach { add(String($0)) } }
        return result
    }

    static func classify(_ candidate: String) -> ExtractedIOC? {
        guard candidate.count <= 2048 else { return nil }

        if candidate.contains("://") {
            guard let host = InputValidator.host(fromURL: candidate) else { return nil }
            if InputValidator.isValidIP(host) { return ExtractedIOC(value: candidate, type: .ip) }
            if InputValidator.isValidDomain(host) { return ExtractedIOC(value: candidate, type: .domain) }
            return nil
        }
        if InputValidator.isValidIP(candidate) { return ExtractedIOC(value: candidate, type: .ip) }
        if InputValidator.hashKind(candidate) != nil { return ExtractedIOC(value: candidate.lowercased(), type: .sha) }
        // Bare numbers are everywhere in text: only accept ASNs written with the "AS" prefix.
        if candidate.uppercased().hasPrefix("AS"), InputValidator.isValidASN(candidate) {
            return ExtractedIOC(value: candidate.uppercased(), type: .asn)
        }
        if InputValidator.isValidEmail(candidate) { return ExtractedIOC(value: candidate, type: .mail) }
        if InputValidator.isURL(candidate), let host = InputValidator.host(fromURL: candidate) {
            if InputValidator.isValidIP(host) { return ExtractedIOC(value: candidate, type: .ip) }
            if InputValidator.isValidDomain(host), !looksLikeFileName(host) { return ExtractedIOC(value: candidate, type: .domain) }
            return nil
        }
        if InputValidator.isValidDomain(candidate), !looksLikeFileName(candidate) {
            return ExtractedIOC(value: candidate.lowercased(), type: .domain)
        }
        return nil
    }

    static func looksLikeFileName(_ domain: String) -> Bool {
        guard let tld = domain.lowercased().split(separator: ".").last else { return false }
        return fileExtensions.contains(String(tld))
    }
}
