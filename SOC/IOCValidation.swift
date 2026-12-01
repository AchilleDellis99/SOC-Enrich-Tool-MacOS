//
//  IOCValidation.swift
//  SOC
//
//  IOC normalization (refang), type detection and lookup-value extraction.
//  Foundation-only so it can be unit tested with `swift test`.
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
