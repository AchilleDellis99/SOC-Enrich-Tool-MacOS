import XCTest
@testable import IOCValidation

final class RefangTests: XCTestCase {
    func testRefangCommonPatterns() {
        XCTAssertEqual(InputValidator.normalize("hxxps://evil[.]com/path"), "https://evil.com/path")
        XCTAssertEqual(InputValidator.normalize("hXXp://evil(.)com"), "http://evil.com")
        XCTAssertEqual(InputValidator.normalize("1.2.3[.]4"), "1.2.3.4")
        XCTAssertEqual(InputValidator.normalize("user[@]example[dot]com"), "user@example.com")
        XCTAssertEqual(InputValidator.normalize("  \"example.com\"  "), "example.com")
        XCTAssertEqual(InputValidator.normalize("example.com."), "example.com")
    }
}

final class DetectionTests: XCTestCase {
    private func type(_ s: String) -> ArtifactType? { InputValidator.validate(s).detectedType }

    func testIPs() {
        XCTAssertEqual(type("8.8.8.8"), .ip)
        XCTAssertEqual(type("2001:4860:4860::8888"), .ip)
        XCTAssertEqual(type("::1"), .ip)
        XCTAssertEqual(type("8.8.8[.]8"), .ip)
        XCTAssertNil(type("1.2.3.999"))
        XCTAssertNil(type("01.2.3.4"))
        XCTAssertNil(type("1.2.3"))
        XCTAssertNil(type("abc:def"))
    }

    func testHashes() {
        XCTAssertEqual(type(String(repeating: "a", count: 32)), .sha)
        XCTAssertEqual(type(String(repeating: "B", count: 40)), .sha)
        XCTAssertEqual(type(String(repeating: "0", count: 64)), .sha)
        XCTAssertEqual(InputValidator.hashKind(String(repeating: "a", count: 32)), .md5)
        XCTAssertEqual(InputValidator.hashKind(String(repeating: "a", count: 40)), .sha1)
        XCTAssertEqual(InputValidator.hashKind(String(repeating: "a", count: 64)), .sha256)
        XCTAssertNil(type(String(repeating: "g", count: 64)))
        XCTAssertNil(type(String(repeating: "a", count: 63)))
    }

    func testASN() {
        XCTAssertEqual(type("15169"), .asn)
        XCTAssertEqual(type("AS15169"), .asn)
        XCTAssertEqual(type("as20940"), .asn)
        XCTAssertNil(type("AS"))
        XCTAssertNil(type("0"))
        XCTAssertNil(type("99999999999"))
    }

    func testDomainsAndURLs() {
        XCTAssertEqual(type("example.com"), .domain)
        XCTAssertEqual(type("sub.example.co.uk"), .domain)
        XCTAssertEqual(type("xn--bcher-kva.example"), .domain)
        XCTAssertEqual(type("evil[.]com"), .domain)
        XCTAssertEqual(type("https://evil.com/login?x=1"), .domain)
        XCTAssertEqual(type("hxxp://evil[.]com/a"), .domain)
        XCTAssertEqual(type("bit.ly/abc123"), .domain)
        XCTAssertEqual(type("http://1.2.3.4:8080/payload"), .ip)
        XCTAssertNil(type("localhost"))
        XCTAssertNil(type("-bad.com"))
        XCTAssertNil(type("not a domain"))
    }

    func testEmail() {
        XCTAssertEqual(type("user@example.com"), .mail)
        XCTAssertEqual(type("user[@]example[.]com"), .mail)
        XCTAssertNil(type("user@localhost"))
    }

    func testEmptyInput() {
        XCTAssertEqual(InputValidator.validate("   "), .empty)
    }
}

final class LookupValueTests: XCTestCase {
    func testLookupValues() {
        XCTAssertEqual(InputValidator.lookupValue(for: .domain, from: "hxxps://Evil[.]COM/x"), "evil.com")
        XCTAssertEqual(InputValidator.lookupValue(for: .ip, from: "http://1.2.3.4:8080/p"), "1.2.3.4")
        XCTAssertEqual(InputValidator.lookupValue(for: .mail, from: "user@Example.it"), "example.it")
        XCTAssertEqual(InputValidator.lookupValue(for: .mail, from: "example.it"), "example.it")
        XCTAssertEqual(InputValidator.lookupValue(for: .asn, from: "AS15169"), "15169")
        XCTAssertEqual(InputValidator.lookupValue(for: .asn, from: "15169"), "15169")
        XCTAssertEqual(InputValidator.lookupValue(for: .sha, from: "ABCDEF" + String(repeating: "0", count: 26)),
                       "abcdef" + String(repeating: "0", count: 26))
    }

    func testURLDetection() {
        XCTAssertTrue(InputValidator.isURL("bit.ly/x"))
        XCTAssertTrue(InputValidator.isURL("https://a.com"))
        XCTAssertFalse(InputValidator.isURL("a.com"))
        XCTAssertFalse(InputValidator.isURL("/etc/passwd"))
    }
}
