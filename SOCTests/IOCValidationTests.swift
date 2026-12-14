import XCTest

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

final class RegistrableDomainTests: XCTestCase {
    func testRegistrableDomain() {
        XCTAssertEqual(InputValidator.registrableDomain("login.evil.com"), "evil.com")
        XCTAssertEqual(InputValidator.registrableDomain("evil.com"), "evil.com")
        XCTAssertEqual(InputValidator.registrableDomain("a.b.example.co.uk"), "example.co.uk")
        XCTAssertEqual(InputValidator.registrableDomain("Shop.Example.COM.BR"), "example.com.br")
    }
}

final class ExtractorTests: XCTestCase {
    private let sampleHash = "44d88612fea8a8f36de82e1278abb02f"

    func testExtractsFromPhishingEmail() {
        let text = """
        From: "IT Support" <support[@]micros0ft-login[.]com>
        Please verify your account at hxxps://micros0ft-login[.]com/verify?id=1.
        Payload hosted on 185.220.101[.]4:8080, attachment invoice.pdf (md5: \(sampleHash)).
        C2: evil.example.net, infrastructure in AS20473. Call 15169 for help.
        """
        let iocs = IOCExtractor.extract(from: text)
        let values = Set(iocs.map { $0.value })

        XCTAssertTrue(values.contains("support@micros0ft-login.com"))
        XCTAssertTrue(values.contains("https://micros0ft-login.com/verify?id=1"))
        XCTAssertTrue(values.contains("185.220.101.4"))
        XCTAssertTrue(values.contains(sampleHash))
        XCTAssertTrue(values.contains("evil.example.net"))
        XCTAssertTrue(values.contains("AS20473"))
        XCTAssertFalse(values.contains("invoice.pdf"), "file names are not domains")
        XCTAssertFalse(values.contains("15169"), "bare numbers are not ASNs")
        XCTAssertEqual(iocs.first { $0.value == sampleHash }?.type, .sha)
        XCTAssertEqual(iocs.first { $0.value == "185.220.101.4" }?.type, .ip)
    }

    func testDeduplicatesByLookupValue() {
        let iocs = IOCExtractor.extract(from: "evil.com EVIL.com hxxp://evil[.]com/a evil[.]com.")
        XCTAssertEqual(iocs.count, 1)
        XCTAssertEqual(iocs.first?.type, .domain)
    }

    func testIgnoresProse() {
        XCTAssertTrue(IOCExtractor.extract(from: "Hello team, e.g. the U.S. report v1.2 is ready. Node.js rocks.").isEmpty)
    }

    func testURLInsideAttribute() {
        let iocs = IOCExtractor.extract(from: "<a href=\"hxxp://198.51.100.7/x.exe\">click</a>")
        XCTAssertEqual(iocs.map { $0.value }, ["http://198.51.100.7/x.exe"])
        XCTAssertEqual(iocs.first?.type, .ip)
    }

    func testLimit() {
        let text = (1...50).map { "host\($0).example.com" }.joined(separator: " ")
        XCTAssertEqual(IOCExtractor.extract(from: text, limit: 10).count, 10)
    }
}

final class DefangTests: XCTestCase {
    func testDefang() {
        XCTAssertEqual(InputValidator.defang("https://evil.com/a.exe"), "hxxps://evil[.]com/a[.]exe")
        XCTAssertEqual(InputValidator.defang("user@evil.com"), "user[@]evil[.]com")
        XCTAssertEqual(InputValidator.defang("1.2.3.4"), "1[.]2[.]3[.]4")
    }

    func testRoundTrip() {
        for value in ["https://evil.com/a.exe", "http://1.2.3.4:8080/x", "user@evil.com", "AS15169"] {
            XCTAssertEqual(InputValidator.refang(InputValidator.defang(value)), value)
        }
    }
}

final class EmailParserTests: XCTestCase {
    /// Phishing sample: brand display name, Reply-To elsewhere, SPF/DMARC fail, mismatched link,
    /// HTML in quoted-printable, a double-extension attachment in base64 ("hello").
    private let sample = """
    Received: from mx.victim.example (mx.victim.example [10.0.0.5])\r
    \tby mailstore.victim.example with LMTP; Mon, 14 Dec 2026 10:00:05 +0000\r
    Received: from mail.paypa1-secure.com (unknown [185.220.101.4])\r
    \tby mx.victim.example with ESMTPS id abc123; Mon, 14 Dec 2026 10:00:00 +0000\r
    Authentication-Results: mx.victim.example; spf=fail smtp.mailfrom=paypa1-secure.com;\r
    \tdkim=none; dmarc=fail header.from=paypa1-secure.com\r
    From: =?utf-8?B?UGF5UGFsIFNlcnZpY2U=?= <service@paypa1-secure.com>\r
    Reply-To: support@collector.example.net\r
    Return-Path: <bounce@paypa1-secure.com>\r
    To: victim@victim.example\r
    Subject: Urgent: verify your account\r
    Date: Mon, 14 Dec 2026 10:00:00 +0000\r
    Message-ID: <abc@paypa1-secure.com>\r
    MIME-Version: 1.0\r
    Content-Type: multipart/mixed; boundary="XYZ"\r
    \r
    This is a multi-part message.\r
    --XYZ\r
    Content-Type: text/html; charset=utf-8\r
    Content-Transfer-Encoding: quoted-printable\r
    \r
    <p>Dear customer,</p><a href=3D"https://login.paypa1-secure.com/verify?id=3D1">https://www.paypal.=\r
    com/signin</a>\r
    --XYZ\r
    Content-Type: application/octet-stream; name="invoice.pdf.exe"\r
    Content-Disposition: attachment; filename="invoice.pdf.exe"\r
    Content-Transfer-Encoding: base64\r
    \r
    aGVsbG8=\r
    --XYZ--\r
    """

    func testHeadersAndAuthentication() {
        let report = EmailParser.parse(text: sample)
        XCTAssertEqual(report.subject, "Urgent: verify your account")
        XCTAssertEqual(report.from?.name, "PayPal Service")
        XCTAssertEqual(report.from?.address, "service@paypa1-secure.com")
        XCTAssertEqual(report.replyTo?.address, "support@collector.example.net")
        XCTAssertEqual(report.returnPath, "bounce@paypa1-secure.com")
        XCTAssertEqual(report.auth.spf, .fail)
        XCTAssertEqual(report.auth.dkim, .none)
        XCTAssertEqual(report.auth.dmarc, .fail)
    }

    func testReceivedPathAndOriginatingIP() {
        let report = EmailParser.parse(text: sample)
        XCTAssertEqual(report.received.count, 2)
        XCTAssertEqual(report.received.first?.from, "mail.paypa1-secure.com")
        XCTAssertEqual(report.received.first?.ip, "185.220.101.4")
        XCTAssertEqual(report.originatingIP, "185.220.101.4", "private hops are skipped")
    }

    func testAttachmentHash() {
        let report = EmailParser.parse(text: sample)
        XCTAssertEqual(report.attachments.count, 1)
        XCTAssertEqual(report.attachments.first?.filename, "invoice.pdf.exe")
        XCTAssertEqual(report.attachments.first?.size, 5)
        XCTAssertEqual(report.attachments.first?.sha256, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    }

    func testLinksAndSignals() {
        let report = EmailParser.parse(text: sample)
        let link = report.links.first { $0.url.contains("login.paypa1-secure.com") }
        XCTAssertNotNil(link)
        XCTAssertEqual(link?.mismatched, true, "text shows paypal.com but opens paypa1-secure.com")

        let titles = Set(report.signals.map { $0.title })
        XCTAssertTrue(titles.contains("SPF fail"))
        XCTAssertTrue(titles.contains("DMARC fail"))
        XCTAssertTrue(titles.contains("Reply-To differs from sender"))
        XCTAssertTrue(titles.contains("Display name impersonation"))
        XCTAssertTrue(titles.contains("Link text does not match destination"))
        XCTAssertTrue(titles.contains("Double extension attachment"))
        XCTAssertTrue(titles.contains("Pressure wording in subject"))
        XCTAssertEqual(report.risk, .high)
    }

    func testIOCsForBulk() {
        let report = EmailParser.parse(text: sample)
        let values = report.iocs.map { $0.value }
        XCTAssertEqual(values.first, "185.220.101.4", "originating IP comes first")
        XCTAssertTrue(values.contains("service@paypa1-secure.com"))
        XCTAssertTrue(values.contains("paypa1-secure.com"))
        XCTAssertTrue(values.contains("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"))
        XCTAssertFalse(values.contains("10.0.0.5"), "private IPs are not IOCs")
    }

    func testLooksLikeRawEmail() {
        XCTAssertTrue(EmailParser.looksLikeRawEmail(sample))
        XCTAssertFalse(EmailParser.looksLikeRawEmail("evil.com 1.2.3.4"))
    }

    func testCleanMessageHasNoHighSignals() {
        let clean = """
        Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\r
        From: Alice <alice@example.org>\r
        Subject: Lunch\r
        \r
        See you at noon.\r
        """
        let report = EmailParser.parse(text: clean)
        XCTAssertLessThan(report.risk, .medium)
        XCTAssertTrue(report.attachments.isEmpty)
    }

    func testQuotedPrintableAndParameters() {
        XCTAssertEqual(String(data: EmailParser.decodeQuotedPrintable("caf=C3=A9 =\nbar"), encoding: .utf8), "café bar")
        let parsed = EmailParser.parseParameters("attachment; filename*=utf-8''fattura%20marzo.zip")
        XCTAssertEqual(parsed.main, "attachment")
        XCTAssertEqual(parsed.params["filename"], "fattura marzo.zip")
    }
}
