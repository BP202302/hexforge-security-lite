from __future__ import annotations

import unittest
from datetime import datetime, timezone

from hexforge_lite.intel import compliance, grade
from hexforge_lite.intel.csp import analyze_csp, parse_policy
from hexforge_lite.intel.dns_email import analyze_dmarc, analyze_dns, analyze_spf, registrable_domain
from hexforge_lite.intel.fingerprint import fingerprint, known_issues
from hexforge_lite.intel.tls_deep import parse_hsts


def ids(checks):
    return {c["id"] for c in checks}


class CspTests(unittest.TestCase):
    def test_unsafe_inline_without_nonce_is_high(self):
        r = analyze_csp({"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}, "", "https://a.test/")
        self.assertIn("CSP-UNSAFE-INLINE", ids(r["checks"]))
        self.assertEqual([c for c in r["checks"] if c["id"] == "CSP-UNSAFE-INLINE"][0]["severity"], "high")

    def test_nonce_neutralises_unsafe_inline(self):
        r = analyze_csp({"Content-Security-Policy": "script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic'; object-src 'none'; base-uri 'none'"}, "", "https://a.test/")
        self.assertNotIn("CSP-UNSAFE-INLINE", ids(r["checks"]))
        self.assertNotIn("CSP-OBJECT-SRC", ids(r["checks"]))

    def test_bypass_hosts_and_wildcards(self):
        r = analyze_csp({"Content-Security-Policy": "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https:"}, "", "https://a.test/")
        self.assertIn("CSP-BYPASS-HOST", ids(r["checks"]))
        self.assertIn("CSP-WILDCARD-SCRIPT", ids(r["checks"]))

    def test_report_only_is_not_enforced_and_capped(self):
        r = analyze_csp({"Content-Security-Policy-Report-Only": "default-src 'self'"}, "", "https://a.test/")
        self.assertFalse(r["enforced"])
        self.assertLessEqual(r["score"], 35)

    def test_meta_policy_is_read(self):
        html = '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
        r = analyze_csp({}, html, "https://a.test/")
        self.assertEqual(r["source"], "meta")

    def test_repeated_directive_keeps_first(self):
        self.assertEqual(parse_policy("script-src 'self'; script-src *")["script-src"], ["'self'"])

    def test_suggested_policy_lists_observed_hosts(self):
        html = ('<script src="https://cdn.example.com/a.js"></script><script>x()</script>'
                '<link rel="stylesheet" href="https://fonts.googleapis.com/css"><img src="/a.png"><form action="https://pay.example.com/go"></form>')
        s = analyze_csp({}, html, "https://a.test/")["suggested"]
        self.assertIn("https://cdn.example.com", s["policy"])
        self.assertIn("'nonce-{RANDOM}'", s["policy"])
        self.assertIn("form-action 'self' https://pay.example.com", s["policy"])
        self.assertIn("object-src 'none'", s["policy"])


class DnsTests(unittest.TestCase):
    def test_spf_parsing(self):
        spf = analyze_spf(["v=spf1 include:_spf.google.com include:mailgun.org mx ~all", "google-site-verification=x"])
        self.assertEqual(spf["all"], "~all")
        self.assertEqual(spf["lookups"], 3)

    def test_dmarc_parsing(self):
        d = analyze_dmarc(["v=DMARC1; p=none; pct=50; rua=mailto:a@b.c"])
        self.assertEqual((d["policy"], d["pct"]), ("none", 50))

    def test_registrable_domain(self):
        self.assertEqual(registrable_domain("www.shop.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("api.hexforgeai.dev"), "hexforgeai.dev")

    def test_analyze_with_fake_resolver(self):
        zone = {
            ("example.test", "TXT"): ['"v=spf1 +all"'],
            ("example.test", "MX"): ["10 mx.example.test."],
            ("_dmarc.example.test", "TXT"): ['"v=DMARC1; p=none"'],
            ("www.example.test", "A"): ["192.0.2.1"],
        }
        codes = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}

        def resolve(name, rtype):
            return {"Status": 0, "AD": False, "Answer": [{"type": codes[rtype], "data": d} for d in zone.get((name, rtype), [])]}

        r = analyze_dns("www.example.test", resolve)
        found = ids(r["issues"])
        self.assertIn("DNS-SPF-PASS-ALL", found)
        self.assertIn("DNS-DMARC-NONE", found)
        self.assertIn("DNS-CAA-MISSING", found)
        self.assertIn("DNS-DKIM-UNSEEN", found)

    def test_unreachable_dns_is_reported_not_guessed(self):
        r = analyze_dns("example.test", lambda n, t: {"Status": -1})
        self.assertFalse(r["available"])
        self.assertEqual(r["issues"], [])


class FingerprintTests(unittest.TestCase):
    def test_versions_and_cves(self):
        html = ('<meta name="generator" content="WordPress 6.4.2">'
                '<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>'
                '<script src="/js/bootstrap.min.js"></script>')
        r = fingerprint({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3", "CF-RAY": "x"}, html, "https://a.test/",
                        fetch=lambda url: "/*!\n  * Bootstrap v4.1.0 (https://getbootstrap.com/)" if "bootstrap" in url else "")
        tech = {t["name"]: t for t in r["technologies"]}
        self.assertEqual(tech["nginx"]["version"], "1.18.0")
        self.assertEqual(tech["WordPress"]["version"], "6.4.2")
        self.assertEqual(tech["jQuery"]["version"], "3.4.1")
        self.assertIn("CVE-2020-11022", tech["jQuery"]["vulns"][0]["ids"] + tech["jQuery"]["vulns"][-1]["ids"])
        self.assertEqual(tech["Bootstrap"]["version"], "4.1.0")
        self.assertTrue(tech["Bootstrap"]["vulns"])
        self.assertTrue(tech["PHP"]["eol"])
        self.assertIn("Cloudflare", tech)

    def test_version_ranges(self):
        self.assertEqual(known_issues("jQuery", "3.5.1"), ([], []))
        self.assertTrue(known_issues("Lodash", "4.17.20")[0])
        self.assertFalse(known_issues("Bootstrap", "4.6.2")[0])
        self.assertFalse(known_issues("Underscore.js", "1.13.6")[0])


class GradeTests(unittest.TestCase):
    def test_hsts(self):
        self.assertTrue(parse_hsts("max-age=63072000; includeSubDomains; preload")["preload_ready"])
        self.assertFalse(parse_hsts("max-age=300")["preload_ready"])

    def test_high_finding_caps_grade(self):
        findings = [{"module": "tech_stack", "severity": "high"}]
        g = grade(findings, {"csp": {"score": 100}, "dns": {"available": True}})
        self.assertIn(g["grade"][0], "CDF")

    def test_owasp_mapping(self):
        c = compliance.classify({"id": "HF-CSP-UNSAFE-INLINE", "module": "csp_evaluator"})
        self.assertEqual((c["owasp_id"], c["cwe"]), ("A03", "CWE-79"))
        rows = compliance.summarize([{**c, "severity": "high"}])
        self.assertEqual(len(rows), 10)


if __name__ == "__main__":
    unittest.main()


class TargetGuardTests(unittest.TestCase):
    def test_blocks_private_and_internal(self):
        from hexforge_lite.utils.target_guard import check_target
        fake_public = lambda h, p: [(0, 0, 0, "", ("93.184.216.34", 0))]
        fake_private = lambda h, p: [(0, 0, 0, "", ("10.0.0.5", 0))]
        self.assertIsNotNone(check_target("http://127.0.0.1:8000/", fake_public))
        self.assertIsNotNone(check_target("http://169.254.169.254/latest/", fake_public))
        self.assertIsNotNone(check_target("http://[::1]/", fake_public))
        self.assertIsNotNone(check_target("https://localhost/", fake_public))
        self.assertIsNotNone(check_target("https://db.internal/", fake_public))
        self.assertIsNotNone(check_target("https://sneaky.example/", fake_private))
        self.assertIsNone(check_target("https://example.com/", fake_public))
