from __future__ import annotations

import unittest
from urllib.parse import urlparse

from hexforge_lite.models import ScanContext
from hexforge_lite.modules.cookies import CookieFlagsModule


class CookieAttributeTests(unittest.TestCase):
    def findings(self, cookie, scheme="https"):
        url = f"{scheme}://fixture.example/"
        context = ScanContext(url, url, 200, {"Set-Cookie": cookie}, "", urlparse(url))
        return CookieFlagsModule().run(context)

    def test_cookie_value_cannot_impersonate_security_attributes(self):
        findings = self.findings("session=secure-httponly-samesite; Path=/")
        self.assertEqual(len(findings), 1)
        self.assertIn("Missing Secure, HttpOnly, SameSite in:", findings[0].evidence)

    def test_cookie_name_cannot_impersonate_security_attributes(self):
        findings = self.findings("secure_httponly_samesite=value")
        self.assertIn("Missing Secure, HttpOnly, SameSite in:", findings[0].evidence)

    def test_path_and_extension_attributes_cannot_impersonate_flags(self):
        findings = self.findings("id=123; Path=/secure/httponly/samesite; X-Secure=yes")
        self.assertIn("Missing Secure, HttpOnly, SameSite in:", findings[0].evidence)

    def test_complete_attributes_are_case_insensitive(self):
        self.assertEqual(self.findings("id=123; sEcUrE; hTtPoNlY; sAmEsItE=Lax"), [])

    def test_attribute_whitespace_is_accepted(self):
        self.assertEqual(self.findings("id=123;  Secure ; HttpOnly ; SameSite = Strict"), [])

    def test_only_missing_attribute_is_reported(self):
        findings = self.findings("id=secure; HttpOnly; SameSite=Lax")
        self.assertIn("Missing Secure in:", findings[0].evidence)

    def test_http_keeps_existing_secure_flag_policy(self):
        self.assertEqual(self.findings("id=123; HttpOnly; SameSite=Lax", "http"), [])


if __name__ == "__main__":
    unittest.main()
