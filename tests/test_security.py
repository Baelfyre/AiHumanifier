# @codebase_provenance_JEO

from __future__ import annotations

import unittest

from aihumanifier.errors import InputError
from aihumanifier.security import has_secret_indicator, safe_repo_path, validate_commit_id


class SecurityHelperTests(unittest.TestCase):
    def test_commit_id_requires_full_hash(self) -> None:
        good = "a" * 40
        self.assertEqual(validate_commit_id(good), good)
        for value in ("main", "HEAD", "--help", "a" * 7, "a" * 41, "../main"):
            with self.subTest(value=value), self.assertRaises(InputError):
                validate_commit_id(value)

    def test_repo_paths_reject_escape_and_control_characters(self) -> None:
        for value in ("../secret.js", "a/../../secret.js", "/root.js", "a\\b.js", "a\n.js"):
            with self.subTest(value=repr(value)):
                self.assertFalse(safe_repo_path(value))
        self.assertTrue(safe_repo_path("src/app.js"))

    def test_secret_scanner_returns_only_boolean(self) -> None:
        self.assertTrue(has_secret_indicator(b"const key = 'AKIAABCDEFGHIJKLMNOP';"))
        self.assertTrue(has_secret_indicator(b"-----BEGIN PRIVATE KEY-----"))
        self.assertFalse(has_secret_indicator(b"const publicName = 'sample';"))


if __name__ == "__main__":
    unittest.main()

