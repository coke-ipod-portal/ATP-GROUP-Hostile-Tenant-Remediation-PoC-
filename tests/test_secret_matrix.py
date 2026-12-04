"""G-005b: two-sided matrix for the secret-shaped string scanner.

Why this file exists
--------------------
tools/validate.py deliberately REMOVED a generic base64-shape rule (PB-0001)
because it matched legitimate camelCase identifiers and slash-joined registry
paths. The removal left a documented hole: only decodable-format secrets are
matched, and the comment in SECRET_PATTERNS promised that any future generic
rule must first show a fixture matrix in tests/.

That promise was never kept. G-005 was recorded FAILING against this file for
several turns while the file did not exist - an unverifiable red light, found by
V-078. This module builds the matrix so the scanner has a two-sided proof:

  - a planted real-shaped secret MUST produce a hit   (no silent false negative)
  - a planted legitimate identifier MUST NOT           (no loud false positive)

The second half is the one that matters. A redaction check that cries wolf gets
disabled by the next maintainer, and then the false negatives are permanent.

These tests exercise the scanner's PATTERNS directly rather than shelling out to
validate.py, so they stay fast and can assert on every pattern individually.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import validate  # noqa: E402


def scan_raw(line: str) -> list[str]:
    """Pattern matching only, allow markers ignored.

    The positive tests use this: a planted secret must match the PATTERN, and
    must not be able to pass the test by hiding behind an allow marker. The
    allow-marker behaviour is tested separately in MustNotMatchTest.
    """
    return [label for pat, label in validate.SECRET_PATTERNS if pat.search(line)]


def scan_line(line: str) -> list[str]:
    """Mirror of check_secrets' inner loop, for one line, markers respected."""
    low = line.lower()
    if any(m in low for m in validate.SECRET_ALLOW_MARKERS):
        return []
    return scan_raw(line)


def scan_text(text: str) -> list[str]:
    hits = []
    for line in text.splitlines():
        hits.extend(scan_line(line))
    return hits


class MustMatchTest(unittest.TestCase):
    """Positive side: a planted, correctly-shaped secret is never missed."""

    def test_jwt_triple_segment(self):
        # Assembled from parts so this file does not itself look like a leak.
        token = ".".join(["eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
                          "eyJ0aWQiOiJmYWtlLXRlbmFudC1pZCJ9",
                          "c2lnbmF0dXJlLWJ5dGVzLWdvLWhlcmU"])
        self.assertIn("JWT", scan_raw(f"fixture Bearer {token}"))

    def test_jwt_inside_a_json_value(self):
        token = ".".join(["eyJhbGciOiJub25lIn0", "eyJzdWIiOiJ4In0", "c2lnbmF0dXJlLWJ5dGVz"])
        self.assertIn("JWT", scan_raw(f'fixture {{"access_token":"{token}"}}'))

    def test_pem_private_key_header(self):
        self.assertIn("PRIVATE KEY", scan_raw("fixture -----BEGIN RSA PRIVATE KEY-----"))

    def test_ec_private_key_header(self):
        self.assertIn("PRIVATE KEY", scan_raw("fixture -----BEGIN EC PRIVATE KEY-----"))

    def test_aws_access_key(self):
        self.assertIn("AWS KEY", scan_raw("fixture AKIA" + "Q" * 16))

    def test_aws_temporary_key(self):
        self.assertIn("AWS KEY", scan_raw("fixture ASIA" + "Z" * 16))


class MustNotMatchTest(unittest.TestCase):
    """Negative side: legitimate project content is never flagged."""

    def test_camel_case_identifier(self):
        # The exact string that killed the old base64 rule (PB-0001).
        self.assertEqual(scan_line("isMdmEnrollmentDuringRegistrationDisabled"), [])

    def test_registry_path_with_guids(self):
        self.assertEqual(scan_line(
            r"HKLM:\SOFTWARE\Microsoft\Enrollments\{B3DE75DA-819C-4FD5-9F01-C3D49E8CBBD7}"), [])

    def test_long_lowercase_hex_sha256(self):
        self.assertEqual(scan_line("a" * 64), [])

    def test_normal_english_prose(self):
        self.assertEqual(scan_line(
            "The device was enrolled in a hostile tenant and must be remediated."), [])

    def test_short_eyj_prefix_is_not_a_jwt(self):
        # 'eyJ' alone is a JSON base64 prefix, not a token. Two segments is not
        # three; matching it would flag ordinary base64 config values.
        self.assertEqual(scan_raw("eyJhbGciOiJIUzI1NiJ9"), [])

    def test_dotted_version_string_is_not_a_jwt(self):
        self.assertEqual(scan_line("v1.2.3-build.456"), [])

    def test_allow_marker_suppresses(self):
        token = ".".join(["eyJhbGciOiJub25lIn0", "eyJzdWIiOiJ4In0", "c2lnbmF0dXJlLWJ5dGVz"])
        self.assertEqual(scan_line(f"synthetic fixture token {token}"), [])


class RealRepoCleanTest(unittest.TestCase):
    """The live repository must currently be free of decodable-format secrets."""

    def test_repo_has_no_hits(self):
        hits = []
        for p in validate.iter_text_files():
            text = validate.read_text(p)
            if text is None:
                continue
            hits.extend(f"{p.name}:{h}" for h in scan_text(text))
        self.assertEqual(hits, [], f"secret-shaped strings present: {hits[:5]}")

    def test_scanner_covers_ps1_files(self):
        # A scanner that skips .ps1 would miss the artefact that carries the risk.
        self.assertIn(".ps1", validate.SCAN_SUFFIXES)

    def test_allow_markers_are_not_overbroad(self):
        # 'fixture' as an allow marker is deliberate; a marker like 'e' or '.'
        # would silently disable the whole scan.
        for m in validate.SECRET_ALLOW_MARKERS:
            self.assertGreater(len(m), 3, f"allow marker {m!r} is too broad")


class PatternHygieneTest(unittest.TestCase):
    def test_every_pattern_compiles(self):
        for pat, label in validate.SECRET_PATTERNS:
            self.assertIsInstance(pat, re.Pattern)
            self.assertTrue(label)

    def test_no_generic_base64_rule_was_reintroduced(self):
        # PB-0001: the generic blob rule must not come back without a matrix.
        # This file IS the matrix, so re-adding it now requires updating these
        # tests - which is exactly the gate the original comment asked for.
        for pat, label in validate.SECRET_PATTERNS:
            self.assertNotIn("base64", label.lower())
            source = pat.pattern
            self.assertNotRegex(source, r"^\[A-Za-z0-9\+/=\]\{\d+,\}$",
                                "a bare base64 shape rule reappeared (PB-0001)")


if __name__ == "__main__":
    unittest.main()
