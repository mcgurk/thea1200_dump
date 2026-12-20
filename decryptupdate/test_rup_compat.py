"""Offline regression tests for RUP trailer and partial-manifest handling.

Uses synthetic entries and an encoded RSA message; no firmware, hardware,
NAND backup, or third-party packages are needed.
"""
import contextlib
import hashlib
import hmac
import io
import struct
import unittest

from dumprup import (
    DIGEST_INFO, PRODUCT, check_manifest, parse_entries, verify_signature,
)

KEY = b"synthetic test HMAC key"


def record(path, data):
    return (f"{hashlib.sha256(data).hexdigest()[:32]}."
            f"{struct.pack('<I', len(data)).hex()} {path}\n").encode()


def entry(path, data):
    name = path.encode() + b"\0"
    padded_name = name + b"\0" * (-len(name) % 4)
    padding = -len(data) % 4
    size = 20 + len(padded_name) + len(data) + padding
    return (struct.pack("<5I", size, 2, 2, len(name), padding)
            + padded_name + data + b"\0" * padding)


def payload(version, trailer, partial=False, bad_record=False, wrong_size=False):
    for extra in range(16):
        data = b"synthetic executable" + b"x" * extra
        files = {"/usr/bin/manhattan": data}
        if partial:
            files["/bin/e2fsck"] = b"synthetic fsck"
            files["/etc/init.d/S90e2fsck"] = b"synthetic script"
        checked = {"/usr/bin/manhattan": data + (b"!" if wrong_size else b"")}
        if not partial:
            checked = files
        if bad_record:
            checked["/missing"] = b"x"
        prefix = b"# synthetic manifest\n" + b"".join(
            record(path, content) for path, content in checked.items())
        manifest = prefix + record("/etc/manifest.dat", prefix)
        entries = entry("/etc/manifest.dat", manifest) + b"".join(
            entry(path, content) for path, content in files.items())
        signed = struct.pack("<4I", PRODUCT, version, 1 + len(files), 16) + entries
        if (len(signed) + trailer) % 16 == 0:
            return signed + b"T" * trailer, len(signed)
    raise AssertionError("could not construct block-aligned payload")


def encoded_signature(data):
    digest = hmac.new(KEY, data, hashlib.sha256).digest()
    body = DIGEST_INFO + digest
    return b"\x00\x01" + b"\xff" * (253 - len(body)) + b"\x00" + body


class CompatibilityTests(unittest.TestCase):
    def test_both_versions(self):
        for version, trailer, partial in [(1000003, 12, False), (1000005, 16, True)]:
            with self.subTest(version=version):
                plain, end = payload(version, trailer, partial=partial)
                sig = encoded_signature(plain[:end])
                self.assertEqual(verify_signature(plain, KEY, sig), end)
                files = parse_entries(plain, signed_end=end)
                self.assertEqual(set(files), set(parse_entries(plain)))
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    check_manifest(files)
                expected = {
                    "warning: no manifest record for /bin/e2fsck",
                    "warning: no manifest record for /etc/init.d/S90e2fsck",
                } if partial else set()
                self.assertEqual(set(stderr.getvalue().splitlines()), expected)

    def test_mutated_payload_and_signature(self):
        plain, end = payload(1000005, 16, partial=True)
        sig = encoded_signature(plain[:end])
        damaged = bytearray(plain)
        damaged[25] ^= 1
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            verify_signature(damaged, KEY, sig)
        # A digest-only comparison would miss this change in RSA padding.
        invalid = bytearray(sig)
        invalid[4] ^= 1
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            verify_signature(plain, KEY, invalid)

    def test_signed_boundary_must_match_entries(self):
        plain, end = payload(1000005, 16, partial=True)
        # Even a valid signature over a different boundary must not permit
        # unsigned file data or reinterpretation of the unsigned trailer.
        sig = encoded_signature(plain[:end + 4])
        boundary = verify_signature(plain, KEY, sig)
        with self.assertRaisesRegex(ValueError, "incomplete entry table"):
            parse_entries(plain, signed_end=boundary)

    def test_excess_trailer_rejected(self):
        plain, end = payload(1000005, 16, partial=True)
        with self.assertRaisesRegex(ValueError, "signature mismatch"):
            verify_signature(plain + b"x", KEY, encoded_signature(plain[:end]))

    def test_missing_manifest_entry_rejected(self):
        plain, end = payload(1000005, 16, partial=True, bad_record=True)
        with self.assertRaisesRegex(ValueError, "manifest references missing"):
            check_manifest(parse_entries(plain, signed_end=end))

    def test_manifest_size_still_checked(self):
        plain, end = payload(1000005, 16, partial=True, wrong_size=True)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "manifest size mismatch"):
                check_manifest(parse_entries(plain, signed_end=end))


if __name__ == "__main__":
    unittest.main()
