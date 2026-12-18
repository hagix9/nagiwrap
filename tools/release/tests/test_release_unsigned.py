#!/usr/bin/env python3
"""Focused tests for unsigned distribution mode in release tools.

These are release-tool tests (not product tests). They verify mode validation
and unsigned packaging without generating a full product candidate.
"""
import importlib.util
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REL = Path(__file__).resolve().parents[1]


def load_mod(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, REL / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


VERIFY = load_mod("verify_dist_unsigned_test", "verify_dist.py")


def write_unsigned_docs(dist: Path):
    (dist / "SOURCE-INFO.txt").write_text(
        "Nagiwrap distribution source and build information\n"
        "signature_algorithm: none (unsigned distribution)\n"
        "signature_key_kind: none (unsigned; no production or synthetic test signing key)\n"
        "signature_key_id: NONE\n"
        "signature_public_key_file: NONE\n"
        "signature_public_key_sha256: NONE\n"
        "distribution_authentication: SHA256SUMS integrity only (no signature)\n",
        encoding="utf-8")
    (dist / "DISTRIBUTION-README.txt").write_text(
        "This is an unsigned package. It contains no KEYS/ directory.\n"
        "SHA256SUMS is not cryptographically signed and does not by itself prove authenticity.\n",
        encoding="utf-8")
    (dist / "VERIFYING.txt").write_text(
        "This package is unsigned. It contains no minisign signature.\n"
        "No signature verification step\n"
        "not a cryptographic signature\n",
        encoding="utf-8")


def write_signed_docs(dist: Path):
    (dist / "SOURCE-INFO.txt").write_text(
        "signature_algorithm: minisign ED (Ed25519 + BLAKE2b-512 prehash)\n"
        "signature_key_kind: release key (authenticate out of band)\n",
        encoding="utf-8")
    (dist / "DISTRIBUTION-README.txt").write_text(
        "Detached minisign ED signature of SHA256SUMS\n", encoding="utf-8")
    (dist / "VERIFYING.txt").write_text(
        "This package is signed with a minisign ED (Ed25519 + BLAKE2b-512) signature.\n"
        "The package contains two detached signatures:\n"
        "  - SHA256SUMS.minisig signs SHA256SUMS inside this directory;\n",
        encoding="utf-8")


class UnsignedReleaseToolTests(unittest.TestCase):
    def test_pack_distribution_unsigned_mode(self):
        with tempfile.TemporaryDirectory(prefix="nagiwrap-unsigned-pack-") as td:
            tmp = Path(td)
            dist = tmp / "nagiwrap-0.1.0-linux-x86_64"
            dist.mkdir()
            (dist / "payload.txt").write_text("unsigned payload\n", encoding="utf-8")
            (dist / "SHA256SUMS").write_text("placeholder\n", encoding="utf-8")
            arch = tmp / "dist.tar.gz"
            p = subprocess.run(
                [sys.executable, str(REL / "pack_distribution.py"), "--unsigned",
                 "--dist", str(dist), "--archive", str(arch), "--epoch", "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            with tarfile.open(arch, "r:gz") as tf:
                names = [m.name for m in tf.getmembers()]
            self.assertIn("nagiwrap-0.1.0-linux-x86_64/SHA256SUMS", names)
            self.assertFalse(any(n.endswith(".minisig") for n in names))

            # Unsigned mode refuses signature/key/test-key material.
            (dist / "SHA256SUMS.minisig").write_text("signature\n", encoding="utf-8")
            p = subprocess.run(
                [sys.executable, str(REL / "pack_distribution.py"), "--unsigned",
                 "--dist", str(dist), "--archive", str(arch), "--epoch", "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(p.returncode, 0)
            (dist / "SHA256SUMS.minisig").unlink()

            (dist / "KEYS").mkdir()
            p = subprocess.run(
                [sys.executable, str(REL / "pack_distribution.py"), "--unsigned",
                 "--dist", str(dist), "--archive", str(arch), "--epoch", "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(p.returncode, 0)
            (dist / "KEYS").rmdir()

            (dist / "TEST-KEY-WARNING.txt").write_text("test warning\n", encoding="utf-8")
            p = subprocess.run(
                [sys.executable, str(REL / "pack_distribution.py"), "--unsigned",
                 "--dist", str(dist), "--archive", str(arch), "--epoch", "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(p.returncode, 0)
            (dist / "TEST-KEY-WARNING.txt").unlink()

            # Default (signed) mode refuses a directory without SHA256SUMS.minisig.
            p = subprocess.run(
                [sys.executable, str(REL / "pack_distribution.py"),
                 "--dist", str(dist), "--archive", str(arch), "--epoch", "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertNotEqual(p.returncode, 0)

    def test_make_dist_unsigned_argument_validation(self):
        with tempfile.TemporaryDirectory(prefix="nagiwrap-unsigned-make-") as td:
            tmp = Path(td)
            base = [sys.executable, str(REL / "make_dist.py"), "--binary", str(tmp / "bin"),
                    "--dist", str(tmp / "out"), "--commit", "0" * 40, "--epoch", "0"]
            for extra, expect in [
                (["--unsigned", "--pubkey", str(tmp / "pub")], "--unsigned cannot be combined"),
                (["--unsigned", "--synthetic-test-key"], "--unsigned cannot be combined"),
                ([], "--pubkey is required unless --unsigned"),
            ]:
                p = subprocess.run(base + extra, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn(expect, p.stderr)
                self.assertFalse((tmp / "out").exists())

    def test_verify_dist_signing_mode_checks(self):
        with tempfile.TemporaryDirectory(prefix="nagiwrap-unsigned-mode-") as td:
            tmp = Path(td)
            # Valid unsigned metadata passes unsigned mode and is rejected as signed.
            u = tmp / "unsigned"
            u.mkdir()
            write_unsigned_docs(u)
            VERIFY.check_signing_mode(u, True)
            with self.assertRaises(SystemExit):
                VERIFY.check_signing_mode(u, False)
            # Forbidden signature/key/warning artifacts are rejected in unsigned mode.
            (u / "KEYS").mkdir()
            with self.assertRaises(SystemExit):
                VERIFY.check_signing_mode(u, True)
            (u / "KEYS").rmdir()
            (u / "SHA256SUMS.minisig").write_text("sig\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                VERIFY.check_signing_mode(u, True)
            (u / "SHA256SUMS.minisig").unlink()
            (u / "stray.pub").write_text("pk\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                VERIFY.check_signing_mode(u, True)
            (u / "stray.pub").unlink()

            # Valid signed metadata passes signed mode and is rejected as unsigned.
            s = tmp / "signed"
            s.mkdir()
            write_signed_docs(s)
            (s / "KEYS").mkdir()
            (s / "SHA256SUMS.minisig").write_text("sig\n", encoding="utf-8")
            VERIFY.check_signing_mode(s, False)
            with self.assertRaises(SystemExit):
                VERIFY.check_signing_mode(s, True)
            # Signed metadata with unsigned docs is rejected in signed mode.
            (s / "VERIFYING.txt").write_text("This package is unsigned.\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                VERIFY.check_signing_mode(s, False)

    def test_verify_dist_cli_exposes_unsigned_flag(self):
        p = subprocess.run([sys.executable, str(REL / "verify_dist.py"), "--help"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("--unsigned", p.stdout)


if __name__ == "__main__":
    unittest.main()
