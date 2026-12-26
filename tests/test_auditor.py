"""End-to-end positive, negative tamper, and CRC32 WAL healing tests for trishula-zig-auditor."""

from __future__ import annotations

import hashlib
import shutil
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from zig_auditor_cli import find_auditor_binary, run_auditor


def make_wal_frame(seq: int, payload: bytes) -> bytes:
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return b"TRW1" + struct.pack("<IIQ", len(payload), crc, seq) + payload + b"\n"


class ZigAuditorContractTests(unittest.TestCase):
    def test_clean_repo_scan_under_50ms(self) -> None:
        bin_path = find_auditor_binary()
        rc, report = run_auditor(["scan", str(Path(__file__).resolve().parent.parent / "zig_auditor_cli.py")], bin_path)
        self.assertEqual(rc, 0)
        self.assertTrue(report["passed"])
        self.assertEqual(report["violation_count"], 0)
        self.assertLess(report["elapsed_ms"], 50.0)
        self.assertRegex(report["sha256_receipt"], r"^[0-9a-f]{64}$")

    def test_negative_invariant_detections(self) -> None:
        bin_path = find_auditor_binary()
        tmp = Path(tempfile.mkdtemp(prefix="zig_audit_neg_"))
        try:
            aws_tok = "AKIA" + "IOSFODNN7EXAMPLE"
            (tmp / "bad.zig").write_text("pub fn f() void { @setFloatMode(.optimized); }\n", encoding="utf-8")
            (tmp / "bad.html").write_text(
                f'<a href="https://example.com" target="_blank">link</a>\n<script>x.innerHTML = "{aws_tok}";</script>\n',
                encoding="utf-8",
            )
            (tmp / "mcp_config.json").write_text('{"command": "python"}\n', encoding="utf-8")

            rc, report = run_auditor(["scan", str(tmp)], bin_path)
            self.assertEqual(rc, 1)
            self.assertFalse(report["passed"])
            rules = {v["rule"] for v in report["violations"]}
            self.assertTrue(
                {
                    "RULE_ZIG_FAST_MATH",
                    "RULE_TABNABBING_REL",
                    "RULE_UNSAFE_DOM_XSS",
                    "RULE_CREDENTIAL_LEAK",
                    "RULE_BARE_PYTHON_SHIM",
                }.issubset(rules)
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_wal_crc32_verification_and_torn_tail_healing(self) -> None:
        bin_path = find_auditor_binary()
        tmp = Path(tempfile.mkdtemp(prefix="zig_wal_test_"))
        try:
            wal_file = tmp / "ledger.wal"
            p1 = b'{"op":"append","v":1}'
            p2 = b'{"op":"commit","v":2}'
            clean_stream = make_wal_frame(1, p1) + make_wal_frame(2, p2)
            torn_tail = make_wal_frame(3, b'{"op":"crash_mid_write"}')[:-7]
            wal_file.write_bytes(clean_stream + torn_tail)

            rc_ro, rep_ro = run_auditor(["wal", str(wal_file)], bin_path)
            self.assertEqual(rc_ro, 1)
            self.assertFalse(rep_ro["passed"])
            self.assertEqual(rep_ro["corrupt_tail_bytes"], len(torn_tail))

            rc_heal, rep_heal = run_auditor(["wal", "--heal", str(wal_file)], bin_path)
            self.assertEqual(rc_heal, 0)
            self.assertTrue(rep_heal["passed"])
            self.assertTrue(rep_heal["healed"])
            self.assertEqual(rep_heal["valid_records"], 2)
            self.assertEqual(rep_heal["sha256_receipt"], hashlib.sha256(p1 + p2).hexdigest())
            self.assertEqual(wal_file.stat().st_size, len(clean_stream))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
