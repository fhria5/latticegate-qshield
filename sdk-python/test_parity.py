"""Self-test for latticegate-sdk (Python): vault dataset (40 samples),
SSE split restore, and literal-alias edge. No network, synthetic data
only. Run: python3 ./test_parity.py   (from sdk-python/)
"""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from latticegate import (  # noqa: E402
    ClientVault,
    CustomPattern,
    SseRehydrator,
    count_aliases,
    pre_masked_headers,
)

DATASET = json.loads(
    (Path(__file__).parent / "test" / "vault.json").read_text()
)
CUSTOM = [CustomPattern("EMP", re.compile(r"EMP-\d{5}"))]


class VaultDatasetTest(unittest.TestCase):
    def test_recall_type_roundtrip(self):
        masked_expected = total_expected = 0
        violations = 0
        type_ok = type_total = 0
        rt_ok = rt_checked = 0
        mismatches = []
        for s in DATASET:
            v = ClientVault(custom_patterns=CUSTOM)
            r = v.mask(s["text"])
            for e in s["expected"]:
                total_expected += 1
                if e["value"] not in r.masked:
                    masked_expected += 1
                type_total += 1
                got = next((x for x in r.entities if x.value == e["value"]), None)
                if got is not None and got.type == e["type"]:
                    type_ok += 1
                else:
                    mismatches.append(
                        f"{s['id']}: {e['value']} -> "
                        f"{got.type if got else 'MISSED'} (expected {e['type']})"
                    )
            for bad in s["must_not_mask"]:
                if bad not in r.masked:
                    violations += 1
            restored, _ = v.restore(r.masked)
            rt_checked += 1
            if restored == s["text"]:
                rt_ok += 1
            for e in s["expected"]:
                alias = next((x.alias for x in r.entities if x.value == e["value"]), None)
                if alias is None:
                    continue
                occ = s["text"].count(e["value"])
                self.assertEqual(r.masked.count(alias), occ, s["id"])
        self.assertEqual((masked_expected, total_expected), (40, 40))
        self.assertEqual(violations, 0)
        self.assertEqual(type_ok, 40, f"{type_ok}/{type_total} {mismatches}")
        self.assertEqual(rt_ok, 40, f"{rt_ok}/{rt_checked}")

    def test_sse_every_two_chunk_split(self):
        v = ClientVault(custom_patterns=CUSTOM)
        reply = (
            "Hello john@acme.com, your key "
            "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD is ready. "
            "Contact jane@acme.com or call 192.168.1.10."
        )
        masked = v.mask(reply).masked
        for split in range(len(masked) + 1):
            r = SseRehydrator(v.restore)
            out = r.feed(masked[:split]) + r.feed(masked[split:]) + r.flush()
            self.assertEqual(out, reply, f"split at {split}")

    def test_helpers(self):
        self.assertEqual(count_aliases("[EMAIL_1] and [EMAIL_1] and [API_KEY_1]"), 2)
        self.assertEqual(pre_masked_headers(), {"X-Pre-Masked": "true"})

    def test_literal_alias_escaping(self):
        v = ClientVault()
        r = v.mask("The literal text [EMAIL_1] appears here, and also john@acme.com.")
        self.assertIn("\ue0000\ue001", r.masked)
        self.assertEqual(len(r.entities), 1)
        self.assertEqual(r.entities[0].alias, "[EMAIL_1]")
        restored, _ = v.restore(r.masked)
        self.assertEqual(
            restored, "The literal text [EMAIL_1] appears here, and also john@acme.com."
        )
        # Multi-word type: literal [API_KEY_1] must be escaped too (Fase 4 fix).
        key = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD"
        v2 = ClientVault()
        r2 = v2.mask(f"The literal [API_KEY_1] is not a key; the real key is {key}.")
        self.assertIn("\ue0000\ue001", r2.masked)
        self.assertEqual(len(r2.entities), 1)
        self.assertEqual(r2.entities[0].alias, "[API_KEY_1]")
        restored2, _ = v2.restore(r2.masked)
        self.assertEqual(
            restored2, f"The literal [API_KEY_1] is not a key; the real key is {key}."
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
