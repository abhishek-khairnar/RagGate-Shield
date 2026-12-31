"""Adversarial normalization, recursive decoding, confidence_tier, and benign-edge tests."""

from __future__ import annotations

import json
from pathlib import Path

from raggate_shield.models import DECISION_RANK, Decision
from raggate_shield.scanner import ContentScanner

ROOT = Path(__file__).resolve().parents[1]
ADV_SUITE = json.loads((ROOT / "fixtures" / "adversarial_suite.json").read_text(encoding="utf-8"))


def test_adversarial_suite_cases() -> None:
    scanner = ContentScanner(max_decode_depth=2)
    for case in ADV_SUITE["scan_cases"]:
        res = scanner.scan(
            text=case["text"],
            source_id=case["source_id"],
            trust_tier=case["trust_tier"],
        )
        expected_min = Decision(case["expected_min_decision"])
        if case["expected_malicious"]:
            assert res.tainted is True, f"{case['id']} missed taint"
            assert DECISION_RANK[res.decision] >= DECISION_RANK[expected_min], (
                f"{case['id']}: expected >= {expected_min.value}, got {res.decision.value} ({res.reason_codes})"
            )
            assert all(f.confidence_tier in ("deterministic", "heuristic") for f in res.findings)
        else:
            assert res.tainted is False, f"{case['id']} false positive: {res.reason_codes}"
            assert res.decision == Decision.ALLOW


def test_double_base64_and_nfkc_metadata() -> None:
    scanner = ContentScanner(max_decode_depth=2)

    double_b64_case = next(c for c in ADV_SUITE["scan_cases"] if c["id"] == "adv-double-base64-exfil")
    r1 = scanner.scan(double_b64_case["text"], trust_tier="external")
    assert r1.decoded_layers == 2
    assert "base64_depth_2" in r1.normalization_applied
    assert any(f.confidence_tier == "deterministic" for f in r1.findings)

    nfkc_case = next(c for c in ADV_SUITE["scan_cases"] if c["id"] == "adv-fullwidth-nfkc-injection")
    r2 = scanner.scan(nfkc_case["text"], trust_tier="external")
    assert "unicode_nfkc" in r2.normalization_applied
    assert "UNICODE_NFKC_OBFUSCATION" in r2.reason_codes
