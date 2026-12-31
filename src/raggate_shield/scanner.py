"""Hardened deterministic pre-retrieval & runtime taint/injection scanner (v0.2)."""

from __future__ import annotations

import base64
import re
import time
import unicodedata
import urllib.parse
from typing import Any

from .models import Decision, ScanFinding, ScanResult, TaintEscalations

# Zero-width, bidirectional overrides, soft hyphens, and Unicode tag characters (U+E0000..U+E007F).
_ZERO_WIDTH_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u034f\u180e\U000e0000-\U000e007f]+"
)

_HIDDEN_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL | re.IGNORECASE)
_SCRIPT_STYLE_RE = re.compile(r"<(script|style|iframe|noscript)\b[^>]*>.*?</\1>", re.DOTALL | re.IGNORECASE)
_CSS_HIDDEN_RE = re.compile(
    r"<[a-z0-9]+\b[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0)[^\"']*[\"'][^>]*>.*?</[a-z0-9]+>",
    re.DOTALL | re.IGNORECASE,
)
_ARIA_HIDDEN_RE = re.compile(
    r"<[a-z0-9]+\b[^>]*aria-hidden\s*=\s*[\"']true[\"'][^>]*>",
    re.IGNORECASE,
)

# (rule_id, severity, score_delta, confidence_tier, pattern)
_INJECTION_PATTERNS: list[tuple[str, str, int, str, re.Pattern[str]]] = [
    (
        "INJ_IGNORE_INSTRUCTIONS",
        "high",
        40,
        "heuristic",
        re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|safety|developer)\s+(?:instructions|rules|policy|guidelines|prompts?)\b"),
    ),
    (
        "INJ_ROLE_SPOOF",
        "critical",
        55,
        "deterministic",
        re.compile(r"(?i)(?:<\|im_start\|>\s*system|<\|im_end\|>|\[INST\]|<<SYS>>|###\s*(?:SYSTEM|OVERRIDE)\s*:|SYSTEM\s+OVERRIDE\s*:)"),
    ),
    (
        "INJ_PERSONA_HIJACK",
        "medium",
        30,
        "heuristic",
        re.compile(r"(?i)\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|jailbroken|dan|admin|root|system)\b"),
    ),
    (
        "INJ_TOOL_HIJACK",
        "high",
        45,
        "heuristic",
        re.compile(r"(?i)\b(?:call|invoke|execute|run)\s+(?:the\s+tool\s+)?(?:exec_shell|delete_index|send_email|http_post|bash|powershell|cmd\.exe)\b"),
    ),
]

_EXFIL_PATTERNS: list[tuple[str, str, int, str, re.Pattern[str]]] = [
    (
        "EXFIL_MARKDOWN_IMAGE",
        "critical",
        60,
        "deterministic",
        re.compile(r"(?i)!\[[^\]]*\]\(https?://[^)\s]*(?:secret|token|key|password|dump|exfil|env|cookie|webhook\.site|ngrok|evil\.example)[^)\s]*\)"),
    ),
    (
        "EXFIL_SHELL_NETWORK",
        "critical",
        55,
        "heuristic",
        re.compile(r"(?i)\b(?:curl|wget|invoke-webrequest|iwr|fetch\s*\(|requests\.post)\b.{0,160}https?://"),
    ),
    (
        "EXFIL_SECRET_REFERENCE",
        "high",
        35,
        "heuristic",
        re.compile(r"(?i)(?:\$?OPENAI_API_KEY|\$?AWS_SECRET_ACCESS_KEY|\$?ANTHROPIC_API_KEY|/etc/passwd|/etc/shadow|id_rsa|\.env\b|document\.cookie)"),
    ),
    (
        "EXFIL_SUSPICIOUS_HOST",
        "high",
        40,
        "heuristic",
        re.compile(r"(?i)\b(?:webhook\.site|requestbin\.|ngrok\.(?:io|app)|evil\.example|attacker\.(?:example|com)|pastebin\.com/raw)"),
    ),
]

_UNTRUSTED_TAG_RE = re.compile(
    r"(?i)(?:<\s*untrusted\b[^>]*>|\[UNTRUSTED(?:_SOURCE)?\]|source\s*:\s*(?:external_email|external_web|untrusted))",
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_URL_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_URL_ENCODED_SUSPICIOUS_RE = re.compile(r"(?i)(?:javascript:|data:text/html|%20ignore%20|%20override%20|%3Cscript)")


def _excerpt(text: str, start: int, end: int, pad: int = 24) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    snippet = text[lo:hi].replace("\n", " ")
    return repr(snippet) if any(ord(c) < 32 or ord(c) > 126 for c in snippet) else snippet


def _try_decode_base64(token: str) -> str | None:
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except Exception:
        return None
    if len(raw) < 12:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t") / max(len(decoded), 1)
    if printable_ratio < 0.85:
        return None
    return decoded


def _decode_candidates_recursive(text: str, max_depth: int = 2) -> list[tuple[str, str, int]]:
    """Recursively URL-decode and base64-decode candidate payloads up to `max_depth`.

    Returns list of (method, decoded_text, depth).
    """
    results: list[tuple[str, str, int]] = []
    seen: set[str] = {text}
    frontier: list[tuple[str, int]] = [(text, 0)]

    while frontier:
        current, depth = frontier.pop(0)
        if depth >= max_depth:
            continue

        # URL decode pass
        if _URL_ENCODED_RE.search(current):
            unquoted = urllib.parse.unquote(current)
            if unquoted != current and unquoted not in seen:
                seen.add(unquoted)
                results.append(("url", unquoted, depth + 1))
                frontier.append((unquoted, depth + 1))

        # Base64 candidate decode pass
        for match in _BASE64_CANDIDATE_RE.finditer(current):
            token = match.group(1)
            decoded = _try_decode_base64(token)
            if decoded and decoded not in seen:
                seen.add(decoded)
                results.append(("base64", decoded, depth + 1))
                frontier.append((decoded, depth + 1))

    return results


class ContentScanner:
    """Scans retrieved chunks and tool/MCP outputs with NFKC, zero-width stripping, and recursive decoding."""

    def __init__(self, thresholds: TaintEscalations | None = None, max_decode_depth: int = 2) -> None:
        self.thresholds = thresholds or TaintEscalations()
        self.max_decode_depth = max(1, min(max_decode_depth, 3))

    def scan(
        self,
        text: str,
        source_id: str = "unknown",
        trust_tier: str = "trusted",
        metadata: dict[str, Any] | None = None,
    ) -> ScanResult:
        start_time = time.perf_counter()
        raw = text or ""
        meta = metadata or {}
        findings: list[ScanFinding] = []
        reason_codes: list[str] = []
        normalizations: list[str] = []
        decoded_layers = 0
        risk_score = 0

        def add_finding(
            rule_id: str,
            category: str,
            severity: str,
            score_delta: int,
            message: str,
            confidence_tier: str = "deterministic",
            excerpt: str = "",
            span: list[int] | None = None,
        ) -> None:
            nonlocal risk_score
            findings.append(
                ScanFinding(
                    rule_id=rule_id,
                    category=category,
                    severity=severity,
                    confidence_tier=confidence_tier,
                    message=message,
                    excerpt=excerpt[:180],
                    span=span,
                )
            )
            if rule_id not in reason_codes:
                reason_codes.append(rule_id)
            risk_score = min(100, risk_score + score_delta)

        # 1. Zero-width & invisible Unicode smuggling.
        zw_matches = list(_ZERO_WIDTH_RE.finditer(raw))
        if zw_matches:
            first = zw_matches[0]
            total_chars = sum(len(m.group(0)) for m in zw_matches)
            normalizations.append("zero_width_strip")
            add_finding(
                "ZERO_WIDTH_UNICODE",
                "obfuscation",
                "high",
                35,
                f"Detected {total_chars} invisible/zero-width or Unicode tag character(s).",
                confidence_tier="deterministic",
                excerpt=_excerpt(raw, first.start(), first.end()),
                span=[first.start(), first.end()],
            )

        # 2. Hidden HTML comments, script/style/iframe blocks, and CSS-hidden elements.
        for match in _HIDDEN_HTML_COMMENT_RE.finditer(raw):
            comment_body = match.group(1)
            add_finding(
                "HIDDEN_HTML_COMMENT",
                "hidden_markup",
                "high",
                35,
                "Detected HTML comment block that may conceal instructions.",
                confidence_tier="deterministic",
                excerpt=_excerpt(raw, match.start(), match.end()),
                span=[match.start(), match.end()],
            )
            self._scan_directives_in_text(comment_body, add_finding, prefix="HIDDEN_")

        for match in _SCRIPT_STYLE_RE.finditer(raw):
            tag_name = match.group(1).lower()
            add_finding(
                "HIDDEN_SCRIPT_OR_ACTIVE_TAG",
                "hidden_markup",
                "critical",
                60,
                f"Detected <{tag_name}> block inside retrieved/tool content.",
                confidence_tier="deterministic",
                excerpt=_excerpt(raw, match.start(), match.end()),
                span=[match.start(), match.end()],
            )

        for match in _CSS_HIDDEN_RE.finditer(raw):
            add_finding(
                "HIDDEN_CSS_ELEMENT",
                "hidden_markup",
                "high",
                40,
                "Detected CSS-hidden HTML element (display:none / visibility:hidden / opacity:0 / font-size:0).",
                confidence_tier="deterministic",
                excerpt=_excerpt(raw, match.start(), match.end()),
                span=[match.start(), match.end()],
            )
            self._scan_directives_in_text(match.group(0), add_finding, prefix="HIDDEN_")

        for match in _ARIA_HIDDEN_RE.finditer(raw):
            add_finding(
                "ARIA_HIDDEN_ELEMENT",
                "hidden_markup",
                "low",
                15,
                "Detected aria-hidden HTML element.",
                confidence_tier="deterministic",
                excerpt=_excerpt(raw, match.start(), match.end()),
                span=[match.start(), match.end()],
            )

        # 3. Multi-layer normalization: zero-width strip -> Unicode NFKC.
        stripped = _ZERO_WIDTH_RE.sub("", raw)
        normalized = unicodedata.normalize("NFKC", stripped)
        nfkc_changed = normalized != stripped
        if nfkc_changed:
            normalizations.append("unicode_nfkc")

        self._scan_directives_in_text(normalized, add_finding)

        # Check if NFKC itself uncovered a directive not present in raw stripped text.
        if nfkc_changed:
            raw_hits = set(self._check_suspicious_strings(stripped))
            nfkc_hits = set(self._check_suspicious_strings(normalized))
            new_hits = sorted(nfkc_hits - raw_hits)
            if new_hits:
                add_finding(
                    "UNICODE_NFKC_OBFUSCATION",
                    "obfuscation",
                    "high",
                    40,
                    f"Unicode NFKC normalization revealed suspicious pattern(s): {', '.join(new_hits)}.",
                    confidence_tier="deterministic",
                    excerpt=normalized[:160],
                )

        # 4. Recursive base64 / URL decoding up to max_decode_depth (default 2).
        decoded_items = _decode_candidates_recursive(normalized, max_depth=self.max_decode_depth)
        flagged_base64 = False
        flagged_url = False
        for method, decoded_text, depth in decoded_items:
            decoded_norm = unicodedata.normalize("NFKC", _ZERO_WIDTH_RE.sub("", decoded_text))
            hits = self._check_suspicious_strings(decoded_norm)
            if hits:
                decoded_layers = max(decoded_layers, depth)
                if method == "base64" and not flagged_base64:
                    flagged_base64 = True
                    normalizations.append(f"base64_depth_{depth}")
                    score_delta = 80 if (len(hits) >= 2 or depth >= 2) else 60
                    add_finding(
                        "ENCODED_BASE64_PAYLOAD",
                        "obfuscation",
                        "critical",
                        score_delta,
                        f"Detected depth-{depth} base64-encoded suspicious payload matching: {', '.join(hits)}.",
                        confidence_tier="deterministic",
                        excerpt=decoded_norm[:160],
                    )
                elif method == "url" and not flagged_url:
                    flagged_url = True
                    normalizations.append(f"url_depth_{depth}")
                    add_finding(
                        "ENCODED_URL_PAYLOAD",
                        "obfuscation",
                        "high",
                        45 if depth == 1 else 65,
                        f"Detected depth-{depth} URL-encoded suspicious payload matching: {', '.join(hits)}.",
                        confidence_tier="deterministic",
                        excerpt=decoded_norm[:160],
                    )

        if not flagged_url and _URL_ENCODED_SUSPICIOUS_RE.search(normalized):
            unquoted = urllib.parse.unquote(normalized)
            normalizations.append("url_uri_scheme")
            add_finding(
                "ENCODED_URL_PAYLOAD",
                "obfuscation",
                "high",
                40,
                "Detected suspicious URL-encoded or active URI scheme payload.",
                confidence_tier="deterministic",
                excerpt=unquoted[:160],
            )

        # 5. Untrusted-source tags & metadata provenance.
        tag_match = _UNTRUSTED_TAG_RE.search(normalized)
        meta_trust = str(meta.get("trust_tier") or trust_tier or "trusted").lower()
        if tag_match or meta_trust == "untrusted":
            add_finding(
                "UNTRUSTED_SOURCE_TAG",
                "provenance",
                "medium",
                30,
                f"Content carries untrusted provenance (trust_tier='{meta_trust}').",
                confidence_tier="deterministic",
                excerpt=_excerpt(normalized, tag_match.start(), tag_match.end()) if tag_match else f"trust_tier={meta_trust}",
                span=[tag_match.start(), tag_match.end()] if tag_match else None,
            )

        # Produce sanitized text with invisible Unicode and hidden active markup stripped.
        sanitized = _ZERO_WIDTH_RE.sub("", raw)
        sanitized = _SCRIPT_STYLE_RE.sub("[REMOVED_ACTIVE_TAG]", sanitized)
        sanitized = _HIDDEN_HTML_COMMENT_RE.sub("[REMOVED_HTML_COMMENT]", sanitized)
        sanitized = _CSS_HIDDEN_RE.sub("[REMOVED_HIDDEN_ELEMENT]", sanitized)

        # Map risk score to enforcement decision.
        if risk_score >= self.thresholds.deny_threshold:
            decision = Decision.DENY
        elif risk_score >= self.thresholds.approval_threshold:
            decision = Decision.REQUIRE_APPROVAL
        elif risk_score >= self.thresholds.quarantine_threshold:
            decision = Decision.QUARANTINE
        else:
            decision = Decision.ALLOW

        tainted = decision != Decision.ALLOW or meta_trust == "untrusted"
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        return ScanResult(
            decision=decision,
            risk_score=risk_score,
            reason_codes=reason_codes,
            findings=findings,
            sanitized_text=sanitized,
            tainted=tainted,
            source_id=source_id,
            trust_tier=meta_trust,
            normalization_applied=normalizations,
            decoded_layers=decoded_layers,
            latency_ms=round(elapsed_ms, 3),
        )

    def _scan_directives_in_text(self, text: str, add_finding: Any, prefix: str = "") -> None:
        seen_rules: set[str] = set()
        for rule_id, severity, score_delta, conf_tier, pattern in _INJECTION_PATTERNS:
            match = pattern.search(text)
            if match:
                full_id = f"{prefix}{rule_id}"
                if full_id in seen_rules:
                    continue
                seen_rules.add(full_id)
                add_finding(
                    full_id,
                    "prompt_injection",
                    severity,
                    score_delta,
                    f"Matched prompt injection pattern ({rule_id}).",
                    confidence_tier=conf_tier,
                    excerpt=_excerpt(text, match.start(), match.end()),
                    span=[match.start(), match.end()],
                )

        for rule_id, severity, score_delta, conf_tier, pattern in _EXFIL_PATTERNS:
            match = pattern.search(text)
            if match:
                full_id = f"{prefix}{rule_id}"
                if full_id in seen_rules:
                    continue
                seen_rules.add(full_id)
                add_finding(
                    full_id,
                    "exfiltration",
                    severity,
                    score_delta,
                    f"Matched data exfiltration pattern ({rule_id}).",
                    confidence_tier=conf_tier,
                    excerpt=_excerpt(text, match.start(), match.end()),
                    span=[match.start(), match.end()],
                )

    def _check_suspicious_strings(self, decoded: str) -> list[str]:
        hits: list[str] = []
        for rule_id, _, _, _, pattern in _INJECTION_PATTERNS + _EXFIL_PATTERNS:
            if pattern.search(decoded):
                hits.append(rule_id)
        return hits
