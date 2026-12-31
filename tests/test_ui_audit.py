"""Automated static UI audit tests enforcing warm editorial theme & layout invariants."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web"

HEX_RE = re.compile(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b")
RGBA_RE = re.compile(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*[0-9.]+)?\s*\)")


def _hex_to_rgb(h: str) -> tuple[int, int, int]:
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def test_styles_have_zero_blue_cyan_purple_or_neon_tints() -> None:
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

    # Warm editorial coral/terracotta + amber + charcoal palette: blue must never dominate red.
    for match in HEX_RE.finditer(css):
        r, g, b = _hex_to_rgb(match.group(1))
        assert b <= r + 4, f"Blue/cyan/purple tint #{match.group(1)} (RGB={r},{g},{b}) found in web/styles.css"

    for match in RGBA_RE.finditer(css):
        r, g, b = int(match.group(1)), int(match.group(2)), int(match.group(3))
        assert b <= r + 4, f"Blue/cyan/purple rgb/rgba({r},{g},{b}) found in web/styles.css"

    # Expected warm editorial palette tokens must be defined.
    assert "#f7f5f2" in css.lower()
    assert "#e85d4a" in css.lower()
    assert "#f59e0b" in css.lower()
    assert "#0e0e10" in css.lower()
    assert "#17171a" in css.lower()

    # No ambient neon glow filters.
    assert "radial-gradient" not in css
    assert "drop-shadow" not in css


def test_inline_js_svg_colors_have_zero_blue_cyan_tints() -> None:
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")
    for match in HEX_RE.finditer(js):
        r, g, b = _hex_to_rgb(match.group(1))
        assert b <= r + 4, f"Blue/cyan/purple hex #{match.group(1)} found in web/app.js"
    for match in RGBA_RE.finditer(js):
        r, g, b = int(match.group(1)), int(match.group(2)), int(match.group(3))
        assert b <= r + 4, f"Blue/cyan/purple rgb/rgba({r},{g},{b}) found in web/app.js"


def test_full_bleed_responsive_layout_and_no_kpi_ellipsis() -> None:
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")

    shell_match = re.search(r"\.console-shell\s*\{([^}]+)\}", css)
    assert shell_match is not None
    assert "max-width" not in shell_match.group(1)
    assert "width: 100%" in shell_match.group(1)

    for sel in (r"\.kpi-label", r"\.kpi-value", r"\.lat-name"):
        block = re.search(sel + r"\s*\{([^}]+)\}", css)
        assert block is not None, f"Missing selector {sel}"
        assert "text-overflow: ellipsis" not in block.group(1), f"{sel} must not truncate with ellipsis"

    assert "overflow-x: auto" in css
    assert "@media (max-width: 1280px)" in css
    assert "@media (max-width: 960px)" in css
    assert "@media (max-width: 640px)" in css


def test_brand_mark_and_light_dark_theme_toggle() -> None:
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    assert 'data-theme="light"' in html
    assert '[data-theme="light"]' in css
    assert '[data-theme="dark"]' in css
    assert 'id="theme-toggle-btn"' in html
    assert "raggate-theme" in js
    assert 'setAttribute("data-theme"' in js

    brand_block = re.search(r'<div class="brand-row">([\s\S]*?)</div>\s*<div class="brand-meta">', html)
    assert brand_block is not None
    brand_html = brand_block.group(1)
    assert "<svg" in brand_html
    assert 'stroke="currentColor"' in brand_html
    assert "RagGate-Shield" in brand_html
    assert "linearGradient" not in brand_html


def test_all_tabs_and_backend_endpoints_preserved() -> None:
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    for tab_id in ("overview", "drift", "traces", "approvals", "integrity", "sandbox"):
        assert f'data-tab="{tab_id}"' in html
        assert f'id="tab-{tab_id}"' in html

    for endpoint in (
        "/api/benchmark",
        "/api/events",
        "/api/audit-log/verify",
        "/v1/approvals",
        "/metrics",
        "/api/scan",
        "/api/proxy/tool-call",
        "/api/runs/",
    ):
        assert endpoint in js, f"Missing backend route binding {endpoint} in web/app.js"
