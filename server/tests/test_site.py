"""Regression guards for WCAG 2.2 AA contrast and decorative markup on site/index.html."""
from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
import re

import pytest

SITE_INDEX = Path(__file__).resolve().parents[2] / "site" / "index.html"

WCAG_AA_NORMAL_TEXT = 4.5

INK_TOKENS = ("--ink-secondary", "--ink-muted", "--ink-subtle")
SURFACE_TOKENS = ("--panel", "--page")

EXPECTED_SELECTOR_TOKENS: dict[str, str] = {
    ".lede": "var(--ink-secondary)",
    ".row__state": "var(--ink-secondary)",
    ".path__steps": "var(--ink-secondary)",
    ".roster__head": "var(--ink-muted)",
    ".row__expires": "var(--ink-muted)",
    ".row--off .row__name": "var(--ink-muted)",
    ".path__label": "var(--ink-muted)",
    ".status": "var(--ink-muted)",
    ".row--off .row__state": "var(--ink-subtle)",
    ".path__sep": "var(--ink-subtle)",
}


def _read_stylesheet() -> str:
    html = SITE_INDEX.read_text(encoding="utf-8")
    match = re.search(r"<style>(.*?)</style>", html, re.DOTALL)
    assert match is not None, "site/index.html must contain an inline <style> block"
    return re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.DOTALL)


def _css_rules(css: str) -> dict[str, dict[str, str]]:
    """Parse top-level CSS rules (excluding @-rules) into selector -> property maps."""
    stripped = re.sub(r"@[^{]+\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", css)
    rules: dict[str, dict[str, str]] = {}
    for selector_raw, body in re.findall(r"([^{}]+)\{([^{}]*)\}", stripped):
        props: dict[str, str] = {}
        for decl in body.split(";"):
            if ":" not in decl:
                continue
            prop, val = decl.split(":", 1)
            props[prop.strip()] = val.strip()
        for selector in selector_raw.split(","):
            key = " ".join(selector.split())
            if key:
                rules.setdefault(key, {}).update(props)
    return rules


def _parse_hex_rgb(value: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"#([0-9a-fA-F]{6})", value.strip())
    assert match is not None, f"expected 6-digit hex color, got {value!r}"
    hex_str = match.group(1)
    return int(hex_str[0:2], 16), int(hex_str[2:4], 16), int(hex_str[4:6], 16)


def _parse_rgba(value: str) -> tuple[int, int, int, float]:
    match = re.fullmatch(
        r"rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([0-9]*\.?[0-9]+)\s*\)",
        value.strip(),
    )
    assert match is not None, f"expected rgba() color, got {value!r}"
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        float(match.group(4)),
    )


def _composite_over(
    fg: tuple[int, int, int, float],
    bg: tuple[int, int, int],
) -> tuple[float, float, float]:
    r, g, b, alpha = fg
    br, bg_g, bb = bg
    return (
        r * alpha + br * (1.0 - alpha),
        g * alpha + bg_g * (1.0 - alpha),
        b * alpha + bb * (1.0 - alpha),
    )


def _linearize_channel(channel_8bit: float) -> float:
    srgb = channel_8bit / 255.0
    if srgb <= 0.04045:
        return srgb / 12.92
    return ((srgb + 0.055) / 1.055) ** 2.4


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    r, g, b = (_linearize_channel(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast_ratio(
    fg: tuple[float, float, float],
    bg: tuple[float, float, float],
) -> float:
    lum_fg = _relative_luminance(fg)
    lum_bg = _relative_luminance(bg)
    lighter = max(lum_fg, lum_bg)
    darker = min(lum_fg, lum_bg)
    return (lighter + 0.05) / (darker + 0.05)


class _PathSepCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.separators: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "span":
            return
        attr_map = dict(attrs)
        classes = (attr_map.get("class") or "").split()
        if "path__sep" in classes:
            self.separators.append(attr_map)


@pytest.mark.parametrize("token", INK_TOKENS)
def test_root_defines_contrast_safe_ink_tokens(token: str) -> None:
    root_vars = _css_rules(_read_stylesheet()).get(":root", {})
    assert token in root_vars, f":root is missing {token}"


@pytest.mark.parametrize("token", INK_TOKENS)
@pytest.mark.parametrize("surface", SURFACE_TOKENS)
def test_ink_token_contrast_exceeds_wcag_aa(token: str, surface: str) -> None:
    root_vars = _css_rules(_read_stylesheet()).get(":root", {})
    fg_rgba = _parse_rgba(root_vars[token])
    bg_rgb = _parse_hex_rgb(root_vars[surface])
    composited = _composite_over(fg_rgba, bg_rgb)
    ratio = _contrast_ratio(composited, bg_rgb)
    assert ratio > WCAG_AA_NORMAL_TEXT, (
        f"{token} ({root_vars[token]}) on {surface} ({root_vars[surface]}) "
        f"has contrast {ratio:.2f}:1, below {WCAG_AA_NORMAL_TEXT}:1"
    )


def test_ink_tokens_preserve_four_tier_hierarchy() -> None:
    root_vars = _css_rules(_read_stylesheet()).get(":root", {})
    panel_rgb = _parse_hex_rgb(root_vars["--panel"])
    primary_ratio = _contrast_ratio(_parse_hex_rgb(root_vars["--ink"]), panel_rgb)
    tier_ratios = [
        _contrast_ratio(_composite_over(_parse_rgba(root_vars[t]), panel_rgb), panel_rgb)
        for t in INK_TOKENS
    ]
    assert primary_ratio > tier_ratios[0] > tier_ratios[1] > tier_ratios[2] > WCAG_AA_NORMAL_TEXT


@pytest.mark.parametrize(("selector", "expected_color"), EXPECTED_SELECTOR_TOKENS.items())
def test_target_selectors_use_contrast_safe_ink_tokens(
    selector: str, expected_color: str
) -> None:
    rules = _css_rules(_read_stylesheet())
    assert selector in rules, f"selector {selector!r} missing from stylesheet"
    assert rules[selector].get("color") == expected_color


def test_decorative_path_separators_are_aria_hidden() -> None:
    collector = _PathSepCollector()
    collector.feed(SITE_INDEX.read_text(encoding="utf-8"))
    assert len(collector.separators) == 4
    assert all(attrs.get("aria-hidden") == "true" for attrs in collector.separators)
