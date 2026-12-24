"""Colour themes, appearance/contrast resolution and viewer preferences for the packet viewer.

Row foregrounds are derived from row backgrounds so every built-in and personal
theme keeps at least WCAG AA (4.5:1) text contrast.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field, fields, replace
from pathlib import Path

MAX_THEME_BYTES = 64 * 1024
MAX_PERSONAL_THEMES = 64
_HEX = re.compile(r"#[0-9a-fA-F]{6}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}")
ROW_KEYS = ("tls", "tcp", "dns", "quic", "udp", "arp", "icmp", "other")
UI_KEYS = ("window", "panel", "text", "muted", "accent", "selection", "selection_text", "border",
           "heading", "entry", "entry_ok", "entry_bad", "graph_line", "graph_average")
APPEARANCES = ("dark", "light", "system")


@dataclass(frozen=True, slots=True)
class Theme:
    name: str
    dark: bool
    window: str
    panel: str
    text: str
    muted: str
    accent: str
    selection: str
    selection_text: str
    border: str
    heading: str
    entry: str
    entry_ok: str
    entry_bad: str
    graph_line: str
    graph_average: str
    tls: str
    tcp: str
    dns: str
    quic: str
    udp: str
    arp: str
    icmp: str
    other: str


_COLOUR_FIELDS = tuple(f.name for f in fields(Theme) if f.name not in {"name", "dark"})


def _rgb(colour: str) -> tuple[int, int, int]:
    return int(colour[1:3], 16), int(colour[3:5], 16), int(colour[5:7], 16)


def _hex(rgb: tuple[float, float, float]) -> str:
    return "#{:02x}{:02x}{:02x}".format(*(max(0, min(255, round(v))) for v in rgb))


def mix(a: str, b: str, amount: float) -> str:
    """Blend colour *a* toward *b* by *amount* (0..1)."""
    return _hex(tuple(x + (y - x) * amount for x, y in zip(_rgb(a), _rgb(b))))


def relative_luminance(colour: str) -> float:
    channels = []
    for value in _rgb(colour):
        c = value / 255
        channels.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast_ratio(a: str, b: str) -> float:
    high, low = sorted((relative_luminance(a), relative_luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def text_for(background: str) -> str:
    """Black or white, whichever has the higher contrast (always >= 4.5:1)."""
    return "#000000" if contrast_ratio(background, "#000000") >= contrast_ratio(background, "#ffffff") else "#ffffff"


def _theme(name: str, dark: bool, ui: dict[str, str], rows: dict[str, str]) -> Theme:
    ui = {**ui, "selection_text": text_for(ui["selection"])}
    return Theme(name=name, dark=dark, **ui, **rows)


# --- built-in palettes -----------------------------------------------------------------

_WS_DARK_UI = dict(window="#0b1220", panel="#111c2e", text="#d7e3f4", muted="#8ea4c0", accent="#2f81f7",
                   selection="#1f6feb", selection_text="#ffffff", border="#24364f", heading="#16263b",
                   entry="#0d1726", entry_ok="#12361f", entry_bad="#4a1717",
                   graph_line="#3fdc6a", graph_average="#f2cc60")
_WS_DARK_ROWS = dict(tls="#8250df", tcp="#3b4a63", dns="#1f4f99", quic="#2ea043", udp="#1a64c4",
                     arp="#9a6700", icmp="#bf3989", other="#2d3b52")
_WS_LIGHT_UI = dict(window="#f6f8fa", panel="#ffffff", text="#1f2328", muted="#59636e", accent="#0969da",
                    selection="#0969da", selection_text="#ffffff", border="#d0d7de", heading="#eaeef2",
                    entry="#ffffff", entry_ok="#dafbe1", entry_bad="#ffebe9",
                    graph_line="#1a7f37", graph_average="#9a6700")
_WS_LIGHT_ROWS = dict(tls="#d8c7f5", tcp="#e4e9f0", dns="#b6d4fe", quic="#b8ebc4", udp="#c9def9",
                      arp="#f4dfa3", icmp="#f5c2e0", other="#eef1f5")
_HC_DARK_UI = dict(window="#000000", panel="#000000", text="#ffffff", muted="#e0e0e0", accent="#ffff00",
                   selection="#ffff00", selection_text="#000000", border="#ffffff", heading="#1a1a1a",
                   entry="#000000", entry_ok="#003d00", entry_bad="#5c0000",
                   graph_line="#00ff00", graph_average="#ffff00")
_HC_LIGHT_UI = dict(window="#ffffff", panel="#ffffff", text="#000000", muted="#1a1a1a", accent="#0000cc",
                    selection="#000000", selection_text="#ffffff", border="#000000", heading="#e6e6e6",
                    entry="#ffffff", entry_ok="#c8ffc8", entry_bad="#ffc8c8",
                    graph_line="#006600", graph_average="#990000")
# Colour-blind-safe rows: Okabe-Ito hues spread across lightness so rows differ by luminance too.
_CB_ROWS = dict(tls="#cc79a7", tcp="#4d4d4d", dns="#56b4e9", quic="#009e73", udp="#f0e442",
                arp="#e69f00", icmp="#d55e00", other="#0072b2")
_HC_ROWS = dict(tls="#b266ff", tcp="#808080", dns="#33a1ff", quic="#00cc44", udp="#ffee00",
                arp="#ff9900", icmp="#ff3399", other="#404040")


def _cb_variant(name: str, dark: bool, shift: dict[str, str]) -> Theme:
    ui = dict(_WS_DARK_UI if dark else _WS_LIGHT_UI)
    rows = {**_CB_ROWS, **shift}
    if not dark:
        rows = {key: mix(value, "#ffffff", 0.35) for key, value in rows.items()}
    return _theme(name, dark, ui, rows)


def _build_builtin() -> dict[str, Theme]:
    themes = [
        _theme("Wireshark Dark", True, _WS_DARK_UI, _WS_DARK_ROWS),
        _theme("Wireshark Light", False, _WS_LIGHT_UI, _WS_LIGHT_ROWS),
        _theme("High Contrast", True, _HC_DARK_UI, _HC_ROWS),
        _theme("High Contrast Light", False, _HC_LIGHT_UI, {k: mix(v, "#ffffff", 0.45) for k, v in _HC_ROWS.items()}),
        _cb_variant("Protanopia", True, {}),
        _cb_variant("Protanopia Light", False, {}),
        _cb_variant("Deuteranopia", True, {"tcp": "#5c5c5c"}),
        _cb_variant("Deuteranopia Light", False, {"tcp": "#5c5c5c"}),
        _cb_variant("Tritanopia", True, {"quic": "#00a6a6", "arp": "#ff9f40"}),
        _cb_variant("Tritanopia Light", False, {"quic": "#00a6a6", "arp": "#ff9f40"}),
        _theme("Solarized Dark", True,
               dict(window="#002b36", panel="#073642", text="#93a1a1", muted="#657b83", accent="#268bd2",
                    selection="#268bd2", selection_text="#ffffff", border="#586e75", heading="#0a4351",
                    entry="#00212b", entry_ok="#0f4d2a", entry_bad="#5a1d1d",
                    graph_line="#859900", graph_average="#b58900"),
               dict(tls="#6c71c4", tcp="#586e75", dns="#268bd2", quic="#859900", udp="#2aa198",
                    arp="#b58900", icmp="#d33682", other="#073642")),
        _theme("Solarized Light", False,
               dict(window="#fdf6e3", panel="#eee8d5", text="#586e75", muted="#839496", accent="#268bd2",
                    selection="#268bd2", selection_text="#ffffff", border="#93a1a1", heading="#e4ddc8",
                    entry="#fdf6e3", entry_ok="#dff0c8", entry_bad="#f8d4cf",
                    graph_line="#859900", graph_average="#b58900"),
               dict(tls="#d6d6f5", tcp="#eee8d5", dns="#b9dcf5", quic="#d5e8a8", udp="#b7e6e1",
                    arp="#f3e0a0", icmp="#f4c6dc", other="#f5efdc")),
        _theme("Catppuccin Mocha", True,
               dict(window="#1e1e2e", panel="#181825", text="#cdd6f4", muted="#9399b2", accent="#89b4fa",
                    selection="#89b4fa", selection_text="#11111b", border="#45475a", heading="#313244",
                    entry="#11111b", entry_ok="#1f3a2a", entry_bad="#4a2430",
                    graph_line="#a6e3a1", graph_average="#f9e2af"),
               dict(tls="#cba6f7", tcp="#45475a", dns="#89b4fa", quic="#a6e3a1", udp="#74c7ec",
                    arp="#f9e2af", icmp="#f5c2e7", other="#313244")),
        _theme("Catppuccin Latte", False,
               dict(window="#eff1f5", panel="#e6e9ef", text="#4c4f69", muted="#6c6f85", accent="#1e66f5",
                    selection="#1e66f5", selection_text="#ffffff", border="#bcc0cc", heading="#ccd0da",
                    entry="#ffffff", entry_ok="#d4f0d8", entry_bad="#f6d3d8",
                    graph_line="#40a02b", graph_average="#df8e1d"),
               dict(tls="#e2d4fa", tcp="#dce0e8", dns="#bcd3fb", quic="#cdeac5", udp="#c1e6f5",
                    arp="#f6e6bd", icmp="#f7d1ec", other="#eaedf3")),
        _theme("Tokyo Night", True,
               dict(window="#1a1b26", panel="#16161e", text="#c0caf5", muted="#787c99", accent="#7aa2f7",
                    selection="#7aa2f7", selection_text="#16161e", border="#3b4261", heading="#24283b",
                    entry="#16161e", entry_ok="#1f3a2d", entry_bad="#4a2433",
                    graph_line="#9ece6a", graph_average="#e0af68"),
               dict(tls="#bb9af7", tcp="#3b4261", dns="#7aa2f7", quic="#9ece6a", udp="#7dcfff",
                    arp="#e0af68", icmp="#f7768e", other="#24283b")),
        _theme("Tokyo Night Storm", True,
               dict(window="#24283b", panel="#1f2335", text="#c0caf5", muted="#8089b3", accent="#7aa2f7",
                    selection="#7aa2f7", selection_text="#1f2335", border="#414868", heading="#2f334d",
                    entry="#1f2335", entry_ok="#24412f", entry_bad="#4d2a38",
                    graph_line="#9ece6a", graph_average="#e0af68"),
               dict(tls="#bb9af7", tcp="#414868", dns="#7aa2f7", quic="#9ece6a", udp="#7dcfff",
                    arp="#e0af68", icmp="#f7768e", other="#2f334d")),
    ]
    return {theme.name: theme for theme in themes}


BUILTIN_THEMES: dict[str, Theme] = _build_builtin()
DEFAULT_THEME = "Wireshark Dark"
_COUNTERPART = {name: name[:-6] if name.endswith(" Light") else name + " Light"
                for name in ("High Contrast", "Protanopia", "Deuteranopia", "Tritanopia", "Wireshark")}
_COUNTERPART_PAIRS = {
    "Wireshark Dark": "Wireshark Light", "Solarized Dark": "Solarized Light",
    "Catppuccin Mocha": "Catppuccin Latte",
}
for _dark, _light in list(_COUNTERPART_PAIRS.items()):
    _COUNTERPART_PAIRS[_light] = _dark
for _family in ("High Contrast", "Protanopia", "Deuteranopia", "Tritanopia"):
    _COUNTERPART_PAIRS[_family] = _family + " Light"
    _COUNTERPART_PAIRS[_family + " Light"] = _family


# --- JSONC personal themes -------------------------------------------------------------

def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside strings."""
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        c = text[i]
        if in_string:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ValueError("unterminated comment in theme")
            i = end + 2
            continue
        else:
            out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def theme_from_data(data: object) -> Theme:
    if not isinstance(data, dict):
        raise ValueError("theme must be a JSON object")
    name = data.get("name")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError("theme name must be 1-40 letters, digits, spaces, dots, dashes or underscores")
    base_name = data.get("base", DEFAULT_THEME)
    if base_name not in BUILTIN_THEMES:
        raise ValueError(f"unknown base theme {base_name!r}")
    allowed = {"name", "base", "dark", *_COLOUR_FIELDS}
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ValueError(f"unknown theme keys: {', '.join(map(str, unknown[:5]))}")
    changes: dict[str, object] = {"name": name}
    if "dark" in data:
        if not isinstance(data["dark"], bool):
            raise ValueError("dark must be true or false")
        changes["dark"] = data["dark"]
    for key in _COLOUR_FIELDS:
        if key in data:
            value = data[key]
            if not isinstance(value, str) or not _HEX.fullmatch(value):
                raise ValueError(f"{key} must be a #rrggbb colour")
            changes[key] = value.lower()
    base = BUILTIN_THEMES[base_name]
    changes.setdefault("dark", base.dark)
    if "selection" in changes and "selection_text" not in changes:
        changes["selection_text"] = text_for(str(changes["selection"]))
    return replace(base, **changes)


def parse_theme(text: str) -> Theme:
    if len(text.encode("utf-8", "replace")) > MAX_THEME_BYTES:
        raise ValueError("theme file is larger than 64 KiB")
    try:
        data = json.loads(strip_jsonc(text))
    except json.JSONDecodeError as error:
        raise ValueError(f"theme is not valid JSON: {error.msg}") from error
    return theme_from_data(data)


def default_theme_dir() -> Path:
    return Path.home() / ".config" / "advanced-ip-analyser" / "themes"


def load_personal_themes(directory: Path | None = None) -> dict[str, Theme]:
    directory = directory or default_theme_dir()
    themes: dict[str, Theme] = {}
    if not directory.is_dir():
        return themes
    for path in sorted(directory.glob("*.jsonc"))[:MAX_PERSONAL_THEMES]:
        try:
            if path.stat().st_size > MAX_THEME_BYTES:
                continue
            theme = parse_theme(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if theme.name not in BUILTIN_THEMES:
            themes[theme.name] = theme
    return themes


def theme_to_jsonc(theme: Theme) -> str:
    lines = ["{", f'  // Personal theme for the Advanced IP Analyser packet viewer', f'  "name": {json.dumps(theme.name)},',
             f'  "dark": {json.dumps(theme.dark)},']
    keys = _COLOUR_FIELDS
    for index, key in enumerate(keys):
        comma = "," if index < len(keys) - 1 else ""
        lines.append(f'  "{key}": "{getattr(theme, key)}"{comma}')
    lines.append("}")
    return "\n".join(lines) + "\n"


def save_personal_theme(theme: Theme, directory: Path | None = None) -> Path:
    if theme.name in BUILTIN_THEMES:
        raise ValueError("choose a name that is not a built-in theme")
    if not _NAME.fullmatch(theme.name):
        raise ValueError("invalid theme name")
    directory = directory or default_theme_dir()
    directory.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", theme.name).strip("-.") or "theme"
    destination = directory / f"{safe}.jsonc"
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".theme-", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(theme_to_jsonc(theme))
        os.replace(temporary, destination)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return destination


# --- resolution ------------------------------------------------------------------------

def apply_contrast(theme: Theme, level: int) -> Theme:
    """Level 0 leaves the theme alone; 1 and 2 push text and borders toward the extreme."""
    if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 2:
        raise ValueError("contrast must be 0, 1 or 2")
    if level == 0:
        return theme
    extreme = "#ffffff" if theme.dark else "#000000"
    amount = 0.5 if level == 1 else 1.0
    return replace(theme, text=mix(theme.text, extreme, amount), muted=mix(theme.muted, extreme, amount),
                   border=mix(theme.border, extreme, 0.4 * amount))


def resolve_theme(name: str, appearance: str = "system", contrast: int = 0,
                  personal: dict[str, Theme] | None = None, system_dark: bool = True) -> Theme:
    if appearance not in APPEARANCES:
        raise ValueError("appearance must be dark, light or system")
    personal = personal or {}
    theme = personal.get(name) or BUILTIN_THEMES.get(name) or BUILTIN_THEMES[DEFAULT_THEME]
    want_dark = system_dark if appearance == "system" else appearance == "dark"
    if theme.dark != want_dark:
        counterpart = _COUNTERPART_PAIRS.get(theme.name)
        fallback = BUILTIN_THEMES["Wireshark Dark" if want_dark else "Wireshark Light"]
        theme = BUILTIN_THEMES.get(counterpart or "", fallback)
        if theme.dark != want_dark:
            theme = fallback
    return apply_contrast(theme, contrast)


def protocol_key(protocol: str) -> str:
    name = protocol.casefold()
    if name in {"tls", "ssl", "tlsv1.2", "tlsv1.3"} or name.startswith("tls"):
        return "tls"
    if name in {"dns", "mdns", "llmnr", "nbns"}:
        return "dns"
    if name in {"quic", "http/3"}:
        return "quic"
    if name in {"tcp", "http", "https", "ssh"}:
        return "tcp"
    if name in {"udp", "ntp", "dhcp", "ssdp"}:
        return "udp"
    if name == "arp":
        return "arp"
    if name in {"icmp", "icmpv6"}:
        return "icmp"
    return "other"


def row_colours(theme: Theme, protocol: str) -> tuple[str, str]:
    background = getattr(theme, protocol_key(protocol))
    return background, text_for(background)


# --- preferences -----------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class ViewerPrefs:
    theme: str = DEFAULT_THEME
    appearance: str = "dark"
    contrast: int = 0
    zoom: int = 100
    colorize: bool = True
    columns: tuple[str, ...] = field(default_factory=tuple)


def default_prefs_path() -> Path:
    return Path.home() / ".config" / "advanced-ip-analyser" / "packet-viewer.json"


def load_prefs(path: Path | None = None) -> ViewerPrefs:
    path = path or default_prefs_path()
    try:
        if path.stat().st_size > MAX_THEME_BYTES:
            return ViewerPrefs()
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ViewerPrefs()
    if not isinstance(data, dict):
        return ViewerPrefs()
    theme = data.get("theme")
    appearance = data.get("appearance")
    contrast = data.get("contrast")
    zoom = data.get("zoom")
    columns = data.get("columns")
    return ViewerPrefs(
        theme=theme if isinstance(theme, str) and _NAME.fullmatch(theme) else DEFAULT_THEME,
        appearance=appearance if appearance in APPEARANCES else "dark",
        contrast=contrast if isinstance(contrast, int) and not isinstance(contrast, bool) and 0 <= contrast <= 2 else 0,
        zoom=zoom if isinstance(zoom, int) and not isinstance(zoom, bool) and 50 <= zoom <= 300 else 100,
        colorize=data.get("colorize") is not False,
        columns=tuple(c for c in columns if isinstance(c, str) and len(c) <= 24)[:32]
        if isinstance(columns, list) else ())


def save_prefs(prefs: ViewerPrefs, path: Path | None = None) -> None:
    path = path or default_prefs_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"theme": prefs.theme, "appearance": prefs.appearance, "contrast": prefs.contrast,
               "zoom": prefs.zoom, "colorize": prefs.colorize, "columns": list(prefs.columns)}
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".prefs-", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, indent=2)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
