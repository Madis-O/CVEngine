#Display.py   Output formatting & accessible color themes for CVEngine
# Dark/light/mono themes tuned for 4.5:1+ contrast on bad SOC/IPS screens, respects NO_COLOR, color never carries meaning alone.
import os

THEMES = {
    "dark": [
        (1, (150, 150, 150)),   # Low
        (2, (190, 200, 90)),    # Lime
        (4, (240, 210, 40)),    # Medium
        (6, (245, 140, 50)),    # Elevated
        (8, (240, 80, 80)),     # High
        (10, (255, 95, 95)),    # Critical (+ bold)
    ],
    "light": [
        (1, (90, 90, 90)),      # Low
        (2, (95, 105, 0)),      # Olive
        (4, (135, 95, 0)),      # Medium
        (6, (175, 80, 0)),      # Elevated
        (8, (170, 20, 20)),     # High
        (10, (190, 0, 0)),      # Critical (+ bold)
    ],
    "mono": None,
}

UI_THEMES = {
    "dark": {
        "accent_hex": "#e55353",
        "accent_rgb": (229, 83, 83),
        "answer_hex": "#d6d8de",
        "muted_hex": "#8b909a",
        "muted_rgb": (139, 144, 154),
        "warn_rgb": (245, 184, 65),
        "fix_rgb": (60, 200, 105),
    },
    "light": {
        "accent_hex": "#a61c1c",
        "accent_rgb": (166, 28, 28),
        "answer_hex": "#262930",
        "muted_hex": "#555a66",
        "muted_rgb": (85, 90, 102),
        "warn_rgb": (175, 80, 0),
        "fix_rgb": (20, 120, 55),
    },
    "mono": None,
}

# Kept for backwards compatibility
ANCHORS = THEMES["dark"]

MESSAGES = [
    (0.1, "(None) no risk"),
    (4.0, "(Low) negligible risk"),
    (7.0, "(Medium) update when you can"),
    (9.0, "(High) update soon"),
    (10.1, "(Critical) Update now"),
]

_ACTIVE_THEME = "dark"


def set_theme(name):
    global _ACTIVE_THEME
    if name in THEMES:
        _ACTIVE_THEME = name


def get_theme():
    if os.environ.get("NO_COLOR"):
        return "mono"
    return _ACTIVE_THEME


def severity_tag(score):
    if score is None:
        return "[N/A]"
    if score >= 9.0:
        return "[CRIT]"
    if score >= 7.0:
        return "[HIGH]"
    if score >= 4.0:
        return "[MED]"
    if score >= 0.1:
        return "[LOW]"
    return "[INFO]"


def _fg(text, rgb, bold=False):
    if rgb is None:
        return text
    r, g, b = rgb
    weight = "1;" if bold else ""
    return f"\033[{weight}38;2;{r};{g};{b}m{text}\033[0m"


def accent(text):
    ui = UI_THEMES.get(get_theme())
    return _fg(text, ui["accent_rgb"], bold=True) if ui else text


def muted(text):
    ui = UI_THEMES.get(get_theme())
    return _fg(text, ui["muted_rgb"]) if ui else text


def warn(text):
    ui = UI_THEMES.get(get_theme())
    return _fg(text, ui["warn_rgb"], bold=True) if ui else text


def fix_marker():
    ui = UI_THEMES.get(get_theme())
    if not ui:
        return "• fix:"
    return f"{_fg('•', ui['fix_rgb'])} fix:"


def blend(score, theme=None):
    anchors = THEMES.get(theme or get_theme())
    if not anchors:
        return None
    if score <= anchors[0][0]:
        return anchors[0][1]
    for (low, low_rgb), (high, high_rgb) in zip(anchors, anchors[1:]):
        if score <= high:
            t = (score - low) / (high - low)
            return tuple(round(a + (b - a) * t) for a, b in zip(low_rgb, high_rgb))
    return anchors[-1][1]


def paint(text, score, theme=None):
    active = theme or get_theme()
    if active == "mono":
        return text
    rgb = blend(score, theme=active)
    return _fg(text, rgb, bold=(score >= 9.0))


def message_for(score):
    for limit, text in MESSAGES:
        if score < limit:
            return text


def sanitize_path(path):
    # Escape newlines, carriage returns, tabs, and ASCII control chars so hostile filenames cannot break terminal/report lines
    if not path:
        return ""
    out = []
    for ch in str(path):
        code = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 32 or code == 127:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)
