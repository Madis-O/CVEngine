#Display.py   Output formatting & high-contrast SOC color theme for CVEngine
# Calm cyan UI chrome + high-contrast CVSS severity gradient (readable on dark & light screens).

THEME_ACCENT = "#38bdf8"
THEME_ANSWER = "#cbd5e1"
THEME_MUTED = "#7c8594"
THEME_WARN = "#f5b841"

ANCHORS = [
    (1, (156, 163, 175)),   # slate (None/Info)
    (2, (195, 212, 118)),   # soft sage-yellow (Low)
    (4, (245, 214, 92)),    # crisp gold (Medium low)
    (6, (250, 166, 72)),    # warm amber (Medium high)
    (8, (255, 110, 88)),    # high-contrast coral-red (High)
    (10, (255, 78, 98)),    # vivid crimson-rose (Critical)
]

MESSAGES = [
    (0.1, "(None) no risk"),
    (4.0, "(Low) negligible risk"),
    (7.0, "(Medium) update when you can"),
    (9.0, "(High) update soon"),
    (10.1, "(Critical) Update now"),
]


def accent(text):
    return f"\033[1;38;2;56;189;248m{text}\033[0m"


def muted(text):
    return f"\033[38;2;124;133;148m{text}\033[0m"


def warn(text):
    return f"\033[1;38;2;245;184;65m{text}\033[0m"


def blend(score):
    if score <= ANCHORS[0][0]:
        return ANCHORS[0][1]
    for (low, low_rgb), (high, high_rgb) in zip(ANCHORS, ANCHORS[1:]):
        if score <= high:
            t = (score - low) / (high - low)
            return tuple(round(a + (b - a) * t) for a, b in zip(low_rgb, high_rgb))
    return ANCHORS[-1][1]


def paint(text, score):
    r, g, b = blend(score)
    weight = "1;" if score >= 7.0 else ""
    return f"\033[{weight}38;2;{r};{g};{b}m{text}\033[0m"


def message_for(score):
    for limit, text in MESSAGES:
        if score < limit:
            return text
