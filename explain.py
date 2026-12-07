#Explain.py  Offline root-cause and fix hints for hunt crashes
# Takes a crash type + the line it blew up on and gives a triage score, why it happened, and how to fix it.

RULES = {
    "SIGSEGV": (
        9.0,
        "Segmentation fault in native/C extension code",
        "Check native extension bounds/pointer handling or pin a patched version of the C library",
    ),
    "SIGABRT": (
        9.0,
        "Process aborted in native/C extension code (likely memory corruption or failed C assert)",
        "Audit the native call boundary and validate sizes/buffers before passing input to C code",
    ),
    "SIGBUS": (
        9.0,
        "Bus error in native/C extension code (misaligned or invalid memory access)",
        "Validate buffer alignment and length before invoking the native extension",
    ),
    "TimeoutError": (
        7.5,
        "Execution hung on crafted input (possible infinite loop or algorithmic complexity DoS)",
        "Add iteration/time bounds or replace non-linear parsing loops",
    ),
    "MemoryError": (
        7.5,
        "Unbounded memory allocation triggered by input",
        "Cap input size, allocation length, or decompression ratio before allocating",
    ),
    "RecursionError": (
        7.0,
        "Unbounded recursion depth on nested or repetitive input (stack exhaustion DoS)",
        "Enforce a max nesting depth or rewrite the recursive step iteratively",
    ),
    "AssertionError": (
        6.0,
        "Internal invariant failed (or assert was used for input validation)",
        "Replace assert with an explicit check and raise ValueError; asserts are stripped under python -O",
    ),
    "IndexError": (
        5.0,
        "Out-of-bounds sequence access on unexpected or truncated input",
        "Validate sequence length before indexing instead of assuming elements exist",
    ),
    "KeyError": (
        5.0,
        "Missing dictionary key assumed to exist in parsed input",
        "Use .get() or explicitly validate required keys before access",
    ),
    "ZeroDivisionError": (
        5.0,
        "Division or modulo by zero reachable from input",
        "Guard against zero denominators before dividing",
    ),
    "OverflowError": (
        5.0,
        "Numeric overflow on extreme input values",
        "Clamp or reject out-of-range numeric inputs before arithmetic or C conversion",
    ),
    "AttributeError": (
        5.0,
        "Attribute accessed on None or unexpected object type from malformed input",
        "Check for None and validate object types before dereferencing attributes",
    ),
    "UnicodeDecodeError": (
        4.5,
        "Invalid byte sequence decoded without error handling",
        "Handle invalid encodings explicitly (errors='replace' or catch UnicodeDecodeError)",
    ),
    "UnicodeEncodeError": (
        4.5,
        "Unencodable characters (e.g. surrogates) passed directly to encoder",
        "Sanitize or handle surrogate/invalid codepoints before encoding",
    ),
    "error": (
        4.5,
        "Low-level parser/struct/regex error escaped unhandled",
        "Validate input structure and catch parser errors at the boundary",
    ),
}

DEFAULT_RULE = (
    4.0,
    "Unhandled exception reached on malformed or edge-case input",
    "Validate inputs at the entry point and raise a documented error instead of crashing",
)


def explain_crash(exc_type, exc_msg, code_line=""):
    score, cause, fix = RULES.get(exc_type, DEFAULT_RULE)
    line = (code_line or "").strip()

    if exc_type == "TimeoutError" and ("re." in line or "regex" in line or "match(" in line or "search(" in line):
        cause = "Possible ReDoS — regex backtracking hung on crafted input"
        fix = "Simplify nested quantifiers, use atomic/possessive patterns, or bound input length"
    elif exc_type == "IndexError" and "[" in line:
        cause = f"Out-of-bounds index access at `{line}`"
    elif exc_type == "ZeroDivisionError" and ("/" in line or "%" in line):
        cause = f"Unchecked zero divisor at `{line}`"
    elif exc_type == "RecursionError" and line:
        cause = f"Unbounded recursion hitting `{line}`"
    elif exc_type.startswith("SIG") and exc_type not in RULES:
        score = 8.5
        cause = f"Process killed by signal {exc_type} in native code"
        fix = "Inspect native extension calls and validate inputs before crossing the C boundary"

    if exc_msg and exc_type not in ("TimeoutError", "RecursionError") and len(exc_msg) < 100:
        cause = f"{cause} ({exc_msg})"

    return score, cause, fix
