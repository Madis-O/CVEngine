#Explain.py  Offline root-cause, CWE, CVSS 3.1 vector, and fix hints
# Maps crash types and static/secret rule IDs to real CWE IDs, computed CVSS 3.1 scores/vectors, why it happened, and how to fix it.
from functools import lru_cache

CRASH_RULES = {
    "SIGSEGV": (
        "CWE-119",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H",
        "Segmentation fault in native/C extension code",
        "Check native extension bounds/pointer handling or pin a patched version of the C library",
    ),
    "SIGABRT": (
        "CWE-119",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H",
        "Process aborted in native/C extension code (likely memory corruption or failed C assert)",
        "Audit the native call boundary and validate sizes/buffers before passing input to C code",
    ),
    "SIGBUS": (
        "CWE-119",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H",
        "Bus error in native/C extension code (misaligned or invalid memory access)",
        "Validate buffer alignment and length before invoking the native extension",
    ),
    "TimeoutError": (
        "CWE-400",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "Execution hung on crafted input (possible infinite loop or algorithmic complexity DoS)",
        "Add iteration/time bounds or replace non-linear parsing loops",
    ),
    "MemoryError": (
        "CWE-400",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "Unbounded memory allocation triggered by input",
        "Cap input size, allocation length, or decompression ratio before allocating",
    ),
    "RecursionError": (
        "CWE-674",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "Unbounded recursion depth on nested or repetitive input (stack exhaustion DoS)",
        "Enforce a max nesting depth or rewrite the recursive step iteratively",
    ),
    "AssertionError": (
        "CWE-617",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Internal invariant failed (or assert was used for input validation)",
        "Replace assert with an explicit check and raise ValueError; asserts are stripped under python -O",
    ),
    "IndexError": (
        "CWE-129",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Out-of-bounds sequence access on unexpected or truncated input",
        "Validate sequence length before indexing instead of assuming elements exist",
    ),
    "KeyError": (
        "CWE-755",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Missing dictionary key assumed to exist in parsed input",
        "Use .get() or explicitly validate required keys before access",
    ),
    "ZeroDivisionError": (
        "CWE-369",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Division or modulo by zero reachable from input",
        "Guard against zero denominators before dividing",
    ),
    "OverflowError": (
        "CWE-190",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Numeric overflow on extreme input values",
        "Clamp or reject out-of-range numeric inputs before arithmetic or C conversion",
    ),
    "AttributeError": (
        "CWE-476",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Attribute accessed on None or unexpected object type from malformed input",
        "Check for None and validate object types before dereferencing attributes",
    ),
    "UnicodeDecodeError": (
        "CWE-755",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Invalid byte sequence decoded without error handling",
        "Handle invalid encodings explicitly (errors='replace' or catch UnicodeDecodeError)",
    ),
    "UnicodeEncodeError": (
        "CWE-755",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Unencodable characters (e.g. surrogates) passed directly to encoder",
        "Sanitize or handle surrogate/invalid codepoints before encoding",
    ),
    "error": (
        "CWE-755",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "Low-level parser/struct/regex error escaped unhandled",
        "Validate input structure and catch parser errors at the boundary",
    ),
}

DEFAULT_CRASH = (
    "CWE-755",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
    "Unhandled exception reached on malformed or edge-case input",
    "Validate inputs at the entry point and raise a documented error instead of crashing",
)

RULE_CVSS = {
    "private-key": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "aws-access-key": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "aws-secret-key": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "github-token": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "stripe-live-key": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "anthropic-api-key": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "openai-api-key": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "npm-token": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "pypi-token": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "slack-token": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    "google-api-key": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "jwt-token": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "generic-secret-assign": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "high-entropy-secret": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "code-exec": ("CWE-94", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "buffer-overflow": ("CWE-120", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "format-string": ("CWE-134", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "unsafe-deserialize": ("CWE-502", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "unsafe-yaml": ("CWE-502", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "os-shell-exec": ("CWE-78", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "subprocess-shell": ("CWE-78", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "sql-injection": ("CWE-89", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "nosql-injection": ("CWE-943", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "ssti-template": ("CWE-1336", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "open-redirect": ("CWE-601", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "obfuscated-exec": ("CWE-506", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "trojan-source": ("CWE-838", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"),
    "supply-chain-hook": ("CWE-506", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"),
    "supply-chain-exfil": ("CWE-506", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "gha-script-injection": ("CWE-78", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"),
    "gha-pwn-request": ("CWE-94", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    "gha-unpinned-action": ("CWE-829", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "gha-excessive-perms": ("CWE-250", "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "gha-cache-poisoning": ("CWE-345", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N"),
    "gha-artipacked": ("CWE-522", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "gha-compromised-action": ("CWE-506", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    "prototype-pollution": ("CWE-1321", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H"),
    "exfil-webhook": ("CWE-200", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "path-traversal": ("CWE-22", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    "archive-extractall": ("CWE-22", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L"),
    "xxe-xml": ("CWE-611", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L"),
    "redos-regex": ("CWE-1333", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    "ssrf-request": ("CWE-918", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"),
    "xss-template": ("CWE-79", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "jwt-no-verify": ("CWE-347", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "jwt-alg-confusion": ("CWE-327", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "jwt-weak-secret": ("CWE-798", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "missing-auth-middleware": ("CWE-862", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    "cors-credentials-wildcard": ("CWE-942", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"),
    "unsafe-file-upload": ("CWE-434", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N"),
    "ssrf-token-leak": ("CWE-918", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N"),
    "client-secret-leak": ("CWE-200", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "graphql-misconfig": ("CWE-200", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L"),
    "mcp-tool-poisoning": ("CWE-74", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N"),
    "mcp-unpinned-server": ("CWE-829", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "mcp-unauth-network": ("CWE-306", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "mcp-tool-rce": ("CWE-78", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "llm-unsafe-output": ("CWE-94", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "k8s-privileged-container": ("CWE-250", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
    "k8s-host-namespace": ("CWE-250", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N"),
    "k8s-root-user": ("CWE-250", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "k8s-cluster-admin": ("CWE-269", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "tf-public-ingress": ("CWE-284", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L"),
    "tf-public-storage": ("CWE-284", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
    "tf-iam-wildcard": ("CWE-269", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    "tf-unencrypted-storage": ("CWE-311", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "debug-enabled": ("CWE-489", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "world-writable": ("CWE-732", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    "container-privileged": ("CWE-250", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
    "supply-chain-pipe": ("CWE-494", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "tls-no-verify": ("CWE-295", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "tls-unverified-ctx": ("CWE-295", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    "insecure-temp": ("CWE-377", "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:H/A:N"),
    "weak-hash": ("CWE-328", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
    "weak-random": ("CWE-330", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "insecure-cookie": ("CWE-614", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
    "xpath-injection": ("CWE-643", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "ldap-injection": ("CWE-90", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "session-trust-boundary": ("CWE-501", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N"),
}


@lru_cache(maxsize=64)
def cvss_score(vector):
    try:
        from cvss import CVSS3
        return float(CVSS3(vector).base_score)
    except Exception:
        return 5.0


def rule_metadata(rule, fallback_cwe="CWE-20", fallback_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"):
    cwe, vector = RULE_CVSS.get(rule, (fallback_cwe, fallback_vector))
    return cwe, vector, cvss_score(vector)


def explain_crash(exc_type, exc_msg, code_line=""):
    cwe, vector, cause, fix = CRASH_RULES.get(exc_type, DEFAULT_CRASH)
    line = (code_line or "").strip()

    if exc_type == "TimeoutError" and ("re." in line or "regex" in line or "match(" in line or "search(" in line):
        cwe = "CWE-1333"
        cause = "Possible ReDoS — regex backtracking hung on crafted input"
        fix = "Simplify nested quantifiers, use atomic/possessive patterns, or bound input length"
    elif exc_type == "IndexError" and "[" in line:
        cause = f"Out-of-bounds index access at `{line}`"
    elif exc_type == "ZeroDivisionError" and ("/" in line or "%" in line):
        cause = f"Unchecked zero divisor at `{line}`"
    elif exc_type == "RecursionError" and line:
        cause = f"Unbounded recursion hitting `{line}`"
    elif exc_type.startswith("SIG") and exc_type not in CRASH_RULES:
        cwe = "CWE-119"
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:H"
        cause = f"Process killed by signal {exc_type} in native code"
        fix = "Inspect native extension calls and validate inputs before crossing the C boundary"

    if exc_msg and exc_type not in ("TimeoutError", "RecursionError") and len(exc_msg) < 100:
        cause = f"{cause} ({exc_msg})"

    return cvss_score(vector), cwe, vector, cause, fix
