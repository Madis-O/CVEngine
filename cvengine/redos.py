#Redos.py  Empirical ReDoS timing-growth verifier (CWE-1333)
# Runs a candidate regex in an isolated subprocess against short growing inputs to separate real exponential backtracking from harmless regexes.
from functools import lru_cache
import json
import os
import re
import signal
import subprocess
import sys
import time

_CLASS_RE = re.compile(r"\[([^\]]+)\]")
_PREFIX_RE = re.compile(r"\(([a-zA-Z0-9])[+*]")


def _pump_candidates(pattern):
    pumps = []
    # Extract literal characters inside character classes or tokens
    classes = _CLASS_RE.findall(pattern)
    for cls in classes:
        if "a-z" in cls or "A-Z" in cls or "\\w" in cls:
            pumps.append("a")
        elif "0-9" in cls or "\\d" in cls:
            pumps.append("0")
        elif " " in cls or "\\s" in cls:
            pumps.append(" ")
        else:
            for ch in cls:
                if ch not in "^-\\":
                    pumps.append(ch)
                    break
    if "\\w" in pattern or "." in pattern:
        pumps.append("a")
    if "\\d" in pattern:
        pumps.append("0")
    if "\\s" in pattern or " " in pattern:
        pumps.append(" ")
    # Also grab literal prefix characters that might appear right before the loop (e.g. "a" in (a+)+)
    for ch in _PREFIX_RE.findall(pattern):
        pumps.insert(0, ch)

    # Deduplicate while preserving order
    seen = set()
    out = []
    for p in pumps:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out or ["a", "0", " "]


def _probe_worker(pattern):
    try:
        compiled = re.compile(pattern)
    except re.error:
        print(json.dumps({"verified": False, "reason": "invalid regex"}))
        return

    def _alarm(_sig, _frame):
        raise TimeoutError("regex probe exceeded 0.4s")

    has_alarm = hasattr(signal, "SIGALRM")
    if has_alarm:
        signal.signal(signal.SIGALRM, _alarm)

    sizes = (14, 20, 26)
    terminators = ("!", "\n", "@")

    for pump in _pump_candidates(pattern)[:4]:
        for term in terminators:
            timings = []
            hung = False
            for n in sizes:
                sample = (pump * n) + term
                t0 = time.perf_counter()
                if has_alarm:
                    signal.alarm(1)
                try:
                    compiled.search(sample)
                except TimeoutError:
                    hung = True
                    timings.append(1.0)
                    break
                finally:
                    if has_alarm:
                        signal.alarm(0)
                timings.append(time.perf_counter() - t0)

            if hung:
                print(json.dumps({
                    "verified": True,
                    "ms": 1000.0,
                    "growth": 99.0,
                    "sample_len": sizes[len(timings) - 1],
                }))
                return

            if len(timings) == 3:
                t1, t2, t3 = timings
                ratio = t3 / max(t2, 1e-6)
                if t3 >= 0.025 and ratio >= 3.5:
                    print(json.dumps({
                        "verified": True,
                        "ms": round(t3 * 1000.0, 1),
                        "growth": round(ratio, 1),
                        "sample_len": sizes[-1],
                    }))
                    return

    print(json.dumps({"verified": False}))


@lru_cache(maxsize=256)
def verify_redos(pattern, timeout_sec=3):
    cmd = [sys.executable, os.path.abspath(__file__), "--check", pattern]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    except subprocess.TimeoutExpired:
        return {"verified": True, "ms": timeout_sec * 1000.0, "growth": 99.0, "sample_len": 26}
    except OSError:
        return {"verified": False}

    lines = (proc.stdout or "").strip().splitlines()
    if not lines:
        return {"verified": False}
    try:
        return json.loads(lines[-1])
    except ValueError:
        return {"verified": False}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        _probe_worker(sys.argv[2])
