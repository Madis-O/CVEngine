#Hunt.py  Property-based bug hunting against a local or cloned repo
# Wraps Hypothesis to throw minimized edge-case inputs at target functions, dedupes crashes by root cause, and explains them.
import ast
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor, as_completed
import importlib
import inspect
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import traceback
import typing

from cvengine.explain import explain_crash

Finding = namedtuple(
    "Finding",
    ["func", "exc_type", "exc_msg", "repro", "file", "line", "code", "score", "cwe", "vector", "cause", "fix"],
)

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".tox", ".mypy_cache",
    "benchmark", "benchmarks", "fuzzer", "fuzz", "fuzzing",
}

SKIP_FILES = {"setup.py", "conftest.py"}

PARSER_HINTS = (
    "parse", "load", "decode", "read", "from_", "unpack", "deserialize",
    "tokenize", "lex", "extract", "clean", "sanitize", "normalize",
    "render", "convert", "split", "eval", "compile", "match", "format",
)

STR_ARG_HINTS = (
    "text", "str", "s", "line", "src", "source", "code", "html", "xml",
    "yaml", "json", "url", "uri", "path", "pattern", "query", "expr",
    "header", "token", "content", "body", "msg", "message", "input", "raw",
)

BYTES_ARG_HINTS = ("bytes", "buf", "buffer", "payload", "packet", "chunk", "blob")
INT_ARG_HINTS = ("n", "num", "count", "size", "limit", "port", "idx", "index", "depth")


class HuntError(Exception):
    def __init__(self, target, reason):
        super().__init__(f"{target}: {reason}")
        self.target = target
        self.reason = reason


def is_git_url(source):
    lower = source.strip().lower()
    if "::" in lower or any(ord(c) < 32 for c in lower):
        return False  # git "transport::address" (ext::sh -c ...) runs commands, never a repo URL
    return lower.startswith(("http://", "https://", "git@", "ssh://")) or lower.endswith(".git")


def _normalize_git_url(source):
    if "://" in source:
        scheme, rest = source.split("://", 1)
        return f"{scheme.lower()}://{rest}"
    return source


def _rmtree_force(path):
    def _on_error(func, target, _exc):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_error)


def _safe_relpath(path, base):
    if not path:
        return ""
    try:
        if os.path.normcase(os.path.abspath(path)).startswith(os.path.normcase(os.path.abspath(base))):
            return os.path.relpath(path, base)
    except ValueError:
        pass
    return path


def resolve_target(source):
    source = source.strip()
    if is_git_url(source):
        source = _normalize_git_url(source)
        git = shutil.which("git")
        if git is None:
            raise HuntError(source, "git isn't installed")
        temp_dir = tempfile.mkdtemp(prefix="cvengine-hunt-")
        try:
            subprocess.run(
                [git, "-c", "protocol.ext.allow=never", "clone", "--depth", "1", "--", source, temp_dir],
                capture_output=True,
                text=True,
                check=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            _rmtree_force(temp_dir)
            raise HuntError(source, "git clone timed out")
        except subprocess.CalledProcessError as err:
            _rmtree_force(temp_dir)
            msg = (err.stderr or "").strip().splitlines()
            raise HuntError(source, msg[-1] if msg else "git clone failed")
        except OSError:
            _rmtree_force(temp_dir)
            raise HuntError(source, "git couldn't run")
        return temp_dir, True

    path = os.path.abspath(os.path.expanduser(source))
    if not os.path.isdir(path):
        raise HuntError(source, f"{path} isn't a directory")
    return path, False


def _search_roots(repo_path):
    roots = []
    src_dir = os.path.join(repo_path, "src")
    if os.path.isdir(src_dir):
        roots.append(src_dir)
    roots.append(repo_path)
    return roots


def _module_name(file_path, roots):
    for root in roots:
        try:
            rel = os.path.relpath(file_path, root)
        except ValueError:
            continue
        if rel.startswith(".."):
            continue
        if rel.endswith("__init__.py"):
            rel = os.path.dirname(rel)
        else:
            rel = rel[:-3]
        parts = [p for p in rel.split(os.sep) if p]
        if parts and all(p.isidentifier() for p in parts):
            return ".".join(parts)
    return None


DANGEROUS_CALLS = {
    "eval", "exec", "system", "popen", "remove", "unlink", "rmdir", "rmtree",
    "Popen", "check_output", "check_call",
}


def _has_dangerous_side_effects(func_node):
    for node in ast.walk(func_node):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_CALLS:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in DANGEROUS_CALLS:
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                return True
    return False


def find_python_targets(repo_path):
    roots = _search_roots(repo_path)
    targets = []
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            if filename in SKIP_FILES or filename.startswith("test_") or filename.endswith("_test.py"):
                continue
            full_path = os.path.join(dirpath, filename)
            mod_name = _module_name(full_path, roots)
            if not mod_name:
                continue
            try:
                with open(full_path, encoding="utf-8-sig", errors="replace") as handle:
                    tree = ast.parse(handle.read(), filename=full_path)
            except (OSError, SyntaxError):
                continue

            for node in tree.body:
                if isinstance(node, ast.FunctionDef):
                    if node.name.startswith("_") or node.name == "main":
                        continue
                    if _has_dangerous_side_effects(node):
                        continue
                    args = node.args.posonlyargs + node.args.args
                    required = len(args) - len(node.args.defaults)
                    if required < 1 or required > 3:
                        continue
                    priority = 0 if any(h in node.name.lower() for h in PARSER_HINTS) else 1
                    targets.append((priority, mod_name, node.name, full_path))
                elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                    init_required = 0
                    for item in node.body:
                        if isinstance(item, ast.FunctionDef) and item.name == "__init__":
                            init_args = item.args.posonlyargs + item.args.args
                            init_required = max(0, len(init_args) - 1 - len(item.args.defaults))
                    if init_required > 0:
                        continue
                    for item in node.body:
                        if not isinstance(item, ast.FunctionDef) or item.name.startswith("_"):
                            continue
                        if _has_dangerous_side_effects(item):
                            continue
                        m_args = item.args.posonlyargs + item.args.args
                        m_required = len(m_args) - 1 - len(item.args.defaults)
                        if m_required < 1 or m_required > 3:
                            continue
                        if any(h in item.name.lower() for h in PARSER_HINTS):
                            targets.append((0, mod_name, f"{node.name}.{item.name}", full_path))

    targets.sort(key=lambda item: (item[0], item[1], item[2]))
    return [(mod, func, path) for _, mod, func, path in targets]


WIN_CRASH_CODES = {
    0xC0000005: "SIGSEGV",
    0xC00000FD: "SIGSEGV",
    0xC0000409: "SIGABRT",
    0xC000001D: "SIGILL",
}


def _crash_signal(code):
    if code < 0:
        unsigned = code & 0xFFFFFFFF
        if unsigned in WIN_CRASH_CODES:
            return WIN_CRASH_CODES[unsigned]
        sig_num = -code
        try:
            return signal.Signals(sig_num).name
        except ValueError:
            return f"SIG{sig_num}"
    if code in WIN_CRASH_CODES:
        return WIN_CRASH_CODES[code]
    return None


def _read_source_line(file_path, line_no):
    if not file_path or not line_no or not os.path.isfile(file_path):
        return ""
    try:
        with open(file_path, encoding="utf-8-sig", errors="replace") as handle:
            lines = handle.readlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()
    except OSError:
        pass
    return ""


def _scrubbed_env(work_dir):
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": work_dir,
        "TMPDIR": work_dir,
        "TEMP": work_dir,
        "TMP": work_dir,
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    }
    if os.name == "nt":
        env["USERPROFILE"] = work_dir
        for key in ("SYSTEMROOT", "COMSPEC", "PATHEXT"):
            if key in os.environ:
                env[key] = os.environ[key]
    return env


def detect_sandbox():
    if shutil.which("firejail"):
        return "firejail"
    for runtime in ("docker", "podman"):
        if shutil.which(runtime):
            try:
                proc = subprocess.run(
                    [runtime, "info"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if proc.returncode == 0:
                    return runtime
            except (OSError, subprocess.TimeoutExpired):
                continue
    return None


def _build_worker_cmd(sandbox, repo_path, work_dir, mod_name, func_name, max_examples):
    worker_file = os.path.abspath(__file__)
    cvengine_dir = os.path.dirname(worker_file)
    repo_abs = os.path.abspath(repo_path)

    if sandbox == "firejail":
        return [
            "firejail",
            "--quiet",
            "--net=none",
            f"--private={work_dir}",
            f"--read-only={repo_abs}",
            f"--read-only={cvengine_dir}",
            "--",
            sys.executable,
            worker_file,
            "--worker",
            repo_abs,
            mod_name,
            func_name,
            str(max_examples),
        ]

    if sandbox in ("docker", "podman"):
        image = os.environ.get("CVENGINE_SANDBOX_IMAGE", "python:3.11-slim")
        return [
            sandbox,
            "run",
            "--rm",
            "--network=none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--memory=512m",
            "--cpus=1",
            "-w",
            "/tmp",
            "-e",
            "HOME=/tmp",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "PYTHONPATH=/opt/cvengine",
            "-v",
            f"{repo_abs}:/repo:ro",
            "-v",
            f"{cvengine_dir}:/opt/cvengine/cvengine:ro",
            image,
            "python3",
            "/opt/cvengine/cvengine/hunt.py",
            "--worker",
            "/repo",
            mod_name,
            func_name,
            str(max_examples),
        ]

    return [
        sys.executable,
        worker_file,
        "--worker",
        repo_abs,
        mod_name,
        func_name,
        str(max_examples),
    ]


def _remap_container_path(file_path, repo_path):
    if file_path and file_path.startswith("/repo/"):
        return os.path.join(os.path.abspath(repo_path), file_path[len("/repo/"):])
    return file_path


def _run_target_subprocess(repo_path, mod_name, func_name, max_examples, timeout_sec, sandbox=None):
    work_dir = tempfile.mkdtemp(prefix="cvengine-work-")
    cmd = _build_worker_cmd(sandbox, repo_path, work_dir, mod_name, func_name, max_examples)
    run_env = None if sandbox in ("docker", "podman") else _scrubbed_env(work_dir)
    try:
        proc = subprocess.run(
            cmd,
            cwd=work_dir,
            env=run_env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        score, cwe, vector, cause, fix = explain_crash("TimeoutError", f"exceeded {timeout_sec}s wall timeout")
        return Finding(
            func=f"{mod_name}.{func_name}",
            exc_type="TimeoutError",
            exc_msg=f"exceeded {timeout_sec}s wall timeout",
            repro="<hung subprocess>",
            file=mod_name,
            line=0,
            code="",
            score=score,
            cwe=cwe,
            vector=vector,
            cause=cause,
            fix=fix,
        ), None
    finally:
        _rmtree_force(work_dir)

    sig = _crash_signal(proc.returncode)
    if sig:
        score, cwe, vector, cause, fix = explain_crash(sig, f"terminated by {sig}")
        return Finding(
            func=f"{mod_name}.{func_name}",
            exc_type=sig,
            exc_msg=f"terminated by {sig}",
            repro="<crashed process>",
            file=mod_name,
            line=0,
            code="",
            score=score,
            cwe=cwe,
            vector=vector,
            cause=cause,
            fix=fix,
        ), None

    output = (proc.stdout or "").strip().splitlines()
    if not output:
        return None, f"{mod_name}.{func_name} - worker produced no output"
    try:
        data = json.loads(output[-1])
    except ValueError:
        return None, f"{mod_name}.{func_name} - unreadable worker output"

    if data["status"] == "ok":
        return None, None
    if data["status"] == "skip":
        return None, f"{mod_name}.{func_name} - {data['reason']}"

    crash = data["crash"]
    file_path = _remap_container_path(crash.get("file") or "", repo_path)
    line_no = crash.get("line") or 0
    code = _read_source_line(file_path, line_no)
    rel_file = _safe_relpath(file_path, repo_path)
    score, cwe, vector, cause, fix = explain_crash(crash["exc_type"], crash["exc_msg"], code)
    return Finding(
        func=f"{mod_name}.{func_name}",
        exc_type=crash["exc_type"],
        exc_msg=crash["exc_msg"],
        repro=crash["repro"],
        file=rel_file or mod_name,
        line=line_no,
        code=code,
        score=score,
        cwe=cwe,
        vector=vector,
        cause=cause,
        fix=fix,
    ), None


def dedupe_findings(findings):
    best = {}
    for item in findings:
        key = (item.exc_type, item.file, item.line) if item.line else (item.exc_type, item.func, 0)
        if key not in best or len(item.repro) < len(best[key].repro):
            best[key] = item
    return sorted(best.values(), key=lambda f: (-f.score, f.func))


def hunt_python(repo_path, on_progress=None, max_examples=50, timeout_sec=15, sandbox="auto", allow_unsafe=False):
    try:
        import hypothesis  # noqa: F401
    except ImportError:
        raise HuntError("python", "hypothesis isn't installed (pip install hypothesis)")

    chosen_sandbox = detect_sandbox() if sandbox == "auto" else sandbox
    unsafe_ok = allow_unsafe or os.environ.get("CVENGINE_UNSAFE_HUNT") == "1"
    if chosen_sandbox is None and not unsafe_ok:
        raise HuntError(
            "sandbox",
            "WARNING: no firejail/docker/podman sandbox available — refusing to run untrusted code on host. "
            "Install a sandbox or explicitly opt in with CVENGINE_UNSAFE_HUNT=1 (runs with scrubbed env + rlimits only)",
        )

    targets = find_python_targets(repo_path)
    if not targets:
        raise HuntError(repo_path, "no testable Python functions found")

    findings = []
    skipped = []
    total = len(targets)
    workers = min(max(1, os.cpu_count() or 2), 4, total)

    if workers == 1:
        for idx, (mod_name, func_name, _) in enumerate(targets, 1):
            if on_progress:
                on_progress(idx, total, f"{mod_name}.{func_name}")
            finding, skip_reason = _run_target_subprocess(
                repo_path, mod_name, func_name, max_examples, timeout_sec, sandbox=chosen_sandbox
            )
            if finding:
                findings.append(finding)
            elif skip_reason:
                skipped.append(skip_reason)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(
                    _run_target_subprocess,
                    repo_path,
                    mod_name,
                    func_name,
                    max_examples,
                    timeout_sec,
                    chosen_sandbox,
                ): f"{mod_name}.{func_name}"
                for mod_name, func_name, _ in targets
            }
            for done, fut in enumerate(as_completed(futures), 1):
                if on_progress:
                    on_progress(done, total, futures[fut])
                finding, skip_reason = fut.result()
                if finding:
                    findings.append(finding)
                elif skip_reason:
                    skipped.append(skip_reason)
        skipped.sort()

    return total - len(skipped), dedupe_findings(findings), skipped


# Same plugin registry pattern as discover.py and project.py
HUNTERS = {"python": hunt_python}


def hunt_repo(source, lang="python", on_progress=None, max_examples=50, allow_unsafe=False):
    if lang not in HUNTERS:
        raise HuntError(lang, f"{lang} isn't supported yet")
    if lang == "python":
        unsafe_ok = allow_unsafe or os.environ.get("CVENGINE_UNSAFE_HUNT") == "1"
        if detect_sandbox() is None and not unsafe_ok:
            raise HuntError(
                "sandbox",
                "WARNING: no firejail/docker/podman sandbox available — refusing to run untrusted code on host. "
                "Install a sandbox or explicitly opt in with CVENGINE_UNSAFE_HUNT=1 (runs with scrubbed env + rlimits only)",
            )
    repo_path, is_temp = resolve_target(source)
    try:
        return HUNTERS[lang](
            repo_path,
            on_progress=on_progress,
            max_examples=max_examples,
            allow_unsafe=allow_unsafe,
        )
    finally:
        if is_temp:
            _rmtree_force(repo_path)


# --- Isolated worker invoked in a subprocess ---

STR_STRESS_SEEDS = [
    "",
    "\x00",
    "a" * 5000,
    "[" * 400 + "]" * 400,
    "{" * 400 + "}" * 400,
    "(" * 400 + ")" * 400,
    "<" * 300 + ">" * 300,
    "../../etc/passwd",
    "..\\..\\windows\\win.ini",
    "%s%s%s%n",
    "0" * 500 + "!",
    "\ud800",
]

BYTES_STRESS_SEEDS = [
    b"",
    b"\x00" * 64,
    b"\xff\xfe\xfd\x80",
    b"[" * 400 + b"]" * 400,
    b"{" * 400 + b"}" * 400,
    b"../../etc/passwd",
]


def _text_strategy(st):
    return st.one_of(st.sampled_from(STR_STRESS_SEEDS), st.text(max_size=256))


def _bytes_strategy(st):
    return st.one_of(st.sampled_from(BYTES_STRESS_SEEDS), st.binary(max_size=256))


def _is_io_hint(hint):
    name = str(hint)
    if "BinaryIO" in name or "IO[bytes]" in name or "BufferedIO" in name or "RawIO" in name:
        return "bytes"
    if "TextIO" in name or "IO[str]" in name or "StringIO" in name:
        return "str"
    return None


def _format_arg(val):
    import io

    if isinstance(val, io.BytesIO):
        return f"io.BytesIO({val.getvalue()!r})"
    if isinstance(val, io.StringIO):
        return f"io.StringIO({val.getvalue()!r})"
    return repr(val)


def _strategy_for_param(param, hint, st):
    import io

    if hint is not None and hint is not inspect._empty:
        io_kind = _is_io_hint(hint)
        if io_kind == "bytes":
            return _bytes_strategy(st).map(io.BytesIO), True
        if io_kind == "str":
            return _text_strategy(st).map(io.StringIO), True
        if hint is str or hint == "str":
            return _text_strategy(st), True
        if hint is bytes or hint == "bytes":
            return _bytes_strategy(st), True
        if hint is int or hint == "int":
            return st.integers(min_value=-100000, max_value=100000), True
        if hint is float or hint == "float":
            return st.floats(allow_nan=True, allow_infinity=True), True
        if hint is bool or hint == "bool":
            return st.booleans(), True
        if isinstance(hint, str):
            return None, True
        try:
            return st.from_type(hint), True
        except Exception:
            # Explicit non-primitive type hint we can't construct -> skip to avoid false positives
            return None, True

    name = param.name.lower()
    if any(h == name or name.endswith("_" + h) for h in BYTES_ARG_HINTS):
        return _bytes_strategy(st), False
    if any(h == name or name.endswith("_" + h) for h in INT_ARG_HINTS):
        return st.integers(min_value=-100000, max_value=100000), False
    if any(h in name for h in STR_ARG_HINTS):
        return _text_strategy(st), False
    return _text_strategy(st), False


def _innermost_repo_frame(tb, repo_path):
    frames = traceback.extract_tb(tb)
    norm_repo = os.path.normcase(os.path.abspath(repo_path))
    repo_frames = [f for f in frames if os.path.normcase(os.path.abspath(f.filename)).startswith(norm_repo)]
    chosen = repo_frames[-1] if repo_frames else (frames[-1] if frames else None)
    if chosen:
        return os.path.abspath(chosen.filename), chosen.lineno
    return "", 0


def _apply_rlimits(cpu_sec=10, mem_bytes=512 * 1024 * 1024, fsize_bytes=1 * 1024 * 1024):
    try:
        import resource
    except ImportError:
        return

    def _cap(name, limit):
        res = getattr(resource, name, None)
        if res is None:
            return
        try:
            _, hard = resource.getrlimit(res)
            val = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
            resource.setrlimit(res, (val, val))
        except (ValueError, OSError):
            pass

    _cap("RLIMIT_CPU", cpu_sec)
    _cap("RLIMIT_FSIZE", fsize_bytes)
    # RLIMIT_AS breaks macOS dyld virtual reservations; use RLIMIT_DATA on non-Linux POSIX
    _cap("RLIMIT_AS" if sys.platform.startswith("linux") else "RLIMIT_DATA", mem_bytes)


def _worker_main(repo_path, mod_name, func_name, max_examples):
    _apply_rlimits()
    from hypothesis import HealthCheck, Phase, given, settings
    from hypothesis import strategies as st

    real_stdout = sys.stdout
    devnull = open(os.devnull, "w")

    def emit(payload):
        real_stdout.write(json.dumps(payload) + "\n")
        real_stdout.flush()

    repo_path = os.path.abspath(repo_path)
    for root in reversed(_search_roots(repo_path)):
        if root not in sys.path:
            sys.path.insert(0, root)

    sys.stdout = devnull
    try:
        mod = importlib.import_module(mod_name)
        if "." in func_name:
            cls_name, method_name = func_name.split(".", 1)
            cls = getattr(mod, cls_name)
            func = getattr(cls(), method_name)
        else:
            func = getattr(mod, func_name)
    except BaseException as err:
        emit({"status": "skip", "reason": f"import failed: {type(err).__name__}"})
        return

    try:
        sig = inspect.signature(func)
    except (ValueError, TypeError):
        emit({"status": "skip", "reason": "uninspectable signature"})
        return

    try:
        hints = typing.get_type_hints(func)
    except Exception:
        hints = getattr(func, "__annotations__", {}) or {}

    strategies = []
    all_typed = True
    for param in sig.parameters.values():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        if param.default is not inspect._empty:
            continue
        strat, typed = _strategy_for_param(param, hints.get(param.name), st)
        if strat is None:
            emit({"status": "skip", "reason": f"unsupported type hint for '{param.name}'"})
            return
        strategies.append(strat)
        if not typed:
            all_typed = False

    if not strategies:
        emit({"status": "skip", "reason": "no required args"})
        return

    captured = {}

    def _alarm_handler(_signum, _frame):
        raise TimeoutError("call exceeded 1s per-input limit")

    has_alarm = hasattr(signal, "SIGALRM")
    if has_alarm:
        signal.signal(signal.SIGALRM, _alarm_handler)

    sys.setrecursionlimit(300)

    def _call_once(args):
        if has_alarm:
            signal.alarm(1)
        try:
            func(*args)
        except UnicodeError:
            captured["args"] = args
            captured["exc"] = sys.exc_info()
            raise
        except (ValueError, SystemExit):
            # Expected validation errors or CLI exits on malformed input
            return
        except TypeError:
            if not all_typed:
                return
            captured["args"] = args
            captured["exc"] = sys.exc_info()
            raise
        except Exception:
            captured["args"] = args
            captured["exc"] = sys.exc_info()
            raise
        finally:
            if has_alarm:
                signal.alarm(0)

    # Always run deterministic stress seeds on 1-arg str/bytes/IO targets first
    seed_inputs = []
    if len(strategies) == 1:
        param = [
            p for p in sig.parameters.values()
            if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
            and p.default is inspect._empty
        ][0]
        hint = hints.get(param.name)
        io_kind = _is_io_hint(hint) if hint is not None else None
        import io
        if io_kind == "bytes":
            seed_inputs = [(io.BytesIO(b),) for b in BYTES_STRESS_SEEDS]
        elif io_kind == "str":
            seed_inputs = [(io.StringIO(s),) for s in STR_STRESS_SEEDS]
        elif hint is bytes or hint == "bytes":
            seed_inputs = [(b,) for b in BYTES_STRESS_SEEDS]
        elif hint in (None, str, "str") and not any(h == param.name.lower() for h in INT_ARG_HINTS):
            seed_inputs = [(s,) for s in STR_STRESS_SEEDS]

    @settings(
        max_examples=max_examples,
        deadline=None,
        database=None,
        derandomize=True,
        phases=[Phase.explicit, Phase.reuse, Phase.generate, Phase.target, Phase.shrink],
        suppress_health_check=list(HealthCheck),
    )
    @given(st.tuples(*strategies))
    def check(args):
        _call_once(args)

    try:
        for seed in seed_inputs:
            _call_once(seed)
        check()
    except Exception:
        if "exc" not in captured:
            emit({"status": "skip", "reason": "strategy generation failed"})
            return
        exc_type, exc_val, exc_tb = captured["exc"]
        file_path, line_no = _innermost_repo_frame(exc_tb, repo_path)
        repro_args = ", ".join(_format_arg(a) for a in captured["args"])
        if len(repro_args) > 200:
            repro_args = repro_args[:197] + "..."
        emit(
            {
                "status": "crash",
                "crash": {
                    "exc_type": exc_type.__name__,
                    "exc_msg": str(exc_val),
                    "repro": f"{func_name}({repro_args})",
                    "file": file_path,
                    "line": line_no,
                },
            }
        )
        return

    emit({"status": "ok"})


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--worker":
        _worker_main(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
