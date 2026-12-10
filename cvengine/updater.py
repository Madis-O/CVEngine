#Updater.py  Cross-platform self-updater for CVEngine (macOS, Linux, Windows)
# Supports `cvng update` and `cvng update --check`: uses `git pull --ff-only` for dev checkouts,
# or pip-installs the latest GitHub archive cleanly into the active venv (with Windows .exe rename-dance).
import compileall
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

from cvengine import __version__ as VERSION

REPO_SLUG = "Madis-O/CVEngine"
REPO_BRANCH = "main"
ARCHIVE_URL = f"https://github.com/{REPO_SLUG}/archive/refs/heads/{REPO_BRANCH}.zip"
ARCHIVE_FALLBACK_URL = f"https://api.github.com/repos/{REPO_SLUG}/zipball/{REPO_BRANCH}"
COMMIT_API_URL = f"https://api.github.com/repos/{REPO_SLUG}/commits/{REPO_BRANCH}"
TRANSIENT_HTTP_CODES = {429, 500, 502, 503, 504}


class UpdateError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _is_windows():
    return os.name == "nt"


def _package_dir():
    return os.path.dirname(os.path.abspath(__file__))


def _git_checkout_root():
    # If cvengine/ sits directly inside a git checkout (editable dev install), return that root
    parent = os.path.dirname(_package_dir())
    if os.path.exists(os.path.join(parent, ".git")) and os.path.isfile(os.path.join(parent, "pyproject.toml")):
        return parent
    return None


def _local_git_head(repo_root):
    git = shutil.which("git")
    if not git or not repo_root:
        return ""
    try:
        proc = subprocess.run(
            [git, "-C", repo_root, "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5, check=True,
        )
        return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def fetch_latest_remote(timeout=8):
    req = urllib.request.Request(
        COMMIT_API_URL,
        headers={"User-Agent": f"CVEngine/{VERSION}", "Accept": "application/vnd.github+json"},
    )
    try:
        # cvengine: ignore[ssrf-request] -- hardcoded COMMIT_API_URL constant
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, OSError, ValueError) as err:
        raise UpdateError(f"could not reach GitHub ({err})")
    sha = (data.get("sha") or "")[:7]
    msg = ((data.get("commit") or {}).get("message") or "").splitlines()[0].strip()
    return {"sha": sha, "message": msg}


def _cleanup_old_windows_shims(scripts_dir):
    try:
        names = os.listdir(scripts_dir)
    except OSError:
        return
    for name in names:
        low = name.lower()
        if (low.startswith("cvng.exe.") or low.startswith("cvengine.exe.")) and low.endswith(".old"):
            try:
                os.remove(os.path.join(scripts_dir, name))
            except OSError:
                pass


def _windows_scripts_dirs(scripts_dir):
    dirs = [scripts_dir]
    prefix_scripts = os.path.join(sys.prefix, "Scripts")
    seen = set()
    unique = []
    for d in dirs + [prefix_scripts]:
        norm = os.path.normcase(os.path.normpath(os.path.abspath(d)))
        if norm not in seen and os.path.isdir(d):
            seen.add(norm)
            unique.append(d)
    return unique


def _stage_windows_shims(scripts_dir):
    # Windows locks a running .exe against overwrite; try renaming aside with a unique PID suffix first
    moved = []
    locked = []
    pid = os.getpid()
    for folder in _windows_scripts_dirs(scripts_dir):
        _cleanup_old_windows_shims(folder)
        for name in ("cvng.exe", "cvengine.exe"):
            src = os.path.join(folder, name)
            dst = f"{src}.{pid}.old"
            if os.path.exists(src):
                try:
                    os.rename(src, dst)
                    moved.append((src, dst))
                except OSError:
                    locked.append(src)
    return moved, locked


def _format_pip_error(stderr, stdout):
    raw = (stderr or stdout or "pip upgrade failed").strip()
    lines = [line.strip() for line in raw.splitlines() if line.strip()]
    if not lines:
        return "pip upgrade failed"
    err_lines = [line for line in lines if line.startswith("ERROR:")]
    if err_lines:
        return " | ".join(err_lines[-2:])
    return " | ".join(lines[-2:])


def _is_windows_lock_error(text):
    low = (text or "").lower()
    return any(
        tok in low
        for tok in (
            "winerror 5",
            "winerror 32",
            "access is denied",
            "being used by another process",
            "check the permissions",
        )
    )


def _launch_windows_deferred_update(py_exe, src_zip_path, missing_deps, sha):
    # Hand off pip reinstall to a detached python.exe that runs right after cvng.exe exits and releases its lock
    work_dir = tempfile.mkdtemp(prefix="cvengine-winupd-")
    dst_zip = os.path.join(work_dir, "cvengine-main.zip")
    shutil.copy2(src_zip_path, dst_zip)
    sha_marker = _sha_marker_path(py_exe)
    err_log = os.path.join(os.path.dirname(sha_marker), "last_update_error.log")
    helper_path = os.path.join(work_dir, "_finish_update.py")
    helper_code = (
        "import compileall, os, shutil, subprocess, sys, time\n"
        f"zip_path = {dst_zip!r}\n"
        f"work_dir = {work_dir!r}\n"
        f"missing_deps = {list(missing_deps)!r}\n"
        f"sha = {sha!r}\n"
        f"sha_marker = {sha_marker!r}\n"
        f"err_log = {err_log!r}\n"
        "time.sleep(0.6)\n"
        "last_err = ''\n"
        "ok = False\n"
        "for _ in range(6):\n"
        "    proc = subprocess.run(\n"
        "        [sys.executable, '-m', 'pip', 'install', '--force-reinstall', '--no-deps', '--no-cache-dir', '--quiet', zip_path],\n"
        "        capture_output=True, text=True, timeout=180,\n"
        "    )\n"
        "    if proc.returncode == 0:\n"
        "        ok = True\n"
        "        break\n"
        "    last_err = (proc.stderr or proc.stdout or '').strip()\n"
        "    time.sleep(1.0)\n"
        "if ok and missing_deps:\n"
        "    dep = subprocess.run([sys.executable, '-m', 'pip', 'install', '--quiet', '--no-cache-dir', *missing_deps], capture_output=True, text=True, timeout=180)\n"
        "    if dep.returncode != 0:\n"
        "        ok = False\n"
        "        last_err = (dep.stderr or dep.stdout or '').strip()\n"
        "if ok:\n"
        "    if sha:\n"
        "        try:\n"
        "            with open(sha_marker, 'w', encoding='utf-8') as h: h.write(sha[:7] + '\\n')\n"
        "        except OSError:\n"
        "            pass\n"
        "    try:\n"
        "        if os.path.exists(err_log): os.remove(err_log)\n"
        "    except OSError:\n"
        "        pass\n"
        "    try:\n"
        "        import cvengine\n"
        "        compileall.compile_dir(os.path.dirname(cvengine.__file__), quiet=1)\n"
        "    except Exception:\n"
        "        pass\n"
        "elif last_err:\n"
        "    try:\n"
        "        with open(err_log, 'w', encoding='utf-8') as h: h.write(last_err + '\\n')\n"
        "    except OSError:\n"
        "        pass\n"
        "shutil.rmtree(work_dir, ignore_errors=True)\n"
    )
    with open(helper_path, "w", encoding="utf-8") as handle:
        handle.write(helper_code)
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.Popen(
        [py_exe, helper_path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=flags,
    )


def _rollback_windows_shims(moved):
    for src, dst in moved:
        if not os.path.exists(src) and os.path.exists(dst):
            try:
                os.rename(dst, src)
            except OSError:
                pass


def _update_git_checkout(repo_root, on_status=None):
    git = shutil.which("git")
    if not git:
        raise UpdateError("git is not installed")
    before = _local_git_head(repo_root)
    if on_status:
        on_status("CVEngine ][ pulling latest commits ...")
    status_proc = subprocess.run(
        [git, "-C", repo_root, "status", "--porcelain"],
        capture_output=True, text=True, timeout=10,
    )
    if status_proc.stdout.strip():
        raise UpdateError(f"local checkout at {repo_root} has uncommitted changes; commit or stash them before updating")
    pull = subprocess.run(
        [git, "-C", repo_root, "pull", "--ff-only"],
        capture_output=True, text=True, timeout=60,
    )
    if pull.returncode != 0:
        err = (pull.stderr or pull.stdout or "git pull failed").strip().splitlines()[-1]
        raise UpdateError(f"git pull failed: {err}")
    after = _local_git_head(repo_root)
    compileall.compile_dir(_package_dir(), quiet=1)
    return {
        "mode": "git",
        "before": before,
        "after": after,
        "changed": before != after,
        "detail": pull.stdout.strip().splitlines()[-1] if pull.stdout.strip() else "up to date",
    }


def _sha_marker_path(py_exe=None):
    exe = os.path.abspath(py_exe or sys.executable)
    venv_root = os.path.dirname(os.path.dirname(exe))
    return os.path.join(venv_root, ".cvengine_sha")


def _read_installed_sha(py_exe=None):
    path = _sha_marker_path(py_exe)
    try:
        # cvengine: ignore[path-traversal] -- local venv SHA marker derived from sys.executable
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()[:7]
    except OSError:
        return ""


def _write_installed_sha(sha, py_exe=None):
    if not sha:
        return
    try:
        with open(_sha_marker_path(py_exe), "w", encoding="utf-8") as handle:
            handle.write(sha[:7] + "\n")
    except OSError:
        pass


def _missing_archive_deps(zip_path):
    # Check pyproject.toml inside the downloaded zip for any newly added dependencies
    try:
        with zipfile.ZipFile(zip_path) as zf:
            toml_name = next((n for n in zf.namelist() if n.endswith("/pyproject.toml") and n.count("/") == 1), None)
            if not toml_name:
                return []
            body = zf.read(toml_name).decode("utf-8", errors="ignore")
    except (OSError, zipfile.BadZipFile):
        return []
    match = re.search(r"dependencies\s*=\s*\[(.*?)\]", body, re.DOTALL)
    if not match:
        return []
    missing = []
    for raw in re.findall(r'["\']([^"\']+)["\']', match.group(1)):
        pkg = re.split(r"[<>=!~;\s\[]", raw, maxsplit=1)[0].strip()
        if not pkg:
            continue
        try:
            importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            missing.append(raw)
    return missing


def _download_archive(dest_path, timeout=60, retries=3, backoff=1.0):
    urls = (ARCHIVE_URL, ARCHIVE_FALLBACK_URL)
    last_err = None
    for attempt in range(max(1, retries)):
        url = urls[attempt % len(urls)]
        headers = {"User-Agent": f"CVEngine/{VERSION}"}
        if url == ARCHIVE_FALLBACK_URL:
            headers["Accept"] = "application/vnd.github+json"
        req = urllib.request.Request(url, headers=headers)
        try:
            # cvengine: ignore[ssrf-request] -- hardcoded GitHub archive/zipball URL constants
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest_path, "wb") as out:
                shutil.copyfileobj(resp, out)
            return
        except urllib.error.HTTPError as err:
            last_err = err
            if err.code not in TRANSIENT_HTTP_CODES and attempt + 1 >= len(urls):
                break
        except (urllib.error.URLError, OSError) as err:
            last_err = err
        if attempt + 1 < retries and backoff > 0:
            time.sleep(backoff * (attempt + 1))
    raise UpdateError(f"could not download update archive ({last_err})")


def _update_pip_archive(on_status=None):
    py_exe = sys.executable
    scripts_dir = os.path.dirname(os.path.abspath(py_exe))
    if on_status:
        on_status("CVEngine ][ checking GitHub for latest version ...")
    remote = fetch_latest_remote()
    local_sha = _read_installed_sha(py_exe)
    if local_sha and remote["sha"] and local_sha == remote["sha"]:
        return {
            "mode": "pip",
            "before": local_sha,
            "after": remote["sha"],
            "changed": False,
            "detail": remote["message"] or "already on latest commit",
        }

    if on_status:
        on_status(f"CVEngine ][ downloading CVEngine ({remote['sha']}) ...")

    with tempfile.TemporaryDirectory(prefix="cvengine-update-") as tmp_dir:
        zip_path = os.path.join(tmp_dir, "cvengine-main.zip")
        _download_archive(zip_path)
        missing_deps = _missing_archive_deps(zip_path)

        if on_status:
            on_status(f"CVEngine ][ installing CVEngine ({remote['sha']}) ...")

        is_win = _is_windows()
        moved, locked = _stage_windows_shims(scripts_dir) if is_win else ([], [])
        if is_win and locked:
            _rollback_windows_shims(moved)
            _launch_windows_deferred_update(py_exe, zip_path, missing_deps, remote["sha"])
            return {
                "mode": "pip",
                "before": local_sha or VERSION,
                "after": remote["sha"] or VERSION,
                "changed": True,
                "deferred": True,
                "detail": remote["message"] or f"finishing update to {remote['sha']}",
            }

        # Always --force-reinstall --no-deps so pip replaces cvengine even when __version__ has not bumped
        cmd = [py_exe, "-m", "pip", "install", "--force-reinstall", "--no-deps", "--no-cache-dir", "--quiet", zip_path]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            if proc.returncode != 0:
                _rollback_windows_shims(moved)
                combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
                if is_win and _is_windows_lock_error(combined):
                    _launch_windows_deferred_update(py_exe, zip_path, missing_deps, remote["sha"])
                    return {
                        "mode": "pip",
                        "before": local_sha or VERSION,
                        "after": remote["sha"] or VERSION,
                        "changed": True,
                        "deferred": True,
                        "detail": remote["message"] or f"finishing update to {remote['sha']}",
                    }
                raise UpdateError(f"pip upgrade failed: {_format_pip_error(proc.stderr, proc.stdout)}")
            if missing_deps:
                dep_proc = subprocess.run(
                    [py_exe, "-m", "pip", "install", "--quiet", "--no-cache-dir", *missing_deps],
                    capture_output=True, text=True, timeout=180,
                )
                if dep_proc.returncode != 0:
                    raise UpdateError(f"dependency install failed: {_format_pip_error(dep_proc.stderr, dep_proc.stdout)}")
        except subprocess.TimeoutExpired:
            _rollback_windows_shims(moved)
            raise UpdateError("update timed out while installing update")
        except OSError as err:
            _rollback_windows_shims(moved)
            raise UpdateError(str(err))

    _write_installed_sha(remote["sha"], py_exe)

    # Re-link POSIX ~/.local/bin symlinks if this is the standard ~/.cvengine install
    if os.name != "nt":
        bin_dir = os.path.abspath(os.path.expanduser(os.environ.get("CVENGINE_BIN", "~/.local/bin")))
        if os.path.isdir(bin_dir):
            for name in ("cvng", "cvengine"):
                src = os.path.join(scripts_dir, name)
                dst = os.path.join(bin_dir, name)
                if os.path.exists(src) and os.path.islink(dst):
                    try:
                        os.unlink(dst)
                        os.symlink(src, dst)
                    except OSError:
                        pass

    try:
        subprocess.run(
            [py_exe, "-c", "import compileall, cvengine, os; compileall.compile_dir(os.path.dirname(cvengine.__file__), quiet=1)"],
            check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        pass

    return {
        "mode": "pip",
        "before": local_sha or VERSION,
        "after": remote["sha"] or VERSION,
        "changed": True,
        "detail": remote["message"] or f"updated to {remote['sha']}",
    }


def check_for_update():
    remote = fetch_latest_remote()
    repo_root = _git_checkout_root()
    local_sha = _local_git_head(repo_root) if repo_root else _read_installed_sha()
    return {
        "version": VERSION,
        "local_sha": local_sha,
        "remote_sha": remote["sha"],
        "remote_message": remote["message"],
        "up_to_date": bool(local_sha and remote["sha"] and local_sha == remote["sha"]),
        "mode": "git" if repo_root else "pip",
    }


def run_self_update(check_only=False, on_status=None):
    if check_only:
        return check_for_update()
    repo_root = _git_checkout_root()
    if repo_root:
        return _update_git_checkout(repo_root, on_status=on_status)
    return _update_pip_archive(on_status=on_status)
