#Updater.py  Cross-platform self-updater for CVEngine (macOS, Linux, Windows)
# Supports `cvng update` and `cvng update --check`: uses `git pull --ff-only` for dev checkouts,
# or pip-installs the latest GitHub archive cleanly into the active venv (with Windows .exe rename-dance).
import compileall
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

from cvengine import __version__ as VERSION

REPO_SLUG = "Madis-O/CVEngine"
REPO_BRANCH = "main"
ARCHIVE_URL = f"https://github.com/{REPO_SLUG}/archive/refs/heads/{REPO_BRANCH}.zip"
COMMIT_API_URL = f"https://api.github.com/repos/{REPO_SLUG}/commits/{REPO_BRANCH}"


class UpdateError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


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
    for name in ("cvng.exe.old", "cvengine.exe.old"):
        old_path = os.path.join(scripts_dir, name)
        if os.path.exists(old_path):
            try:
                os.remove(old_path)
            except OSError:
                pass


def _stage_windows_shims(scripts_dir):
    # Windows locks a running .exe against overwrite, but NTFS allows renaming it aside first
    moved = []
    _cleanup_old_windows_shims(scripts_dir)
    for name in ("cvng.exe", "cvengine.exe"):
        src = os.path.join(scripts_dir, name)
        dst = src + ".old"
        if os.path.exists(src):
            try:
                os.rename(src, dst)
                moved.append((src, dst))
            except OSError:
                pass
    return moved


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


def _update_pip_archive(on_status=None):
    py_exe = sys.executable
    scripts_dir = os.path.dirname(os.path.abspath(py_exe))
    if on_status:
        on_status("CVEngine ][ checking GitHub for latest version ...")
    remote = fetch_latest_remote()

    if on_status:
        on_status(f"CVEngine ][ installing latest CVEngine ({remote['sha']}) ...")

    moved = _stage_windows_shims(scripts_dir) if os.name == "nt" else []
    cmd = [py_exe, "-m", "pip", "install", "--upgrade", "--no-cache-dir", "--quiet", ARCHIVE_URL]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if proc.returncode != 0:
            _rollback_windows_shims(moved)
            err = (proc.stderr or proc.stdout or "pip upgrade failed").strip().splitlines()[-1]
            raise UpdateError(f"pip upgrade failed: {err}")
    except subprocess.TimeoutExpired:
        _rollback_windows_shims(moved)
        raise UpdateError("update timed out while downloading from GitHub")
    except OSError as err:
        _rollback_windows_shims(moved)
        raise UpdateError(str(err))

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
        "before": VERSION,
        "after": remote["sha"] or VERSION,
        "changed": True,
        "detail": remote["message"] or f"updated to {remote['sha']}",
    }


def check_for_update():
    remote = fetch_latest_remote()
    repo_root = _git_checkout_root()
    local_sha = _local_git_head(repo_root) if repo_root else ""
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
