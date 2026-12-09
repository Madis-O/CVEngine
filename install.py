#Install.py  Cross-platform isolated installer for CVEngine (macOS, Linux, Windows)
# Installs CVEngine into ~/.cvengine without touching global Python, and links cvng/cvengine into ~/.local/bin on POSIX.
import argparse
import os
import shutil
import stat
import subprocess
import sys
import venv


def _rmtree_force(path):
    def _on_error(func, target, _exc):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            pass

    if os.path.exists(path):
        shutil.rmtree(path, onerror=_on_error)


def _paths():
    home = os.path.abspath(os.path.expanduser(os.environ.get("CVENGINE_HOME", "~/.cvengine")))
    bin_dir = os.path.abspath(os.path.expanduser(os.environ.get("CVENGINE_BIN", "~/.local/bin")))
    scripts_dir = os.path.join(home, "Scripts" if os.name == "nt" else "bin")
    py_exe = os.path.join(scripts_dir, "python.exe" if os.name == "nt" else "python")
    return home, bin_dir, scripts_dir, py_exe


def _on_path(directory):
    norm = os.path.normcase(os.path.abspath(directory))
    entries = os.environ.get("PATH", "").split(os.pathsep)
    return any(os.path.normcase(os.path.abspath(os.path.expanduser(p))) == norm for p in entries if p)


def install(repo_dir, editable=False):
    home, bin_dir, scripts_dir, py_exe = _paths()

    if not os.path.exists(py_exe):
        print(f"Creating isolated environment in {home} ...")
        venv.create(home, with_pip=True)
        subprocess.run([py_exe, "-m", "pip", "install", "--quiet", "--upgrade", "pip"], check=True)

    cmd = [py_exe, "-m", "pip", "install", "--quiet", "--upgrade"]
    if editable:
        cmd.append("-e")
    cmd.append(repo_dir)

    print("Installing CVEngine ...")
    subprocess.run(cmd, check=True)

    if os.name == "nt":
        print(f"\nInstalled in {home}")
        if not _on_path(scripts_dir):
            print("Add this folder to your user PATH to run `cvng` from anywhere:")
            print(f"  {scripts_dir}")
            print("PowerShell one-liner (restart terminal after):")
            print(f'  [Environment]::SetEnvironmentVariable("Path", $env:Path + ";{scripts_dir}", "User")')
        else:
            print("Done — run `cvng` from any terminal.")
        return

    os.makedirs(bin_dir, exist_ok=True)
    for name in ("cvng", "cvengine"):
        src = os.path.join(scripts_dir, name)
        dst = os.path.join(bin_dir, name)
        if os.path.lexists(dst):
            os.unlink(dst)
        if os.path.exists(src):
            os.symlink(src, dst)

    print(f"\nInstalled in {home} and linked into {bin_dir}")
    if not _on_path(bin_dir):
        shell_rc = "~/.zshrc" if sys.platform == "darwin" else "~/.bashrc"
        print(f"Add {bin_dir} to your PATH to run `cvng` from anywhere:")
        print(f'  echo \'export PATH="$HOME/.local/bin:$PATH"\' >> {shell_rc} && source {shell_rc}')
    else:
        print("Done — run `cvng` from any terminal.")


def uninstall():
    home, bin_dir, _, _ = _paths()
    if os.name != "nt":
        for name in ("cvng", "cvengine"):
            dst = os.path.join(bin_dir, name)
            if os.path.islink(dst):
                os.unlink(dst)
    _rmtree_force(home)
    print(f"Removed {home} and CVEngine links.")


def main():
    parser = argparse.ArgumentParser(description="Isolated cross-platform installer for CVEngine")
    parser.add_argument("--editable", "-e", action="store_true", help="Install in editable dev mode")
    parser.add_argument("--uninstall", action="store_true", help="Remove CVEngine isolated install")
    args = parser.parse_args()

    if args.uninstall:
        uninstall()
        return

    repo_dir = os.path.dirname(os.path.abspath(__file__))
    install(repo_dir, editable=args.editable)


if __name__ == "__main__":
    main()
