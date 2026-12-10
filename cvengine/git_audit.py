#Git_audit.py  Git PR-diff scoping and commit-history secret/stealth archaeology
# Powers `cvng audit . --diff <ref>` (fast PR/branch audit) and `--history <N>` (catches deleted secrets/backdoors in git log).
import os
import re
import shutil
import subprocess

from cvengine.explain import rule_metadata
from cvengine import secrets_scan
from cvengine import stealth

COMMIT_MARKER = re.compile(r"^===COMMIT:([0-9a-fA-F]+)===.*$")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")
SKIP_HIST_EXTS = secrets_scan.SKIP_EXTS


def _git_bin(repo_path):
    git = shutil.which("git")
    if not git or not os.path.exists(os.path.join(repo_path, ".git")):
        return None
    return git


# A scanned repo's own .git/config can make git run commands (fsmonitor hook, textconv, external diff).
# Command-line -c and these flags beat anything the repo sets, so every git call here gets them.
NO_EXEC = ["-c", "core.fsmonitor=false"]
DIFF_NO_EXEC = ["--no-ext-diff", "--no-textconv"]
LFS_FILTER_CMDS = {"git-lfs clean -- %f", "git-lfs smudge -- %f", "git-lfs filter-process"}


def _repo_filter_cmds(git, repo_path):
    """Filter drivers the repo's own config defines. git runs them on worktree diffs and no flag turns
    that off, so callers refuse instead. Stock git-lfs is fine."""
    try:
        proc = subprocess.run(
            [git, "-C", repo_path, *NO_EXEC, "config", "--show-scope", "--get-regexp", r"^filter\..*\.(clean|smudge|process)$"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return ["(couldn't read git config)"]
    if proc.returncode not in (0, 1):  # 1 = nothing matched
        return ["(couldn't read git config)"]
    bad = []
    for line in proc.stdout.splitlines():
        parts = line.split(None, 2)  # scope, key, value
        if len(parts) < 2 or parts[0] not in ("local", "worktree"):
            continue
        if len(parts) == 3 and parts[2].strip() in LFS_FILTER_CMDS:
            continue
        bad.append(parts[1])
    return bad


def changed_files_for_diff(repo_path, diff_ref):
    repo_path = os.path.abspath(repo_path)
    git = _git_bin(repo_path)
    if not git:
        return None, "diff: not a git repository"
    diff_ref = str(diff_ref or "").strip()
    if not diff_ref or diff_ref.startswith("-") or any(ord(c) < 32 for c in diff_ref):
        # '--output=/some/file' would be a git option, not a ref
        return None, f"diff: refusing suspicious git ref {diff_ref!r}"

    files = set()
    # Try merge-base diff (PR style: ref...HEAD) first, fall back to direct diff against ref.
    # The fallback compares against the worktree, which runs filter drivers, so skip it if the repo defines any.
    specs = [f"{diff_ref}...HEAD"]
    bad_filters = _repo_filter_cmds(git, repo_path)
    if not bad_filters:
        specs.append(diff_ref)
    ran_ok = False
    for spec in specs:
        try:
            proc = subprocess.run(
                [git, "-C", repo_path, *NO_EXEC, "diff", *DIFF_NO_EXEC, "--name-only", "--diff-filter=ACMR", spec],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            ran_ok = True
            for line in proc.stdout.splitlines():
                rel = line.strip().replace("\\", "/")
                if rel:
                    files.add(rel)
        except (OSError, subprocess.SubprocessError):
            continue

    if bad_filters:
        return None, (
            f"diff: repo git config defines filter commands ({', '.join(bad_filters)}) that git would run; "
            "refusing --diff, inspect .git/config"
        )
    if not ran_ok:
        return None, f"diff: unknown git ref '{diff_ref}'"

    # Include untracked files when diffing working tree against HEAD
    if diff_ref == "HEAD":
        try:
            proc = subprocess.run(
                [git, "-C", repo_path, *NO_EXEC, "ls-files", "--others", "--exclude-standard"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            for line in proc.stdout.splitlines():
                rel = line.strip().replace("\\", "/")
                if rel:
                    files.add(rel)
        except (OSError, subprocess.SubprocessError):
            pass

    return files, f"diff vs {diff_ref} ({len(files)} changed files)"


def scan_git_history(repo_path, max_commits=50):
    repo_path = os.path.abspath(repo_path)
    git = _git_bin(repo_path)
    if not git:
        return 0, [], [], "history: not a git repository"

    limit = max(1, min(int(max_commits), 500))
    try:
        proc = subprocess.run(
            [
                git, "-C", repo_path, *NO_EXEC, "log", *DIFF_NO_EXEC,
                f"-n{limit}", "--no-merges",
                "--pretty=format:===COMMIT:%h===",
                "-p", "--unified=0",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return 0, [], [], "history: git log failed"

    secret_findings = []
    stealth_findings = []
    seen_secrets = set()
    seen_stealth = set()

    commits = 0
    current_commit = ""
    current_file = ""
    current_ext = ""
    line_no = 0
    pending_pem = None  # (commit, file, line_no, raw_match) waiting for a base64 line

    for raw_line in proc.stdout.splitlines():
        cm = COMMIT_MARKER.match(raw_line)
        if cm:
            commits += 1
            current_commit = cm.group(1)
            current_file = ""
            current_ext = ""
            pending_pem = None
            continue

        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            current_ext = os.path.splitext(current_file)[1].lower()
            pending_pem = None
            continue
        if raw_line.startswith("+++ /dev/null"):
            current_file = ""
            pending_pem = None
            continue

        hm = HUNK_RE.match(raw_line)
        if hm:
            line_no = int(hm.group(1))
            pending_pem = None
            continue

        if not current_file or current_ext in SKIP_HIST_EXTS:
            continue
        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue

        line = raw_line[1:]
        cur_ln = line_no
        line_no += 1
        loc_file = f"{current_file}@{current_commit}"

        # Resolve pending PEM header from previous added line
        if pending_pem is not None:
            p_commit, p_file, p_ln, p_raw = pending_pem
            s = line.strip().strip('"\'+,;\\ ')
            if s.startswith(("Proc-Type:", "DEK-Info:")) or secrets_scan.PEM_BODY_LINE.match(s):
                key = ("private-key", p_file, secrets_scan._mask(p_raw))
                if key not in seen_secrets:
                    seen_secrets.add(key)
                    cwe, vector, cvss = rule_metadata("private-key")
                    secret_findings.append(
                        secrets_scan.SecretFinding(
                            rule="private-key",
                            cwe=cwe,
                            vector=vector,
                            file=f"{p_file}@{p_commit}",
                            line=p_ln,
                            match=secrets_scan._mask(p_raw),
                            score=cvss,
                            cause=f"Private cryptographic key found in git history (commit {p_commit})",
                            fix="Revoke the key immediately and purge it from git history (git filter-repo)",
                        )
                    )
                pending_pem = None
            elif s:
                pending_pem = None

        # 1. Secrets & Shannon entropy on added history lines
        if len(line) >= 10 and secrets_scan.PREFILTER.search(line):
            matched = False
            for rule, regex, _score, cause, fix in secrets_scan.PATTERNS:
                match = regex.search(line)
                if not match:
                    continue
                raw = match.group(1) if match.lastindex else match.group(0)
                if rule == "private-key":
                    after = line.split("PRIVATE KEY-----", 1)[-1]
                    if not re.search(r"(?:\\n)?[A-Za-z0-9+/=]{20,}", after):
                        pending_pem = (current_commit, current_file, cur_ln, raw)
                        matched = True
                        break
                if rule in ("generic-secret-assign", "aws-access-key") and secrets_scan._looks_placeholder(raw):
                    continue
                masked = secrets_scan._mask(raw)
                key = (rule, current_file, masked)
                if key not in seen_secrets:
                    seen_secrets.add(key)
                    cwe, vector, cvss = rule_metadata(rule)
                    secret_findings.append(
                        secrets_scan.SecretFinding(
                            rule=rule,
                            cwe=cwe,
                            vector=vector,
                            file=loc_file,
                            line=cur_ln,
                            match=masked,
                            score=cvss,
                            cause=f"{cause} (git history commit {current_commit})",
                            fix=fix,
                        )
                    )
                matched = True
                break
            if not matched:
                ent_m = secrets_scan.ENTROPY_ASSIGN.search(line)
                if ent_m:
                    val = ent_m.group(1)
                    if not secrets_scan._looks_placeholder(val) and not val.startswith("http") and secrets_scan._shannon_entropy(val) >= 4.2:
                        masked = secrets_scan._mask(val)
                        key = ("high-entropy-secret", current_file, masked)
                        if key not in seen_secrets:
                            seen_secrets.add(key)
                            cwe, vector, cvss = rule_metadata("high-entropy-secret")
                            secret_findings.append(
                                secrets_scan.SecretFinding(
                                    rule="high-entropy-secret",
                                    cwe=cwe,
                                    vector=vector,
                                    file=loc_file,
                                    line=cur_ln,
                                    match=masked,
                                    score=cvss,
                                    cause=f"High-entropy credential in git history (commit {current_commit}, entropy {secrets_scan._shannon_entropy(val):.2f})",
                                    fix="Rotate the leaked credential and scrub it from git history",
                                )
                            )

        # 2. High-signal stealth threats in history (BiDi Trojan Source, exfil webhooks, base64 pipe)
        if current_ext in stealth.CODE_EXTS:
            bidi_m = stealth.BIDI_OVERRIDE_RE.search(line) if current_ext == ".json" else stealth.BIDI_RE.search(line)
            if bidi_m:
                key = ("trojan-source", current_file, cur_ln)
                if key not in seen_stealth:
                    seen_stealth.add(key)
                    stealth_findings.append(stealth._make(
                        "trojan-source", loc_file, cur_ln, repr(line.strip()),
                        f"Trojan Source BiDi character introduced in git history (commit {current_commit})",
                        "Inspect commit history and strip all invisible BiDi characters",
                    ))
            if stealth.EXFIL_WEBHOOK.search(line):
                key = ("exfil-webhook", current_file, line.strip()[:80])
                if key not in seen_stealth:
                    seen_stealth.add(key)
                    stealth_findings.append(stealth._make(
                        "exfil-webhook", loc_file, cur_ln, line,
                        f"Exfiltration webhook URL found in git history (commit {current_commit})",
                        "Revoke webhook URL and audit the commit for data exfiltration",
                    ))
            if stealth.BASE64_PIPE.search(line):
                key = ("obfuscated-exec", current_file, line.strip()[:80])
                if key not in seen_stealth:
                    seen_stealth.add(key)
                    stealth_findings.append(stealth._make(
                        "obfuscated-exec", loc_file, cur_ln, line,
                        f"Base64-decoded payload piped to shell in git history (commit {current_commit})",
                        "Audit commit for malicious dropper/backdoor",
                    ))

    note = f"history: scanned {commits} commits"
    return commits, secret_findings, stealth_findings, note
