#Iac_audit.py  High-signal Infrastructure-as-Code security auditor (Kubernetes YAML & Terraform .tf)
# Catches container escapes, host mounts, cluster-admin RBAC, open 0.0.0.0/0 admin/DB ports, public buckets, and IAM wildcards.
import os
import re

from cvengine.explain import rule_metadata
from cvengine.static_audit import StaticFinding

SKIP_DIRS = {
    ".git", ".venv", "venv", "env", "__pycache__", "node_modules",
    "build", "dist", "tests", "test", "docs", "examples", ".tox",
    "vendor", "target", ".next", "coverage",
}
MAX_FILE_BYTES = 512 * 1024

# Kubernetes detection guard: file must look like a real K8s manifest
K8S_API_RE = re.compile(r"^\s*apiVersion\s*:\s*\S+", re.MULTILINE)
K8S_KIND_RE = re.compile(r"^\s*kind\s*:\s*([A-Za-z]+)", re.MULTILINE)

K8S_PRIVILEGED_RE = re.compile(r"^\s*(?:privileged|allowPrivilegeEscalation)\s*:\s*true\b")
K8S_DANGEROUS_CAP_RE = re.compile(r"^\s*-\s*['\"]?(?:SYS_ADMIN|NET_ADMIN|SYS_PTRACE|DAC_OVERRIDE|ALL)['\"]?\s*$")
K8S_HOST_NS_RE = re.compile(r"^\s*(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b")
K8S_HOSTPATH_RE = re.compile(r"^\s*path\s*:\s*['\"]?(/|/etc/?|/root/?|/proc/?|/var/run/docker\.sock|/var/run/containerd/containerd\.sock)['\"]?\s*$")
K8S_ROOT_USER_RE = re.compile(r"^\s*(?:runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)")
K8S_CLUSTER_ADMIN_RE = re.compile(r"^\s*name\s*:\s*['\"]?cluster-admin['\"]?\s*$")

# Terraform rules
TF_RESOURCE_START_RE = re.compile(r'^\s*(?:resource|data|module)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{')
TF_PUBLIC_CIDR_RE = re.compile(r"""(?:0\.0\.0\.0/0|::/0)""")
TF_SENSITIVE_PORTS = {0, 22, 23, 3389, 3306, 5432, 1433, 6379, 27017, 9200, 65535}
TF_PUBLIC_ACL_RE = re.compile(r'^\s*acl\s*=\s*["\'](public-read(?:-write)?|authenticated-read)["\']')
TF_S3_BLOCK_FALSE_RE = re.compile(r"^\s*(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b")
TF_GCS_PUBLIC_RE = re.compile(r'["\'](?:allUsers|allAuthenticatedUsers)["\']')
TF_UNENCRYPTED_RE = re.compile(r"^\s*(?:storage_encrypted|encrypted)\s*=\s*false\b")
TF_PUBLIC_DB_RE = re.compile(r"^\s*publicly_accessible\s*=\s*true\b")
TF_IAM_ACTION_STAR_RE = re.compile(r'(?:Action|actions)\s*[:=]\s*(?:\[\s*)?["\']\*(?::\*)?["\']', re.IGNORECASE)
TF_IAM_RESOURCE_STAR_RE = re.compile(r'(?:Resource|resources)\s*[:=]\s*(?:\[\s*)?["\']\*["\']', re.IGNORECASE)
TF_IAM_DENY_RE = re.compile(r'(?:Effect|effect)\s*[:=]\s*["\']Deny["\']', re.IGNORECASE)


def _make(rule, rel_path, line, code, cause, fix):
    cwe, vector, score = rule_metadata(rule)
    return StaticFinding(
        rule=rule,
        file=rel_path,
        line=line,
        code=(code or "").strip()[:160],
        score=score,
        cwe=cwe,
        vector=vector,
        cause=cause,
        fix=fix,
    )


def _scan_k8s_yaml(rel_path, text, findings):
    if not (K8S_API_RE.search(text) and K8S_KIND_RE.search(text)):
        return
    lines = text.splitlines()
    in_hostpath = False
    hostpath_indent = 0
    in_caps_add = False
    caps_indent = 0
    has_binding_kind = bool(re.search(r"^\s*kind\s*:\s*(?:Cluster)?RoleBinding\b", text, re.MULTILINE))

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if in_hostpath and indent <= hostpath_indent:
            in_hostpath = False
        if in_caps_add and indent <= caps_indent:
            in_caps_add = False

        if re.match(r"^\s*hostPath\s*:", raw):
            in_hostpath = True
            hostpath_indent = indent
            continue
        if re.match(r"^\s*add\s*:", raw):
            in_caps_add = True
            caps_indent = indent
            continue

        if K8S_PRIVILEGED_RE.match(raw):
            findings.append(_make(
                "k8s-privileged-container",
                rel_path,
                lineno,
                stripped,
                "Kubernetes container enables privileged mode or privilege escalation (container breakout risk)",
                "Set privileged: false and allowPrivilegeEscalation: false in container securityContext",
            ))
        elif in_caps_add and K8S_DANGEROUS_CAP_RE.match(raw):
            findings.append(_make(
                "k8s-privileged-container",
                rel_path,
                lineno,
                stripped,
                f"Kubernetes container grants dangerous Linux capability ({stripped}) enabling host escape",
                "Drop ALL capabilities (`drop: ['ALL']`) and add only minimal required capabilities",
            ))
        elif K8S_HOST_NS_RE.match(raw):
            findings.append(_make(
                "k8s-host-namespace",
                rel_path,
                lineno,
                stripped,
                f"Kubernetes pod shares host namespace ({stripped}), bypassing container isolation",
                "Remove hostNetwork/hostPID/hostIPC unless explicitly required by a hardened system DaemonSet",
            ))
        elif in_hostpath and K8S_HOSTPATH_RE.match(raw):
            findings.append(_make(
                "k8s-host-namespace",
                rel_path,
                lineno,
                stripped,
                "Kubernetes pod mounts sensitive host filesystem path or container runtime socket via hostPath",
                "Avoid mounting host paths or docker/containerd sockets; use emptyDir or scoped PersistentVolumeClaims",
            ))
        elif K8S_ROOT_USER_RE.match(raw):
            findings.append(_make(
                "k8s-root-user",
                rel_path,
                lineno,
                stripped,
                "Kubernetes pod/container explicitly runs as root (runAsUser: 0 or runAsNonRoot: false)",
                "Set runAsNonRoot: true and a non-zero runAsUser (e.g. 10001)",
            ))
        elif has_binding_kind and K8S_CLUSTER_ADMIN_RE.match(raw):
            findings.append(_make(
                "k8s-cluster-admin",
                rel_path,
                lineno,
                stripped,
                "Kubernetes RBAC binding grants cluster-admin superuser role",
                "Replace cluster-admin with a scoped Role/ClusterRole following least privilege",
            ))


def _scan_terraform(rel_path, text, findings):
    lines = text.splitlines()
    # Track enclosing HCL blocks by brace depth for accurate context
    block_type = ""
    block_start = 0
    block_depth = 0
    block_lines = []

    def _flush_block():
        if not block_lines:
            return
        body = "\n".join(line for _, line in block_lines)
        bt = block_type.lower()

        # 1. Open 0.0.0.0/0 ingress to SSH/RDP/DB/all ports
        if "security_group" in bt or "firewall" in bt or "network_security" in bt:
            is_egress_only = bool(re.search(r'\btype\s*=\s*["\']egress["\']', body)) and "ingress" not in body.lower()
            if not is_egress_only and TF_PUBLIC_CIDR_RE.search(body):
                ports = {int(m.group(1)) for m in re.finditer(r"\b(?:from_port|to_port|port)\s*=\s*(\d+)", body)}
                proto_all = bool(re.search(r'\bprotocol\s*=\s*["\'](?:-1|all|\*)["\']', body, re.IGNORECASE))
                if proto_all or (ports & TF_SENSITIVE_PORTS):
                    cidr_ln, cidr_code = next(
                        ((ln, raw) for ln, raw in block_lines if TF_PUBLIC_CIDR_RE.search(raw)),
                        (block_start, block_lines[0][1]),
                    )
                    findings.append(_make(
                        "tf-public-ingress",
                        rel_path,
                        cidr_ln,
                        cidr_code,
                        "Terraform security group exposes SSH/RDP/database or all ports to 0.0.0.0/0 (public internet)",
                        "Restrict cidr_blocks to corporate VPN/bastion CIDRs or internal security group IDs",
                    ))

        # 2. Wildcard IAM policy (Action=* + Resource=* with Allow)
        if TF_IAM_ACTION_STAR_RE.search(body) and TF_IAM_RESOURCE_STAR_RE.search(body) and not TF_IAM_DENY_RE.search(body):
            act_ln, act_code = next(
                ((ln, raw) for ln, raw in block_lines if TF_IAM_ACTION_STAR_RE.search(raw)),
                (block_start, block_lines[0][1]),
            )
            findings.append(_make(
                "tf-iam-wildcard",
                rel_path,
                act_ln,
                act_code,
                "Terraform IAM policy grants wildcard Action '*' on wildcard Resource '*' (full admin privilege)",
                "Scope IAM actions to explicit service operations and restrict Resource to specific ARNs",
            ))

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        # Single-line high-signal Terraform rules
        if TF_PUBLIC_ACL_RE.match(raw):
            findings.append(_make(
                "tf-public-storage",
                rel_path,
                lineno,
                stripped,
                "Terraform S3 bucket grants public read/write ACL",
                "Set acl = 'private' and enable aws_s3_bucket_public_access_block",
            ))
        elif TF_S3_BLOCK_FALSE_RE.match(raw):
            findings.append(_make(
                "tf-public-storage",
                rel_path,
                lineno,
                stripped,
                "Terraform disables S3 public access block protection",
                "Set block_public_acls, block_public_policy, ignore_public_acls, and restrict_public_buckets to true",
            ))
        elif TF_GCS_PUBLIC_RE.search(raw) and ("google_storage" in block_type.lower() or "bucket" in raw.lower() or "member" in raw.lower()):
            findings.append(_make(
                "tf-public-storage",
                rel_path,
                lineno,
                stripped,
                "Terraform grants public allUsers/allAuthenticatedUsers access to cloud storage",
                "Bind IAM roles to explicit principals/service accounts instead of allUsers",
            ))
        elif TF_UNENCRYPTED_RE.match(raw):
            findings.append(_make(
                "tf-unencrypted-storage",
                rel_path,
                lineno,
                stripped,
                "Terraform resource explicitly disables encryption at rest",
                "Enable storage_encrypted = true / encrypted = true with KMS",
            ))
        elif TF_PUBLIC_DB_RE.match(raw):
            findings.append(_make(
                "tf-public-ingress",
                rel_path,
                lineno,
                stripped,
                "Terraform database resource sets publicly_accessible = true",
                "Set publicly_accessible = false and place databases in private subnets",
            ))

        if block_depth == 0:
            rm = TF_RESOURCE_START_RE.match(raw)
            if rm:
                block_type = rm.group(1)
                block_start = lineno
                block_depth = raw.count("{") - raw.count("}")
                block_lines = [(lineno, stripped)]
                if block_depth <= 0:
                    _flush_block()
                    block_depth = 0
                    block_lines = []
        else:
            block_lines.append((lineno, stripped))
            block_depth += raw.count("{") - raw.count("}")
            if block_depth <= 0:
                _flush_block()
                block_depth = 0
                block_lines = []


def audit_iac_security(repo_path, file_cache=None):
    repo_path = os.path.abspath(repo_path)
    findings = []
    scanned = 0

    def inspect_file(rel_path, ext, text):
        nonlocal scanned
        norm = rel_path.replace("\\", "/")
        parts = norm.split("/")
        if any(p in SKIP_DIRS or p.startswith(".") for p in parts[:-1]):
            return
        if ext in (".yml", ".yaml"):
            scanned += 1
            _scan_k8s_yaml(rel_path, text, findings)
        elif ext == ".tf":
            scanned += 1
            _scan_terraform(rel_path, text, findings)

    if file_cache is not None:
        for rel_path, ext, text in file_cache:
            inspect_file(rel_path, ext, text)
    else:
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            for filename in sorted(filenames):
                ext = os.path.splitext(filename)[1].lower()
                if ext not in (".yml", ".yaml", ".tf"):
                    continue
                full_path = os.path.join(dirpath, filename)
                try:
                    if os.path.getsize(full_path) > MAX_FILE_BYTES:
                        continue
                    with open(full_path, encoding="utf-8", errors="replace") as handle:
                        text = handle.read()
                except OSError:
                    continue
                inspect_file(os.path.relpath(full_path, repo_path), ext, text)

    seen = set()
    unique = []
    for f in findings:
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (-f.score, f.file, f.line))
    return scanned, unique
