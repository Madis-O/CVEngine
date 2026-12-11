# CVEngine Ground-Truth Benchmarks

Unit tests in `tests/` prove rules behave as intended. This folder measures real **Recall (TPR)**, **Precision**, **False Positive Rate (FPR)**, **F1**, and **Youden's J (`TPR - FPR`)** through the full `audit_repo()` pipeline.

## 1. Built-in 42-case multi-engine corpus
Covers Python taint, stealth anti-evasion, JS/TS/web security, AI/MCP/IaC/GHA, and secrets, balanced across 22 real vulnerable cases and 20 hard benign false-positive traps.

```bash
python benchmarks/run_benchmark.py
```

Save a baseline snapshot and compare after engine changes:

```bash
python benchmarks/run_benchmark.py --json /tmp/before.json
# ... make edits ...
python benchmarks/run_benchmark.py --compare /tmp/before.json
```

## 2. Independent third-party validation (OWASP BenchmarkPython)
Zero fixtures written by us. Clone [OWASP BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython) and score CVEngine directly against OWASP's official `expectedresults-*.csv`:

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
python benchmarks/run_benchmark.py --owasp-dir /tmp/BenchmarkPython
```

Filter to a single CWE category or sample a subset:

```bash
python benchmarks/run_benchmark.py --owasp-dir /tmp/BenchmarkPython --category sqli
python benchmarks/run_benchmark.py --owasp-dir /tmp/BenchmarkPython --limit 100
```

OWASP gets split in two halves, the same way every time. Rules get tuned on `tune`. The score we report comes from `holdout`, which we never debug on (it prints scores only, no case lists):

```bash
python benchmarks/run_benchmark.py --owasp-dir /tmp/BenchmarkPython --split tune
python benchmarks/run_benchmark.py --owasp-dir /tmp/BenchmarkPython --split holdout
```

Use Python 3.12+. Older Pythons can't parse some of the OWASP files and quietly skew the score.

## 3. Head-to-head: CVEngine vs CodeQL, Bearer, Bandit, Semgrep OSS, and Ruff

Same cases, same scorer, same rules for all six tools. Each tool's rules get mapped to the bug class they actually look for, not raw CWE bookkeeping (Bandit tags `eval` as CWE-78 and XML parsing as CWE-20; Bearer tags `random` as CWE-327).

Every tool gets scored two ways:
- **strict**: each tool's own low/info notes don't count (CVEngine downgraded notes, CodeQL `note`, Bearer `low`/`warning`, Bandit `LOW`, Semgrep `INFO`)
- **all**: every finding counts

### Results (holdout, 556 unseen cases)

| Tool | View | Youden | Category avg | Full-repo time | TP / FN / FP / TN |
|---|---|---|---|---|---|
| **CVEngine 0.4.0** | strict | **96.9%** | **95.8%** | 9.4s | 201 / 4 / 4 / 347 |
| CVEngine 0.4.0 | all | 89.5% | 78.8% | 9.4s | 201 / 4 / 30 / 321 |
| Bearer 2.1.3 | strict / all | 39.8% | 17.0% | 7.0s | 84 / 121 / 4 / 347 |
| Bandit 1.9.4 | all | 37.3% | 17.2% | 3.2s | 98 / 107 / 37 / 314 |
| Bandit 1.9.4 | strict | 18.2% | 8.0% | 3.2s | 59 / 146 / 37 / 314 |
| Ruff 0.17.7 (`--select S`) | strict / all | 34.5% | 23.1% | 0.1s | 90 / 115 / 33 / 318 |
| Semgrep OSS 1.189.0 | strict / all | 17.3% | 6.9% | 22.6s | 60 / 145 / 42 / 309 |
| CodeQL 2.27.6 | strict / all | 3.2% | 7.6% | 48.6s | 44 / 161 / 64 / 287 |

Bandit does better with everything counted because its weak-random rule is `LOW`. The per-category breakdown below uses each tool's best view.

| Category | CVEngine | Bearer | Bandit | Ruff (`S`) | Semgrep | CodeQL |
|---|---|---|---|---|---|---|
| cmdi | **66.7%** | 0.0% | 0.0% | 0.0% | -50.0% | **66.7%** |
| codeinj | **100.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 2.2% |
| deserialization | **100.0%** | 37.5% | 62.5% | 62.5% | 62.5% | 37.5% |
| hash | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 72.7% | 0.0% |
| ldapi | **100.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| pathtraver | **85.7%** | 0.0% | 0.0% | 0.0% | 1.3% | 16.7% |
| redirect | **100.0%** | 0.0% | 0.0% | 0.0% | 10.0% | 10.0% |
| securecookie | **100.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| sqli | **100.0%** | 0.0% | 0.0% | **100.0%** | 0.0% | 0.0% |
| trustbound | **100.0%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| weakrand | **100.0%** | **100.0%** | 78.3% | 60.9% | 0.0% | 0.0% |
| xpathi | **100.0%** | 0.0% | 0.0% | 0.0% | 0.0% | -3.6% |
| xss | **88.9%** | 0.0% | 0.0% | 0.0% | 0.0% | -14.8% |
| xxe | **100.0%** | 0.0% | 0.0% | 0.0% | 0.0% | -8.3% |

Full run (all 1,230 cases, best view each): CVEngine **96.2%** (96.8% cat avg), Bearer 39.6%, Bandit 36.2%, Ruff 32.6%, Semgrep OSS 18.3%, CodeQL 5.2%.

CVEngine scans the whole OWASP repo in one pass here (9.4s including secrets, stealth, taint, and static), same input the other tools get. `run_benchmark.py` isolates each case on its own; both give the exact same holdout numbers.

Why the scores look like this, and where each tool actually shines:
- **CVEngine** leads or ties every OWASP category (100% on 11/14: `codeinj`, `deserialization`, `hash`, `ldapi`, `redirect`, `securecookie`, `sqli`, `trustbound`, `weakrand`, `xpathi`, `xxe`; only 4 FPs across 351 safe holdout cases) because it tracks constants, dead branches, container keys/pops, ConfigParser options, pure literal helpers, and sanitizers across files, plus covers non-SAST surfaces in the same run (secrets, supply-chain/GHA, AI/MCP, ReDoS, OSV/EPSS deps). Its weakest category here is `cmdi` (66.7%, 1 FP on 3 safe holdout cases).
- **CodeQL** ties CVEngine on `cmdi` (66.7%) and traces cross-file Flask flows, but its Python taint engine is path-insensitive (doesn't fold dead constant branches, `match` constants, or list `pop(0)` / dict-key splits) so OWASP's safe variants rack up FPs, and `python-security-extended` doesn't flag generic `random` or non-password `md5`/`sha1`. Outside this Python benchmark, CodeQL is still far stronger on compiled languages (C/C++, Java, C#, Go, Swift) and large enterprise semantic queries.
- **Bearer** ties CVEngine for lowest noise (only 4 FPs across 351 safe holdout cases) and hits 100% on `hash` and `weakrand`, while missing most Flask taint categories here. Its main real-world strength is PII and privacy data-flow mapping (tracking sensitive fields into logs, storage, and third-party APIs).
- **Ruff (`--select S`)** finishes all 1,230 files in 0.1s and still hits 100% on `hash` and `sqli` (62.5% `deserialization`, 60.9% `weakrand`). It has no dataflow engine by design; it is built for sub-second IDE and pre-commit linting.
- **Bandit** is a zero-config Python AST checker (3.2s, 100% `hash`, 78.3% `weakrand`, 62.5% `deserialization`), but pattern rules without dataflow flag safe and unsafe `eval`/XML/`subprocess` calls equally.
- **Semgrep OSS** hits 72.7% on `hash` and 62.5% on `deserialization` here; its real strength is writing custom YAML rules across 30+ languages (cross-file taint requires commercial Semgrep Pro).

Read this honestly:
- CVEngine's rules were tuned on the `tune` half of this benchmark; none of the other five tools were tuned for it. The unseen `holdout` split stops overfitting, but it's still home turf.
- Only Semgrep's free OSS engine was tested (Semgrep Pro adds cross-file taint).
- One benchmark isn't the real world.

### Reproduce it

Exact versions used (2026-12-11, M-series Mac): OWASP BenchmarkPython commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`, Python 3.12.16, CodeQL 2.27.6 (`codeql/python-queries@1.9.2`, suite `python-security-extended.qls`), Bearer 2.1.3, Bandit 1.9.4, Semgrep 1.189.0, Ruff 0.17.7.

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
git -C /tmp/BenchmarkPython checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
```

Install the comparison tools outside CVEngine:

```bash
# Python tools in an isolated venv
python3.12 -m venv /tmp/cmp-tools
/tmp/cmp-tools/bin/pip install bandit==1.9.4 semgrep==1.189.0 ruff==0.17.7

# CodeQL CLI + official Python security queries, and Bearer (macOS Homebrew)
brew install --cask codeql
codeql pack download codeql/python-queries@1.9.2
brew install bearer/tap/bearer
```

Run the full 6-tool comparison from the CVEngine repo root (with Python 3.12):

```bash
python3.12 benchmarks/compare_tools.py \
  --owasp-dir /tmp/BenchmarkPython \
  --codeql "$(which codeql)" \
  --bearer "$(which bearer)" \
  --bandit /tmp/cmp-tools/bin/bandit \
  --semgrep /tmp/cmp-tools/bin/semgrep \
  --ruff /tmp/cmp-tools/bin/ruff
```

Add `--split all` for all 1,230 cases, `--tools cvengine,codeql` for a subset, or `--json scores.json` to save raw numbers. If a tool fails to parse a file, the script stops instead of printing a skewed score. Semgrep downloads its rule packs (`p/python`, `p/flask`, `p/security-audit`) from the registry at run time, so its numbers can drift slightly over time. Telemetry is off (`--metrics=off`).
