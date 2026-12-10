# CVEngine Ground-Truth Benchmarks

Unit tests in `tests/` prove rules behave as intended. This folder measures real **Recall (TPR)**, **Precision**, **False Positive Rate (FPR)**, **F1**, and **Youden's J (`TPR - FPR`)** through the full `audit_repo()` pipeline.

## 1. Built-in 42-case multi-engine corpus
Covers Python taint, stealth anti-evasion, JS/TS/web security, AI/MCP/IaC/GHA, and secrets — balanced across 22 real vulnerable cases and 20 hard benign false-positive traps.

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

## 3. CVEngine vs Bandit vs Semgrep

Same cases, same scorer, for all three tools. Each tool's rules get mapped to the bug class they actually look for, not the CWE they print. Bandit tags `eval` as CWE-78 and XML parsing as CWE-20, and trusting those labels would punish it for bookkeeping.

Every tool gets scored two ways, same rule for all:
- **strict**: each tool's own low/info notes don't count (Bandit `LOW`, Semgrep `INFO`, CVEngine findings it downgraded itself)
- **all**: every finding counts

### Results (holdout, 556 cases)

| Tool | View | Youden | Category avg | TP / FN / FP / TN |
|---|---|---|---|---|
| **CVEngine 0.4.0** | strict | **94.9%** | **90.0%** | 201 / 4 / 11 / 340 |
| CVEngine 0.4.0 | all | 89.5% | 78.8% | 201 / 4 / 30 / 321 |
| Bandit 1.9.4 | strict | 18.2% | 8.0% | 59 / 146 / 37 / 314 |
| Bandit 1.9.4 | all | 37.3% | 17.2% | 98 / 107 / 37 / 314 |
| Semgrep OSS 1.189.0 | strict | 17.3% | 6.9% | 60 / 145 / 42 / 309 |
| Semgrep OSS 1.189.0 | all | 17.3% | 6.9% | 60 / 145 / 42 / 309 |

Bandit does better with everything counted, because its weak-random rule is a `LOW`. Dropping its import-only notices alone changes nothing. The per-category table below uses each tool's best view.

| Category | CVEngine (strict) | Bandit (all) | Semgrep |
|---|---|---|---|
| cmdi | 33.3% | 0.0% | -50.0% |
| codeinj | 86.7% | 0.0% | 0.0% |
| deserialization | 87.5% | 62.5% | 62.5% |
| hash | 100.0% | 100.0% | 72.7% |
| ldapi | 100.0% | 0.0% | 0.0% |
| pathtraver | 85.7% | 0.0% | 1.3% |
| redirect | 100.0% | 0.0% | 10.0% |
| securecookie | 100.0% | 0.0% | 0.0% |
| sqli | 100.0% | 0.0% | 0.0% |
| trustbound | 100.0% | 0.0% | 0.0% |
| weakrand | 100.0% | 78.3% | 0.0% |
| xpathi | 100.0% | 0.0% | 0.0% |
| xss | 88.9% | 0.0% | 0.0% |
| xxe | 77.8% | 0.0% | 0.0% |

Full run (all 1,230 cases), best view each: CVEngine 94.9%, Bandit 36.2%, Semgrep 18.3%.

CVEngine scans the whole OWASP repo here, same input the other tools get. `run_benchmark.py` scans each case on its own; both give the same holdout numbers.

Speed on the full OWASP repo (M-series Mac): Bandit 2.6s, Semgrep 8.0s, CVEngine 8.8s. CVEngine runs every engine (secrets, stealth, taint, static) in that time.

Why Bandit and Semgrep score low here: they mostly flag every `eval`, XML parse, and `set_cookie` whether the input is safe or not. That catches the bad cases but flags the safe ones just as often, so Youden lands near zero. CVEngine follows where the value came from and whether it got cleaned.

Read this honestly:
- CVEngine's rules were tuned on the other half of this benchmark. Bandit and Semgrep never saw it. The holdout helps, but it's still home turf.
- Only Semgrep's free engine was tested. Semgrep Pro does cross-file taint and would score higher.
- One benchmark isn't the real world.

### Reproduce it

Exact versions used (2026-12-11): OWASP BenchmarkPython commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`, Python 3.12.16, Bandit 1.9.4, Semgrep 1.189.0.

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
```

```bash
git -C /tmp/BenchmarkPython checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
```

Bandit and Semgrep aren't CVEngine deps, so they get their own venv:

```bash
python3.12 -m venv /tmp/cmp-tools && /tmp/cmp-tools/bin/pip install bandit==1.9.4 semgrep==1.189.0
```

Then, from the CVEngine repo root (with CVEngine installed in a Python 3.12 env):

```bash
python benchmarks/compare_tools.py --owasp-dir /tmp/BenchmarkPython --bandit /tmp/cmp-tools/bin/bandit --semgrep /tmp/cmp-tools/bin/semgrep
```

Add `--split all` for every case, or `--json scores.json` to save the numbers. If a tool fails to parse a file, the script stops instead of printing a skewed score. Semgrep downloads its rule packs (`p/python`, `p/flask`, `p/security-audit`) from the registry at run time, so its rules can drift a bit from the numbers above over time. Telemetry is off (`--metrics=off`).
