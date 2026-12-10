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
