# Benchmarks

The tests in `tests/` check that each rule does what I meant. This folder checks something else: how often CVEngine is actually right on code it didn't write the rules for.

Everything here gets scored the same way:
- **Caught:** real bugs it found (true positives)
- **False alarms:** safe code it flagged anyway (false positives)
- **Score:** Youden's J, which is catch rate minus false alarm rate. Flag everything and you score about 0%. Flag nothing, also 0%. Only being right gets you up there.

Use Python 3.12+ for all of it. Older Pythons can't parse some of the OWASP files and quietly skew the score.

## 1. OWASP BenchmarkPython

The main test. 1,230 small Flask apps written by OWASP, each one either vulnerable or safe, with the answers in their own CSV. I didn't write any of it.

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
python benchmarks/run_benchmark.py --owasp-dir /tmp/BenchmarkPython --split holdout
```

The cases get split in two halves, the same way every time:
- `tune`: I look at what it gets wrong here and fix the engine
- `holdout`: the score I report. It only prints numbers, never which cases failed, so I can't fix against it even by accident

Also works: `--split tune`, `--split all`, `--category sqli` for one bug type, `--limit 100` for a quick run.

## 2. CVEngine vs 5 other scanners

Same 556 holdout cases, same scorer, for all six tools. Each tool's rules get matched to the bug they actually look for, not their CWE label. (Bandit tags `eval` as a command injection CWE, which would unfairly cost it points otherwise.)

Each tool also gets scored two ways: with its own low/info notes counted, and without. The table shows each tool's better result.

| Tool | Score | Category avg | Caught | False alarms | Time (full repo) |
|---|---|---|---|---|---|
| **CVEngine 0.4.0** | **96.9%** | **95.8%** | 201 of 205 | 4 of 351 | 7.3s |
| Bearer 2.1.3 | 39.8% | 17.0% | 84 of 205 | 4 of 351 | 7.0s |
| Bandit 1.9.4 | 37.3% | 17.2% | 98 of 205 | 37 of 351 | 3.2s |
| Ruff 0.17.7 (`--select S`) | 34.5% | 23.1% | 90 of 205 | 33 of 351 | 0.1s |
| Semgrep OSS 1.189.0 | 17.3% | 6.9% | 60 of 205 | 42 of 351 | 22.6s |
| CodeQL 2.27.6 | 3.2% | 7.6% | 44 of 205 | 64 of 351 | 48.6s |

"Category avg" averages the 14 bug types equally, so the easy ones (weak hashes, weak random) can't carry the score.

If CVEngine counts its own low-risk notes too, it drops to 89.5% (30 false alarms instead of 4). Bandit is the other way around, it does worse without its low notes (18.2%), because its weak-random rule is marked low.

On all 1,230 cases (both halves): CVEngine 96.2%, Bearer 39.6%, Bandit 36.2%, Ruff 32.6%, Semgrep OSS 18.3%, CodeQL 5.2%.

### Per bug type

| Bug type | CVEngine | Bearer | Bandit | Ruff | Semgrep | CodeQL |
|---|---|---|---|---|---|---|
| cmdi | **66.7%** | 0.0% | 0.0% | 0.0% | -50.0% | **66.7%** |
| codeinj | **100%** | 0.0% | 0.0% | 0.0% | 0.0% | 2.2% |
| deserialization | **100%** | 37.5% | 62.5% | 62.5% | 62.5% | 37.5% |
| hash | **100%** | **100%** | **100%** | **100%** | 72.7% | 0.0% |
| ldapi | **100%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| pathtraver | **85.7%** | 0.0% | 0.0% | 0.0% | 1.3% | 16.7% |
| redirect | **100%** | 0.0% | 0.0% | 0.0% | 10.0% | 10.0% |
| securecookie | **100%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| sqli | **100%** | 0.0% | 0.0% | **100%** | 0.0% | 0.0% |
| trustbound | **100%** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| weakrand | **100%** | **100%** | 78.3% | 60.9% | 0.0% | 0.0% |
| xpathi | **100%** | 0.0% | 0.0% | 0.0% | 0.0% | -3.6% |
| xss | **88.9%** | 0.0% | 0.0% | 0.0% | 0.0% | -14.8% |
| xxe | **100%** | 0.0% | 0.0% | 0.0% | 0.0% | -8.3% |

A negative score means more false alarms than catches.

### Why the gap is so big

Most of these tools match patterns. They see `eval` or an XML parse and flag it, whether the input is safe or not. OWASP has a safe twin for almost every bug, so that lands near 0%. CVEngine follows where the input came from, if it got cleaned, and if a branch can even run. That's basically the whole difference.

Weakest spot for CVEngine is `cmdi` (66.7%). That's 1 false alarm out of only 3 safe cases, so a tiny sample.

### What the others are actually good at

- **CodeQL:** ties CVEngine on `cmdi` and is way stronger on compiled languages (C/C++, Java, C#, Go, Swift) and custom queries. It just doesn't fold dead branches on Python, so OWASP's safe cases trip it up.
- **Bearer:** ties CVEngine for fewest false alarms (4). It's built for tracking private data into logs and third-party APIs, not this.
- **Ruff:** scans all 1,230 files in 0.1s. No dataflow on purpose, it's a linter for your editor and pre-commit.
- **Bandit:** zero config, fast. Without dataflow it can't tell a safe `eval` from a bad one.
- **Semgrep OSS:** custom rules in 30+ languages. The cross-file tracking is in the paid Pro version, which I didn't test.

### Be honest about this

- I tuned CVEngine on the `tune` half. None of the other tools were tuned for this benchmark. The holdout keeps me from overfitting, but it's still home turf.
- Only Semgrep's free engine was tested, not Pro.
- One benchmark isn't the real world. That's why section 3 exists.

### Run it yourself

These are the exact versions I used (2026-12-11, M-series Mac): BenchmarkPython commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`, Python 3.12.16, CodeQL 2.27.6 (`codeql/python-queries@1.9.2`, suite `python-security-extended.qls`), Bearer 2.1.3, Bandit 1.9.4, Semgrep 1.189.0, Ruff 0.17.7.

Pin the benchmark:

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/BenchmarkPython
git -C /tmp/BenchmarkPython checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
```

Install the other tools somewhere separate from CVEngine:

```bash
# Python tools in their own venv
python3.12 -m venv /tmp/cmp-tools
/tmp/cmp-tools/bin/pip install bandit==1.9.4 semgrep==1.189.0 ruff==0.17.7

# CodeQL + its Python queries, and Bearer (macOS, Homebrew)
brew install --cask codeql
codeql pack download codeql/python-queries@1.9.2
brew install bearer/tap/bearer
```

Run all six from the CVEngine folder:

```bash
python3.12 benchmarks/compare_tools.py \
  --owasp-dir /tmp/BenchmarkPython \
  --codeql "$(which codeql)" \
  --bearer "$(which bearer)" \
  --bandit /tmp/cmp-tools/bin/bandit \
  --semgrep /tmp/cmp-tools/bin/semgrep \
  --ruff /tmp/cmp-tools/bin/ruff
```

Extra flags: `--split all` for all 1,230 cases, `--tools cvengine,codeql` for just some tools, `--json scores.json` to save the raw numbers.

If any tool fails to read a file, the script stops instead of printing a skewed score. Semgrep downloads its rules (`p/python`, `p/flask`, `p/security-audit`) when it runs, so its numbers can drift a bit over time. Its telemetry is off (`--metrics=off`).

## 3. Torture corpus

OWASP isn't enough, a small test of my own already found XSS holes it never showed. So I wrote a dozen files of realistic Flask, FastAPI and Django code in [`torture/`](torture/), and labeled 152 lines by hand as bad or safe before running anything.

```bash
python benchmarks/run_torture.py
```

- Basic set: started at 65.1%, now 98.5% (67 of 68 bugs, 0 false alarms on 74 safe lines)
- `hard.py` (the other 10 lines): nasty context traps (escaping inside an HTML attribute, `--` tricks in command args), sits at 50%

I fixed the engine against this, so it's tuned on too. The labels never get changed to fit the results though. Add `--strict` to fail on any miss or false alarm.

## 4. Regression corpus

42 tiny repos in `corpus/` (22 vulnerable, 20 safe traps) covering every engine: secrets, backdoors, taint, web, AI/MCP, IaC. I wrote these next to the rules, so they prove nothing on their own. They're here to catch me breaking something.

```bash
python benchmarks/run_benchmark.py --strict
```

To check a change didn't move anything, save a snapshot before and compare after:

```bash
python benchmarks/run_benchmark.py --json /tmp/before.json
# make your change
python benchmarks/run_benchmark.py --compare /tmp/before.json
```
