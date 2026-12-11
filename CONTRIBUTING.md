# Contributing

PRs and issues welcome !! A few house rules so CVEngine stays something people trust.

## False alarms and misses

Open an issue with the smallest code snippet that shows it. That's the most useful thing you can send and I'd genuinely appreciate it.

## Adding or changing a rule

- **General, not benchmark-shaped.** It has to make sense on code nobody's seen. A rule that only fires on one benchmark's helper won't get merged.
- **Bait test with it.** Every rule ships a test with lines that must fire (`# BAD_...`) *and* safe lookalikes that must stay quiet (`# SAFE_...`). Please see `_tagged_audit` in `tests/test_engine.py`.
- **Prove the test bites.** It should fail without your change. Or else what's the point?

## Before you open a PR !!

```bash
python -m unittest discover -s tests
```

```bash
python benchmarks/run_benchmark.py --strict
```

```bash
python benchmarks/run_torture.py --strict
```

```bash
cvng audit . --no-deps
```

The self-audit should stay at 0 secrets, 0 stealth, 1 taint (the intentional `cvengine/redos.py:54`), 0 static.

If you touch detection, also run OWASP BenchmarkPython (setup in [benchmarks/README.md](benchmarks/README.md)) and report the **holdout** number. Tune on `--split tune` only. Don't debug against holdout case lists, that's what keeps the score honest.

Use Python 3.12+ for benchmarks. Older Pythons can't parse some test files and can quietly skew the score.

## Keep it lean pls!

- No new dependencies unless there's no way around it.
- Must work on Linux, macOS and Windows. CI runs all three.
- Fail loud. If something can't be scanned, say so in the report instead of skipping it silently.
