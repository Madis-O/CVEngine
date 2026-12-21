# Proof

Raw terminal output from real runs on real vulnerable apps. Nothing edited, nothing cut out except where it says excerpt.

Heads up: these runs are from around v0.3.0 (December 2026), before the big 0.4.0 engine work. The output format and some scores look a bit different now, and 0.4.0 catches more. I kept them as they were instead of quietly swapping in nicer numbers. For current numbers see [benchmarks/README.md](benchmarks/README.md).

## Where it's tested

- macOS: tested by hand on an M1 Air, plus CI
- Linux: CI on Ubuntu, `apt`/`pip`/`npm` scanning also tested in WSL
- Windows: CI
- `rpm` (Rocky, AlmaLinux): written, never tested on a real RPM box

CI runs all 92 tests on all 3 systems with Python 3.11 and 3.12, on every push.

---

## 1. OWASP crAPI (`@ b5fc307`)

[OWASP crAPI](https://github.com/OWASP/crAPI) is a purposely broken API made of Python and Go services. Took about 4 seconds:

```text
Audit complete for /tmp/cvengine-test-crapi @ b5fc307
  10 secrets | 4 taint/dataflow | 20 static | 1 dynamic crashes | 0 vulnerable deps

=== Taint / Dataflow (4) ===
[9.1] sql-injection (CWE-89)  services/workshop/crapi/shop/views.py:388
  trace : param 'user' (L366) -> cursor.execute() (L388)
  code  : cursor.execute(
  cause : Tainted input flows into SQL query string passed to .execute()
  fix   : Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (val,))
[8.6] ssrf-request (CWE-918)  services/workshop/crapi/merchant/views.py:87
  trace : request.data (L58) -> var 'request_data' (L58) -> var 'request_url' (L84) -> requests.get() (L87)
  code  : mechanic_response = requests.get(
  cause : Tainted URL flows into outbound HTTP request requests.get() (SSRF risk)
  fix   : Allowlist schemes/hosts and block resolved private, loopback, and cloud metadata IPs
[8.2] path-traversal (CWE-22)  services/workshop/crapi/mechanic/views.py:398
  trace : request.query_params.get() (L382) -> var 'filename_from_user' (L382) -> var 'filename_from_user' (L395) -> var 'full_path' (L396) -> open() (L398)
  code  : return FileResponse(open(full_path, 'rb'))
  cause : Tainted path reaches open() without containment/basename sanitization
  fix   : Resolve with Path.resolve() and verify path.is_relative_to(base_dir) or use os.path.basename()
[8.2] path-traversal (CWE-22)  services/workshop/crapi/mechanic/views.py:428
  trace : param 'report_id' (L418) -> var 'report_filepath' (L424) -> open() (L428)
  code  : with open(report_filepath, "w+b") as pdf_file:
  cause : Tainted path reaches open() without containment/basename sanitization
  fix   : Resolve with Path.resolve() and verify path.is_relative_to(base_dir) or use os.path.basename()

=== Static Security (excerpt) ===
[9.1] jwt-no-verify (CWE-347)  services/workshop/utils/jwt.py:61
  code  : decoded = jwt.decode(token, options={"verify_signature": False})
[7.4] tls-no-verify (CWE-295)  services/community/api/auth/token.go:56
  code  : http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

GHSA/CVE advisory draft written to /tmp/cvengine-crapi-advisory.md
SARIF 2.1.0 written to /tmp/cvengine-crapi.sarif
CI_EXIT=2
```

**What happened:** it followed a filename from `request.query_params` on line 382, through 3 variables, into `open()` on line 398. It also caught the JWT signature check being turned off and Go skipping TLS checks, wrote a GHSA draft and a SARIF file, and failed the CI gate with exit code 2 like it should.

---

## 2. VAmPI (`@ f16052d`) and OWASP NodeGoat (`@ c5cb68a`)

```text
Audit complete for /tmp/bench-vampi @ f16052d
  2 secrets | 1 taint/dataflow | 2 static | 0 dynamic crashes | 0 vulnerable deps

=== Secrets (2) ===
[HIGH] [7.5] generic-secret-assign (CWE-798)  config.py:13 (ran***)
[HIGH] [7.5] jwt-token (CWE-798)  openapi_specs/openapi3.yml:193 (eyJ0eX...STQw)

=== Taint / Dataflow (1) ===
[CRIT] [9.1] sql-injection (CWE-89)  models/user_model.py:73
  trace : param 'username' (L70) -> var 'user_query' (L72) -> db.session.execute() (L73)
  code  : query = db.session.execute(text(user_query))

=== Static Security (2) ===
[CRIT] [9.1] debug-enabled (CWE-489)  app.py:17
  code  : vuln_app.run(host='0.0.0.0', port=5000, debug=True)
[HIGH] [7.5] redos-regex (CWE-1333)  api_views/users.py:144
  code  : match = re.search(
  cause : Verified ReDoS in re.search() — super-linear backtracking (1000.0ms at len=26, 99.0x growth)
```

```text
Audit complete for /tmp/bench-nodegoat @ c5cb68a
  2 secrets | 0 taint/dataflow | 9 static | 0 dynamic crashes | 0 vulnerable deps

=== Secrets (2) ===
[CRIT] [9.1] private-key (CWE-798)  artifacts/cert/server.key:1 (-----B...----)

=== Static Security (excerpt) ===
[CRIT] [9.8] code-exec (CWE-94)  app/routes/contributions.js:32
  code  : const preTax = eval(req.body.preTax);
[CRIT] [9.1] nosql-injection (CWE-943)  app/data/allocations-dao.js:78
  code  : $where: `this.userId == ${parsedUserId} && this.stocks > '${threshold}'`
[HIGH] [8.6] ssrf-request (CWE-918)  app/routes/research.js:16
  code  : return needle.get(url, (error, newResponse, body) => {
[HIGH] [7.5] redos-regex (CWE-1333)  app/routes/profile.js:59
  code  : const regexPattern = /([0-9]+)+\#/;
  cause : Verified JS/TS ReDoS — super-linear backtracking (1000.0ms at len=26, 99.0x growth)
[MED] [6.1] open-redirect (CWE-601)  app/routes/index.js:72
  code  : return res.redirect(req.query.url);
```

**What happened:** on VAmPI (Python) it traced SQL injection through SQLAlchemy's `text()`, caught the hardcoded secret key and `debug=True`, and proved the ReDoS regex is real by timing it (99x slower at length 26). On NodeGoat (JavaScript) it caught `eval()` on user input, MongoDB `$where` injection, SSRF, an open redirect, a committed TLS private key, and a real JS ReDoS.

---

## 3. Trojan Source (`@ e3dc153`)

The Cambridge [Trojan Source](https://github.com/nickboucher/trojan-source) examples (CVE-2021-42574): code that looks normal but hides invisible Unicode tricks. 56 files across 10 languages, plus clean website files:

```text
Audit complete for /tmp/stealth-trojan-source @ e3dc153
  0 secrets | 67 stealth/supply-chain | 0 taint/dataflow | 3 static | 0 dynamic crashes | 0 vulnerable deps

=== Stealth / Supply-Chain (excerpt) ===
[HIGH] [7.5] trojan-source (CWE-838)  Bash/commenting-out.sh:3
  code  : "if [ $access_level != 'none\u202e\u2066' ]; then # Check if admin \u2069\u2066' -a $access_level != 'user"
[HIGH] [7.5] trojan-source (CWE-838)  Bash/homoglyph-function.sh:7
  code  : 'sayНello'
  cause : Mixed-script homoglyph identifier 'sayНello' mixes Latin with Cyrillic/Greek characters
[HIGH] [7.5] trojan-source (CWE-838)  Bash/invisible-function.sh:7
  code  : 'function is\u200bAdmin() {'
  cause : Invisible zero-width Unicode character embedded in source code
[HIGH] [7.5] trojan-source (CWE-838)  C++/commenting-out.cpp:5
  code  : '/*\u202e } \u2066if (isAdmin)\u2069 \u2066 begin admins only */'

Summary: scanned=56 findings=67 unique_files=42
```

**What happened:** caught all 42 attack files (Bash, C, C++, Go, Java, JavaScript, Python, Rust, SQL, Solidity). Hidden text-direction flips, invisible zero-width characters, and function names with a sneaky Cyrillic letter in them (`sayНello`). 0 false alarms on the clean `website/` files.

---

## 4. One package lookup (`cvng django 3.0.0`)

```text
$ cvng django 3.0.0
(Critical) Update now
CVSS 9.8
Found 41 problems in django 3.0.0
 6.1 - GHSA-2m34-jcjv-45xf - XSS in Django
 8.8 - GHSA-3gh2-xw74-jmcw - SQL injection in Django
 9.1 - GHSA-frmv-pr5f-9mcr - Django vulnerable to SQL injection via _connector keyword argument in QuerySet and Q objects.
 9.8 - GHSA-hmr4-m2h5-33qx - SQL injection in Django
 9.8 - GHSA-vfq6-hq5r-27r6 - Django Potential account hijack via password reset form
 9.8 - GHSA-xpfp-f569-q3p2 - SQL Injection in Django
 ... (41 total)
```

**What happened:** it asks OSV.dev for every known advisory on that exact version and ranks them by CVSS score.

---

## 5. CVEngine on itself

```text
$ cvng audit . --no-deps --theme mono
Audit complete for <repo> @ 149a24c
  0 secrets | 0 stealth/supply-chain | 1 taint/dataflow | 0 static | 0 dynamic crashes | 0 vulnerable deps

=== Taint / Dataflow (1) ===
[HIGH] [7.5] redos-regex (CWE-1333)  redos.py:54
  trace : param 'pattern' (L52) -> re.compile() (L54)
  code  : compiled = re.compile(pattern)

Notes: hunt: WARNING: no firejail/docker/podman sandbox available — refusing to run untrusted code on host. Install a sandbox or explicitly opt in with CVENGINE_UNSAFE_HUNT=1 (runs with scrubbed env + rlimits only) | deps: skipped
```

**What happened:** 0 secrets, 0 backdoors, 0 static hits. The one finding is `redos.py` compiling a regex you hand it, which is literally its job (it does it in an isolated worker). No sandbox was running on the laptop, so `hunt` refused to run any code and said so instead of quietly skipping.

---

## What it can't do

- Business logic and access control bugs (IDOR, mass assignment, missing role checks). No scanner can know who is supposed to see what without understanding your app. That's still manual review.
- Deep input tracking only covers Python and JS/TS. Go, Java, PHP, C/C++ and Rust get simpler pattern rules, and the report says so.
- `hunt` only fuzzes Python for now.
- A finding isn't automatically a CVE. CVEngine finds candidates and explains them, checking the real trust boundary and reporting it properly is on you.
