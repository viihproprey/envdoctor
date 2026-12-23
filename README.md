# EnvDoctor — .env File Diagnostics

A dependency-free Python CLI that finds the `.env` mistakes that break deploys at 2 a.m. — before production does.

```bash
python envdoctor.py .env --example .env.example
python envdoctor.py .env --json          # machine-readable report
python envdoctor.py .env --strict        # warnings also fail (CI)
```

Exit codes: `0` clean · `1` warnings only (with `--strict`) · `2` errors found. Drop it in CI and let it gate merges.

## What it catches

**Errors**
- Duplicate keys (most parsers silently keep only one — which one depends on the parser)
- Invalid key names (`9LIVES=`, `my-key=`, keys with spaces)
- Lines with no `=` that aren't comments
- Unquoted values containing spaces (`APP_NAME=My Cool App`)
- Unbalanced quotes
- Keys present in `.env.example` but missing from `.env`
- **Likely committed secrets**: AWS keys, GitHub/GitLab/Slack tokens, Stripe live keys, OpenAI-style keys, Google API keys, JWTs, private key blocks, database URLs with embedded passwords, bearer tokens — always **redacted** in output, so the report itself is safe to paste into an issue

**Warnings**
- Empty values and placeholders (`changeme`, `your_key_here`, `xxx`, `TODO`, …)
- UTF-8 BOM (the invisible reason your first variable "doesn't exist")
- CRLF line endings (the invisible `\r` glued to your values on Linux)
- Trailing whitespace, `#` and `$` in unquoted values (comment/interpolation traps)
- Keys set in `.env` but not documented in `.env.example`
- Sensitive-looking key names with long values — a nudge to check `.gitignore`

## Example

```console
$ python envdoctor.py sample.env --example .env.example
EnvDoctor: sample.env — 7 keys, 4 error(s), 4 warning(s)
  [ERROR] line 2 (likely-secret): DATABASE_URL looks like a real database URL with password (post…[redacted, 55 chars]). If this file is committed to git, rotate it now
  [warn ] line 3 (placeholder): API_KEY still has a placeholder value (chan…[redacted, 8 chars])
  [ERROR] line 5 (duplicate-key): Duplicate key DEBUG (first defined on line 4); most parsers keep only one
  ...
```

(`sample.env` in this repo is intentionally broken, with fictional values, so you can see it work.)

## Tests

```bash
python -m unittest test_envdoctor -v
```

19 tests covering parsing edge cases (comments, `export`, quotes, inline comments, BOM/CRLF), every secret pattern with redaction checks, `.env.example` drift, JSON output and exit codes.

## Tech

Python 3 standard library only — `argparse`, `re`, `json`, `dataclasses`. No dependencies, runs anywhere Python does.

## Author

[Vinicius Ribeiro Siqueira](https://github.com/viihproprey) — programmer, TypeScript/React/Electron and Python automation.
