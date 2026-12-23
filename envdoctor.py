#!/usr/bin/env python3
"""EnvDoctor — diagnose .env files before they break production.

Dependency-free Python 3 CLI. Checks for duplicate keys, empty values,
unquoted spaces, invalid key names, missing quotes, CRLF/BOM/trailing
whitespace, drift against .env.example, placeholder values, and likely
committed secrets (always redacted in output).

Usage:
    python envdoctor.py [.env] [--example .env.example] [--json] [--strict]

Exit codes: 0 = clean, 1 = warnings only (with --strict), 2 = errors found.
Without --strict, warnings alone exit 0 so it can gate CI on real problems.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PLACEHOLDERS = {
    "changeme", "change_me", "xxx", "xxxx", "todo", "your_key_here",
    "your-key-here", "your_api_key", "placeholder", "example", "test",
    "password", "secret", "123456", "letmein", "default", "none", "null",
}
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS secret key", re.compile(r"(?i)aws.{0,20}secret.{0,20}[=:]\s*[A-Za-z0-9/+=]{40}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b")),
    ("OpenAI-style API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("database URL with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s/]+@")),
    ("generic bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{20,}")),
]
SENSITIVE_KEY_RE = re.compile(r"(?i)(secret|password|passwd|token|api[_-]?key|private|credential|auth)")


@dataclass
class Issue:
    level: str  # "error" | "warning"
    code: str
    message: str
    line: int | None = None
    key: str | None = None

    def to_dict(self) -> dict:
        return {"level": self.level, "code": self.code, "message": self.message,
                "line": self.line, "key": self.key}


@dataclass
class EnvEntry:
    key: str
    value: str
    line: int
    quoted: str | None = None  # '"', "'", or None


@dataclass
class Report:
    path: str
    entries: list[EnvEntry] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "warning"]

    def keys(self) -> dict[str, EnvEntry]:
        return {e.key: e for e in self.entries}


def redact(value: str) -> str:
    """Show at most the first 4 chars; never leak a full secret."""
    if len(value) <= 4:
        return "****"
    return value[:4] + "…[redacted, %d chars]" % len(value)


def parse_env(text: str, path: str = ".env") -> Report:
    report = Report(path=path)
    if text.startswith("\ufeff"):
        report.issues.append(Issue("warning", "bom",
            "File starts with a UTF-8 BOM; some parsers include it in the first key name", 1))
        text = text.lstrip("\ufeff")
    if "\r\n" in text:
        report.issues.append(Issue("warning", "crlf",
            "File uses CRLF line endings; values may gain a trailing \\r on Linux"))
    seen: dict[str, int] = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip("\r")
        if line != line.rstrip(" \t"):
            report.issues.append(Issue("warning", "trailing-whitespace",
                "Trailing whitespace (can become part of the value)", lineno))
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].lstrip()
        if "=" not in stripped:
            report.issues.append(Issue("error", "no-equals",
                "Line has no '=' and is not a comment: %r" % stripped[:40], lineno))
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip()
        if not KEY_RE.match(key):
            report.issues.append(Issue("error", "invalid-key",
                "Invalid key name %r (use letters, digits, underscore; don't start with a digit)" % key,
                lineno, key or None))
            continue
        if key in seen:
            report.issues.append(Issue("error", "duplicate-key",
                "Duplicate key %s (first defined on line %d); most parsers keep only one" % (key, seen[key]),
                lineno, key))
        seen[key] = lineno

        quoted = None
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            quoted = value[0]
            inner = value[1:-1]
        elif value and (value[:1] in "\"'" or value[-1:] in "\"'"):
            report.issues.append(Issue("error", "unbalanced-quote",
                "Value for %s has an unbalanced quote" % key, lineno, key))
            inner = value.strip("\"'")
        else:
            inner = value
            # strip inline comment for unquoted values: KEY=value # note
            m = re.search(r"\s+#", inner)
            if m:
                inner = inner[:m.start()].rstrip()
            if " " in inner or "\t" in inner:
                report.issues.append(Issue("error", "unquoted-spaces",
                    "Value for %s contains spaces but is not quoted; wrap it in quotes" % key,
                    lineno, key))
            if "#" in inner:
                report.issues.append(Issue("warning", "hash-in-value",
                    "Value for %s contains '#'; quote it if the # is part of the value" % key,
                    lineno, key))
            if "$" in inner:
                report.issues.append(Issue("warning", "dollar-in-value",
                    "Value for %s contains '$'; some parsers expand $VAR references" % key,
                    lineno, key))

        entry = EnvEntry(key=key, value=inner, line=lineno, quoted=quoted)
        report.entries.append(entry)

        if inner == "":
            report.issues.append(Issue("warning", "empty-value",
                "%s is set but empty" % key, lineno, key))
        elif inner.strip().lower() in PLACEHOLDERS or inner.strip().lower().startswith("your_"):
            report.issues.append(Issue("warning", "placeholder",
                "%s still has a placeholder value (%s)" % (key, redact(inner)), lineno, key))
        check_secrets(report, entry)
    return report


def check_secrets(report: Report, entry: EnvEntry) -> None:
    for name, pattern in SECRET_PATTERNS:
        if pattern.search(entry.value):
            report.issues.append(Issue("error", "likely-secret",
                "%s looks like a real %s (%s). If this file is committed to git, rotate it now"
                % (entry.key, name, redact(entry.value)), entry.line, entry.key))
            return
    if (SENSITIVE_KEY_RE.search(entry.key) and len(entry.value) >= 20
            and entry.value.lower() not in PLACEHOLDERS
            and not entry.value.startswith(("${", "$"))):
        report.issues.append(Issue("warning", "sensitive-value",
            "%s has a sensitive-looking name and a long value (%s); make sure .env is gitignored"
            % (entry.key, redact(entry.value)), entry.line, entry.key))


def compare_with_example(report: Report, example: Report) -> None:
    env_keys = set(report.keys())
    example_keys = set(example.keys())
    for key in sorted(example_keys - env_keys):
        report.issues.append(Issue("error", "missing-key",
            "%s is in %s but missing from %s" % (key, example.path, report.path), None, key))
    for key in sorted(env_keys - example_keys):
        report.issues.append(Issue("warning", "undocumented-key",
            "%s is set but not documented in %s" % (key, example.path),
            report.keys()[key].line, key))


def format_text(report: Report) -> str:
    lines = ["EnvDoctor: %s — %d keys, %d error(s), %d warning(s)"
             % (report.path, len(report.keys()), len(report.errors), len(report.warnings))]
    for issue in sorted(report.issues, key=lambda i: (i.line is None, i.line or 0)):
        where = "line %d" % issue.line if issue.line else "file"
        mark = "ERROR" if issue.level == "error" else "warn "
        lines.append("  [%s] %s (%s): %s" % (mark, where, issue.code, issue.message))
    if not report.issues:
        lines.append("  OK — no problems found.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Diagnose .env files.")
    parser.add_argument("env", nargs="?", default=".env", help="path to .env file (default .env)")
    parser.add_argument("--example", help="path to .env.example to compare keys against")
    parser.add_argument("--json", action="store_true", help="output JSON report")
    parser.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    args = parser.parse_args(argv)

    env_path = Path(args.env)
    if not env_path.is_file():
        print("envdoctor: file not found: %s" % args.env, file=sys.stderr)
        return 2
    report = parse_env(env_path.read_text(encoding="utf-8", errors="replace"), str(env_path))

    if args.example:
        ex_path = Path(args.example)
        if not ex_path.is_file():
            print("envdoctor: example file not found: %s" % args.example, file=sys.stderr)
            return 2
        example = parse_env(ex_path.read_text(encoding="utf-8", errors="replace"), str(ex_path))
        compare_with_example(report, example)

    if args.json:
        print(json.dumps({
            "path": report.path,
            "keys": sorted(report.keys()),
            "errors": len(report.errors),
            "warnings": len(report.warnings),
            "issues": [i.to_dict() for i in report.issues],
        }, indent=2))
    else:
        print(format_text(report))

    if report.errors:
        return 2
    if report.warnings and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
