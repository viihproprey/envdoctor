#!/usr/bin/env python3
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import envdoctor
from envdoctor import compare_with_example, main, parse_env, redact


def codes(report):
    return {i.code for i in report.issues}


class ParseTests(unittest.TestCase):
    def test_clean_file(self):
        r = parse_env("DATABASE_URL=postgres://localhost/app\nDEBUG=true\n")
        self.assertEqual(r.issues, [])
        self.assertEqual(set(r.keys()), {"DATABASE_URL", "DEBUG"})

    def test_comments_export_and_quotes(self):
        r = parse_env('# comment\nexport NAME="Vinicius Ribeiro"\nEMPTY_OK=\'\'\n')
        self.assertEqual(r.keys()["NAME"].value, "Vinicius Ribeiro")
        self.assertIn("empty-value", codes(r))

    def test_duplicate_key(self):
        r = parse_env("A=1\nA=2\n")
        self.assertIn("duplicate-key", codes(r))
        self.assertTrue(r.errors)

    def test_invalid_key_and_no_equals(self):
        r = parse_env("9BAD=1\nJUST_A_LINE\n")
        self.assertIn("invalid-key", codes(r))
        self.assertIn("no-equals", codes(r))

    def test_unquoted_spaces(self):
        r = parse_env("GREETING=hello world\n")
        self.assertIn("unquoted-spaces", codes(r))

    def test_unbalanced_quote(self):
        r = parse_env('NAME="Vinicius\n')
        self.assertIn("unbalanced-quote", codes(r))

    def test_bom_crlf_trailing(self):
        r = parse_env("\ufeffA=1 \r\nB=2\r\n")
        self.assertTrue({"bom", "crlf", "trailing-whitespace"} <= codes(r))

    def test_placeholder(self):
        r = parse_env("API_KEY=changeme\nOTHER=your_key_here\n")
        self.assertEqual(codes(r), {"placeholder"})

    def test_inline_comment_stripped(self):
        r = parse_env("PORT=3000 # dev port\n")
        self.assertEqual(r.keys()["PORT"].value, "3000")
        self.assertEqual(r.issues, [])


class SecretTests(unittest.TestCase):
    def test_aws_key_detected_and_redacted(self):
        fake = "AKIA" + "IOSFODNN7EXAMPLE"[:16]
        r = parse_env("AWS_KEY=%s\n" % fake)
        self.assertIn("likely-secret", codes(r))
        self.assertNotIn(fake, r.issues[0].message)

    def test_github_token(self):
        r = parse_env("TOKEN=ghp_" + "a" * 36 + "\n")
        self.assertIn("likely-secret", codes(r))

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
        r = parse_env("SESSION=%s\n" % jwt)
        self.assertIn("likely-secret", codes(r))

    def test_db_url_with_password(self):
        r = parse_env("DATABASE_URL=postgres://user:s3cr3tpass@db.example.com/app\n")
        self.assertIn("likely-secret", codes(r))
        self.assertNotIn("s3cr3tpass", r.issues[0].message)

    def test_sensitive_long_value_warns(self):
        r = parse_env("MY_SECRET=abcdefghijklmnopqrstuvwx\n")
        self.assertIn("sensitive-value", codes(r))

    def test_redact(self):
        self.assertEqual(redact("abc"), "****")
        self.assertTrue(redact("abcdefghij").startswith("abcd"))
        self.assertNotIn("efghij", redact("abcdefghij"))


class ExampleCompareTests(unittest.TestCase):
    def test_missing_and_undocumented(self):
        env = parse_env("A=1\nEXTRA=2\n", ".env")
        example = parse_env("A=\nB=\n", ".env.example")
        compare_with_example(env, example)
        self.assertIn("missing-key", codes(env))
        self.assertIn("undocumented-key", codes(env))


class CliTests(unittest.TestCase):
    def run_cli(self, files, argv):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {}
            for name, content in files.items():
                p = Path(tmp) / name
                p.write_text(content, encoding="utf-8")
                paths["env" if name == ".env" else name] = str(p)
            out = io.StringIO()
            with redirect_stdout(out):
                code = main([a.format(**paths) for a in argv])
            return code, out.getvalue()

    def test_exit_codes(self):
        code, _ = self.run_cli({".env": "A=1\n"}, ["{env}"])
        self.assertEqual(code, 0)
        code, _ = self.run_cli({".env": "A=1\nA=2\n"}, ["{env}"])
        self.assertEqual(code, 2)
        code, _ = self.run_cli({".env": "A=\n"}, ["{env}"])
        self.assertEqual(code, 0)  # warning only
        code, _ = self.run_cli({".env": "A=\n"}, ["{env}", "--strict"])
        self.assertEqual(code, 1)

    def test_json_output(self):
        code, out = self.run_cli({".env": "A=1\nA=2\n"}, ["{env}", "--json"])
        data = json.loads(out)
        self.assertEqual(code, 2)
        self.assertEqual(data["errors"], 1)
        self.assertEqual(data["keys"], ["A"])

    def test_missing_file(self):
        self.assertEqual(main(["/nonexistent/.env"]), 2)


if __name__ == "__main__":
    unittest.main()
