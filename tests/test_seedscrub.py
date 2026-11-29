"""Tests for seedscrub: deterministic mapping, integrity, JSON, streaming, DB mode."""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import seedscrub as ss

FIXTURE = Path(__file__).parent / "fixtures" / "sample.sql"
SALT = b"test-salt-do-not-use-in-production"


class ScrubberTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.output = Path(self.tmp.name) / "clean.sql"

    def scrub(self, salt=SALT, dry_run=False, **kwargs):
        scrubber = ss.Scrubber(salt)
        report = ss.scrub_dump(str(FIXTURE), str(self.output), scrubber, dry_run=dry_run, **kwargs)
        content = "" if dry_run else self.output.read_text(encoding="utf-8")
        return report, content, scrubber

    def test_same_salt_gives_byte_identical_output(self):
        _, first, _ = self.scrub()
        _, second, _ = self.scrub()
        self.assertEqual(first, second)

    def test_different_salt_changes_output(self):
        _, first, _ = self.scrub()
        _, second, _ = self.scrub(b"another-salt")
        self.assertNotEqual(first, second)

    def test_no_real_pii_survives(self):
        _, content, _ = self.scrub()
        for secret in ("alice@real.com", "bob@real.com", "+1-202-555-0101",
                       "tok_real_1", "203.0.113.7", "Alice", "12 Main St", "Dhaka"):
            self.assertNotIn(secret, content)

    def test_email_and_id_mapping_is_consistent_across_tables(self):
        _, content, scrubber = self.scrub()
        alice = scrubber.fake("email", "alice@real.com")
        user_one = scrubber.fake("id", "1")
        self.assertGreaterEqual(content.count(alice), 2)   # users + COPY audit
        self.assertGreaterEqual(content.count(user_one), 4)  # users.id, orders.user_id, events.user_id, audit
        self.assertIn("@example.invalid", content)

    def test_nested_json_is_masked_and_other_keys_kept(self):
        _, content, _ = self.scrub()
        self.assertIn('"note":"keep me"', content)
        self.assertNotIn('"phone":"+1-202-555-0101"', content)
        self.assertNotIn('"line1":"12 Main St"', content)
        self.assertIn('"phone":"+1-555-', content)

    def test_invalid_json_is_fail_closed_with_counter(self):
        scrubber = ss.Scrubber(SALT)
        value = "'{not valid json'"
        result = ss.transform_value(value, "metadata", "users", scrubber)
        self.assertNotIn("not valid json", result)
        self.assertTrue(result.startswith("'redacted-json-"))
        self.assertEqual(scrubber.stats["json_parse_failed"], 1)
        again = ss.transform_value(value, "metadata", "users", scrubber)
        self.assertEqual(result, again)

    def test_unique_collision_gets_deterministic_counter(self):
        scrubber = ss.Scrubber(SALT)
        with patch.object(ss, "generate", return_value="same@example.invalid"):
            first = scrubber.fake("email", "a@real.test", unique=True)
            second = scrubber.fake("email", "b@real.test", unique=True)
            third = scrubber.fake("email", "a@real.test", unique=True)
        self.assertEqual(first, "same@example.invalid")
        self.assertEqual(second, "same-2@example.invalid")
        self.assertEqual(third, first)
        self.assertEqual(scrubber.stats["collisions"], 1)

    def test_escaped_quote_in_email_is_handled(self):
        scrubber = ss.Scrubber(SALT)
        result = ss.transform_value("'o''brien@real.test'", "email", "users", scrubber)
        self.assertTrue(result.startswith("'") and result.endswith("'"))
        self.assertNotIn("o''brien@real.test", result)

    def test_dry_run_writes_nothing_but_reports(self):
        report, content, _ = self.scrub(dry_run=True)
        self.assertFalse(self.output.exists())
        self.assertEqual(content, "")
        self.assertTrue(report["dry_run"])
        self.assertGreater(report["stats"]["values_changed"], 0)
        for fake in report["sample_fake_values"]:
            self.assertNotIn("real.com", fake)

    def test_detect_lists_expected_columns(self):
        scrubber = ss.Scrubber(SALT)
        report = ss.detect_dump(str(FIXTURE), scrubber)
        entries = {(item["table"], item["column"]): item for item in report["detected"]}
        self.assertEqual(entries[("users", "email")]["kind"], "email")
        self.assertTrue(entries[("users", "email")]["unique"])
        self.assertEqual(entries[("events", "ip_address")]["kind"], "ip")
        self.assertEqual(entries[("orders", "user_id")]["kind"], "id")

    def test_large_dump_is_streamed_line_by_line(self):
        source = Path(self.tmp.name) / "large.sql"
        with source.open("w", encoding="utf-8") as handle:
            handle.write("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE);\n")
            for number in range(3000):
                handle.write("INSERT INTO users (id, email) VALUES (%d, 'user%d@real.test');\n"
                             % (number, number))
        scrubber = ss.Scrubber(SALT)
        report = ss.scrub_dump(str(source), str(self.output), scrubber)
        self.assertEqual(len(self.output.read_text(encoding="utf-8").splitlines()), 3001)
        self.assertNotIn("@real.test", self.output.read_text(encoding="utf-8"))
        self.assertEqual(report["stats"]["insert_rows"], 3000)

    def test_missing_input_is_runtime_error(self):
        with self.assertRaises(ss.ScrubError):
            ss.scrub_dump(str(Path(self.tmp.name) / "absent.sql"), str(self.output), ss.Scrubber(SALT))


class SqliteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.source = Path(self.tmp.name) / "app.db"
        self.output = Path(self.tmp.name) / "clean.db"
        connection = sqlite3.connect(self.source)
        connection.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, phone TEXT);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, token TEXT);
            INSERT INTO users VALUES (1, 'alice@real.com', '+1-202-555-0101');
            INSERT INTO users VALUES (2, 'bob@real.com', '+1-202-555-0102');
            INSERT INTO orders VALUES (10, 1, 'tok_real_1');
        """)
        connection.commit()
        connection.close()

    def test_sqlite_scrub_preserves_relationships_and_original(self):
        report = ss.scrub_sqlite(str(self.source), str(self.output), ss.Scrubber(SALT))
        self.assertGreater(report["stats"]["values_changed"], 0)
        original = sqlite3.connect(self.source)
        try:
            self.assertEqual(original.execute("SELECT email FROM users WHERE id=1").fetchone()[0],
                             "alice@real.com")
        finally:
            original.close()
        clean = sqlite3.connect(self.output)
        try:
            users = clean.execute("SELECT id, email, phone FROM users ORDER BY id").fetchall()
            orders = clean.execute("SELECT user_id, token FROM orders").fetchall()
            self.assertEqual(len(users), 2)
            self.assertTrue(all("@example.invalid" in row[1] for row in users))
            self.assertTrue(all("@real.com" not in row[1] for row in users))
            self.assertIn(orders[0][0], [row[0] for row in users])
            self.assertNotIn("tok_real_1", orders[0][1])
        finally:
            clean.close()

    def test_db_inspect_detects_columns(self):
        connection = sqlite3.connect(self.source)
        try:
            columns = [row[1] for row in connection.execute('PRAGMA table_info("users")')]
        finally:
            connection.close()
        self.assertEqual([ss.kind_for_column(name) for name in columns[:2]], ["id", "email"])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.script = str(Path(ss.__file__).resolve())

    def test_salt_file_is_local_restricted_and_reused(self):
        with patch.dict(os.environ, {}, clear=True):
            original = Path.cwd()
            os.chdir(self.tmp.name)
            try:
                args = argparse.Namespace(salt=None, salt_file=None, dry_run=False)
                first = ss.resolve_salt(args)
                path = Path(self.tmp.name) / ss.SALT_FILE_NAME
                self.assertTrue(path.exists())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(ss.resolve_salt(args), first)
            finally:
                os.chdir(original)

    def test_source_has_no_network_imports(self):
        source = Path(self.script).read_text(encoding="utf-8")
        self.assertNotRegex(source, r"^\s*import\s+(requests|urllib|http|socket)\b")
        self.assertNotIn("urlopen", source)

    def run_cli(self, args, env=None):
        full_env = dict(os.environ)
        full_env["SEEDSCRUB_SALT"] = "cli-test-salt"
        if env:
            full_env.update(env)
        return subprocess.run([sys.executable, self.script] + args, capture_output=True,
                              text=True, timeout=60, env=full_env, cwd=self.tmp.name)

    def test_cli_scrub_dry_run_json_and_exit_codes(self):
        run = self.run_cli(["scrub", str(FIXTURE), "--dry-run", "--json"])
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads(run.stdout)
        self.assertTrue(report["dry_run"])
        self.assertNotIn("cli-test-salt", run.stdout)
        self.assertNotIn("alice@real.com", run.stdout)
        run = self.run_cli(["scrub", str(Path(self.tmp.name) / "missing.sql"), "--dry-run"])
        self.assertEqual(run.returncode, 2)
        self.assertIn("error:", run.stderr)
        run = self.run_cli(["--version"])
        self.assertIn("0.1.", run.stdout)

    def test_cli_writes_scrubbed_file_with_fixed_salt(self):
        output = Path(self.tmp.name) / "out.sql"
        run = self.run_cli(["scrub", str(FIXTURE), "-o", str(output), "--json"])
        self.assertEqual(run.returncode, 0, run.stderr)
        text = output.read_text(encoding="utf-8")
        self.assertNotIn("alice@real.com", text)
        self.assertIn("@example.invalid", text)
        self.assertFalse((Path(self.tmp.name) / ss.SALT_FILE_NAME).exists())


if __name__ == "__main__":
    unittest.main()
