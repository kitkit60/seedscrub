"""Adversarial and integrity regression tests for seedscrub."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import seedscrub as ss

SALT = b"adversarial-test-salt"


class IntegrityTests(unittest.TestCase):
    def test_sqlite_dry_run_never_modifies_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "app.db"
            conn = sqlite3.connect(db)
            conn.executescript(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);"
                "INSERT INTO users VALUES (1,'alice@real.com');")
            conn.commit()
            conn.close()
            report = ss.scrub_sqlite(str(db), None, ss.Scrubber(SALT), dry_run=True)
            conn = sqlite3.connect(db)
            try:
                self.assertEqual(conn.execute("SELECT email FROM users").fetchone()[0],
                                 "alice@real.com")
            finally:
                conn.close()
            self.assertGreater(report["stats"]["values_changed"], 0)

    def test_sqlite_scrub_requires_output_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "app.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
            conn.commit()
            conn.close()
            with self.assertRaises(ss.ScrubError) as ctx:
                ss.scrub_sqlite(str(db), None, ss.Scrubber(SALT), dry_run=False)
            self.assertIn("output path is required", str(ctx.exception))

    def test_failed_sql_scrub_does_not_publish_partial_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.sql"
            source.write_text(
                "CREATE TABLE t (email TEXT);\n"
                "INSERT INTO t VALUES ('alice@real.com');\n"
                "INSERT INTO t VALUES ('bob@real.com');\n", encoding="utf-8")
            target = root / "out.sql"
            original = ss.transform_statement
            calls = [0]

            def failing(statement, scrubber):
                calls[0] += 1
                if calls[0] > 1:
                    raise OSError("simulated disk error")
                return original(statement, scrubber)

            with patch.object(ss, "transform_statement", side_effect=failing):
                with self.assertRaises(ss.ScrubError):
                    ss.scrub_dump(str(source), str(target), ss.Scrubber(SALT))
            self.assertFalse(target.exists())
            self.assertFalse([p for p in root.iterdir() if p.name.startswith(".seedscrub-")])

    def test_repeat_scrub_is_idempotent_with_same_salt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.sql"
            source.write_text(
                "INSERT INTO users (id, email) VALUES (1, 'alice@real.com');\n",
                encoding="utf-8")
            first, second = root / "one.sql", root / "two.sql"
            ss.scrub_dump(str(source), str(first), ss.Scrubber(SALT))
            ss.scrub_dump(str(source), str(second), ss.Scrubber(SALT))
            self.assertEqual(first.read_text(), second.read_text())
            self.assertNotIn("alice@real.com", first.read_text())

    def test_interrupted_run_leaves_existing_output_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.sql"
            source.write_text("INSERT INTO users (email) VALUES ('alice@real.com');\n")
            target = root / "out.sql"
            target.write_text("ORIGINAL\n", encoding="utf-8")
            with patch.object(ss, "transform_statement", side_effect=OSError("boom")):
                with self.assertRaises(ss.ScrubError):
                    ss.scrub_dump(str(source), str(target), ss.Scrubber(SALT))
            self.assertEqual(target.read_text(), "ORIGINAL\n")


class PrivacyTests(unittest.TestCase):
    def test_malformed_json_pii_is_not_copied_to_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.sql"
            target = root / "out.sql"
            source.write_text(
                "INSERT INTO users (email, metadata) VALUES "
                "('alice@real.com', '{bad json with secret \"p\": \"alice@real.com\"}');\n",
                encoding="utf-8")
            report = ss.scrub_dump(str(source), str(target), ss.Scrubber(SALT))
            text = target.read_text(encoding="utf-8")
            self.assertNotIn("alice@real.com", text)
            self.assertGreater(report["stats"]["json_parse_failed"], 0)

    def test_unicode_and_null_values_are_preserved_or_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.sql"
            target = root / "out.sql"
            source.write_text(
                "INSERT INTO users (id, email, first_name, metadata) VALUES "
                "(7, N'álice@real.test', '김철수', '{\"email\":\"unicode@real.test\"}'),"
                "(8, NULL, NULL, NULL);\n", encoding="utf-8")
            report = ss.scrub_dump(str(source), str(target), ss.Scrubber(SALT))
            text = target.read_text(encoding="utf-8")
            self.assertNotIn("unicode@real.test", text)
            self.assertIn("NULL", text)
            self.assertGreater(report["stats"]["values_changed"], 0)

    def test_salt_never_appears_in_report_or_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "in.sql"
            target = root / "out.sql"
            source.write_text("INSERT INTO users (email) VALUES ('a@real.test');\n")
            scrubber = ss.Scrubber(b"TOP-SECRET-SALT-VALUE")
            report = ss.scrub_dump(str(source), str(target), scrubber)
            blob = json.dumps(report) + target.read_text()
            self.assertNotIn("TOP-SECRET-SALT-VALUE", blob)


if __name__ == "__main__":
    unittest.main()
