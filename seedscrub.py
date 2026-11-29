#!/usr/bin/env python3
"""seedscrub - deterministic, local-only PII anonymizer for SQL dumps.

HMAC-SHA256 with a local salt gives the same fake value for the same real
value across every table in a run. No network calls, no uploads, no SDKs.
Exit codes: 0 success, 2 runtime error.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

__version__ = "0.1.1"
EXIT_OK = 0
EXIT_ERROR = 2

SALT_ENV = "SEEDSCRUB_SALT"
SALT_FILE_NAME = ".seedscrub-salt"
MAX_BUFFER_LINES = 10000

COLUMN_KINDS = {
    "email": "email", "email_address": "email", "e_mail": "email", "mail": "email",
    "phone": "phone", "phone_number": "phone", "mobile": "phone", "telephone": "phone",
    "first_name": "first_name", "firstname": "first_name", "given_name": "first_name",
    "last_name": "last_name", "lastname": "last_name", "surname": "last_name", "family_name": "last_name",
    "ssn": "ssn", "social_security_number": "ssn",
    "ip_address": "ip", "ip": "ip", "client_ip": "ip", "remote_ip": "ip",
    "token": "token", "api_token": "token", "access_token": "token", "auth_token": "token",
    "id": "id", "user_id": "id", "account_id": "id", "customer_id": "id", "order_id": "id",
    "product_id": "id", "author_id": "id", "session_id": "id",
}
KIND_SUBSTRINGS = (
    ("email", "email"), ("phone", "phone"), ("mobile", "phone"),
    ("ssn", "ssn"), ("ip_address", "ip"), ("token", "token"),
    ("first_name", "first_name"), ("last_name", "last_name"),
)
JSON_COLUMN_HINTS = {
    "metadata", "meta", "data", "payload", "settings", "preferences",
    "extra", "doc", "document", "body", "attributes", "profile",
}
DEFAULT_JSON_PATHS = (
    "phone", "email", "ssn", "token", "ip_address",
    "first_name", "last_name", "address", "address.line1", "address.city",
)
FIRST_NAMES = ("Alex", "Jordan", "Sam", "Taylor", "Casey", "Morgan", "Riley", "Avery")
LAST_NAMES = ("Rivera", "Chen", "Patel", "Novak", "Okafor", "Silva", "Kim", "Haddad")

INSERT_RE = re.compile(
    r"^\s*INSERT\s+INTO\s+([`\"]?[\w.$]+[`\"]?)\s*\(([^)]*)\)\s*VALUES\b", re.I | re.S)
CREATE_RE = re.compile(r"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([`\"]?[\w.$]+[`\"]?)\s*\((.*)\)\s*;?\s*$",
                       re.I | re.S)
COPY_RE = re.compile(r"^\s*COPY\s+([`\"]?[\w.$]+[`\"]?)\s*\(([^)]*)\)\s+FROM\s+STDIN\s*;?\s*$", re.I)
UNIQUE_INLINE_RE = re.compile(r"\bUNIQUE\b|\bPRIMARY\s+KEY\b", re.I)
UNIQUE_TABLE_RE = re.compile(r"^\s*UNIQUE\s*\(([^)]*)\)", re.I)
PRIMARY_TABLE_RE = re.compile(r"^\s*PRIMARY\s+KEY\s*\(([^)]*)\)", re.I)


class ScrubError(Exception):
    """Runtime error that maps to exit code 2."""


def kind_for_column(name: str) -> Optional[str]:
    key = str(name).strip().strip('`"[]').lower()
    key = key.split(".")[-1]
    if key in COLUMN_KINDS:
        return COLUMN_KINDS[key]
    for marker, kind in KIND_SUBSTRINGS:
        if marker in key:
            return kind
    if key.endswith("_id") or key.endswith("uuid"):
        return "id"
    return None


def _without_leading_comments(text: str) -> Tuple[str, str]:
    """Split leading blank/comment lines from the rest of a SQL unit."""
    lines = text.splitlines(True)
    prefix: List[str] = []
    while lines and (not lines[0].strip() or lines[0].lstrip().startswith("--")):
        prefix.append(lines.pop(0))
    return "".join(prefix), "".join(lines)


def _clean_columns(text: str) -> List[str]:
    return [part.strip().strip('`"[]').strip() for part in text.split(",") if part.strip()]


def _split_top_level(text: str) -> List[str]:
    parts: List[str] = []
    start, depth, quote = 0, 0, None
    i = 0
    while i < len(text):
        char = text[i]
        if quote:
            if char == quote:
                if i + 1 < len(text) and text[i + 1] == quote:
                    i += 2
                    continue
                quote = None
        elif char in ("'", '"', "`"):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    parts.append(text[start:].strip())
    return parts


# --------------------------------------------------------------------------
# Deterministic value engine
# --------------------------------------------------------------------------


def _digest(salt: bytes, kind: str, value: str) -> bytes:
    return hmac.new(salt, ("%s\x00%s" % (kind, value)).encode("utf-8", "surrogateescape"),
                    hashlib.sha256).digest()


def _hex(digest: bytes, length: int = 12) -> str:
    return digest.hex()[:length]


def generate(kind: str, value: str, salt: bytes) -> str:
    digest = _digest(salt, kind, value)
    if kind == "email":
        return "user-%s@example.invalid" % _hex(digest)
    if kind == "phone":
        digits = "".join(str(byte % 10) for byte in digest[:7])
        return "+1-555-" + digits
    if kind == "first_name":
        return FIRST_NAMES[digest[0] % len(FIRST_NAMES)]
    if kind == "last_name":
        return LAST_NAMES[digest[0] % len(LAST_NAMES)]
    if kind == "ssn":
        return "XXX-XX-%04d" % (int.from_bytes(digest[:2], "big") % 10000)
    if kind == "ip":
        return "10.%d.%d.%d" % (digest[0], digest[1], digest[2])
    if kind == "token":
        return _hex(digest, 24)
    if kind == "id":
        return str(1000000 + (int.from_bytes(digest[:4], "big") % 9000000))
    return "redacted-%s" % _hex(digest, 8)


class Scrubber:
    """HMAC-backed mapping with collision protection on unique columns."""

    def __init__(self, salt: bytes, json_paths: Sequence[str] = DEFAULT_JSON_PATHS,
                 stats: Optional[Counter] = None):
        self.salt = salt
        self.json_paths = list(json_paths)
        self.stats = stats if stats is not None else Counter()
        self._mapping: Dict[Tuple[str, str], str] = {}
        self._used: Dict[str, Set[str]] = defaultdict(set)
        self.json_columns: Set[str] = set()
        self.unique_columns: Set[Tuple[str, str]] = set()
        self.table_columns: Dict[str, List[str]] = {}

    def fake(self, kind: str, value: str, unique: bool = False) -> str:
        key = (kind, value)
        if key in self._mapping:
            return self._mapping[key]
        candidate = generate(kind, value, self.salt)
        if unique:
            counter = 2
            while candidate in self._used[kind]:
                if kind == "email" and "@" in candidate:
                    local, domain = candidate.split("@", 1)
                    candidate = "%s-%d@%s" % (local, counter, domain)
                elif kind == "id" and candidate.isdigit():
                    candidate = str(int(candidate) + 1)
                else:
                    candidate = "%s-%d" % (candidate, counter)
                counter += 1
                self.stats["collisions"] += 1
        self._mapping[key] = candidate
        self._used[kind].add(candidate)
        self.stats["values_%s" % kind] += 1
        return candidate

    def learn_ddl(self, statement: str) -> None:
        _prefix, statement = _without_leading_comments(statement)
        match = CREATE_RE.match(statement)
        if not match:
            return
        table = match.group(1).strip('`"')
        definitions = _split_top_level(match.group(2))
        columns: List[str] = []
        unique_here: Set[str] = set()
        for definition in definitions:
            table_unique = UNIQUE_TABLE_RE.match(definition)
            table_primary = PRIMARY_TABLE_RE.match(definition)
            if table_unique:
                unique_here.update(_clean_columns(table_unique.group(1)))
                continue
            if table_primary:
                unique_here.update(_clean_columns(table_primary.group(1)))
                continue
            pieces = definition.split()
            if not pieces:
                continue
            column = pieces[0].strip('`"[]')
            columns.append(column)
            upper = definition.upper()
            if "JSON" in upper:
                self.json_columns.add(column.lower())
            if UNIQUE_INLINE_RE.search(definition):
                unique_here.add(column)
        self.table_columns[table] = columns
        for column in unique_here:
            self.unique_columns.add((table, column.lower()))
            self.unique_columns.add(("*", column.lower()))

    def is_json(self, column: str) -> bool:
        name = column.strip('`"[]').lower()
        return name in self.json_columns or name in JSON_COLUMN_HINTS

    def is_unique(self, table: str, column: str) -> bool:
        name = column.strip('`"[]').lower()
        return (table.strip('`"'), name) in self.unique_columns or ("*", name) in self.unique_columns

    def scrub_json(self, text: str) -> str:
        def matches(path: List[str]) -> bool:
            dotted = ".".join(path)
            for pattern in self.json_paths:
                if fnmatch.fnmatchcase(dotted, pattern):
                    return True
                if "." not in pattern and fnmatch.fnmatchcase(path[-1], pattern):
                    return True
            return False

        def walk(node: Any, path: List[str]) -> None:
            if isinstance(node, dict):
                for key, value in list(node.items()):
                    child = path + [str(key)]
                    if isinstance(value, (dict, list)):
                        walk(value, child)
                    elif matches(child):
                        kind = kind_for_column(str(key)) or "generic"
                        node[key] = self.fake(kind, str(value))
                        self.stats["json_masked"] += 1
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, path + ["*"])

        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            # Fail closed: an unparseable JSON cell may contain PII, so never
            # copy it through to the scrubbed output unchanged.
            self.stats["json_parse_failed"] += 1
            return "redacted-json-" + _hex(_digest(self.salt, "json", text), 16)
        walk(data, [])
        return json.dumps(data, separators=(",", ":"), ensure_ascii=False)

    def sample_fakes(self, limit: int = 5) -> List[str]:
        return [value for _, value in list(self._mapping.items())[:limit]]


# --------------------------------------------------------------------------
# SQL statement scanning
# --------------------------------------------------------------------------


def _scan_quoted(text: str, index: int, quote: str = "'") -> int:
    index += 1
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            index += 2
            continue
        if char == quote:
            if index + 1 < len(text) and text[index + 1] == quote:
                index += 2
                continue
            return index + 1
        index += 1
    return index


def scan_value_spans(text: str, start: int) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    index, size = start, len(text)
    while index < size:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char != "(":
            index += 1
            continue
        index += 1
        while index < size:
            while index < size and text[index].isspace():
                index += 1
            if index >= size:
                break
            if text[index] == ")":
                index += 1
                break
            token_start, depth = index, 0
            while index < size:
                char = text[index]
                if char == "'":
                    index = _scan_quoted(text, index)
                    continue
                if char in ('"', "`"):
                    index = _scan_quoted(text, index, char)
                    continue
                if char == "(":
                    depth += 1
                elif char == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif char == "," and depth == 0:
                    break
                index += 1
            spans.append((token_start, index))
            while index < size and text[index].isspace():
                index += 1
            if index < size and text[index] == ",":
                index += 1
                continue
            if index < size and text[index] == ")":
                index += 1
                break
    return spans


def _unescape_sql(value: str) -> str:
    return value.replace("\\'", "'").replace("''", "'")


def _escape_sql(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "''")


def transform_value(raw: str, column: str, table: str, scrubber: Scrubber) -> str:
    token = raw.strip()
    if not token or token.upper() == "NULL":
        return raw
    kind = kind_for_column(column)
    if token.startswith("'") and token.endswith("'") and len(token) >= 2:
        inner = _unescape_sql(token[1:-1])
        if scrubber.is_json(column) and inner[:1] in ("{", "["):
            cleaned = scrubber.scrub_json(inner)
            return "'" + _escape_sql(cleaned) + "'"
        if kind:
            fake = scrubber.fake(kind, inner, scrubber.is_unique(table, column))
            return "'" + _escape_sql(fake) + "'"
        return raw
    if kind == "id" and re.fullmatch(r"[+-]?\d+", token):
        return scrubber.fake("id", token, scrubber.is_unique(table, column))
    if kind:
        if scrubber.is_json(column) and token[:1] in ("{", "["):
            return scrubber.scrub_json(token)
        return scrubber.fake(kind, token, scrubber.is_unique(table, column))
    return raw


def transform_statement(statement: str, scrubber: Scrubber) -> str:
    prefix, working = _without_leading_comments(statement)
    match = INSERT_RE.match(working)
    if not match:
        return prefix + working
    table = match.group(1).strip('`"')
    columns = _clean_columns(match.group(2))
    spans = scan_value_spans(working, match.end())
    if not columns or not spans or len(spans) % len(columns):
        scrubber.stats["unparsed_inserts"] += 1
        return prefix + working
    replacements: List[Tuple[int, int, str]] = []
    for index, (start, end) in enumerate(spans):
        column = columns[index % len(columns)]
        replacements.append((start, end, transform_value(working[start:end], column, table, scrubber)))
    scrubber.stats["insert_rows"] += len(spans) // len(columns)
    result = working
    for start, end, replacement in reversed(replacements):
        result = result[:start] + replacement + result[end:]
        scrubber.stats["values_changed"] += 1
    return prefix + result


def transform_copy_row(line: str, columns: Sequence[str], table: str, scrubber: Scrubber) -> str:
    ending = "\n" if line.endswith("\n") else ""
    payload = line[:-1] if ending else line
    if payload.endswith("\r"):
        payload = payload[:-1]
        ending = "\r" + ending
    fields = payload.split("\t")
    if len(fields) != len(columns):
        scrubber.stats["unparsed_copy_rows"] += 1
        return line
    scrubber.stats["copy_rows"] += 1
    return "\t".join(transform_value(field, column, table, scrubber)
                     for field, column in zip(fields, columns)) + ending


def parse_copy_header(line: str) -> Optional[Tuple[str, List[str]]]:
    match = COPY_RE.match(line.rstrip("\r\n"))
    if not match:
        return None
    return match.group(1).strip('`"'), _clean_columns(match.group(2))


def iter_dump_units(handle: Iterable[str]) -> Iterator[Tuple[str, Any]]:
    buffer: List[str] = []
    copy_state: Optional[Tuple[str, List[str]]] = None
    for line in handle:
        if copy_state is not None:
            if line.rstrip("\r\n") == "\\.":
                copy_state = None
                if buffer:
                    yield "statement", "".join(buffer)
                    buffer = []
            else:
                yield "copyrow", (copy_state, line)
            continue
        header = parse_copy_header(line)
        if header:
            if buffer:
                yield "statement", "".join(buffer)
                buffer = []
            copy_state = header
            continue
        buffer.append(line)
        if len(buffer) >= MAX_BUFFER_LINES or line.rstrip().endswith(";"):
            yield "statement", "".join(buffer)
            buffer = []
    if buffer:
        yield "statement", "".join(buffer)


class _NullSink:
    def __init__(self):
        self.lines = 0
        self.bytes = 0

    def write(self, text: str) -> int:
        self.lines += text.count("\n")
        self.bytes += len(text.encode("utf-8", "surrogateescape"))
        return len(text)


def scrub_dump(input_path: str, output_path: Optional[str], scrubber: Scrubber,
               dry_run: bool = False) -> dict:
    if not os.path.isfile(input_path):
        raise ScrubError("input dump not found: %s" % input_path)
    sink: Any
    final_path: Optional[str] = None
    if dry_run or output_path is None:
        sink = _NullSink()
    else:
        directory = os.path.dirname(os.path.abspath(output_path)) or "."
        fd, temp_name = tempfile.mkstemp(prefix=".seedscrub-", dir=directory)
        final_path = output_path
        sink = os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="")

    success = False
    try:
        with open(input_path, "r", encoding="utf-8", errors="surrogateescape", newline="") as handle:
            for kind, payload in iter_dump_units(handle):
                if kind == "statement":
                    statement = payload
                    if CREATE_RE.match(_without_leading_comments(statement)[1]):
                        scrubber.learn_ddl(statement)
                    else:
                        statement = transform_statement(statement, scrubber)
                    sink.write(statement)
                    scrubber.stats["statements"] += 1
                else:
                    (table, columns), line = payload
                    sink.write(transform_copy_row(line, columns, table, scrubber))
        success = True
    except OSError as exc:
        raise ScrubError("cannot process dump: %s" % (exc.strerror or "error"))
    finally:
        if final_path:
            sink.close()
            if success:
                os.replace(temp_name, final_path)
            else:
                os.unlink(temp_name)

    return {
        "input": os.path.basename(input_path),
        "output": None if dry_run else os.path.basename(str(output_path)),
        "dry_run": dry_run,
        "stats": dict(sorted(scrubber.stats.items())),
        "sample_fake_values": scrubber.sample_fakes(),
        "tables_detected": sorted(scrubber.table_columns),
    }


def detect_dump(input_path: str, scrubber: Scrubber) -> dict:
    if not os.path.isfile(input_path):
        raise ScrubError("input dump not found: %s" % input_path)
    counts: Counter = Counter()
    try:
        with open(input_path, "r", encoding="utf-8", errors="surrogateescape", newline="") as handle:
            for kind, payload in iter_dump_units(handle):
                if kind == "statement":
                    _prefix, cleaned = _without_leading_comments(payload)
                    match = INSERT_RE.match(cleaned)
                    if match:
                        table = match.group(1).strip('`"')
                        for column in _clean_columns(match.group(2)):
                            column_kind = kind_for_column(column)
                            if column_kind:
                                counts[(table, column, column_kind)] += 1
                    elif CREATE_RE.match(cleaned):
                        scrubber.learn_ddl(payload)
                else:
                    (table, columns), _line = payload
                    for column in columns:
                        column_kind = kind_for_column(column)
                        if column_kind:
                            counts[(table, column, column_kind)] += 1
    except OSError as exc:
        raise ScrubError("cannot read dump: %s" % (exc.strerror or "error"))
    return {
        "input": os.path.basename(input_path),
        "detected": [
            {"table": table, "column": column, "kind": detected_kind,
             "unique": scrubber.is_unique(table, column), "occurrences": count}
            for (table, column, detected_kind), count in sorted(counts.items())
        ],
    }


# --------------------------------------------------------------------------
# Optional local SQLite direct mode (no network, no third-party drivers)
# --------------------------------------------------------------------------


def scrub_sqlite(input_path: str, output_path: Optional[str], scrubber: Scrubber,
                 dry_run: bool = False) -> dict:
    if not os.path.isfile(input_path):
        raise ScrubError("SQLite database not found: %s" % input_path)
    if not dry_run and output_path is None:
        raise ScrubError("output path is required for db scrub; in-place modification is not supported")
    if dry_run:
        working = input_path
    else:
        directory = os.path.dirname(os.path.abspath(output_path)) or "."
        fd, temp_name = tempfile.mkstemp(prefix=".seedscrub-db-", dir=directory)
        os.close(fd)
        os.replace(temp_name, output_path)
        with open(input_path, "rb") as source, open(output_path, "wb") as target:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                target.write(chunk)
        working = output_path

    if dry_run:
        connection = sqlite3.connect(Path(working).resolve().as_uri() + "?mode=ro", uri=True)
    else:
        connection = sqlite3.connect(working)
    try:
        connection.execute("PRAGMA foreign_keys=OFF")
        tables = [row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        for table in tables:
            info = connection.execute('PRAGMA table_info("%s")' % table.replace('"', '""')).fetchall()
            columns = [row[1] for row in info]
            declared = {row[1]: row[2] for row in info}
            primary = [row[1] for row in info if row[5]]
            unique: Set[str] = set(primary)
            for index in connection.execute('PRAGMA index_list("%s")' % table.replace('"', '""')):
                if index[2]:
                    for column_row in connection.execute(
                            'PRAGMA index_info("%s")' % index[1].replace('"', '""')):
                        unique.add(column_row[2])
            scrubber.table_columns[table] = columns
            for column in unique:
                scrubber.unique_columns.add((table, column.lower()))
            for column in columns:
                if "JSON" in declared.get(column, "").upper():
                    scrubber.json_columns.add(column.lower())
            quoted = ", ".join('"%s"' % name.replace('"', '""') for name in columns)
            rows = connection.execute('SELECT rowid, %s FROM "%s"' % (
                quoted, table.replace('"', '""'))).fetchall()
            for row in rows:
                rowid, values = row[0], row[1:]
                updates, params = [], []
                for column, value in zip(columns, values):
                    if value is None:
                        continue
                    kind = kind_for_column(column)
                    text = str(value)
                    if scrubber.is_json(column) and text[:1] in ("{", "["):
                        new_value = scrubber.scrub_json(text)
                    elif kind:
                        new_value = scrubber.fake(kind, text, column.lower() in unique)
                    else:
                        continue
                    if new_value != text:
                        updates.append('"%s"=?' % column.replace('"', '""'))
                        params.append(new_value)
                        scrubber.stats["values_changed"] += 1
                if updates and not dry_run:
                    params.append(rowid)
                    connection.execute('UPDATE "%s" SET %s WHERE rowid=?' % (
                        table.replace('"', '""'), ", ".join(updates)), params)
        if not dry_run:
            connection.commit()
    finally:
        connection.close()
    return {
        "input": os.path.basename(input_path),
        "output": None if dry_run else os.path.basename(output_path),
        "dry_run": dry_run,
        "stats": dict(sorted(scrubber.stats.items())),
        "sample_fake_values": scrubber.sample_fakes(),
        "tables_detected": sorted(scrubber.table_columns),
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def resolve_salt(args: argparse.Namespace) -> bytes:
    if args.salt_file:
        try:
            salt_text = Path(args.salt_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ScrubError("cannot read salt file: %s" % (exc.strerror or "error"))
        if not salt_text:
            raise ScrubError("salt file is empty: %s" % args.salt_file)
        return salt_text.encode("utf-8")
    if args.salt:
        return args.salt.encode("utf-8")
    if SALT_ENV in os.environ and os.environ[SALT_ENV]:
        return os.environ[SALT_ENV].encode("utf-8")
    if args.dry_run:
        return secrets.token_bytes(32)
    path = Path(SALT_FILE_NAME)
    if path.exists():
        try:
            salt_text = path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ScrubError("cannot read local salt file: %s" % (exc.strerror or "error"))
        if salt_text:
            return salt_text.encode("utf-8")
    generated = secrets.token_urlsafe(32)
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(generated + "\n")
    except FileExistsError:
        return path.read_text(encoding="utf-8").strip().encode("utf-8")
    except OSError as exc:
        raise ScrubError("cannot create local salt file: %s" % (exc.strerror or "error"))
    return generated.encode("utf-8")


def emit(payload: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("seedscrub: %s" % payload.get("input", "done"))
        for key, value in payload.items():
            if key in ("input", "sample_fake_values"):
                continue
            if key == "detected":
                for item in value:
                    print("  %s.%s -> %s%s" % (item["table"], item["column"], item["kind"],
                                                " (unique)" if item["unique"] else ""))
            elif key == "stats":
                print("  stats: %s" % ", ".join("%s=%s" % pair for pair in sorted(value.items())) or "none")
            else:
                print("  %s: %s" % (key, value))
        if payload.get("sample_fake_values"):
            print("  sample fake values: %s" % ", ".join(payload["sample_fake_values"]))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seedscrub",
        description="Deterministic, local-only PII anonymizer for SQL dumps and SQLite databases.")
    parser.add_argument("--version", action="version", version="seedscrub " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def common(command):
        command.add_argument("input")
        command.add_argument("-o", "--output", help="output path (SQL file or SQLite DB copy)")
        command.add_argument("--salt", help="HMAC salt (prefer env SEEDSCRUB_SALT or a salt file)")
        command.add_argument("--salt-file", help="path to a local salt file")
        command.add_argument("--json-path", action="append", default=[], metavar="PATH",
                             help="JSON field to mask (dot path, supports *); repeatable")
        command.add_argument("--dry-run", action="store_true", help="preview counts, write nothing")
        command.add_argument("--json", action="store_true", help="machine-readable output")

    scrub = sub.add_parser("scrub", help="anonymize a .sql dump")
    common(scrub)
    scrub.set_defaults(mode="sql")

    detect = sub.add_parser("detect", help="list detected PII columns without writing output")
    common(detect)
    detect.set_defaults(mode="detect")

    db = sub.add_parser("db", help="inspect or scrub a local SQLite database")
    db_sub = db.add_subparsers(dest="db_command", required=True)
    db_inspect = db_sub.add_parser("inspect")
    common(db_inspect)
    db_inspect.set_defaults(mode="db_inspect")
    db_scrub = db_sub.add_parser("scrub")
    common(db_scrub)
    db_scrub.set_defaults(mode="db_scrub")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.mode == "detect":
            scrubber = Scrubber(b"detect-only", args.json_path or DEFAULT_JSON_PATHS)
            emit(detect_dump(args.input, scrubber), args.json)
            return EXIT_OK
        salt = resolve_salt(args)
        scrubber = Scrubber(salt, args.json_path or list(DEFAULT_JSON_PATHS))
        if args.mode == "sql":
            emit(scrub_dump(args.input, args.output, scrubber, args.dry_run), args.json)
        elif args.mode == "db_inspect":
            connection = sqlite3.connect(args.input)
            try:
                detected = []
                for (table,) in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
                    for column in connection.execute('PRAGMA table_info("%s")' % table.replace('"', '""')):
                        kind = kind_for_column(column[1])
                        if kind:
                            detected.append({"table": table, "column": column[1], "kind": kind,
                                             "unique": bool(column[5]), "occurrences": 1})
            finally:
                connection.close()
            emit({"input": os.path.basename(args.input), "detected": detected}, args.json)
        elif args.mode == "db_scrub":
            emit(scrub_sqlite(args.input, args.output, scrubber, args.dry_run), args.json)
        else:
            raise ScrubError("unknown mode")
        return EXIT_OK
    except (ScrubError, sqlite3.Error, OSError, ValueError) as exc:
        print("seedscrub: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("seedscrub: error: interrupted", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
