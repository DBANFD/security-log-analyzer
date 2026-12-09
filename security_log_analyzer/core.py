"""Streaming parsers, local case storage and transparent triage rules.

No network calls. Input is data, never evaluated or executed.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import sqlite3
from collections import deque
from contextlib import contextmanager, closing
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from . import intake

MAX_RECORD = 1024 * 1024
csv.field_size_limit(MAX_RECORD)

ALIASES = {
    "timestamp": ["timestamp", "timegenerated", "datetime", "eventtime", "@timestamp", "time"],
    "host": ["devicename", "computer", "hostname", "host", "dvc", "devname"],
    "user": ["accountupn", "accountname", "userprincipalname", "targetusername", "user", "username", "srcuser"],
    "src_ip": ["sourceip", "sourceipaddress", "srcip", "src", "ipaddress", "localip"],
    "dst_ip": ["destinationip", "destinationipaddress", "dstip", "dst", "remoteip"],
    "action": ["actiontype", "activity", "action", "eventid", "eventname"],
    "severity": ["severity", "loglevel", "level", "eventseverity"],
    "message": ["message", "syslogmessage", "description", "msg", "commandline", "processcommandline"],
    "provider": ["provider", "providername"],
    "event_id": ["eventid"],
    "channel": ["channel", "logname"],
    "record_id": ["recordid", "eventrecordid"],
    "decode_warning": ["decodewarning"],
}


class Cancelled(Exception):
    pass


@contextmanager
def connect(path):
    db = sqlite3.connect(path, timeout=60)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA cache_size=-16384")
    db.execute("PRAGMA temp_store=FILE")
    try:
        with db:
            yield db
    finally:
        db.close()


def create_case(path):
    if Path(path).exists():
        validate_case(path)
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with connect(path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT);
        INSERT OR IGNORE INTO metadata VALUES ('schema_version','5');
        CREATE TABLE IF NOT EXISTS imports (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT UNIQUE NOT NULL,
            imported_at TEXT NOT NULL, records INTEGER DEFAULT 0,
            rejected INTEGER DEFAULT 0, undated INTEGER DEFAULT 0, assumed INTEGER DEFAULT 0,
            timezone_offset TEXT NOT NULL, syslog_year INTEGER, decode_warnings INTEGER DEFAULT 0,
            detected_format TEXT DEFAULT '', encoding TEXT DEFAULT '', notes TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY, import_id INTEGER NOT NULL REFERENCES imports(id),
            line INTEGER NOT NULL, timestamp TEXT, host TEXT, user TEXT,
            src_ip TEXT, dst_ip TEXT, action TEXT, severity TEXT, message TEXT,
            failed INTEGER NOT NULL, raw TEXT NOT NULL,
            provider TEXT DEFAULT '', event_id TEXT DEFAULT '', channel TEXT DEFAULT '',
            record_id TEXT DEFAULT '', decode_warning TEXT DEFAULT '', extra TEXT DEFAULT '');
        CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
        CREATE INDEX IF NOT EXISTS events_src ON events(src_ip, timestamp);
        CREATE INDEX IF NOT EXISTS events_dst ON events(dst_ip, timestamp);
        CREATE INDEX IF NOT EXISTS events_host ON events(host, timestamp);
        """ + ANNOTATIONS_SQL)
        db.execute("BEGIN")
        ensure_search_index(db)


ANNOTATIONS_SQL = """
        CREATE TABLE IF NOT EXISTS annotations (
            id INTEGER PRIMARY KEY, event_ref INTEGER NOT NULL REFERENCES events(id),
            tag TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS annotations_event ON annotations(event_ref);
"""
# extra holds the text of source fields that have no normalized column, so search reaches them.
SEARCH_COLUMNS = ("host", "user", "action", "message", "provider", "channel", "extra")
IMPORT_COLUMNS = ("detected_format", "encoding", "notes")
TIME_FIELDS = frozenset(ALIASES["timestamp"]) | {"date"}
# Substring index over the searchable columns. It reads its text from the events table
# (external content), so only the trigram index itself is stored twice.
# Events are only ever added by import_file, which indexes each file's rows in one
# statement inside the import transaction, so a rolled-back import leaves no index entries.
SEARCH_INDEX_SQL = "CREATE VIRTUAL TABLE events_fts USING fts5(" + ", ".join(SEARCH_COLUMNS) + ", content='events', content_rowid='id', tokenize='trigram')"
SEARCH_INDEX_ROWS = "INSERT INTO events_fts(rowid, " + ", ".join(SEARCH_COLUMNS) + ") SELECT id, " + ", ".join(SEARCH_COLUMNS) + " FROM events WHERE id>?"
MIN_INDEXED_SEARCH = 3


def ensure_search_index(db):
    """Create the FTS5 trigram index if this SQLite build has it; record the outcome.

    Returns True when the index exists. Without FTS5 or the trigram tokenizer the case
    still works and search falls back to a table scan.
    """
    if has_search_index(db):
        return True
    columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
    state = "none"
    if fts5_trigram_available() and columns.issuperset(SEARCH_COLUMNS):
        db.execute(SEARCH_INDEX_SQL)
        db.execute(SEARCH_INDEX_ROWS, (0,))
        state = "fts5-trigram"
    db.execute("INSERT OR REPLACE INTO metadata VALUES ('search_index',?)", (state,))
    return state != "none"


def fts5_trigram_available():
    """Probe an in-memory database so the case file is never touched by a failed attempt."""
    probe = sqlite3.connect(":memory:")
    try:
        probe.execute("CREATE VIRTUAL TABLE probe USING fts5(text, tokenize='trigram')")
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        probe.close()


def has_search_index(db):
    row = db.execute("SELECT value FROM metadata WHERE key='search_index'").fetchone()
    return bool(row) and row[0] == "fts5-trigram"


MAX_TAG = 64
MAX_NOTE = 4000


def validate_case(path):
    if not Path(path).is_file():
        raise ValueError("Case file does not exist.")
    with connect(path) as db:
        version = db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
        if not version or version[0] not in ("1", "2", "3", "4", "5"):
            raise ValueError("Unsupported case schema.")
        db.execute("SELECT import_id, timestamp, raw FROM events LIMIT 0")
        if version[0] != "5":
            # Transactional additive migration; existing records are preserved.
            db.execute("BEGIN")
            if version[0] == "1":
                for name in ("provider", "event_id", "channel", "record_id", "decode_warning"):
                    db.execute(f"ALTER TABLE events ADD COLUMN {name} TEXT DEFAULT ''")
                db.execute("ALTER TABLE imports ADD COLUMN decode_warnings INTEGER DEFAULT 0")
            for statement in ANNOTATIONS_SQL.split(";"):
                if statement.strip():
                    db.execute(statement)
            # Schema 5 adds events.extra and import provenance columns, and rebuilds the search
            # index (new in schema 4) to cover extra. Existing events keep an empty extra.
            for table, names in (("events", ("extra",)), ("imports", IMPORT_COLUMNS)):
                present = {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
                for name in names:
                    if name not in present:
                        db.execute(f"ALTER TABLE {table} ADD COLUMN {name} TEXT DEFAULT ''")
            db.execute("DROP TABLE IF EXISTS events_fts")
            db.execute("DELETE FROM metadata WHERE key='search_index'")
            ensure_search_index(db)
            db.execute("UPDATE metadata SET value='5' WHERE key='schema_version'")


def offset_zone(offset):
    if not re.fullmatch(r"[+-]\d{2}:\d{2}", offset):
        raise ValueError("Timezone must be a fixed offset such as +00:00 or +01:00.")
    hours, minutes = map(int, offset[1:].split(":"))
    if hours > 23 or minutes > 59:
        raise ValueError("Invalid timezone offset.")
    return timezone(timedelta(minutes=(hours * 60 + minutes) * (1 if offset[0] == "+" else -1)))


MONTHS = {name: number for number, name in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
DATE_ORDERS = ("auto", "dmy", "mdy")
_CLOCK = r"(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d+))?)?"
_ZONE = r"\s*(Z|UTC|GMT|[+-]\d{2}:?\d{2})?"
_MERIDIEM = r"(?:\s*([AaPp])\.?[Mm]\.?)?"
_WEEKDAY = r"(?:[A-Za-z]{3,9},?\s+)?"
_EPOCH = re.compile(r"(\d{10})(\.\d+)?|\d{13}|\d{14}|\d{16}|\d{18}|\d{19}")
_ISO_LIKE = re.compile(r"\[?(\d{4})[-/](\d{2})[-/](\d{2})[T ]" + _CLOCK + _ZONE + r"\]?")
_CLF = re.compile(r"\[?(\d{1,2})/([A-Za-z]{3})/(\d{4})[: ]" + _CLOCK + _ZONE + r"\]?")
_DAY_MONTH_YEAR = re.compile(_WEEKDAY + r"(\d{1,2})[ -]([A-Za-z]{3,9})\.?[ -](\d{4}),?[ T]+" + _CLOCK + _MERIDIEM + _ZONE)
_MONTH_DAY_YEAR = re.compile(_WEEKDAY + r"([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(\d{4}),?\s+" + _CLOCK + _MERIDIEM + _ZONE)
_CTIME = re.compile(_WEEKDAY + r"([A-Za-z]{3,9})\s+(\d{1,2})\s+" + _CLOCK + _ZONE + r"\s+(\d{4})")
_NUMERIC = re.compile(r"(\d{1,2})([/.-])(\d{1,2})\2(\d{4})(?:,?[ T]+" + _CLOCK + _MERIDIEM + _ZONE + r")?")


def _zone(text):
    if not text:
        return None
    if text in ("Z", "UTC", "GMT"):
        return timezone.utc
    digits = text[1:].replace(":", "")
    return timezone(timedelta(minutes=(int(digits[:2]) * 60 + int(digits[2:])) * (1 if text[0] == "+" else -1)))


def _moment(year, month, day, hour=0, minute=0, second=0, fraction="", meridiem="", zone=""):
    hour = int(hour or 0)
    if meridiem:
        if not 1 <= hour <= 12:
            raise ValueError("12-hour clock out of range")
        hour = hour % 12 + (12 if meridiem.lower() == "p" else 0)
    micro = int((fraction or "")[:6].ljust(6, "0")) if fraction else 0
    return datetime(int(year), int(month), int(day), hour, int(minute or 0), int(second or 0), micro, tzinfo=_zone(zone))


def _month(name):
    return MONTHS[name[:3].lower()]  # KeyError for a word that is not an English month


def _epoch(value, match):
    """Unix seconds, milli, micro or nanoseconds by digit count; 18 digits are Windows FILETIME."""
    digits = len(value.split(".")[0])
    if digits == 14:
        return datetime.strptime(value, "%Y%m%d%H%M%S")
    if match[1]:
        return datetime.fromtimestamp(float(value), timezone.utc)
    number = int(value)
    if digits == 18:
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=number // 10)
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=number * 1000 if digits == 13 else number if digits == 16 else number // 1000)


def _other_formats(value, date_order):
    """Formats datetime.fromisoformat does not read. Returns None when nothing matches."""
    if m := _ISO_LIKE.fullmatch(value):
        return _moment(m[1], m[2], m[3], m[4], m[5], m[6], m[7], "", m[8])
    if m := _CLF.fullmatch(value):
        return _moment(m[3], _month(m[2]), m[1], m[4], m[5], m[6], m[7], "", m[8])
    if m := _DAY_MONTH_YEAR.fullmatch(value):
        return _moment(m[3], _month(m[2]), m[1], m[4], m[5], m[6], m[7], m[8], m[9])
    if m := _MONTH_DAY_YEAR.fullmatch(value):
        return _moment(m[3], _month(m[1]), m[2], m[4], m[5], m[6], m[7], m[8], m[9])
    if m := _CTIME.fullmatch(value):
        return _moment(m[8], _month(m[1]), m[2], m[3], m[4], m[5], m[6], "", m[7])
    if m := _NUMERIC.fullmatch(value):
        first, second = int(m[1]), int(m[3])
        # A dot separator is day first by convention. Otherwise only an explicit setting, a
        # value above 12 or a 12-hour clock (US style) decides; nothing else is guessed.
        if m[2] == "." or first > 12:
            day_first = True
        elif second > 12:
            day_first = False
        elif date_order in ("dmy", "mdy"):
            day_first = date_order == "dmy"
        elif m[9]:
            day_first = False
        else:
            return None
        day, month = (first, second) if day_first else (second, first)
        return _moment(m[4], month, day, m[5], m[6], m[7], m[8], m[9], m[10])
    return None


def parse_time(value, zone, date_order="auto"):
    """Normalize a timestamp to UTC ISO 8601. Returns (text or None, offset was assumed)."""
    value = str(value or "").strip()
    if not value:
        return None, False
    try:
        if m := _EPOCH.fullmatch(value):
            dt = _epoch(value, m)
        else:
            try:
                dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError:
                dt = _other_formats(value, date_order)
                if dt is None:
                    return None, False
        assumed = dt.tzinfo is None
        if assumed:
            dt = dt.replace(tzinfo=zone)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds"), assumed
    except (ValueError, KeyError, OverflowError, OSError):
        return None, False


def clean_ip(value):
    value = str(value or "").strip().strip("[]")
    try:
        addr = ipaddress.ip_address(value)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return str(addr)
    except ValueError:
        return ""


def ip_scope(value):
    try:
        addr = ipaddress.ip_address(value)
        return "global" if addr.is_global else "non-global"
    except ValueError:
        return "unknown"


class Record(dict):
    """A parsed text line. `extra` is its search text; an attribute, so it is never stored in raw."""
    extra = ""


MAX_EXTRA = 16384


def search_extra(row, normalized):
    """Search text for source fields that no normalized column carries, as name=value pairs.

    A value that already is, or appears inside, an indexed column is left out, so a fully
    mapped record adds nothing and the index does not hold the same text twice.
    """
    if isinstance(row, Record):
        return row.extra[:MAX_EXTRA]
    if row.get("source_format") == "json":
        from .json_stream import search_pairs
        pairs = search_pairs(row.get("original"))
    elif row.get("windows_event"):
        pairs = (row.get("event_data") or {}).items()
    else:
        parts = [row[key].items() for key in ("header", "attributes", "w3c_fields", "zeek_fields") if isinstance(row.get(key), dict)]
        pairs = (pair for part in parts for pair in part) if parts or row.get("source_format") else row.items()
    message = normalized["message"]
    covered = {normalized[key] for key in ("host", "user", "action", "provider", "channel", "src_ip", "dst_ip")}
    found, size = [], 0
    for key, value in pairs:
        if value is None or isinstance(value, (dict, list)):
            continue
        text = str(value).strip()
        if not text or text in covered or text in message or re.sub(r"[ _-]", "", str(key).rsplit(".", 1)[-1].lower()) in TIME_FIELDS:
            continue
        found.append(f"{key}={text}")
        size += len(key) + len(text) + 2
        if size >= MAX_EXTRA:
            break
    return " ".join(found)[:MAX_EXTRA]


def normalize(record, zone, date_order="auto"):
    # "TimeGenerated [UTC]" style unit suffixes are part of the header, not of the field name.
    fields = {re.sub(r"[ _-]", "", re.sub(r"\s*[\[(][^\])]*[\])]$", "", str(k)).lower()): v for k, v in record.items()}
    result: dict[str, Any] = {}
    for target, aliases in ALIASES.items():
        result[target] = next((str(fields[a]) for a in aliases if fields.get(a) is not None and str(fields[a]).strip()), "")
    if fields.get("date") and fields.get("time"):
        result["timestamp"] = f"{fields['date']}T{fields['time']}"
    stamp, assumed = parse_time(result["timestamp"], zone, date_order)
    if stamp is None and fields.get("date") and fields.get("time"):
        stamp, assumed = parse_time(f"{fields['date']} {fields['time']}", zone, date_order)
    if record.get("source_format") and result["timestamp"] and stamp is None:
        result["decode_warning"] = "; ".join(filter(None, (result["decode_warning"], "Timestamp could not be normalized; event retained as undated")))
    result["timestamp"] = stamp
    for key in ("src_ip", "dst_ip"):
        result[key] = clean_ip(result[key])
    # Network blocking is deliberately not classified as authentication failure.
    evidence = (result["action"] + " " + result["message"]).lower()
    result["failed"] = int(bool(re.search(r"failed password|authentication fail|logonfailed|loginfailed|failed login|logon failure|\b4625\b", evidence)))
    if record.get("windows_event"):
        # Windows event IDs are scoped to the provider, not globally unique.
        result["failed"] = int(result["provider"].lower() == "microsoft-windows-security-auditing" and result["event_id"] == "4625")
    elif record.get("source_format") in ("cef", "leef"):
        result["failed"] = int(bool(re.search(r"failed password|authentication fail|logonfailed|loginfailed|failed login|logon failure", evidence)))
    elif record.get("source_format") == "w3c":
        result["failed"] = 0  # HTTP status/URI text is not a Windows logon event.
    elif record.get("auth_failed") is True:
        result["failed"] = 1  # Set by a parser that read an explicit authentication result.
    return result, assumed


KV = re.compile(r'(\w+)=(?:"((?:[^"\\]|\\.)*)"|([^\s]+))')
SYSLOG_ISO = re.compile(r"^(<\d+>)?(1 )?(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+(.*)")
SYSLOG_CLASSIC = re.compile(r"^(?:<\d+>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)")
SYSLOG_TAG = re.compile(r"[\w./@-]+(?:\[\d+\])?:(?:\s|$)")
NOT_A_HOST = {"error", "err", "warn", "warning", "info", "debug", "trace", "fatal", "critical", "crit", "notice", "alert", "emerg", "stdout", "stderr"}
_STAMP_CLOCK = r"\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?"
_STAMP_ZONE = r"(?: ?(?:Z|UTC|GMT|[+-]\d{2}:?\d{2})(?![\w:]))?"
# Timestamps a plain text line can carry. All but the bracketed access-log form and the
# audit record must start the line, so a date inside a message is not taken for the event time.
LINE_STAMPS = tuple(re.compile(pattern) for pattern in (
    r"^\[?(\d{4}[-/]\d{2}[-/]\d{2}[T ]" + _STAMP_CLOCK + _STAMP_ZONE + r")",
    r"\[(\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?: [+-]\d{4})?)\]",
    r"^\[?(\d{1,2}[/.-]\d{1,2}[/.-]\d{4},? " + _STAMP_CLOCK + r"(?: ?[AaPp][Mm])?)",
    r"^\[?((?:[A-Z][a-z]{2},? )?[A-Z][a-z]{2,8} {1,2}\d{1,2},? \d{4},? " + _STAMP_CLOCK + r")",
    r"^\[?((?:[A-Z][a-z]{2} )?[A-Z][a-z]{2} {1,2}\d{1,2} " + _STAMP_CLOCK + r" \d{4})",
    r"^\[?((?:[A-Z][a-z]{2}, )?\d{1,2}[ -][A-Z][a-z]{2}[ -]\d{4} " + _STAMP_CLOCK + _STAMP_ZONE + r")",
    r"^(\d{10}\.\d{1,9})\s",
    r"\bmsg=audit\((\d{10}\.\d{1,9}):\d+\)",
))


def parse_text(line, year=None):
    record = Record((m[0], m[1] or m[2]) for m in KV.findall(line))
    own_message = "message" in record
    iso = SYSLOG_ISO.match(line)
    classic = None if iso else SYSLOG_CLASSIC.match(line)
    # An ISO timestamp alone does not make a line Syslog: the next word is a host only with a
    # priority/version prefix or when a program tag follows it.
    if iso and (iso[1] or iso[2] or SYSLOG_TAG.match(iso[5])) and iso[4].lower().strip("[]:") not in NOT_A_HOST:
        record.update(timestamp=iso[3], host=iso[4], message=iso[5])
    elif iso:
        record["timestamp"] = iso[3]
    elif classic:
        stamp = ""
        if year:
            month, day, clock = classic[1].split()
            if month.lower() in MONTHS:
                stamp = f"{year:04d}-{MONTHS[month.lower()]:02d}-{int(day):02d}T{clock}"
        record.update(timestamp=stamp, host=classic[2], message=classic[3])
    elif "timestamp" not in record:
        for pattern in LINE_STAMPS:
            match = pattern.search(line)
            if match:
                record["timestamp"] = match[1]
                device = re.match(r"\s+(\S+)\s+:\s+%[A-Z]", line[match.end():])  # Cisco: "<time> <host> : %ASA-..."
                if device:
                    record["host"] = device[1]
                break
    if line.startswith("type=") and "msg=audit(" in line:
        audit_record(record)
    if not any(k.lower() in ("src", "srcip", "sourceip") for k in record):
        match = re.search(r"\bfrom\s+([0-9a-fA-F:.]+)", line)
        if match:
            record["srcip"] = match[1]
    record.setdefault("message", line)
    # The message holds the whole line (or all of it after the Syslog header) unless the line
    # carried its own message= field; only then is the line needed again for search.
    record.extra = line if own_message else ""
    return record


def audit_record(record):
    """Linux audit: hostname= and addr= describe the remote peer, not the logging host."""
    remote = record.pop("hostname", "")
    if remote:
        record["remote_host"] = remote
    peer = next((value for value in (record.get("addr", ""), remote) if clean_ip(value)), "")
    if peer:
        record["srcip"] = peer
    if record.get("node"):
        record["host"] = record["node"]
    if record.get("acct") and "user" not in record:
        record["user"] = record["acct"]
    record["action"] = record.get("type", "")
    record.pop("msg", None)  # split by the key=value reader; the whole line is the message
    if record.get("type") in ("USER_AUTH", "USER_LOGIN") and record.get("res", "").strip("'\"") == "failed":
        record["auth_failed"] = True


def read_lines(stream, check):
    """Yield (line number, line) for non-blank lines; an oversized line is drained and yields None."""
    n = 0
    while True:
        check()
        line = stream.readline(MAX_RECORD + 1)
        if not line:
            return
        n += 1
        if len(line) > MAX_RECORD:
            while line and not line.endswith(("\n", "\r")):
                check()
                line = stream.readline(MAX_RECORD + 1)
            yield n, None
        elif line.strip():
            yield n, line


HEADER_NAME = re.compile(r"[\w .\-\[\]()/@#:%]{1,80}")


def header_row(cells, strict):
    """Whether the first row of a table names its columns rather than holding an event.

    A cell that is an IP address or a timestamp, or mostly numeric cells, mean data. With
    `strict` (content with no table extension) every cell must also look like a unique name.
    """
    cells = [cell.strip() for cell in cells]
    if any(clean_ip(cell) or (len(cell) >= 8 and parse_time(cell, timezone.utc)[0]) for cell in cells):
        return False
    if sum(bool(re.fullmatch(r"[-+]?\d+(?:\.\d+)?", cell)) for cell in cells) * 2 > len(cells):
        return False
    if strict:
        return len(set(cells)) == len(cells) and all(HEADER_NAME.fullmatch(cell) for cell in cells)
    return True


def table_with_header(sample, delimiter):
    """For content with no table extension: a header row of names followed by a row of data.

    Text whose lines merely split evenly (every row made of plain words) stays text, so its
    first line is never taken for a header.
    """
    rows = [row for row in csv.reader(io.StringIO(sample, newline=""), delimiter=delimiter) if row][:2]
    return len(rows) == 2 and header_row(rows[0], strict=True) and not header_row(rows[1], strict=True)


def delimited_records(stream, sample, delimiter, info):
    """CSV/TSV. A table without a header row is read by position, with a note on the import."""
    if delimiter:
        options: dict[str, Any] = {"delimiter": delimiter}
    else:
        try:
            options = {"dialect": csv.Sniffer().sniff(sample[:8192], delimiters=",;\t")}
        except csv.Error:
            options = {"dialect": csv.excel}
    names: list[str] = []
    n = 0
    for row in csv.reader(stream, **options):
        if not row:
            continue
        n += 1
        if not names:
            if header_row(row, strict=False):
                if len(row) != len(set(row)):
                    raise ValueError("Duplicate CSV headers are ambiguous.")
                names = row
                continue
            used: set[str] = set()
            for index, cell in enumerate(row, 1):
                kind = "src_ip" if clean_ip(cell) and "src_ip" not in used else "dst_ip" if clean_ip(cell) and "dst_ip" not in used else "timestamp" if "timestamp" not in used and len(cell.strip()) >= 8 and parse_time(cell, timezone.utc, "dmy")[0] else ""
                used.add(kind)
                names.append(kind or f"column{index}")
            info["notes"] = "No header row found: columns are named by position; the timestamp and IP columns were recognized from the first row."
        yield n, dict(zip(names, row)) if len(row) == len(names) and sum(len(v) for v in row) <= MAX_RECORD else None
    if not names:
        raise ValueError("CSV requires a header row.")


def zeek_records(stream, check):
    """Zeek TSV logs: #fields names the columns; other # lines are metadata, not events."""
    from .structured_logs import warning_record
    names: list[str] = []
    path, blanks = "", {"-", "(empty)"}
    for n, line in read_lines(stream, check):
        if line is None:
            yield n, None
            continue
        line = line.rstrip("\r\n")
        if line.startswith("#"):
            key, _, value = line[1:].partition("\t")
            if key == "fields":
                names = value.split("\t")
            elif key == "path":
                path = value
            elif key in ("unset_field", "empty_field"):
                blanks.add(value)
            continue
        values = line.split("\t")
        if not names or len(values) != len(names):
            yield n, warning_record(line, "zeek", "Row does not match a #fields header")
            continue
        data = {k: "" if v in blanks else v for k, v in zip(names, values)}
        yield n, {"source_format": "zeek", "raw_line": line, "zeek_fields": data, "timestamp": data.get("ts", ""),
                  "src_ip": data.get("id.orig_h", ""), "dst_ip": data.get("id.resp_h", ""), "user": data.get("user") or data.get("username", ""),
                  "provider": "Zeek/" + path if path else "Zeek", "action": data.get("conn_state") or data.get("method") or data.get("note", ""),
                  "message": " ".join(f"{k}={v}" for k, v in data.items() if v)}


INPUT_FORMATS = ("auto", "text", "csv", "cef", "leef", "w3c", "json", "jsonl")


def records(path, year=None, check=lambda: None, input_format="auto", json_path="", name=None, info=None):
    """Yield (logical record number, dict or None). Oversized lines are drained.

    The parser is chosen from the content; the extension (of `name`, when the file is an
    archive member under a temporary name) is a hint. `info` receives format, encoding and notes.
    """
    info = {} if info is None else info
    hint = intake.extension_hint(name or path)
    with open(path, "rb") as probe:
        start = probe.read(8)
    if hint in ("evtx", "etl") or start == b"ElfFile\x00":
        if intake.compression_of(start):
            raise ValueError("Decompress EVTX/ETL before import; compression is supported only for text/XML formats.")
        if input_format != "auto":
            raise ValueError("Use Auto for Windows EVTX/ETL/XML files")
        from .windows_events import windows_records
        info["format"] = "etl" if hint == "etl" and start != b"ElfFile\x00" else "evtx"
        yield from windows_records(path, check)
        return
    binary, compression = intake.open_binary(path)
    with binary:
        head = binary.read(intake.SAMPLE)
        binary.seek(0)
        encoding = intake.detect_encoding(head)
        problem = intake.binary_problem(head, encoding)
        if problem:
            raise ValueError(problem)
        info.update(encoding=encoding, compression=compression)
        if hint == "xml" or (input_format == "auto" and intake.xml_like(head, encoding)):
            if input_format != "auto":
                raise ValueError("Use Auto for Windows EVTX/ETL/XML files")
            from xml.etree.ElementTree import ParseError
            from .windows_events import xml_records
            info["format"] = "windows-xml"
            try:
                yield from xml_records(binary, check)
            except ParseError as exc:
                raise ValueError(f"The XML is not well formed: {exc}") from exc
            return
        stream = intake.open_text(binary, encoding)
        sample = stream.read(intake.SAMPLE)
        stream.seek(0)
        intake.reset_fallback_count()  # the sample is decoded again from the start
        selected, delimiter = input_format, ""
        if selected == "auto":
            kind, sniffed = intake.sniff_text(sample)
            if hint in ("cef", "leef", "w3c", "csv"):
                selected = hint
            elif hint == "tsv":
                selected, delimiter = "csv", "\t"
            elif hint in ("jsonl", "ndjson"):
                selected = "jsonl"
            elif hint == "json":
                # A .json file with one object per line (Suricata eve.json) is JSONL.
                selected = "jsonl" if kind == "jsonl" else "json"
            elif kind in ("json", "jsonl", "zeek"):
                selected = kind
            elif kind == "delimited" and table_with_header(sample, sniffed):
                selected, delimiter = "csv", sniffed
            else:
                selected = "lines"
        if json_path and selected != "json":
            raise ValueError("JSON path applies to JSON documents only; clear it for other formats")
        info["format"] = {"lines": "text", "csv": "tsv" if delimiter == "\t" else "csv"}.get(selected, selected)
        if selected == "json":
            from .json_stream import json_records
            yield from json_records(stream, json_path, check)
        elif selected == "csv":
            yield from delimited_records(stream, sample, delimiter, info)
        elif selected == "zeek":
            yield from zeek_records(stream, check)
        elif selected == "jsonl":
            from .json_stream import nested_record, strict_loads
            for n, line in read_lines(stream, check):
                try:
                    row = strict_loads(line) if line is not None else None
                    yield n, nested_record(row, f"line:{n}") if isinstance(row, dict) else None
                except (ValueError, RecursionError):
                    yield n, None
        else:
            from .structured_logs import W3CParser, parse_cef, parse_leef, warning_record
            w3c = W3CParser()
            w3c_active = selected == "w3c"
            for n, line in read_lines(stream, check):
                if line is None:
                    yield n, None
                    continue
                line = line.rstrip("\r\n")
                if selected == "lines" and line.startswith(("#Fields:", "#Software:", "#Version:")):
                    w3c_active = True
                    info["format"] = "w3c"
                if w3c_active:
                    row = w3c.parse(line)
                    if row is not None:
                        yield n, row
                    continue
                parser = selected if selected in ("cef", "leef") else ""
                if selected == "lines":
                    match = re.search(r"(?<!\S)(CEF|LEEF):", line)
                    if match:
                        parser = match[1].lower()
                if parser:
                    try:
                        yield n, (parse_cef if parser == "cef" else parse_leef)(line, parse_text(line, year))
                    except ValueError as exc:
                        yield n, warning_record(line, parser, str(exc))
                else:
                    yield n, parse_text(line, year)


def archive_entries(path, container, check):
    """Archive members, with a damaged archive reported as an ordinary import error."""
    import tarfile
    import zipfile
    try:
        yield from intake.archive_members(path, container, check)
    except (zipfile.BadZipFile, tarfile.TarError, EOFError) as exc:
        raise ValueError(f"The archive could not be read: {exc}") from exc


def import_file(case, path, offset="+00:00", year=None, progress=None, cancel=None, input_format="auto", json_path="", date_order="auto", name=None, depth=0):
    """Import one file, or every readable member of a ZIP/TAR archive, into the case.

    Each file or archive member is one source with its own fingerprint and its own
    transaction. `name` and `depth` are set when the file is an extracted archive member.
    """
    zone = offset_zone(offset)
    if year is not None and not 1970 <= year <= 9999:
        raise ValueError("Syslog year must be between 1970 and 9999.")
    if input_format not in INPUT_FORMATS:
        raise ValueError("Unknown input format")
    if date_order not in DATE_ORDERS:
        raise ValueError("Date order must be auto, dmy or mdy.")
    if json_path:
        from .json_stream import pointer_parts
        pointer_parts(json_path)
    path = Path(path)
    validate_case(case)
    shown = name or path.name
    def check():
        if cancel and cancel.is_set():
            raise Cancelled("Import cancelled; this file was rolled back.")
    container = intake.archive_kind(path) if path.is_file() else ""
    if container:
        if depth >= intake.MAX_ARCHIVE_DEPTH:
            raise ValueError("Archives nested more than three levels deep are not opened.")
        total: dict[str, Any] = {"records": 0, "rejected": 0, "undated": 0, "assumed": 0, "decode_warnings": 0, "format": container + " archive", "members": 0, "skipped": []}
        if progress:
            progress("Opening archive " + shown)
        with closing(archive_entries(path, container, check)) as members:
            for member, extracted, problem in members:
                check()
                label = f"{shown}!{member}"
                if extracted is None:
                    total["skipped"].append((label, problem))
                    continue
                try:
                    result = import_file(case, extracted, offset, year, progress, cancel, input_format, json_path, date_order, label, depth + 1)
                except Cancelled:
                    raise
                except (UnicodeError, *intake.READ_ERRORS) as exc:
                    total["skipped"].append((label, str(exc)))
                    continue
                for key in ("records", "rejected", "undated", "assumed", "decode_warnings"):
                    total[key] += result[key]
                total["members"] += result.get("members", 1)
                total["skipped"] += result.get("skipped", [])
        if not total["members"]:
            reasons = "; ".join(f"{label}: {reason}" for label, reason in total["skipped"][:5])
            raise ValueError("No archive member could be imported. " + (reasons or "The archive holds no files."))
        return total
    digest = hashlib.sha256()
    if progress:
        progress("Fingerprinting " + shown)
    with path.open("rb") as source:
        while chunk := source.read(MAX_RECORD):
            check()
            digest.update(chunk)
    with connect(case) as db:
        if db.execute("SELECT 1 FROM imports WHERE sha256=?", (digest.hexdigest(),)).fetchone():
            raise ValueError("This exact file is already in the case.")
        import_id = db.execute("INSERT INTO imports(name,sha256,imported_at,timezone_offset,syslog_year) VALUES(?,?,?,?,?)", (shown, digest.hexdigest(), datetime.now(timezone.utc).isoformat(), offset, year)).lastrowid
        count = rejected = undated = assumed_count = decode_warnings = 0
        last_id = db.execute("SELECT coalesce(max(id),0) FROM events").fetchone()[0]
        batch: list[tuple] = []
        info: dict[str, Any] = {}
        intake.reset_fallback_count()
        def flush():
            db.executemany("INSERT INTO events(import_id,line,timestamp,host,user,src_ip,dst_ip,action,severity,message,failed,raw,provider,event_id,channel,record_id,decode_warning,extra) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
            batch.clear()
        if progress and intake.extension_hint(shown) in ("evtx", "etl"):
            progress(f"Decoding {shown} with Windows; provider-dependent. Cancellation is available.")
        with closing(records(path, year, check, input_format, json_path, shown, info)) as source:
            for n, row in source:
                check()
                if row is None:
                    rejected += 1
                    continue
                normalized, assumed = normalize(row, zone, date_order)
                count += 1
                undated += normalized["timestamp"] is None
                assumed_count += assumed
                decode_warnings += bool(normalized["decode_warning"])
                batch.append((import_id, n, *(normalized[k] for k in ("timestamp", "host", "user", "src_ip", "dst_ip", "action", "severity", "message", "failed")), json.dumps(row, ensure_ascii=False), *(normalized[k] for k in ("provider", "event_id", "channel", "record_id", "decode_warning")), search_extra(row, normalized)))
                if len(batch) >= 2000:
                    flush()
                    if progress:
                        progress(f"{shown}: {count:,} events; {rejected:,} rejected; {decode_warnings:,} decode warnings")
        flush()
        check()
        if not count:
            raise ValueError("No valid records found; import rolled back.")
        if has_search_index(db):
            if progress:
                progress(f"{shown}: indexing {count:,} events for search")
            db.execute(SEARCH_INDEX_ROWS, (last_id,))
            check()
        detected = "+".join(filter(None, (info.get("format", ""), info.get("compression", ""))))
        encoding = intake.encoding_label(info["encoding"], intake.fallback_count()) if info.get("encoding") else ""
        db.execute("UPDATE imports SET records=?,rejected=?,undated=?,assumed=?,decode_warnings=?,detected_format=?,encoding=?,notes=? WHERE id=?", (count, rejected, undated, assumed_count, decode_warnings, detected, encoding, info.get("notes", ""), import_id))
    return {"records": count, "rejected": rejected, "undated": undated, "assumed": assumed_count, "decode_warnings": decode_warnings, "format": detected, "encoding": encoding, "notes": info.get("notes", "")}


def import_summary(name, result):
    """One line per imported file for the desktop result window and the CLI."""
    text = f"{name}: {result['records']:,} imported; {result['rejected']:,} rejected; {result['undated']:,} undated; {result['decode_warnings']:,} parse/decode warnings"
    if result.get("members"):
        text += f"; archive members read: {result['members']:,}"
    elif result.get("format"):
        text += f"; read as {result['format']}" + (f", {result['encoding']}" if result.get("encoding") else "")
    if result.get("notes"):
        text += "; " + result["notes"]
    skipped = result.get("skipped") or []
    if skipped:
        text += f"; members skipped: {len(skipped):,} (" + "; ".join(f"{label}: {reason}" for label, reason in skipped[:3]) + (" ..." if len(skipped) > 3 else "") + ")"
    return text


def filters(search="", ip="", start="", end="", event_id="", provider="", indexed=False):
    """WHERE clause and arguments. `indexed` says the case has the FTS5 search index."""
    parts, args = [], []
    if search and indexed and len(search) >= MIN_INDEXED_SEARCH:
        # A quoted trigram phrase is a case-insensitive substring match, like the scan below.
        parts.append("id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)")
        args.append('"' + search.replace('"', '""') + '"')
    elif search:
        parts.append("(" + " OR ".join(column + " LIKE ? ESCAPE '\\'" for column in SEARCH_COLUMNS) + ")")
        pattern = "%" + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        args += [pattern] * len(SEARCH_COLUMNS)
    for field, value in (("event_id", event_id), ("provider", provider)):
        if value:
            parts.append(field + "=?")
            args.append(str(value))
    if ip:
        address = clean_ip(ip)
        if not address:
            raise ValueError("Enter a valid IPv4 or IPv6 address.")
        parts.append("(src_ip=? OR dst_ip=?)")
        args += [address, address]
    bounds = []
    for value, operator in ((start, ">="), (end, "<=")):
        if value:
            stamp, _ = parse_time(value, timezone.utc)
            if not stamp:
                raise ValueError("Time filters require ISO dates/times, interpreted as UTC if no offset.")
            parts.append(f"timestamp {operator} ?")
            args.append(stamp)
            bounds.append(stamp)
    if len(bounds) == 2 and bounds[0] > bounds[1]:
        raise ValueError("Start time must not be after end time.")
    return (" WHERE " + " AND ".join(parts) if parts else ""), args


def query_events(case, limit=500, after=0, **kwargs):
    with connect(case) as db:
        where, args = filters(**kwargs, indexed=has_search_index(db))
        where += (" AND " if where else " WHERE ") + "id>?"
        return [dict(r) for r in db.execute("SELECT * FROM events" + where + " ORDER BY id LIMIT ?", [*args, after, min(max(limit, 1), 5000)])]


def summary(case):
    with connect(case) as db:
        totals = dict(db.execute("SELECT count(*) events, count(DISTINCT nullif(host,'')) hosts, min(timestamp) first, max(timestamp) last, sum(timestamp IS NULL) undated FROM events").fetchone())
        totals["imports"] = [dict(r) for r in db.execute("SELECT * FROM imports ORDER BY id")]
        totals["timeline"] = [dict(r) for r in db.execute("SELECT substr(timestamp,1,13) hour, count(*) count FROM events WHERE timestamp IS NOT NULL GROUP BY hour ORDER BY hour DESC LIMIT 48")][::-1]
        totals["ips"] = [dict(r) | {"scope": ip_scope(r["ip"])} for r in db.execute("SELECT ip,count(*) count FROM (SELECT src_ip ip FROM events WHERE src_ip!='' UNION ALL SELECT dst_ip ip FROM events WHERE dst_ip!='') GROUP BY ip ORDER BY count DESC,ip LIMIT 20")]
        return totals


def load_indicators(path):
    networks = []
    with open(path, encoding="utf-8-sig") as source:
        for n, line in enumerate(source, 1):
            value = line.split("#", 1)[0].strip()
            if not value:
                continue
            try:
                networks.append(ipaddress.ip_network(value, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid IP/CIDR indicator on line {n}") from exc
            if len(networks) > 10000:
                raise ValueError("Indicator list is limited to 10,000 entries.")
    return networks


SECURITY = "microsoft-windows-security-auditing"
# (rule, event IDs, accepted providers (lowercase), explanation). Provider must match exactly,
# so a generic CSV column named EventId never triggers a Windows rule.
WINDOWS_RULES = (
    ("LOG_CLEARED", ("1102",), (SECURITY, "microsoft-windows-eventlog"), "Security audit log cleared (1102). Confirm whether clearing was authorized."),
    ("LOG_CLEARED", ("104",), ("microsoft-windows-eventlog",), "Event log cleared (104). Confirm whether clearing was authorized."),
    ("NEW_SERVICE", ("7045",), ("service control manager",), "New service installed (7045). Review the service binary path and account."),
    ("NEW_SERVICE", ("4697",), (SECURITY,), "Service installed in the system (4697). Review the service binary path and account."),
    ("PRIV_GROUP_CHANGE", ("4728", "4732", "4756"), (SECURITY,), "Member added to a security-enabled group (4728/4732/4756). Check whether the group is privileged and the change approved."),
    ("ACCOUNT_CREATED", ("4720",), (SECURITY,), "User account created (4720). Confirm the account is expected."),
    ("SCHEDULED_TASK", ("4698",), (SECURITY,), "Scheduled task created (4698). Review the task action and author."),
)


MAX_CUSTOM_RULES = 200
CUSTOM_RULES_FILE = "windows-rules.json"


def custom_rules_path():
    """windows-rules.json beside the executable (packaged app) or beside the package (source run)."""
    import sys
    base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
    return base / CUSTOM_RULES_FILE


def load_rules(path):
    """Read extra Windows event rules from JSON. The file is data: nothing in it is evaluated.

    Format: a list of objects with rule (A-Z, 0-9, underscore), event_ids (list of numeric
    strings), providers (list of provider names, matched exactly, case-insensitive) and reason.
    """
    try:
        with open(path, encoding="utf-8-sig") as source:
            data = json.load(source)
    except (OSError, ValueError) as exc:
        raise ValueError(f"Rule file could not be read: {exc}") from exc
    if not isinstance(data, list) or len(data) > MAX_CUSTOM_RULES:
        raise ValueError(f"Rule file must be a JSON list of at most {MAX_CUSTOM_RULES} rules.")
    rules = []
    for n, item in enumerate(data, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Rule {n} must be an object.")
        name, event_ids, providers, reason = (item.get(k) for k in ("rule", "event_ids", "providers", "reason"))
        if not isinstance(name, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,39}", name):
            raise ValueError(f"Rule {n}: 'rule' must be 1 to 40 characters of A-Z, 0-9 and underscore, starting with a letter.")
        if name in ("AUTH_BURST", "DEST_FANOUT", "LOCAL_IOC", "LIMIT"):
            raise ValueError(f"Rule {n}: '{name}' is reserved.")
        if not isinstance(event_ids, list) or not 1 <= len(event_ids) <= 50 or not all(isinstance(e, str) and re.fullmatch(r"\d{1,10}", e) for e in event_ids):
            raise ValueError(f"Rule {n}: 'event_ids' must be a list of 1 to 50 numeric strings.")
        if not isinstance(providers, list) or not 1 <= len(providers) <= 20 or not all(isinstance(v, str) and 0 < len(v.strip()) <= 200 for v in providers):
            raise ValueError(f"Rule {n}: 'providers' must be a list of 1 to 20 provider names.")
        if not isinstance(reason, str) or not 0 < len(reason.strip()) <= 500:
            raise ValueError(f"Rule {n}: 'reason' must be 1 to 500 characters.")
        rules.append((name, tuple(event_ids), tuple(v.strip().lower() for v in providers), reason.strip()))
    return rules


def load_custom_rules():
    """Rules from the optional windows-rules.json; an empty list when the file is absent."""
    path = custom_rules_path()
    return load_rules(path) if path.is_file() else []


def windows_findings(db, rules=WINDOWS_RULES):
    findings = []
    for rule, event_ids, providers, reason in rules:
        marks = ",".join("?" * len(event_ids))
        pmarks = ",".join("?" * len(providers))
        sql = (f"SELECT coalesce(nullif(host,''),'(unknown host)') entity, min(timestamp) first, max(timestamp) last, count(*) events, "
               f"count(*) metric, min(id) evidence_id, count(DISTINCT import_id) sources, group_concat(DISTINCT event_id) ids "
               f"FROM events WHERE event_id IN ({marks}) AND lower(provider) IN ({pmarks}) GROUP BY entity ORDER BY events DESC LIMIT 1000")
        for row in db.execute(sql, (*event_ids, *providers)):
            findings.append(dict(row) | {"rule": rule, "reason": reason, "pivot": {"event_id": row["ids"].split(",")[0], "search": "" if row["entity"] == "(unknown host)" else row["entity"]}})
    return findings


WINDOW_SECONDS = 300


def sliding_findings(db, rule, condition, distinct_dst, threshold, label, check=lambda: None):
    """Peak activity per source IP in any 5-minute window that ends at one of its events.

    Rows arrive ordered by source and time (index events_src), so memory holds one
    window at a time. One finding per source: its busiest window at or above threshold.
    """
    findings: list[dict] = []
    window: deque[tuple] = deque()  # (epoch, id, timestamp, dst_ip, import_id)
    destinations: dict[str, int] = {}
    current = None
    best = None
    qualifying = 0

    def close():
        if best:
            findings.append(best | {"rule": rule, "entity": current, "reason": f"{best['metric']} {label} within 5 minutes (sliding window, threshold {threshold}); {qualifying:,} events fell in a window at or above the threshold."})

    sql = ("SELECT id, src_ip, CAST(strftime('%s',timestamp) AS INTEGER) epoch, timestamp, dst_ip, import_id FROM events "
           f"WHERE src_ip!='' AND timestamp IS NOT NULL AND {condition} ORDER BY src_ip, timestamp, id")
    for n, row in enumerate(db.execute(sql)):
        if n % 50000 == 0:
            check()
        if row["epoch"] is None:
            continue
        if row["src_ip"] != current:
            close()
            current, best, qualifying = row["src_ip"], None, 0
            window.clear()
            destinations.clear()
        window.append((row["epoch"], row["id"], row["timestamp"], row["dst_ip"], row["import_id"]))
        if distinct_dst:
            destinations[row["dst_ip"]] = destinations.get(row["dst_ip"], 0) + 1
        while row["epoch"] - window[0][0] >= WINDOW_SECONDS:
            old = window.popleft()
            if distinct_dst:
                destinations[old[3]] -= 1
                if not destinations[old[3]]:
                    del destinations[old[3]]
        metric = len(destinations) if distinct_dst else len(window)
        if metric >= threshold:
            qualifying += 1
            if not best or metric > best["metric"]:
                best = {"first": window[0][2], "last": row["timestamp"], "events": len(window), "metric": metric,
                        "evidence_id": window[0][1], "sources": len({item[4] for item in window})}
    close()
    findings.sort(key=lambda f: (-f["metric"], f["entity"]))
    if len(findings) > 1000:
        findings[1000:] = [{"rule": "LIMIT", "entity": rule, "reason": "More than 1,000 source IPs matched; only the top 1,000 are shown."}]
    return findings


def analyze(case, indicators=(), failure_threshold=5, fanout_threshold=20, windows_rules=True, custom_rules=()):
    """Whole-case rules. IP rules use 5-minute sliding windows in UTC; Windows rules are per-host event matches."""
    if failure_threshold < 2 or fanout_threshold < 2:
        raise ValueError("Thresholds must be at least two.")
    findings = []
    with connect(case) as db:
        findings.extend(sliding_findings(db, "AUTH_BURST", "failed=1", False, failure_threshold, "authentication failure indicators"))
        findings.extend(sliding_findings(db, "DEST_FANOUT", "dst_ip!=''", True, fanout_threshold, "distinct destination IPs"))
        if indicators:
            # Iterate distinct addresses without loading all events into RAM.
            hits = 0
            for row in db.execute("SELECT src_ip ip FROM events WHERE src_ip!='' UNION SELECT dst_ip FROM events WHERE dst_ip!=''"):
                addr = ipaddress.ip_address(row[0])
                if any(addr.version == network.version and addr in network for network in indicators):
                    hits += 1
                    if hits > 1000:
                        findings.append({"rule": "LIMIT", "entity": "LOCAL_IOC", "reason": "More than 1,000 addresses matched; only the first 1,000 are shown."})
                        break
                    detail = db.execute("SELECT min(timestamp) first,max(timestamp) last,count(*) events,min(id) evidence_id,count(DISTINCT import_id) sources FROM events WHERE src_ip=? OR dst_ip=?", (str(addr), str(addr))).fetchone()
                    findings.append(dict(detail) | {"rule": "LOCAL_IOC", "entity": str(addr), "metric": detail["events"], "reason": "Address matches the user-supplied local IP/CIDR list. List quality and relevance require validation."})
        if windows_rules:
            findings.extend(windows_findings(db))
        if custom_rules:
            findings.extend(windows_findings(db, custom_rules))
    return findings


def add_annotation(case, event_ref, tag="", note=""):
    tag, note = (tag or "").strip(), (note or "").strip()
    if not tag and not note:
        raise ValueError("Enter a tag or a note.")
    if len(tag) > MAX_TAG or len(note) > MAX_NOTE:
        raise ValueError(f"Tags are limited to {MAX_TAG} characters and notes to {MAX_NOTE}.")
    with connect(case) as db:
        if not db.execute("SELECT 1 FROM events WHERE id=?", (int(event_ref),)).fetchone():
            raise ValueError(f"Event {event_ref} does not exist in this case.")
        cursor = db.execute("INSERT INTO annotations(event_ref,tag,note,created_at) VALUES(?,?,?,?)", (int(event_ref), tag, note, datetime.now(timezone.utc).isoformat(timespec="seconds")))
        return cursor.lastrowid


def list_annotations(case, event_ref=None):
    sql = ("SELECT a.id, a.event_ref, a.tag, a.note, a.created_at, e.timestamp, e.host, e.src_ip, e.dst_ip, e.action, e.event_id, e.import_id "
           "FROM annotations a JOIN events e ON e.id=a.event_ref")
    args: tuple = ()
    if event_ref is not None:
        sql += " WHERE a.event_ref=?"
        args = (int(event_ref),)
    with connect(case) as db:
        return [dict(r) for r in db.execute(sql + " ORDER BY e.timestamp IS NULL, e.timestamp, a.id", args)]


def delete_annotation(case, annotation_id):
    with connect(case) as db:
        if not db.execute("DELETE FROM annotations WHERE id=?", (int(annotation_id),)).rowcount:
            raise ValueError(f"Annotation {annotation_id} does not exist.")


def source_timeline(case, hours=48):
    """Per-source event counts for the latest populated UTC hours across the case."""
    with connect(case) as db:
        latest = [r[0] for r in db.execute("SELECT DISTINCT substr(timestamp,1,13) hour FROM events WHERE timestamp IS NOT NULL ORDER BY hour DESC LIMIT ?", (int(hours),))][::-1]
        if not latest:
            return {"hours": [], "sources": []}
        rows = db.execute("SELECT i.id, i.name, substr(e.timestamp,1,13) hour, count(*) count FROM events e JOIN imports i ON i.id=e.import_id "
                          "WHERE e.timestamp IS NOT NULL AND substr(e.timestamp,1,13)>=? GROUP BY i.id, hour", (latest[0],)).fetchall()
    sources: dict = {}
    for row in rows:
        entry = sources.setdefault(row["id"], {"id": row["id"], "name": row["name"], "counts": {}})
        entry["counts"][row["hour"]] = row["count"]
    return {"hours": latest, "sources": [sources[k] for k in sorted(sources)]}
