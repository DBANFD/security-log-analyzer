"""Input handling ahead of the parsers: containers, compression, encoding and format sniffing.

The file is data. Nothing is chosen from the file name alone: the name is a hint and the
content decides. Archive members are streamed to temporary files under generated names,
with size limits, and are never written under a name taken from the archive.
"""
from __future__ import annotations

import bz2
import codecs
import csv
import gzip
import io
import json
import lzma
import re
import tarfile
import tempfile
import threading
import zipfile
from pathlib import Path

SAMPLE = 65536
KNOWN_EXTENSIONS = ("csv", "tsv", "json", "jsonl", "ndjson", "log", "txt", "syslog", "evtx", "etl", "xml", "cef", "leef", "w3c")
COMPRESSED_SUFFIXES = (".gz", ".bz2", ".xz", ".zst", ".zstd")
ARCHIVE_SUFFIXES = (".zip", ".tar", ".tgz", ".tbz2", ".txz")

MAX_MEMBERS = 10000
MAX_MEMBER_BYTES = 8 * 1024 ** 3
MAX_ARCHIVE_BYTES = 32 * 1024 ** 3
MAX_ARCHIVE_DEPTH = 3

# Errors a damaged or unsupported input raises while it is being read.
READ_ERRORS = (ValueError, OSError, EOFError, lzma.LZMAError, zipfile.BadZipFile, tarfile.TarError, csv.Error)

BINARY_TYPES = (
    (0, b"\xd4\xc3\xb2\xa1", "a PCAP capture; convert it with Zeek or tshark and import that output"),
    (0, b"\xa1\xb2\xc3\xd4", "a PCAP capture; convert it with Zeek or tshark and import that output"),
    (0, b"\x0a\x0d\x0d\x0a", "a PCAPNG capture; convert it with Zeek or tshark and import that output"),
    (0, b"SQLite format 3\x00", "a SQLite database"),
    (0, b"%PDF", "a PDF document"),
    (0, b"7z\xbc\xaf\x27\x1c", "a 7-Zip archive; extract it first"),
    (0, b"Rar!", "a RAR archive; extract it first"),
    (0, b"MSCF", "a CAB archive; extract it first"),
    (0, b"PAR1", "a Parquet file"),
    (0, b"\xd0\xcf\x11\xe0", "a legacy Office or OLE file"),
    (0, b"regf", "a registry hive"),
    (4, b"LfLe", "a legacy Windows EVT log; convert it to EVTX with wevtutil export-log first"),
    (0, b"MZ", "a Windows executable"),
)


def extension_hint(name):
    """Known extension behind compression and rotation suffixes: auth.log.2.gz gives log."""
    name = Path(str(name)).name.lower()
    for suffix in COMPRESSED_SUFFIXES:
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            break
    name = re.sub(r"(?:\.\d{1,4}|[-._]\d{8}(?:[-._]\d+)?)$", "", name)
    extension = name.rsplit(".", 1)[-1] if "." in name else ""
    return extension if extension in KNOWN_EXTENSIONS else ""


def compression_of(head):
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:3] == b"BZh":
        return "bzip2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    return ""


def open_binary(path):
    """Open a file for reading bytes, decompressing by content. Returns (stream, compression)."""
    with open(path, "rb") as source:
        kind = compression_of(source.read(8))
    if kind == "gzip":
        return gzip.open(path, "rb"), kind
    if kind == "bzip2":
        return bz2.open(path, "rb"), kind
    if kind == "xz":
        return lzma.open(path, "rb"), kind
    if kind == "zstd":
        try:
            from compression import zstd  # type: ignore[import-not-found]  # Python 3.14 and later
        except ImportError:
            raise ValueError("Zstandard files need Python 3.14 or later; decompress the file first.") from None
        return zstd.open(path, "rb"), kind
    return open(path, "rb"), ""


def archive_kind(path):
    """'zip' or 'tar' (plain or compressed) by content, else ''."""
    with open(path, "rb") as source:
        head = source.read(512)
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head[257:262] == b"ustar":
        return "tar"
    if compression_of(head):
        try:
            stream, _ = open_binary(path)
            with stream:
                if stream.read(512)[257:262] == b"ustar":
                    return "tar"
        except READ_ERRORS:
            return ""
    return ""


def _copy_limited(source, target, budget, check):
    """Copy a member to disk, counting real bytes rather than trusting archive headers."""
    written = 0
    while chunk := source.read(1024 * 1024):
        check()
        written += len(chunk)
        if written > MAX_MEMBER_BYTES:
            return written, "member is larger than 8 GiB"
        if written > budget:
            return written, "archive expands beyond 32 GiB"
        target.write(chunk)
    return written, ""


def _member_suffix(name):
    """Extension hints only, from a fixed character set; the member name is never a path."""
    return "".join(suffix for suffix in Path(name.replace("\\", "/")).suffixes[-2:] if re.fullmatch(r"\.[A-Za-z0-9]{1,8}", suffix))


def archive_members(path, kind, check=lambda: None):
    """Yield (member name, temporary Path or None, problem) for each regular file.

    The temporary file exists only until the next member is requested.
    """
    with tempfile.TemporaryDirectory(prefix="sla-archive-") as folder:
        budget = MAX_ARCHIVE_BYTES
        count = 0

        def extract(name, opener):
            nonlocal budget
            target = Path(folder) / f"member{count}{_member_suffix(name)}"
            with opener() as source, target.open("wb") as output:
                written, problem = _copy_limited(source, output, budget, check)
            budget -= written
            return target, problem

        if kind == "zip":
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                if "[Content_Types].xml" in names:
                    raise ValueError("Office documents such as XLSX are not supported; save the sheet as CSV and import that.")
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    count += 1
                    if count > MAX_MEMBERS:
                        yield info.filename, None, "archive has more than 10,000 members; the rest were skipped"
                        return
                    if info.flag_bits & 1:
                        yield info.filename, None, "encrypted member"
                        continue
                    try:
                        target, problem = extract(info.filename, lambda info=info: archive.open(info))
                    except READ_ERRORS as exc:
                        yield info.filename, None, f"could not be extracted: {exc}"
                        continue
                    yield info.filename, None if problem else target, problem
                    target.unlink(missing_ok=True)
                    if budget < 0:
                        return
        else:
            with tarfile.open(path, "r|*") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    count += 1
                    if count > MAX_MEMBERS:
                        yield member.name, None, "archive has more than 10,000 members; the rest were skipped"
                        return
                    handle = tar.extractfile(member)
                    if handle is None:
                        continue
                    target, problem = extract(member.name, lambda handle=handle: handle)
                    yield member.name, None if problem else target, problem
                    target.unlink(missing_ok=True)
                    if budget < 0:
                        return


def binary_problem(head, encoding):
    """Reason a file cannot be read as text, or ''."""
    for offset, magic, label in BINARY_TYPES:
        if head[offset:offset + len(magic)] == magic and (len(magic) > 2 or b"\x00" in head[:1024]):
            return f"This looks like {label}, not a text log."
    if encoding.startswith("utf-8") and b"\x00" in head:
        return "This looks like binary data, not a text log."
    return ""


def detect_encoding(head):
    """BOM first, then the NUL pattern of UTF-16 without a BOM, else UTF-8."""
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if head[:4] in (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"):
        return "utf-32"
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    sample = head[:4096]
    half = len(sample) // 2
    if half >= 2:
        even, odd = sample[0::2].count(0), sample[1::2].count(0)
        if odd > half * 0.4 and even < half * 0.05:
            return "utf-16-le"
        if even > half * 0.4 and odd < half * 0.05:
            return "utf-16-be"
    return "utf-8-sig"


_fallback = threading.local()


def _windows_1252(error):
    """Decode bytes that are not UTF-8 as Windows-1252 and count them; never drop the line."""
    if not isinstance(error, UnicodeDecodeError):
        raise error
    _fallback.count = getattr(_fallback, "count", 0) + error.end - error.start
    return error.object[error.start:error.end].decode("cp1252", errors="replace"), error.end


codecs.register_error("sla-windows-1252", _windows_1252)


def reset_fallback_count():
    _fallback.count = 0


def fallback_count():
    return getattr(_fallback, "count", 0)


def open_text(binary, encoding):
    errors = "sla-windows-1252" if encoding == "utf-8-sig" else "replace"
    return io.TextIOWrapper(binary, encoding=encoding, errors=errors, newline="")


def encoding_label(encoding, fallbacks=0):
    label = {"utf-8-sig": "utf-8", "utf-16-le": "utf-16-le (no BOM)", "utf-16-be": "utf-16-be (no BOM)"}.get(encoding, encoding)
    if fallbacks:
        label += f"; {fallbacks:,} bytes were not UTF-8 and were read as Windows-1252"
    return label


def xml_like(head, encoding):
    text = head[:2048].decode("utf-16" if encoding == "utf-16" else encoding, errors="ignore").lstrip("﻿ \t\r\n")
    return text.startswith("<?xml") or re.match(r"<Events?[\s>]", text) is not None


def sniff_text(sample):
    """Classify decoded text by its first lines.

    Returns (kind, delimiter): kind is 'json', 'jsonl', 'zeek', 'delimited' or 'lines'.
    'delimited' is only a candidate; the caller still checks for a header row.
    """
    lines = [line for line in sample.splitlines() if line.strip()]
    if len(sample) >= SAMPLE and len(lines) > 1:
        lines.pop()  # the last line of a full sample is probably cut short
    lines = lines[:20]
    if not lines:
        return "lines", ""
    if any(line.startswith(("#fields\t", "#separator")) for line in lines[:10]):
        return "zeek", "\t"
    first = lines[0].lstrip("﻿ \t")
    if first.startswith("["):
        rest = (first[1:] + "".join(lines[1:2])).lstrip()
        if not rest or rest[0] in "{]":
            return "json", ""
    if first.startswith("{"):
        try:
            complete = isinstance(json.loads(first), dict)
        except ValueError:
            complete = False
        if complete and len(lines) > 1 and all(line.lstrip().startswith("{") for line in lines[1:6]):
            return "jsonl", ""
        if complete or first.strip() == "{":
            return "json", ""
    if any(line.startswith("#") or re.search(r"(?<!\S)(?:CEF|LEEF):", line) for line in lines):
        return "lines", ""
    for delimiter in ("\t", ",", ";"):
        try:
            rows = list(csv.reader(lines, delimiter=delimiter))
        except csv.Error:
            continue
        widths = {len(row) for row in rows}
        if len(rows) >= 2 and len(widths) == 1 and widths.pop() >= 3:
            return "delimited", delimiter
    return "lines", ""
