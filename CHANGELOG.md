# Changelog

## 0.6.0 - 2026-12-09

- Files are read by content, not by name. The extension allowlist is gone: rotated logs (`auth.log.1`, `access.log-20261110`), files with no extension, JSON lines in `.json` or `.log` files, tab or comma tables in `.txt` files, Zeek TSV logs and Windows Event XML are recognized from their first lines. `--format` (new value `csv`) overrides the detection for any file.
- ZIP and TAR archives (plain, gzip, bzip2, xz; nested up to three levels) are imported member by member. Each member is its own source (`bundle.zip!path/file.log`); unreadable members are skipped and listed. bzip2 and xz single files are read like gzip, and compression is detected by content.
- Encodings: UTF-16 with or without BOM and UTF-32 are decoded. In UTF-8 files, bytes that are not UTF-8 are read as Windows-1252 and counted on the source instead of rolling the file back. Binary files (PCAP, SQLite, legacy EVT, executables and others) are refused with the reason.
- Timestamps: Unix micro and nanoseconds, Windows FILETIME, `yyyy/MM/dd`, web-server `10/Nov/2026:08:01:02 +0100`, English month names (`Nov 10 2026`, RFC 2822, ctime), and numeric day/month dates with optional AM/PM. New **Date order** setting (`--date-order dmy|mdy`) for ambiguous dates; on `auto` they stay undated. Plain text lines get their time from a leading timestamp in any of these forms.
- Search covers source fields that have no normalized column, as `name=value`. Values already in a normalized column or in the message are not stored twice.
- Fixed: Windows Firewall logs (`#Time Format: Local`) were stamped as UTC and their addresses were not mapped. A line starting with an ISO timestamp no longer turns its next word into a host (`ERROR`, `stderr`). Linux audit records no longer put the remote peer in the host field; their time, user and failed logons are read. A CSV without a header row no longer loses its first row. Several `Event` elements without an `Events` root (`wevtutil qe`) are read. The report text still described fixed five-minute buckets.
- Case schema 5 adds the search text column and per-source `detected_format`, `encoding` and `notes`; 0.1 to 0.5 cases migrate automatically on open and the search index is rebuilt once. Earlier versions cannot open an upgraded case.
- Changed behavior to be aware of: a `.log` or `.txt` file that holds JSON lines or a table is now parsed as such (use `--format text` for the old reading); a non UTF-8 byte no longer fails the import; the CLI `import` command prints a summary line before the JSON result.

## 0.5.0 - 2026-11-11

- Indexed free-text search: a SQLite FTS5 trigram index over host, user, action, message, provider and channel. Results are the same case-insensitive substring matches as before. Terms under three characters, and SQLite builds without the trigram tokenizer, fall back to the table scan. Expect a larger case file and a slower import in exchange (about 45 and 25 percent in a 300,000-event test).
- `AUTH_BURST` and `DEST_FANOUT` use 5-minute sliding windows instead of fixed UTC buckets, so a burst across a bucket edge is no longer missed. Each source IP now gets one finding, for its busiest window, where 0.4 listed one finding per bucket.
- Custom Windows event rules from JSON: `windows-rules.json` beside the application, or `report --rules path.json`. See `samples/windows-rules.example.json`.
- Case schema 4 adds the search index; 0.1 to 0.4 cases migrate automatically on open and are indexed once.
- Development: ruff and mypy run in CI, build tools are installed with `--require-hashes`, actions are pinned by commit, Dependabot watches pip and actions, and release archives carry a build provenance attestation.

## 0.4.0 - 2026-11-09

- Windows event rules per host: log cleared (1102/104), new service (7045/4697), member added to a security-enabled group (4728/4732/4756), account created (4720) and scheduled task created (4698). Event ID and exact provider must both match; `--no-windows-rules` disables them.
- Analyst tags and notes on events: evidence window entry, Notes tab, `note add/list/delete` CLI commands, and a notes section in HTML/JSON reports.
- Per-source hourly timeline in the overview, reports and new `timeline` command.
- Double-clicking a Windows finding filters events by its event ID and host.
- Case schema 3 adds the notes table; 0.1 to 0.3 cases migrate automatically on open.

## 0.3.0 - 2026-11-05

First GitHub release of Security Log Analyzer.

- Offline desktop and CLI with SQLite cases, source fingerprints, quality counters, filtering, and local reports.
- CSV/TSV, JSON/JSONL, Syslog, key-value logs, CEF/LEEF, IIS/W3C, Windows Event XML, EVTX, and ETL import.
- Streaming nested JSON arrays, common containers, and explicit JSON Pointer selection.
- Explainable authentication bursts, destination fan-out, and user-supplied IP/CIDR matching.
- Portable Windows x64 desktop and CLI executables, source ZIP, synthetic samples, and SHA-256 checksums.
- 70 automated tests, including native Windows fixtures. Synthetic CSV and nested-JSON scale measurements are documented.

Limitations: ETL decoding is best effort, binaries are unsigned, and vendor-specific schemas may need additional mappings. No cloud processing, telemetry, live log collection, or reputation lookup.
