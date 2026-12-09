# Security Log Analyzer

Investigate security exports locally. Import Windows EVTX/ETL, CEF/LEEF, IIS/W3C, nested JSON, Sentinel and Defender exports, Syslog, firewall logs, and ZIP/TAR bundles of them into a SQLite case, correlate activity, inspect evidence, and export reports. The format, encoding and compression are detected from the file content, not from its name.

This is a native Python/Tk desktop application with a command-line interface. It makes no network requests and has no external runtime packages. Version 0.6.0 reads files by content (any name, UTF-16, archives, bzip2/xz), understands many more timestamp formats, and makes unmapped fields searchable. It is a triage tool, not a replacement for a SIEM or a forensic suite.

![Desktop overview showing synthetic demo data](docs/screenshot.png)

## Download

[Download Windows x64 portable ZIP](https://github.com/DBANFD/security-log-analyzer/releases/latest/download/Security-Log-Analyzer-v0.6.0-windows-x64.zip) | [All release assets](https://github.com/DBANFD/security-log-analyzer/releases/latest) | [Build status](https://github.com/DBANFD/security-log-analyzer/actions)

Extract the complete ZIP and run **SecurityLogAnalyzer.exe**. No Python installation is required. Keep the `_internal` folder beside the executables. The bundle also includes `security-log-analyzer-cli.exe`, synthetic samples, and documentation. Downloads are unsigned. Each release includes a source ZIP, a synthetic HTML report, and SHA-256 checksums.

## Run from source on Windows

Install Python 3.11 or later with Tcl/Tk support and the Python launcher. Double-click **launch.cmd**, or run this from the project folder:

```powershell
py -3 -m security_log_analyzer
```

No package installation is needed. On macOS/Linux use `python3 -m security_log_analyzer`; your Python distribution must include Tk for the GUI. CLI commands do not require Tk. The desktop interface is designed for a display of at least 1200 by 720 logical pixels.

1. Select **New case** and save a `.sqlite` file outside the repository.
2. Set the timezone offset for timestamps that lack an explicit offset. Default: `+00:00` (UTC).
3. Select **Import logs** and choose one or more exports.
4. Review **Sources & quality**, including rejected, undated, and assumed-time counts.
5. Select **Analyze case**. Inspect **Findings**, then double-click a finding to see events for its IP.
6. Export a whole-case HTML/JSON report, or a CSV of all events matching the applied explorer filters.

## Try the synthetic demo

The `samples/` directory contains only generated demonstration data. Import the four original log files listed below, load `samples/indicators.txt`, then analyze. Expected results: 212 events, one authentication burst across two source files, one destination fan-out group, and two local indicator matches. Use offset `+00:00` for the demo firewall file. The optional `windows-demo.xml` adds two more events: a Security 4625 event and a Sysmon network event.

```powershell
py -3 -m security_log_analyzer import cases/demo.sqlite samples/defender-demo.csv samples/sentinel-demo.jsonl samples/syslog-demo.log samples/firewall-demo.log
py -3 -m security_log_analyzer gui --case cases/demo.sqlite
py -3 -m security_log_analyzer report cases/demo.sqlite reports/demo.html --indicators samples/indicators.txt
```

Create the `reports` directory first. Reports can be opened offline; HTML reports support browser printing to PDF.

## Features

- Streaming imports, 2,000-event insert batches, disk-backed SQLite queries, and paginated event browsing.
- Dedicated CEF 0/1 and LEEF 1.0/2.0 parsers, including escaped CEF headers/values and declared LEEF delimiters.
- IIS/W3C parsing with changing `#Fields` headers, UTC timestamps, request/status fields, and original source lines.
- Streaming JSON arrays, common export containers, nested field mapping, and optional JSON Pointer selection. Nested JSONL records are also supported.
- Content-based detection for every file: rotated names (`auth.log.1`), files with no extension, JSON lines in `.json` or `.log` files, tables in `.txt` files, Zeek TSV and Event XML are recognized by what is in them. Explicit format selection in the desktop and CLI overrides it. Malformed CEF/LEEF/W3C lines are retained with parse warnings.
- ZIP and TAR archives (also `.tar.gz`, `.tar.bz2`, `.tar.xz`, nested up to three levels): each member is its own source; unreadable members are skipped and listed.
- UTF-8, UTF-16 with or without BOM, and UTF-32. Bytes that are not UTF-8 are read as Windows-1252 and counted instead of failing the file.
- Windows `.evtx` decoding through Windows EventLogReader, including available System metadata, named payloads, and message text.
- Windows `.etl` best-effort decoding through local `tracerpt` conversion to a temporary EVTX file, followed by the same event reader. Temporary conversion requires additional disk space and is cleaned up on completion/cancellation.
- Portable Windows Event XML import, including `wevtutil qe` output with no root element, plus `.tsv` tables.
- Provider, event ID, channel, source record ID, and decode-warning fields; exact provider/event-ID filters in the GUI and CLI.
- CSV with comma, semicolon, or tab delimiters; quoted multiline CSV fields; tables without a header row are read by position.
- JSONL/NDJSON, basic RFC 3164/RFC 5424-style Syslog, `key=value` firewall records, Linux audit records and Zeek TSV logs. Optional gzip, bzip2 or xz for each text format.
- Field normalization for common Sentinel/Defender columns, IPv4 and IPv6. Timestamps in ISO 8601, Unix epoch (seconds to nanoseconds), Windows FILETIME, web-server, English month-name and numeric day/month forms, with an explicit date-order setting for ambiguous dates.
- Hourly activity overview, top IP observations, text/IP/time filtering, and full retained record inspection.
- Authentication bursts, destination fan-out, and user-provided local IP/CIDR indicator matches.
- Cross-file correlation by source IP in five-minute sliding windows, with source count and evidence event ID.
- Free-text search backed by a SQLite FTS5 trigram index, with a table-scan fallback.
- SHA-256 source fingerprints, duplicate-file blocking, import quality statistics, and per-file rollback on cancellation or fatal parse errors.
- Escaped HTML reports, structured JSON reports, and CSV exports with formula-leading values neutralized.

## Input contract and mappings

See [docs/FORMATS.md](docs/FORMATS.md) and [docs/STRUCTURED-LOGS.md](docs/STRUCTURED-LOGS.md) for mappings, examples, and limits. A table without a header row is read by position and noted on the source. JSON supports single objects, arrays, and common export containers; use **JSON path** for an unfamiliar or ambiguous container. JSONL uses one object per line. Text with no recognized structure is retained as a message with an unknown timestamp.

The database retains a JSON serialization of each source record. This is not a byte-for-byte preservation of the original export. Keep original files separately; their SHA-256 values are recorded. CSV record numbers are logical record positions including the header, not physical line numbers when fields span lines. Blank text lines are ignored.

CEF/LEEF/W3C retain `raw_line` and their parsed header/attributes. Nested JSON retains each original selected object and its path; wrapper metadata is not copied into every event. Warning counts use the existing `decode_warnings` storage field and now cover parse and decoding problems. Version 0.3 uses the same case schema as 0.2.

## Structured log quick start

Leave **Input format** on `auto` for typical files. Use `csv`, `cef`, `leef`, `w3c`, `json`, or `jsonl` to override detection for any file; `text` disables structured text detection. Set **Date order** to `dmy` or `mdy` when a file has dates such as `03/04/2026`; on `auto` those stay undated. Leave **JSON path** blank for automatic array selection, or enter a JSON Pointer such as `/data/events`; `$` selects the whole root. Clear the JSON path before importing non-JSON files.

```powershell
py -3 -m security_log_analyzer import cases/structured.sqlite samples/appliance-demo.cef samples/appliance-demo.leef samples/iis-demo.log samples/nested-demo.json
py -3 -m security_log_analyzer import cases/custom.sqlite export.json --json-path /payload/events
py -3 -m security_log_analyzer import cases/web.sqlite access.log --format w3c
py -3 -m security_log_analyzer import cases/host.sqlite collected-logs.zip auth.log.1 --syslog-year 2026 --date-order dmy
```

The four new synthetic fixtures produce nine events with no rejected/undated records or parse warnings. The W3C 401/404 examples are HTTP outcomes, not proof of compromise and not inputs to the authentication-burst rule.

## Rules and interpretation

| Rule | Default trigger | Meaning |
| --- | --- | --- |
| `AUTH_BURST` | At least 5 failure-indicator events from one source IP within any 5 minutes | Authentication activity worth reviewing; legitimate retries can trigger it |
| `DEST_FANOUT` | At least 20 distinct destination IPs from one source IP within any 5 minutes | Possible scanning or normal service activity |
| `LOCAL_IOC` | Source or destination IP matches a supplied IP/CIDR | Match against your list, not an independently verified malicious verdict |
| `LOG_CLEARED` | Event 1102 from `Microsoft-Windows-Security-Auditing` or `Microsoft-Windows-Eventlog`, or 104 from `Microsoft-Windows-Eventlog` | Log clearing; confirm it was authorized |
| `NEW_SERVICE` | Event 7045 from `Service Control Manager` or 4697 from `Microsoft-Windows-Security-Auditing` | Service installation; review binary path and account |
| `PRIV_GROUP_CHANGE` | Events 4728, 4732 or 4756 from `Microsoft-Windows-Security-Auditing` | Member added to a security-enabled group; check whether the group is privileged |
| `ACCOUNT_CREATED` | Event 4720 from `Microsoft-Windows-Security-Auditing` | New user account |
| `SCHEDULED_TASK` | Event 4698 from `Microsoft-Windows-Security-Auditing` | New scheduled task; review its action |

Windows rules group matching events per host and need both the event ID and the exact provider, so generic CSV columns named EventId never trigger them. Disable them with `--no-windows-rules`. Double-click a Windows finding to filter events by its event ID and host. Thresholds are editable. For generic text/tabular/JSON input, authentication recognition uses specific strings such as `LogonFailed`, `Failed password`, and event ID `4625` in normalized action/message fields. For native Windows/XML events, it requires event ID `4625` from `Microsoft-Windows-Security-Auditing`, because IDs are provider-specific. CEF/LEEF require failure text; their vendor-specific numeric IDs alone do not count. W3C events are excluded from authentication-burst counting. Firewall denies alone do not count. This does not cover every authentication schema or status code.

The two IP rules use sliding windows: a window ends at each event and covers the 5 minutes before it (300 seconds, exclusive), so a burst is found wherever it falls on the clock. Each source IP gets one finding, for its busiest window; the reason text says how many of its events fell in a window at or above the threshold. Version 0.4 and earlier used fixed UTC buckets and listed one finding per bucket, so counts and the number of findings can differ for the same case.

### Custom Windows event rules

Add your own per-host Windows event rules without rebuilding. Copy `samples/windows-rules.example.json` to `windows-rules.json` beside `SecurityLogAnalyzer.exe` (or beside the `security_log_analyzer` folder when running from source); the desktop app and `report` load it automatically. The CLI also takes `report --rules path.json`. Each rule needs `rule` (A-Z, 0-9, underscore), `event_ids` (numeric strings), `providers` (exact provider names, case-insensitive) and `reason`. The file is data only: nothing in it is evaluated, an invalid file is refused with the rule number, and built-in rules always run unless `--no-windows-rules` is given, which also skips the custom ones. Up to 200 rules.

### Search

Free-text search covers host, user, action, message, provider and channel, and from 0.6 also every source field that has no normalized column: search for its value, or for `name=value` (`Operation=UserLoginFailed`; JSON fields use the dotted path, `userIdentity.type=IAMUser`). A value that already appears in a normalized column or in the message is not stored a second time, so fully mapped records cost nothing extra. Events imported with 0.5 or earlier keep the earlier coverage until they are imported again into a new case. Search uses a SQLite FTS5 trigram index for terms of three characters or more, and matches the same case-insensitive substrings as before. Shorter terms, and SQLite builds without the trigram tokenizer, use the earlier table scan. In a 300,000-event synthetic case a no-match search took about 1 ms with the index and 130 ms without; the index made the case file about 45 percent larger and the import about 25 percent slower.

Undated records remain searchable and participate in IOC matching but are excluded from timed rules. NAT, proxies, and shared addresses can merge unrelated activity. Public/global address scope is not a reputation signal. No findings does not prove the data is clean. Each rule displays at most 1,000 matching groups/addresses and adds a limit notice if truncated.

Reports cover the whole case. Event-view filters apply only to event browsing and CSV export. CSV export uses the last **applied** filters and includes all matching events, not just the current page. Timestamp bounds are inclusive; a date alone means midnight at the beginning of that date. All time filters without offsets are UTC. The hourly overview shows the latest 48 populated hours, not necessarily 48 consecutive hours.

## Command line

```powershell
py -3 -m security_log_analyzer import cases/investigation.sqlite export.csv firewall.log.gz --offset +01:00
py -3 -m security_log_analyzer import cases/investigation.sqlite legacy-syslog.log --syslog-year 2026 --offset +01:00
py -3 -m security_log_analyzer summary cases/investigation.sqlite
py -3 -m security_log_analyzer report cases/investigation.sqlite reports/findings.json --failure-threshold 8 --fanout-threshold 30 --indicators local-indicators.txt
py -3 -m security_log_analyzer export cases/investigation.sqlite reports/filtered.csv --ip 203.0.113.42 --start 2026-01-15T10:00:00Z --end 2026-01-15T10:05:00Z
py -3 -m security_log_analyzer timeline cases/investigation.sqlite --hours 24
py -3 -m security_log_analyzer note add cases/investigation.sqlite 1042 --tag review --text "Cleared outside change window"
py -3 -m security_log_analyzer note list cases/investigation.sqlite
py -3 -m security_log_analyzer note delete cases/investigation.sqlite 3
```

Use a text file containing one IP or CIDR per line for indicators. `#` starts a comment. Up to 10,000 entries are accepted. Indicator lists are loaded locally and must be reloaded when reopening a case. Report configuration includes the list used. Tags and notes are analyst opinions stored in the case (limits: 64-character tag, 4,000-character note); they never change source events. Opening a 0.3 case adds the notes table automatically. Case data and reports are not encrypted by this application; use an appropriate local storage location and access controls.

## Large exports

EVTX/ETL import requires Windows, Windows PowerShell, and (for ETL) `tracerpt.exe`. Readable input files normally do not require elevation. The app neither elevates nor changes logging channels, running traces, execution policy, or provider registrations. Missing provider message resources are reported as decode warnings; retained metadata and available payloads remain searchable. All ETL events carry a best-effort warning because conversion cannot guarantee complete provider decoding. WPP/TMF/PDB-based traces, packet traces, and proprietary provider formats may expose only partial data. No symbol downloads or automatic provider installation are performed. See [docs/WINDOWS-EVENTS.md](docs/WINDOWS-EVENTS.md).

Cases from 0.1 to 0.4 are upgraded transactionally to schema 4 when opened; the first open builds the search index, which can take a while on a large case. Events and source records are preserved; new metadata columns are blank for old imports. Keep a backup before moving between application versions. Earlier versions cannot read upgraded cases.

Imports do not load a whole file into memory. Data is inserted in batches inside a single per-file transaction. Memory and disk requirements depend on record size, index size, and group cardinality. Allow several times the input size for raw-record storage, indexes, rollback journals, and temporary SQL sorting. Gzip is fingerprinted as compressed bytes and parsed as a stream. Fingerprinting adds one full sequential read before ingestion.

The GUI performs imports, analysis, searches, and report exports on a worker thread. Import cancellation rolls back the current file; earlier completed files remain. Large SQL analyses cannot currently be cancelled from the UI. Only one app operation runs at a time. Use one app instance per case. Re-importing the same bytes is blocked, but overlapping exports with different fingerprints can duplicate events and inflate findings.

Records above 1 MiB of text are rejected in JSONL/text input; CSV field sizes are limited and excessive fields can cause the entire file to roll back. XML is read incrementally, retaining one event subtree; events above 1 MiB after XML serialization are rejected. Native Windows decoder transport records above 8 MiB are rejected. The parser holds one record and one insert batch, so unusually large records increase memory use. This version has no arbitrary fixed maximum file size, but multi-gigabyte real-world files have not yet been validated. See [docs/VALIDATION.md](docs/VALIDATION.md) for measured checks.

JSON documents are read in 64 KiB chunks. Selected JSON values above 1,048,576 characters, excessive nesting, duplicate keys, invalid syntax, or ambiguous automatic arrays roll back the entire file. Selected scalar array items are counted as rejected records. JSONL malformed lines are counted as rejected while valid lines remain importable. No third-party streaming package is required.

## Development and GitHub

```powershell
py -3 -m unittest discover -s tests -v
py -3 tools/generate_demo.py
```

The GitHub Actions workflow runs tests on Windows and Ubuntu with Python 3.11, 3.13, and 3.14. A workflow file is included; hosted CI results only exist after publication. Runtime dependencies are standard-library only. Optional installation with `pip install .` uses setuptools as a build dependency.

See [docs/GITHUB.md](docs/GITHUB.md) for publication steps. Case databases, local memory, and common export files are ignored by Git; ignore rules are not a substitute for checking staged files. Only synthetic fixtures belong in the repository. This project is prepared under the MIT license.
