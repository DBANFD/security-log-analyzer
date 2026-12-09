# Formats and normalization

## How a file is read

From version 0.6 the file name no longer decides whether a file can be imported. Each file goes through the same steps, and the result is recorded per source under **Sources & quality** and in reports (`detected_format`, `encoding`, `notes`).

1. **Container.** ZIP and TAR archives (plain, or compressed with gzip, bzip2 or xz) are recognized by content. Every regular file inside is imported as its own source, named `archive.zip!folder/file.log`, with its own SHA-256 fingerprint and its own transaction. Archives inside archives are opened up to three levels. Members that cannot be read (binary files, empty files, encrypted members, files already in the case) are skipped and listed in the import result; they do not stop the other members.
2. **Compression.** gzip, bzip2 and xz single files are recognized by their first bytes, whatever the name. Zstandard works when the application runs on Python 3.14 or later; the 0.6 Windows build uses Python 3.13 and asks you to decompress `.zst` files first.
3. **Encoding.** UTF-8 (with or without BOM), UTF-16 and UTF-32 with a BOM, and UTF-16 without a BOM (recognized by its NUL-byte pattern) are decoded as such. In a UTF-8 file, bytes that are not valid UTF-8 are read as Windows-1252 and counted; the line is kept and the source's `encoding` field says how many bytes were affected.
4. **Format.** With **Input format** on `auto`, a known extension is used as a hint and the content decides the rest:

| Content | Read as |
| --- | --- |
| Starts with `ElfFile` or has an `.evtx`/`.etl` extension | Windows event log (Windows only) |
| Starts with `<?xml`, `<Event` or `<Events` | Windows Event XML |
| First lines are each one complete JSON object | JSONL, also in a `.json` file (Suricata `eve.json`) or a `.log` file |
| Starts with `{` or `[{` otherwise | JSON document |
| Has `#fields` / `#separator` lines | Zeek TSV log |
| Has `#Fields:`, `#Software:` or `#Version:` lines | W3C extended log (IIS, proxies, Windows Firewall) |
| Tab, comma or semicolon columns of equal width, a header row of names, then a data row | Table, in any `.txt` or `.log` file |
| Anything else | Text lines, with CEF, LEEF, Syslog and `key=value` recognized per line |

The extensions `.csv`, `.tsv`, `.jsonl`, `.ndjson`, `.cef`, `.leef` and `.w3c` still select their parser directly. Rotation suffixes are ignored when reading the extension, so `auth.log.1`, `access.log-20261110` and `auth.log.2.gz` are log files. A file with no extension or an unknown one is read by content. Set **Input format** (CLI `--format`) to `text`, `csv`, `cef`, `leef`, `w3c`, `json` or `jsonl` to override the detection for any file.

Files that are not logs are refused with the reason: PCAP/PCAPNG, SQLite, PDF, executables, 7-Zip, RAR and CAB archives, Parquet, legacy `.evt`, Office documents, registry hives, and other binary data. Generic XML that is not Windows Event XML is refused. A CSV with duplicate header names is refused.

Limits: 10,000 members per archive, 8 GiB per extracted member, 32 GiB extracted per archive. Members are extracted one at a time to the system temporary folder under generated names and removed after import, so allow temporary disk space for the largest member. A cancelled archive import keeps the members that were already completed.

## Field mapping

Column matching is case-insensitive and ignores spaces, underscores, and hyphens. If several aliases are populated, the first in the list wins. All original fields are retained in the record JSON.

| Normalized field | Aliases, in precedence order |
| --- | --- |
| timestamp | Timestamp, TimeGenerated, DateTime, EventTime, @timestamp, Time |
| host | DeviceName, Computer, Hostname, Host, Dvc, DevName |
| user | AccountUpn, AccountName, UserPrincipalName, TargetUserName, User, Username, SrcUser |
| source IP | SourceIP, SourceIPAddress, SrcIP, Src, IPAddress, LocalIP |
| destination IP | DestinationIP, DestinationIPAddress, DstIP, Dst, RemoteIP |
| action | ActionType, Activity, Action, EventID, EventName |
| severity | Severity, LogLevel, Level, EventSeverity |
| message | Message, SyslogMessage, Description, Msg, CommandLine, ProcessCommandLine |

`LocalIP`/`RemoteIP` are normalized as source/destination for convenience. This does not establish network direction; inbound endpoint events may need interpretation from original fields. Unknown IP values are normalized to blank, while the raw field remains available. IP:port strings are not treated as IPs. IPv4-mapped IPv6 addresses are canonicalized to IPv4.

Separate `date` and `time` fields are joined and take precedence over other timestamps. A trailing unit in a column name, such as `TimeGenerated [UTC]`, is ignored when matching.

## Timestamps

All timestamps are stored as UTC. Values without an offset use the fixed offset you supply (**Naive-time offset**, CLI `--offset`) and are counted as `assumed`. The app does not infer daylight-saving time: split files that span an offset change. Values that cannot be read are kept as undated records.

| Form | Examples |
| --- | --- |
| ISO 8601 and close variants | `2026-11-10T08:01:02Z`, `2026-11-10 08:01:02,123`, `2026/11/10 08:01:02`, `2026-11-10 08:01:02 +0100`, `2026-11-10 08:01:02 UTC`, `20261110080102` |
| Unix epoch | 10 digits (seconds, optional fraction), 13 (milliseconds), 16 (microseconds), 19 (nanoseconds) |
| Windows FILETIME | 18 digits |
| Web server | `10/Nov/2026:08:01:02 +0100` |
| English month names | `Nov 10 2026 08:01:02`, `November 10, 2026 8:01:02 PM`, `10 Nov 2026 08:01:02`, `10-Nov-2026 08:01:02`, `Tue, 10 Nov 2026 08:01:02 GMT`, `Tue Nov 10 08:01:02 2026` |
| Numeric day and month | `11/10/2026 8:01:02 AM`, `13/11/2026 08:01:02`, `10.11.2026 08:01:02` |

Numeric dates such as `03/04/2026` can mean two days. **Date order** (CLI `--date-order`) settles it: `dmy` or `mdy`. On `auto` the app only accepts what the value itself decides: a dot separator is day first, a number above 12 can only be the day, and a 12-hour clock with AM/PM is read as month first. Everything else stays undated on `auto`; nothing is guessed. Named time zones other than UTC and GMT (`CET`, `EST`) and month names in other languages are not read.

In plain text lines, a timestamp is taken from the start of the line (the forms above, also inside `[...]`), from a bracketed web-server time anywhere in the line, or from a Linux audit `msg=audit(...)` field. A date later in the message is not used as the event time.

Legacy Syslog (`Nov 10 08:01:02 host ...`) lacks a year. It remains undated unless a year is explicitly supplied. Do not assign one year to a file spanning New Year without splitting it. A line that starts with an ISO timestamp is treated as Syslog, with the next word as host, only when it has a priority or version prefix or a program tag follows (`host sshd[991]:`); otherwise the whole line is the message and no host is set. Syslog parsing retains application fields as message text; it is not a complete implementation of every structured-data or vendor extension.

## Text, tables and JSON

Firewall parsing recognizes unquoted values or double-quoted `key=value` pairs, such as:

```text
date=2026-01-15 time=10:02:00 devname="demo-fw" srcip=10.10.0.25 dstip=192.0.2.10 action=deny msg="Synthetic event"
```

Linux audit records (`type=... msg=audit(...)`) take their time from the audit field. `hostname=` and `addr=` describe the remote peer, so they become the source IP and never the host; `node=` is the host when present, `acct=` the user, and `USER_AUTH`/`USER_LOGIN` with `res=failed` counts as an authentication failure.

Zeek TSV logs use the `#fields` header: `ts`, `id.orig_h` and `id.resp_h` become time, source and destination, the provider is `Zeek/<path>`, and `-`/`(empty)` values are blank.

A table whose first row holds data instead of column names (an IP address, a timestamp, or mostly numbers) is read without a header: columns are named `column1`, `column2` and so on, the first timestamp and the first two IP addresses found in the first row name the `timestamp`, `src_ip` and `dst_ip` columns, and the source gets a note. The first row is imported as an event.

CSV and JSONL records with unrecognized fields are retained, but their normalized fields may be empty; their content is still searchable (see the README). Missing/extra CSV values and invalid JSONL objects are counted as rejected records. Malformed CSV parser errors and fatal I/O errors roll back that file.

Windows EVTX and ETL files are supported on Windows, and Windows Event XML on all platforms. See [Windows event formats](WINDOWS-EVENTS.md). A multiline stack trace is still stored as separate lines unless converted to a supported structured format.

See [Structured logs](STRUCTURED-LOGS.md) for CEF escaping, LEEF delimiters, W3C headers, JSON container selection, mappings, and error behavior. Dedicated parsers are schema-aware; vendor-specific custom attributes remain available as evidence but are not all mapped into normalized fields.

## Not covered yet

Reading a file is not the same as mapping it. Web-server access lines, Palo Alto and Cisco ASA lines, CMTrace (Intune, ConfigMgr) and other vendor text formats are imported with their timestamp where the line starts with one, but their fields are not split out. JSON and CSV exports whose time, host, user or IP columns use names outside the alias table (for example Entra `createdDateTime`, Azure `callerIpAddress`, journald `__REALTIME_TIMESTAMP`) keep those values in the record and in search, not in the normalized columns. Multiline records are not joined. PCAP/PCAPNG, legacy EVT, XLSX, generic XML, EVTX/ETL outside Windows, and live product APIs remain outside scope.
