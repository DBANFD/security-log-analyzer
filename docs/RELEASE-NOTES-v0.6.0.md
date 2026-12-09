# Security Log Analyzer v0.6.0

Analyze security exports locally, correlate activity, and produce reports without uploading log contents to an external analysis service.

## Downloads

- **Security-Log-Analyzer-v0.6.0-windows-x64.zip**: portable Windows desktop and CLI. Python installation is not required. Extract the entire ZIP, then run `SecurityLogAnalyzer.exe`. Keep `_internal` beside the executables.
- **Security-Log-Analyzer-v0.6.0-source.zip**: source, documentation, tests, and synthetic samples. Requires Python 3.11 or later; Tk is needed for the desktop.
- **SHA256SUMS.txt**: hashes for the downloadable files.
- **Security-Log-Analyzer-demo-report.html**: a synthetic example report.

The two ZIP files carry a GitHub build provenance attestation: `gh attestation verify <zip> --repo DBANFD/security-log-analyzer`.

## New in 0.6.0

- Import any file name. The format is detected from the content: rotated and extensionless logs, JSON lines in `.json` or `.log` files, tables in `.txt` files, Zeek TSV and Windows Event XML. **Input format** overrides the detection.
- Import ZIP and TAR bundles directly. Each member becomes its own source; members that are not logs are skipped and listed. bzip2 and xz are read like gzip.
- UTF-16 and UTF-32 files are decoded. Stray non UTF-8 bytes no longer fail a file; they are read as Windows-1252 and counted.
- Many more timestamp formats, including web-server, month-name, US and European numeric dates, epoch micro and nanoseconds and FILETIME. A new **Date order** setting decides ambiguous dates such as `03/04/2026`; without it they stay undated.
- Search reaches fields that have no normalized column: search for the value or for `name=value`.
- Fixes: Windows Firewall log times and addresses, invented host names on lines that start with an ISO timestamp, Linux audit host and time, CSV files without a header row, and `wevtutil qe` XML output.
- Existing cases open and upgrade automatically to schema 5; the first open rebuilds the search index. Earlier versions cannot open an upgraded case, so keep a backup.

## Validation and limits

127 automated tests passed on Linux with Python 3.11, 3.12, 3.13 and 3.14 (4 Windows-only tests skipped there). The desktop import path was driven once headlessly on Linux (Tk 9.0); it was not checked by hand on Windows, and EVTX/ETL inside archives was not exercised. All test data was synthetic.

Reading a file is not the same as mapping it: vendor text formats (web-server access lines, Palo Alto, Cisco ASA, CMTrace) are imported with their timestamp but their fields are not split out, and exports whose columns use names outside the alias table keep those values in the record and in search only. Multiline records are not joined. Zstandard needs Python 3.14 and is not available in this Windows build. PCAP, legacy EVT, XLSX and generic XML are refused. A `.log` or `.txt` file that holds JSON lines or a table is now parsed as such, so results for such files differ from 0.5; `--format text` gives the earlier reading. Windows binaries are unsigned. A finding is a triage lead, not proof of compromise.
