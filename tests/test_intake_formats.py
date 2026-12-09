"""Version 0.6: content-based intake (names, encodings, containers), the timestamp engine,
and the parsing fixes that came with them. All data is synthetic."""
import bz2
import gzip
import io
import json
import lzma
import sqlite3
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import closing
from datetime import timezone
from pathlib import Path

from security_log_analyzer import intake
from security_log_analyzer.core import analyze, create_case, header_row, import_file, import_summary, parse_text, parse_time, query_events, summary, validate_case

UTC = timezone.utc
SSH = "Nov 10 08:01:02 web01 sshd[991]: Failed password for root from 203.0.113.9 port 5555 ssh2\n"
EVENT_XML = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Demo'/><EventID>1</EventID>"
             "<TimeCreated SystemTime='2026-11-10T08:01:02.123Z'/><Computer>pc1</Computer></System></Event>\n")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.case = self.root / "case.sqlite"
        create_case(self.case)

    def file(self, name, content, encoding="utf-8"):
        path = self.root / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode(encoding))
        return path

    def first(self, name, content, encoding="utf-8", **kwargs):
        result = import_file(self.case, self.file(name, content, encoding), **kwargs)
        return result, query_events(self.case)[-result["records"]]


class NameTests(Base):
    def test_rotated_and_extensionless_names_are_read_by_content(self):
        for name in ("auth.log.1", "messages", "access.log-20261110", "secure_20261110", "odd.name.here"):
            with self.subTest(name=name):
                result = import_file(self.case, self.file(name, SSH.replace("991", str(len(name)))), year=2026)
                self.assertEqual((result["records"], result["undated"], result["format"]), (1, 0, "text"))

    def test_extension_hint(self):
        for name, expected in (("auth.log.2.gz", "log"), ("events.jsonl.gz", "jsonl"), ("x.CSV", "csv"), ("access.log-20261110.gz", "log"),
                               ("messages", ""), ("Security.evtx", "evtx"), ("a.b.c", ""), ("eve.json.1", "json")):
            self.assertEqual(intake.extension_hint(name), expected, name)

    def test_format_override_works_on_any_name(self):
        result = import_file(self.case, self.file("export.dat", '{"Message":"a"}\n{"Message":"b"}\n'), input_format="text")
        self.assertEqual((result["records"], result["format"]), (2, "text"))
        with self.assertRaises(ValueError):
            import_file(self.case, self.file("b.dat", "x\n"), input_format="yaml")
        with self.assertRaises(ValueError):
            import_file(self.case, self.file("c.dat", "x\n"), date_order="ymd")


class EncodingTests(Base):
    def test_utf16_with_and_without_bom(self):
        text = "Timestamp,DeviceName,RemoteIP\n2026-11-10T08:01:02Z,pc1,203.0.113.9\n"
        for name, encoding, label in (("bom.csv", "utf-16", "utf-16"), ("le.csv", "utf-16-le", "utf-16-le (no BOM)"), ("be.csv", "utf-16-be", "utf-16-be (no BOM)")):
            with self.subTest(encoding=encoding):
                result, event = self.first(name, text.replace("pc1", name), encoding)
                self.assertEqual((result["records"], result["encoding"]), (1, label))
                self.assertEqual((event["host"], event["dst_ip"], event["timestamp"]), (name, "203.0.113.9", "2026-11-10T08:01:02.000+00:00"))

    def test_utf16_text_log_and_utf8_bom(self):
        result, event = self.first("MPLog.log", "2026-11-10T08:01:02.123Z ProcessImageName: x.exe, Pid 4\n", "utf-16")
        self.assertEqual(event["timestamp"], "2026-11-10T08:01:02.123+00:00")
        self.assertIn("ProcessImageName", event["message"])
        result, event = self.first("bom.log", b"\xef\xbb\xbf" + SSH.encode(), year=2026)
        self.assertEqual((result["encoding"], event["host"]), ("utf-8", "web01"))

    def test_windows_1252_fallback_keeps_every_line(self):
        result, event = self.first("latin.log", "Nov 10 08:01:02 web01 app: användare åke failed login from 203.0.113.9\n" * 3, "cp1252", year=2026)
        self.assertEqual(result["records"], 3)
        self.assertIn("6 bytes were not UTF-8", result["encoding"])
        self.assertIn("användare åke", event["message"])

    def test_binary_files_are_refused_with_a_reason(self):
        for name, data, word in (("cap.pcap", b"\xd4\xc3\xb2\xa1" + bytes(40), "PCAP"), ("x.db", b"SQLite format 3\x00" + bytes(40), "SQLite"),
                                 ("old.evt", b"\x30\x00\x00\x00LfLe" + bytes(40), "EVT"), ("blob.log", b"abc\x00\x01\x02" * 20, "binary"), ("x.exe", b"MZ\x90\x00" + bytes(60), "executable")):
            with self.subTest(name=name), self.assertRaises(ValueError) as caught:
                import_file(self.case, self.file(name, data))
            self.assertIn(word, str(caught.exception))
        self.assertEqual(summary(self.case)["imports"], [])


class ContainerTests(Base):
    def test_single_stream_compression_is_detected_by_content(self):
        for name, data in (("a.log.bz2", bz2.compress(SSH.encode())), ("b.log.xz", lzma.compress(SSH.replace("991", "2").encode())),
                           ("c.log.2.gz", gzip.compress(SSH.replace("991", "3").encode())), ("renamed.log", gzip.compress(SSH.replace("991", "4").encode()))):
            with self.subTest(name=name):
                result = import_file(self.case, self.file(name, data), year=2026)
                self.assertEqual((result["records"], result["undated"]), (1, 0))
                self.assertTrue(result["format"].startswith("text+"), result["format"])

    def test_zip_members_are_separate_sources(self):
        path = self.root / "bundle.zip"
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w") as nested:
            nested.writestr("deep/events.jsonl", '{"Timestamp":"2026-11-10T08:00:00Z","Message":"nested"}\n')
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("var/log/auth.log.1", SSH)
            archive.writestr("exports/hunt.csv", "Timestamp,DeviceName\n2026-11-10T08:01:02Z,pc1\n")
            archive.writestr("copy/auth-again.log", SSH)
            archive.writestr("image.png", b"\x89PNG\r\n\x1a\n" + bytes(64))
            archive.writestr("empty.log", "")
            archive.writestr("../../escape.log", "Nov 10 08:01:03 web02 x: traversal name is only a label\n")
            archive.writestr("more.zip", inner.getvalue())
        result = import_file(self.case, path, year=2026)
        self.assertEqual((result["members"], result["records"]), (4, 4))
        names = [row["name"] for row in summary(self.case)["imports"]]
        self.assertEqual(names, ["bundle.zip!var/log/auth.log.1", "bundle.zip!exports/hunt.csv", "bundle.zip!../../escape.log", "bundle.zip!more.zip!deep/events.jsonl"])
        skipped = dict(result["skipped"])
        self.assertIn("already in the case", skipped["bundle.zip!copy/auth-again.log"])
        self.assertIn("binary", skipped["bundle.zip!image.png"])
        self.assertIn("No valid records", skipped["bundle.zip!empty.log"])
        self.assertFalse((self.root.parent / "escape.log").exists())
        self.assertIn("members skipped: 3", import_summary("bundle.zip", result))
        with self.assertRaises(ValueError):
            import_file(self.case, path, year=2026)  # nothing new in it

    def test_tar_gz_and_plain_tar(self):
        for name, mode in (("logs.tar.gz", "w:gz"), ("logs.tar", "w"), ("logs.tgz.renamed", "w:xz")):
            path = self.root / name
            with tarfile.open(path, mode) as archive:
                for member, text in (("a/auth.log", SSH.replace("991", name)), ("a/eve.json", ('{"timestamp":"2026-11-10T08:01:02Z","src_ip":"10.0.0.1","tag":"' + name + '"}\n') * 2)):
                    data = text.encode()
                    info = tarfile.TarInfo(member)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            with self.subTest(name=name):
                result = import_file(self.case, path, year=2026)
                self.assertEqual((result["members"], result["records"], result["skipped"]), (2, 3, []))

    def test_archive_limits_and_damage(self):
        path = self.root / "big.zip"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("big.log", "x" * 4096 + "\n")
            archive.writestr("small.log", "one line\n")
        original = intake.MAX_MEMBER_BYTES
        intake.MAX_MEMBER_BYTES = 1024
        try:
            result = import_file(self.case, path)
        finally:
            intake.MAX_MEMBER_BYTES = original
        self.assertEqual(result["members"], 1)
        self.assertIn("larger than", result["skipped"][0][1])
        with self.assertRaises(ValueError):
            import_file(self.case, self.file("broken.zip", b"PK\x03\x04" + bytes(30)))
        office = self.root / "sheet.xlsx"
        with zipfile.ZipFile(office, "w") as archive:
            archive.writestr("[Content_Types].xml", "<Types/>")
        with self.assertRaises(ValueError) as caught:
            import_file(self.case, office)
        self.assertIn("CSV", str(caught.exception))

    def test_archive_nesting_is_bounded(self):
        data = SSH.encode()
        for level in range(5):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(f"level{level}.bin" if level else "auth.log", data)
            data = buffer.getvalue()
        with self.assertRaises(ValueError) as caught:
            import_file(self.case, self.file("deep.zip", data), year=2026)
        self.assertIn("nested", str(caught.exception))
        self.assertEqual(summary(self.case)["events"], 0)


class SniffTests(Base):
    def test_json_lines_in_a_json_file(self):
        rows = "".join(json.dumps({"timestamp": "2026-11-10T08:01:02.123456+0100", "event_type": "alert", "src_ip": "203.0.113.9", "n": n}) + "\n" for n in range(3))
        result, event = self.first("eve.json", rows)
        self.assertEqual((result["records"], result["format"]), (3, "jsonl"))
        self.assertEqual((event["timestamp"], event["src_ip"]), ("2026-11-10T07:01:02.123+00:00", "203.0.113.9"))

    def test_one_line_wrapper_document_stays_a_document(self):
        document = json.dumps({"Records": [{"eventTime": "2026-11-10T08:01:02Z", "sourceIPAddress": "203.0.113.9"}, {"eventTime": "2026-11-10T08:01:03Z"}]})
        result = import_file(self.case, self.file("cloudtrail.json", document))
        self.assertEqual((result["records"], result["format"]), (2, "json"))
        result = import_file(self.case, self.file("pretty.json", json.dumps([{"Message": "a"}, {"Message": "b"}], indent=2)))
        self.assertEqual((result["records"], result["format"]), (2, "json"))

    def test_json_in_a_log_file_and_bracketed_text(self):
        result, event = self.first("app.log", '{"time":"2026-11-10T08:01:02Z","level":"error","msg":"login failed"}\n{"time":"2026-11-10T08:01:03Z","msg":"ok"}\n')
        self.assertEqual((result["format"], event["message"], event["severity"]), ("jsonl", "login failed", "error"))
        result, event = self.first("bracket.log", "[2026-11-10 08:01:02] ERROR something broke\n[2026-11-10 08:01:03] INFO fine\n")
        self.assertEqual((result["format"], result["undated"], event["timestamp"]), ("text", 0, "2026-11-10T08:01:02.000+00:00"))

    def test_brace_text_in_a_log_stays_text_and_blank_first_line_in_csv(self):
        result = import_file(self.case, self.file("braces.log", '{"partial": text that is not JSON\n{also not}\n'))
        self.assertEqual((result["format"], result["records"]), ("text", 2))
        result, event = self.first("blank.csv", "\nTimestamp,DeviceName\n2026-11-10T08:01:02Z,pc1\n")
        self.assertEqual((result["records"], event["host"]), (1, "pc1"))

    def test_json_path_needs_a_json_document(self):
        with self.assertRaises(ValueError):
            import_file(self.case, self.file("lines.json", '{"a":1}\n{"a":2}\n'), json_path="/events")
        with self.assertRaises(ValueError):
            import_file(self.case, self.file("plain.log", "hello\n"), json_path="/events")

    def test_tab_table_in_txt_and_text_that_only_looks_tabular(self):
        result, event = self.first("export.txt", "time\thost\tsrc\tmsg\n2026-11-10T08:01:02Z\tpc1\t203.0.113.9\thello\n")
        self.assertEqual((result["records"], result["format"]), (1, "tsv"))
        self.assertEqual((event["host"], event["src_ip"], event["message"]), ("pc1", "203.0.113.9", "hello"))
        palo = "Nov 10 08:01:02 pa01 1,2026/11/10 08:01:02,0018,TRAFFIC,end,203.0.113.9,10.0.0.5\n" * 3
        self.assertEqual(import_file(self.case, self.file("palo.log", palo), year=2026)["format"], "text")
        pairs = "a=1,b=2,c=3\na=4,b=5,c=6\n"
        self.assertEqual(import_file(self.case, self.file("pairs.log", pairs))["format"], "text")
        words = "INFO\tscheduler\tstarted ok\nINFO\tscheduler\tstopped ok\nWARN\tdisk\talmost full\n"
        result = import_file(self.case, self.file("words.log", words))
        self.assertEqual((result["format"], result["records"]), ("text", 3))

    def test_csv_without_header_keeps_the_first_row(self):
        result, event = self.first("raw.csv", "2026-11-10T08:01:02Z,pc1,203.0.113.9,10.0.0.5,hello\n2026-11-10T08:01:03Z,pc2,203.0.113.9,10.0.0.6,again\n")
        self.assertEqual(result["records"], 2)
        self.assertIn("No header row", result["notes"])
        self.assertEqual((event["line"], event["timestamp"], event["src_ip"], event["dst_ip"]), (1, "2026-11-10T08:01:02.000+00:00", "203.0.113.9", "10.0.0.5"))
        self.assertEqual(len(query_events(self.case, search="column2=pc2")), 1)
        self.assertIn("No header row", summary(self.case)["imports"][0]["notes"])

    def test_header_detection(self):
        self.assertTrue(header_row(["Timestamp", "DeviceName", "RemoteIP"], strict=True))
        self.assertTrue(header_row(["TimeGenerated [UTC]", "cs(User-Agent)", "c-ip"], strict=True))
        self.assertFalse(header_row(["2026-11-10T08:01:02Z", "pc1", "x"], strict=False))
        self.assertFalse(header_row(["a", "10.0.0.1", "x"], strict=False))
        self.assertFalse(header_row(["1", "2", "x"], strict=False))
        self.assertFalse(header_row(["a=1", "b=2", "c=3"], strict=True))
        self.assertFalse(header_row(["a", "a", "b"], strict=True))

    def test_unit_suffix_in_header_and_us_dates(self):
        text = '"TimeGenerated [UTC]","Computer","IpAddress"\n"11/10/2026, 8:01:02.123 PM","dc1","203.0.113.9"\n'
        result, event = self.first("sentinel.csv", text)
        self.assertEqual((event["timestamp"], event["host"]), ("2026-11-10T20:01:02.123+00:00", "dc1"))

    def test_zeek_tsv(self):
        text = ("#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\n#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\n"
                "1794297662.123456\tCabc\t203.0.113.9\t5555\t10.0.0.5\t443\ttcp\t-\nshort\trow\n#close\t2026-11-10-09-00-00\n")
        result, event = self.first("conn.log", text)
        self.assertEqual((result["records"], result["format"], result["decode_warnings"]), (2, "zeek", 1))
        self.assertEqual((event["timestamp"], event["src_ip"], event["dst_ip"], event["provider"]), ("2026-11-10T08:01:02.123+00:00", "203.0.113.9", "10.0.0.5", "Zeek/conn"))
        self.assertNotIn("service=", event["message"])
        self.assertEqual(len(query_events(self.case, search="Cabc")), 1)

    def test_event_xml_without_a_root_and_by_content(self):
        result = import_file(self.case, self.file("wevtutil.xml", EVENT_XML * 3))
        self.assertEqual((result["records"], result["format"]), (3, "windows-xml"))
        result = import_file(self.case, self.file("events.txt", "<Events>" + EVENT_XML.replace("pc1", "pc2") + "</Events>"))
        self.assertEqual((result["records"], result["format"]), (1, "windows-xml"))
        with self.assertRaises(ValueError):
            import_file(self.case, self.file("other.xml", "<log><entry>hi</entry></log>"))
        with self.assertRaises(ValueError) as caught:
            import_file(self.case, self.file("cut.xml", "<Events>" + EVENT_XML.replace("pc1", "pc4")))
        self.assertIn("not well formed", str(caught.exception))
        with self.assertRaises(ValueError):
            import_file(self.case, self.file("forced.xml", EVENT_XML.replace("pc1", "pc3")), input_format="text")


class TimeTests(unittest.TestCase):
    def test_formats(self):
        cases = {
            "2026-11-10T08:01:02Z": "2026-11-10T08:01:02.000",
            "2026-11-10 08:01:02,123": "2026-11-10T08:01:02.123",
            "2026-11-10T08:01:02.1234567Z": "2026-11-10T08:01:02.123",
            "2026/11/10 08:01:02": "2026-11-10T08:01:02.000",
            "2026-11-10 08:01:02 +0100": "2026-11-10T07:01:02.000",
            "2026-11-10 08:01:02.5 UTC": "2026-11-10T08:01:02.500",
            "[2026-11-10 08:01:02]": "2026-11-10T08:01:02.000",
            "10/Nov/2026:08:01:02 +0100": "2026-11-10T07:01:02.000",
            "Nov 10 2026 08:01:02": "2026-11-10T08:01:02.000",
            "November 10, 2026 8:01:02 PM": "2026-11-10T20:01:02.000",
            "Tue, 10 Nov 2026 08:01:02 GMT": "2026-11-10T08:01:02.000",
            "10-Nov-2026 08:01:02 -0500": "2026-11-10T13:01:02.000",
            "Tue Nov 10 08:01:02 2026": "2026-11-10T08:01:02.000",
            "11/10/2026 8:01:02 AM": "2026-11-10T08:01:02.000",
            "11/10/2026, 12:01:02.250 AM": "2026-11-10T00:01:02.250",
            "13/11/2026 08:01:02": "2026-11-13T08:01:02.000",
            "11/13/2026 08:01": "2026-11-13T08:01:00.000",
            "10.11.2026 08:01:02": "2026-11-10T08:01:02.000",
            "1794297662": "2026-11-10T08:01:02.000",
            "1794297662.5": "2026-11-10T08:01:02.500",
            "1794297662123": "2026-11-10T08:01:02.123",
            "1794297662123456": "2026-11-10T08:01:02.123",
            "1794297662123456789": "2026-11-10T08:01:02.123",
            "134387712621234567": "2026-11-10T08:01:02.123",
            "20261110080102": "2026-11-10T08:01:02.000",
        }
        for value, expected in cases.items():
            self.assertEqual(parse_time(value, UTC)[0], expected + "+00:00", value)

    def test_ambiguous_dates_are_not_guessed(self):
        self.assertIsNone(parse_time("03/04/2026 08:01:02", UTC)[0])
        self.assertEqual(parse_time("03/04/2026 08:01:02", UTC, "dmy")[0], "2026-04-03T08:01:02.000+00:00")
        self.assertEqual(parse_time("03/04/2026 08:01:02", UTC, "mdy")[0], "2026-03-04T08:01:02.000+00:00")
        self.assertEqual(parse_time("03-04-2026", UTC, "dmy")[0], "2026-04-03T00:00:00.000+00:00")
        self.assertEqual(parse_time("11/13/2026 08:01:02", UTC, "dmy")[0], "2026-11-13T08:01:02.000+00:00")

    def test_rejected_values(self):
        for value in ("", "yesterday", "Foo 10 2026 08:01:02", "31/02/2026 08:00:00", "2026-13-01 00:00:00", "13/13/2026 08:00:00", "11/10/2026 13:00:00 PM", "123456789012", "08:01:02", "10 Nov 2026 08:01:02 CET"):
            self.assertEqual(parse_time(value, UTC), (None, False), value)

    def test_naive_values_use_the_offset(self):
        from security_log_analyzer.core import offset_zone
        self.assertEqual(parse_time("10/Nov/2026:08:01:02", offset_zone("+01:00")), ("2026-11-10T07:01:02.000+00:00", True))
        self.assertEqual(parse_time("Nov 10 2026 08:01:02 UTC", offset_zone("+01:00")), ("2026-11-10T08:01:02.000+00:00", False))


class TextLineTests(Base):
    def test_timestamps_in_plain_lines(self):
        lines = {
            '203.0.113.9 - alice [10/Nov/2026:08:01:02 +0100] "GET /admin HTTP/1.1" 401 512': "2026-11-10T07:01:02.000",
            '2026/11/10 08:01:02 [error] 1234#0: *5 open() failed, client: 203.0.113.9': "2026-11-10T08:01:02.000",
            "2026-11-10 08:01:02,123 ERROR [main] com.x.Y - failed": "2026-11-10T08:01:02.123",
            "11/10/2026 8:01:02 AM 0A3C PACKET  000001 UDP Rcv 203.0.113.9": "2026-11-10T08:01:02.000",
            "1794297662.123    120 10.0.0.5 TCP_MISS/200 512 GET http://example.com/": "2026-11-10T08:01:02.123",
            "[Tue Nov 10 08:01:02 2026] [error] [client 203.0.113.9] File does not exist": "2026-11-10T08:01:02.000",
            "10-Nov-2026 08:01:02 named: client 203.0.113.9 query denied": "2026-11-10T08:01:02.000",
        }
        for n, (line, expected) in enumerate(lines.items()):
            result, event = self.first(f"line{n}.log", line + "\n")
            self.assertEqual(event["timestamp"], expected + "+00:00", line)
            self.assertEqual(event["message"], line)
        result, event = self.first("late.log", "service restarted after 2026-11-10 08:01:02 by admin\n")
        self.assertIsNone(event["timestamp"])

    def test_iso_timestamp_does_not_invent_a_host(self):
        for line in ('2026-11-10T08:01:02.123456789Z stderr F {"level":"error"}', "2026-11-10T08:01:02Z ERROR db: connection lost", "2026-11-10T08:01:02Z starting worker 4"):
            record = parse_text(line)
            self.assertNotIn("host", record, line)
            self.assertEqual((record["timestamp"][:19], record["message"]), ("2026-11-10T08:01:02", line))
        record = parse_text("2026-11-10T08:01:02.123456+01:00 web01 sshd[991]: Failed password for root from 203.0.113.9")
        self.assertEqual((record["host"], record["message"][:9]), ("web01", "sshd[991]"))
        record = parse_text("<34>1 2026-11-10T08:01:02.003Z web01 su 123 ID47 - su root failed")
        self.assertEqual(record["host"], "web01")

    def test_cisco_style_prefix(self):
        result, event = self.first("asa.log", "Nov 10 2026 08:01:02 fw01 : %ASA-6-106100: access-list outside denied tcp\n")
        self.assertEqual((event["timestamp"], event["host"]), ("2026-11-10T08:01:02.000+00:00", "fw01"))

    def test_linux_audit_peer_is_not_the_host(self):
        line = ("type=USER_AUTH msg=audit(1794297662.123:456): pid=991 uid=0 auid=4294967295 msg='op=PAM:authentication acct=\"root\" exe=\"/usr/sbin/sshd\" "
                "hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=failed'\n")
        result, event = self.first("audit.log", line * 5 + line.replace("res=failed", "res=success").replace("USER_AUTH", "CRED_ACQ"))
        self.assertEqual((event["host"], event["src_ip"], event["user"], event["action"], event["failed"]), ("", "203.0.113.9", "root", "USER_AUTH", 1))
        self.assertEqual(event["timestamp"], "2026-11-10T08:01:02.123+00:00")
        self.assertEqual(query_events(self.case)[-1]["failed"], 0)
        self.assertEqual([f["rule"] for f in analyze(self.case)], ["AUTH_BURST"])

    def test_windows_firewall_log_uses_local_time_and_maps_addresses(self):
        text = ("#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n"
                "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid\n\n"
                "2026-11-10 08:01:02 DROP TCP 203.0.113.9 10.0.0.5 5555 443 60 S 1 0 8192 - - - RECEIVE 4\n")
        result, event = self.first("pfirewall.log", text, offset="+01:00")
        self.assertEqual((result["format"], result["assumed"]), ("w3c", 1))
        self.assertEqual(event["timestamp"], "2026-11-10T07:01:02.000+00:00")
        self.assertEqual((event["src_ip"], event["dst_ip"], event["action"], event["provider"]), ("203.0.113.9", "10.0.0.5", "DROP", "Microsoft Windows Firewall"))
        self.assertIn("dst-port=443", event["message"])

    def test_iis_log_stays_utc(self):
        text = "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time c-ip cs-method cs-uri-stem sc-status\n2026-11-10 08:01:02 203.0.113.9 GET /a 200\n"
        result, event = self.first("u_ex.log", text, offset="+01:00")
        self.assertEqual((event["timestamp"], event["provider"], result["assumed"]), ("2026-11-10T08:01:02.000+00:00", "IIS/W3C", 0))


class SearchTests(Base):
    def test_unmapped_fields_are_searchable(self):
        import_file(self.case, self.file("ual.csv", 'CreationDate,UserIds,Operations,AuditData\n2026-11-10T08:01:02Z,a@b.se,UserLoginFailed,"{""ClientIP"":""203.0.113.9""}"\n'))
        import_file(self.case, self.file("activity.json", json.dumps({"records": [{"time": "2026-11-10T08:01:02Z", "operationName": "MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE", "tags": ["blue", {"owner": "alice"}]}]})))
        import_file(self.case, self.file("fw.log", 'date=2026-11-10 time=08:01:02 devname=fg01 message="short text" policyname=allow-web\n'))
        import_file(self.case, self.file("x.cef", "CEF:0|Demo|FW|1|100|Blocked|5|src=10.0.0.1 cs1Label=Rule cs1=block-list-7\n"))
        for term, hits in (("UserLoginFailed", 1), ("Operations=UserLoginFailed", 1), ("virtualmachines", 1), ("tags.owner=alice", 1), ("blue", 1), ("allow-web", 1), ("block-list-7", 1), ("nothing-here", 0)):
            self.assertEqual(len(query_events(self.case, search=term)), hits, term)
        with closing(sqlite3.connect(self.case)) as db, db:
            db.execute("DROP TABLE events_fts")
            db.execute("UPDATE metadata SET value='none' WHERE key='search_index'")
        for term, hits in (("UserLoginFailed", 1), ("tags.owner=alice", 1), ("block-list-7", 1), ("nothing-here", 0)):
            self.assertEqual(len(query_events(self.case, search=term)), hits, term)

    def test_plain_text_lines_do_not_store_the_line_twice(self):
        import_file(self.case, self.file("a.log", SSH), year=2026)
        with closing(sqlite3.connect(self.case)) as db, db:
            self.assertEqual(db.execute("SELECT extra FROM events").fetchone()[0], "")

    def test_schema_4_case_migrates(self):
        import_file(self.case, self.file("a.log", SSH), year=2026)
        with closing(sqlite3.connect(self.case)) as db, db:
            db.execute("DROP TABLE events_fts")
            db.execute("ALTER TABLE events DROP COLUMN extra")
            for column in ("detected_format", "encoding", "notes"):
                db.execute(f"ALTER TABLE imports DROP COLUMN {column}")
            db.execute("CREATE VIRTUAL TABLE events_fts USING fts5(host, user, action, message, provider, channel, content='events', content_rowid='id', tokenize='trigram')")
            db.execute("INSERT INTO events_fts(rowid, host, user, action, message, provider, channel) SELECT id, host, user, action, message, provider, channel FROM events")
            db.execute("UPDATE metadata SET value='4' WHERE key='schema_version'")
        validate_case(self.case)
        with closing(sqlite3.connect(self.case)) as db, db:
            self.assertEqual(db.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()[0], "5")
        self.assertEqual(len(query_events(self.case, search="Failed password")), 1)
        import_file(self.case, self.file("b.csv", "Timestamp,Odd Column\n2026-11-10T08:01:02Z,needle-value\n"))
        self.assertEqual(len(query_events(self.case, search="needle-value")), 1)
        self.assertEqual(summary(self.case)["imports"][0]["detected_format"], "")


if __name__ == "__main__":
    unittest.main()
