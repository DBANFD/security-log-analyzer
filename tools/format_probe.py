"""Coverage probe: write small synthetic files in common log formats and report what each import yields.

Usage: python tools/format_probe.py [--folder work/format-probe]
All data is synthetic. Each file is imported into its own temporary case.
"""
import argparse
import bz2
import gzip
import json
import lzma
import sqlite3
import sys
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from security_log_analyzer.core import create_case, import_file


def write_samples(d):
    def w(name, text, enc="utf-8"):
        (d / name).write_bytes(text.encode(enc))
        (d / name).write_bytes(text.encode(enc))
    w("apache_access.log", '203.0.113.9 - alice [10/Nov/2026:08:01:02 +0100] "GET /admin HTTP/1.1" 401 512 "-" "curl/8.0"\n'*3)
    w("nginx_error.log", '2026/11/10 08:01:02 [error] 1234#0: *5 open() "/var/www/x" failed (2: No such file), client: 203.0.113.9, server: example, request: "GET /x HTTP/1.1"\n')
    w("auth.log", 'Nov 10 08:01:02 web01 sshd[991]: Failed password for invalid user admin from 203.0.113.9 port 5555 ssh2\n'*6)
    w("auth.log.1", 'Nov 10 08:01:02 web01 sshd[991]: Failed password for root from 203.0.113.9 port 5555 ssh2\n')
    w("messages", 'Nov 10 08:01:02 web01 kernel: something\n')
    w("rfc5424.log", '<34>1 2026-11-10T08:01:02.003Z web01 su 123 ID47 [exampleSDID@32473 iut="3" eventSource="App"] su root failed for alice\n')
    w("audit.log", 'type=USER_AUTH msg=audit(1794297662.123:456): pid=991 uid=0 auid=4294967295 ses=4294967295 msg=\'op=PAM:authentication acct="root" exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=failed\'\n')
    w("cisco_asa.log", 'Nov 10 2026 08:01:02 fw01 : %ASA-6-106100: access-list outside denied tcp outside/203.0.113.9(5555) -> inside/10.0.0.5(443) hit-cnt 1\n')
    w("paloalto.log", 'Nov 10 08:01:02 pa01 1,2026/11/10 08:01:02,001801000000,TRAFFIC,end,2305,2026/11/10 08:01:02,203.0.113.9,10.0.0.5,0.0.0.0,0.0.0.0,rule1,,,ssl,vsys1,untrust,trust,ethernet1/1,ethernet1/2,log,2026/11/10 08:01:02,1,1,5555,443,0,0,0x0,tcp,deny\n')
    w("fortigate.log", 'date=2026-11-10 time=08:01:02 devname="fg01" srcip=203.0.113.9 dstip=10.0.0.5 srcport=5555 dstport=443 action="deny" msg="x" tz="+0100"\n')
    w("zeek_conn.log", '#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n#types\ttime\tstring\taddr\tport\taddr\tport\tenum\n1794297662.123456\tCabc\t203.0.113.9\t5555\t10.0.0.5\t443\ttcp\n')
    w("eve.json", '\n'.join(json.dumps({"timestamp":"2026-11-10T08:01:02.123456+0100","event_type":"alert","src_ip":"203.0.113.9","src_port":5555,"dest_ip":"10.0.0.5","dest_port":443,"alert":{"signature":"ET X","severity":1}}) for _ in range(3))+'\n')
    w("app_json.log", json.dumps({"time":"2026-11-10T08:01:02Z","level":"error","msg":"login failed","remote_addr":"203.0.113.9:5555"})+'\n')
    w("cloudtrail.json", json.dumps({"Records":[{"eventTime":"2026-11-10T08:01:02Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","sourceIPAddress":"203.0.113.9","userIdentity":{"type":"IAMUser","userName":"alice"},"responseElements":{"ConsoleLogin":"Failure"}}]}))
    w("entra_signin.json", json.dumps([{"createdDateTime":"2026-11-10T08:01:02Z","userPrincipalName":"a@b.se","ipAddress":"203.0.113.9","appDisplayName":"Portal","status":{"errorCode":50126,"failureReason":"Invalid username or password"},"location":{"city":"Malmo"}}]))
    w("azure_activity.json", json.dumps({"records":[{"time":"2026-11-10T08:01:02.1234567Z","resourceId":"/SUBSCRIPTIONS/X","operationName":"MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE","category":"Administrative","callerIpAddress":"203.0.113.9","identity":{"claims":{"name":"alice"}}}]}))
    w("m365_ual.csv", 'CreationDate,UserIds,Operations,AuditData\n2026-11-10T08:01:02.0000000Z,a@b.se,UserLoginFailed,"{""CreationTime"":""2026-11-10T08:01:02"",""ClientIP"":""203.0.113.9"",""UserId"":""a@b.se"",""Operation"":""UserLoginFailed""}"\n')
    w("defender_ah.csv", 'Timestamp,DeviceName,ActionType,RemoteIP,RemoteUrl,InitiatingProcessAccountName\n"2026-11-10T08:01:02.1234567Z",pc1,ConnectionSuccess,203.0.113.9,x.example,alice\n')
    w("sentinel_portal.csv", '"TimeGenerated [UTC]","Computer","Account","IpAddress","Activity"\n"11/10/2026, 8:01:02.123 AM","dc1","CONTOSO\\alice","203.0.113.9","4625 - An account failed to log on."\n')
    w("eu_date.csv", 'Datum;Tid;Host;SourceIP;Message\n2026-11-10;08:01:02;pc1;203.0.113.9;hej\n')
    w("swedish_excel.csv", 'Time;Host;SourceIP;Message\n2026-11-10 08:01;pc1;203.0.113.9;hej\n10.11.2026 08:01:02;pc1;203.0.113.9;hej\n')
    w("utf16.csv", 'Timestamp,DeviceName,RemoteIP\n2026-11-10T08:01:02Z,pc1,203.0.113.9\n', "utf-16")
    w("utf16_mplog.log", '2026-11-10T08:01:02.123Z ProcessImageName: x.exe, Pid 4, TotalTime 5\n', "utf-16")
    w("latin1.log", 'Nov 10 08:01:02 web01 app: användare åke failed login from 203.0.113.9\n', "latin-1")
    w("cmtrace_ime.log", '<![LOG[Win32App failed to install, error 0x80070005]LOG]!><time="08:01:02.1234567" date="11-10-2026" component="IntuneManagementExtension" context="" type="3" thread="5" file="">\n')
    w("windows_fw.log", '#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid\n\n2026-11-10 08:01:02 DROP TCP 203.0.113.9 10.0.0.5 5555 443 60 S 1 0 8192 - - - RECEIVE 4\n')
    w("dns_debug.log", '11/10/2026 8:01:02 AM 0A3C PACKET  000001 UDP Rcv 203.0.113.9 0001   Q [0001   D   NOERROR] A      (7)example(3)com(0)\n')
    w("journald.json", json.dumps({"__REALTIME_TIMESTAMP":"1794297662123456","_HOSTNAME":"web01","MESSAGE":"Failed password for root from 203.0.113.9","SYSLOG_IDENTIFIER":"sshd","PRIORITY":"5"})+'\n')
    w("epoch_ns.jsonl", json.dumps({"ts":1794297662123456789,"host":"a","msg":"x"})+'\n'+json.dumps({"ts":1794297662.5,"host":"a","msg":"float"})+'\n')
    w("k8s_cri.log", '2026-11-10T08:01:02.123456789Z stderr F {"level":"error","msg":"boom"}\n')
    w("stack.log", '2026-11-10 08:01:02,123 ERROR [main] com.x.Y - failed\njava.lang.RuntimeException: boom\n\tat com.x.Y.run(Y.java:1)\n\tat com.x.Z.main(Z.java:2)\n')
    w("sysmon_single_line.xml", "<Events>"+"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID><TimeCreated SystemTime='2026-11-10T08:01:02.123Z'/><Computer>pc1</Computer><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name='SourceIp'>10.0.0.5</Data><Data Name='DestinationIp'>203.0.113.9</Data><Data Name='User'>CONTOSO\\alice</Data><Data Name='Image'>C:\\x.exe</Data></EventData></Event>"+"</Events>")
    w("wevtutil_concat.xml", "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='X'/><EventID>1</EventID><TimeCreated SystemTime='2026-11-10T08:01:02.123Z'/><Computer>pc1</Computer></System></Event>\n"*2)
    w("generic.xml", "<log><entry time='2026-11-10T08:01:02Z' src='203.0.113.9'>hi</entry></log>")
    w("noext_tsv.txt", 'time\thost\tsrc\tmsg\n2026-11-10T08:01:02Z\tpc1\t203.0.113.9\thello\n')
    w("headerless.csv", '2026-11-10T08:01:02Z,pc1,203.0.113.9,hello\n2026-11-10T08:01:03Z,pc1,203.0.113.9,hello\n')
    w("dup_header.csv", 'Time,Name,Name\n2026-11-10T08:01:02Z,a,b\n')
    w("ragged.csv", 'Time,Host,Msg\n2026-11-10T08:01:02Z,a\n2026-11-10T08:01:02Z,a,b,c\n2026-11-10T08:01:02Z,a,b\n')
    w("elff_proxy.log", '#Software: SGOS 7\n#Version: 1.0\n#Fields: date time time-taken c-ip sc-status s-action cs-method cs-uri-scheme cs-host cs-username r-ip\n2026-11-10 08:01:02 12 10.0.0.5 403 TCP_DENIED GET https evil.example alice 203.0.113.9\n')
    w("squid.log", '1794297662.123    120 10.0.0.5 TCP_MISS/200 512 GET http://example.com/ alice DIRECT/203.0.113.9 text/html\n')
    w("o365_msgtrace.csv", 'date_time_utc,sender_address,recipient_address,subject,status,original_client_ip\n2026-11-10T08:01:02.1234567Z,a@b.se,c@d.se,hi,Delivered,203.0.113.9\n', "utf-16")
    (d / "auth.log.2.gz").write_bytes(gzip.compress(b"Nov  9 08:01:02 web01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n"))
    with zipfile.ZipFile(d / "bundle.zip", "w") as bundle:
        bundle.writestr("a.log", "Nov 10 08:01:02 h x: y\n")
    (d / "x.log.bz2").write_bytes(bz2.compress(b"Nov 10 08:01:02 h x: y\n"))
    (d / "x.log.xz").write_bytes(lzma.compress(b"Nov 10 08:01:02 h x: y\n"))
    (d / "Security.evtx").write_bytes(b"ElfFile\x00"+b"\x00"*4088)
    (d / "cap.pcap").write_bytes(b"\xd4\xc3\xb2\xa1"+b"\x00"*20)
    (d / "report.xlsx").write_bytes(b"PK\x03\x04"+b"\x00"*20)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--folder", default="work/format-probe")
    folder = Path(parser.parse_args().folder)
    folder.mkdir(parents=True, exist_ok=True)
    write_samples(folder)
    refused = undated_first = 0
    with tempfile.TemporaryDirectory() as temporary:
        for n, path in enumerate(sorted(folder.iterdir())):
            case = Path(temporary) / f"case{n}.sqlite"
            create_case(case)
            try:
                result = import_file(case, path, year=2026)
            except Exception as exc:
                refused += 1
                print(f"{path.name:26} REFUSED {str(exc)[:120]}")
                continue
            with closing(sqlite3.connect(case)) as db:
                db.row_factory = sqlite3.Row
                event = dict(db.execute("SELECT timestamp, host, user, src_ip, dst_ip, action, failed, substr(message, 1, 40) message FROM events LIMIT 1").fetchone())
            undated_first += event["timestamp"] is None
            flags = "".join(key[0].upper() if event[key] else "-" for key in ("timestamp", "host", "user", "src_ip", "dst_ip", "action"))
            print(f"{path.name:26} {result.get('format', ''):12} records={result['records']} rejected={result['rejected']} undated={result['undated']} [{flags}] {event['timestamp']} {event['message']!r}")
    print(f"\n{n + 1} files: {refused} refused, {undated_first} imported with an undated first event. Flags: Timestamp Host User Source Destination Action.")


if __name__ == "__main__":
    main()
