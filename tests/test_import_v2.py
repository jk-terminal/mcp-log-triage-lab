import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from demo_import import run_demo
from mcp_log_triage_lab.import_exports import minimize,validate,Refusal,MAX_INPUT,MAX_LINE,MAX_ROWS,canonical,read_regular
from mcp_log_triage_lab.reviewed_server import build

ROOT=Path(__file__).resolve().parents[1]
EX=ROOT/"examples"
def sample():
    return minimize((EX/"journal.jsonl").read_bytes(),(EX/"firewall.log").read_bytes())

class ImportTests(unittest.TestCase):
    def test_determinism_and_minimization(self):
        a=sample()
        self.assertEqual(a,sample())
        self.assertEqual(a,(EX/"normalized.jsonl").read_bytes())
        for text in (b"fictional",b"SYNTHETIC",b"192.0.2",b"198.51.100",b"203.0.113",b"2001:db8",b"1700000000000000",b"40123"):
            self.assertNotIn(text,a)
        rows=[x for x,_ in validate(a)]
        self.assertEqual([r["source_alias"] for r in rows],[1,1,2,0,0,0,0,1,2,3,0,0])
        self.assertEqual([r["event"] for r in rows].count("unparsed"),6)
    def test_malformed_records_fail_whole_import(self):
        for raw in (b'{"SYSLOG_IDENTIFIER":"sshd","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"secret"}\n',
                    b'\xff\n', b'Z'*(MAX_LINE+1)+b'\n',
                    b'{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":["not-string"]}\n',
                    b'{broken secret',b'{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"bad\\u0001"}\n'):
            with self.assertRaises(Refusal): minimize(raw,None)
        with self.assertRaises(Refusal):
            minimize(None,b'FW_ALLOW SRC=192.0.2.9 SRC=198.51.100.71 PROTO=TCP DPT=22\n')
    def test_metamorphic_privacy(self):
        j=(EX/"journal.jsonl").read_bytes()
        f=(EX/"firewall.log").read_bytes()
        # Change equivalent PII across all inputs while preserving event/equality.
        pairs=((b"fictional-user",b"another-person"),(b"fictional-other",b"separate-person"),
               (b"fictional-host",b"another-host"),(b"fictional-id",b"another-id"),
               (b"1700000000000000",b"1800000000000000"),(b"SYNTHETIC-REMOVE-ME",b"SECOND-CANARY"),
               (b"SYNTHETIC-FINGERPRINT",b"SECOND-FINGERPRINT"),(b"192.0.2.9",b"192.0.2.19"),
               (b"198.51.100.71",b"198.51.100.72"),(b"203.0.113.30",b"203.0.113.31"),
               (b"fictional0",b"another0"),(b"fictional-mac",b"another-mac"),(b"40123",b"40124"))
        for a,b in pairs: j=j.replace(a,b);f=f.replace(a,b)
        self.assertEqual(minimize(j,f),sample())
    def test_input_caps(self):
        for raw in (b"",b"x"*(MAX_INPUT+1),b"x\n"*(MAX_ROWS+1)):
            with self.assertRaises(Refusal): minimize(raw,None)
    def test_tampered_schema(self):
        row=validate(sample())[0][0]
        for edit in ({"extra":"secret"},{"method":"secret"},{"source_alias":True},{"source_alias":2},{"ordinal":5},{"input_line":9},{"event":"firewall_drop"}):
            copy=dict(row,**edit)
            with self.assertRaises(Refusal): validate(canonical(copy)+b"\n")
    def test_cross_export_alias_is_consistent(self):
        j=b'{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for foo from 2001:db8::1 port 1001 ssh2"}\n'
        f=b'FW_ALLOW SRC=2001:0db8:0:0:0:0:0:1 PROTO=TCP DPT=22\n'
        rows=[r for r,_ in validate(minimize(j,f))]
        self.assertEqual([r["source_alias"] for r in rows],[1,1])
    def test_symlink_fifo_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t)
            (folder/"source").write_bytes(b"x\n")
            (folder/"link").symlink_to("source")
            os.mkfifo(folder/"fifo")
            with self.assertRaises(OSError): read_regular(folder/"link",MAX_INPUT)
            with self.assertRaises(Refusal): read_regular(folder/"fifo",MAX_INPUT)
    def test_cli_exclusive_private_output_and_pin(self):
        with tempfile.TemporaryDirectory() as t:
            dest=Path(t)/"normalized.jsonl"
            cmd=[sys.executable,"-B","-m","mcp_log_triage_lab.import_exports","--journal",str(EX/"journal.jsonl"),"--output",str(dest)]
            p=subprocess.run(cmd,cwd=ROOT,capture_output=True,timeout=5)
            self.assertEqual(p.returncode,0)
            old=dest.read_bytes()
            self.assertEqual(dest.stat().st_mode&0o777,0o600)
            self.assertEqual(subprocess.run(cmd,cwd=ROOT,capture_output=True,timeout=5).returncode,2)
            self.assertEqual(dest.read_bytes(),old)
            bad=Path(t)/"bad.jsonl";bad.write_bytes(b'{broken secret')
            refused=Path(t)/"refused.jsonl"
            r=subprocess.run([sys.executable,"-B","-m","mcp_log_triage_lab.import_exports","--journal",str(bad),"--output",str(refused)],cwd=ROOT,capture_output=True,timeout=5)
            self.assertEqual((r.returncode,r.stdout,r.stderr),(2,b"",b"Import refused: journal:1:malformed\n"))
            self.assertFalse(refused.exists())
            r=subprocess.run([sys.executable,"-B","-m","mcp_log_triage_lab.reviewed_server","--dataset",str(dest),
                              "--approved-sha256","0"*64],cwd=ROOT,capture_output=True,timeout=5)
            self.assertEqual((r.returncode,r.stdout,r.stderr),(78,b"",b"Reviewed dataset refused\n"))
    def test_dispatch_bounds(self):
        dispatch=build(sample())
        for name,args in (("search_events",{"kind":None}),("search_events",{"event":None}),("search_events",{"limit":True}),
                          ("get_evidence",{"line":13}),("dataset_info",{"path":"../private"})):
            with self.assertRaises(Refusal): dispatch(name,args)

class ImportStdioTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_protocol(self):
        async with asyncio.timeout(25):
            result=await run_demo()
        self.assertEqual(result["rows"],12)
        self.assertEqual(result["verified_citations"],13)
        self.assertEqual(result["invalid_calls_refused"],6)
