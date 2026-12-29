import asyncio
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from demo import run_demo

ROOT=Path(__file__).resolve().parents[1]

class StdioTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_sdk_client_server(self):
        async with asyncio.timeout(25):
            r=await run_demo()
        self.assertEqual(r["protocol"],"2025-11-25")
        self.assertEqual(r["invalid_calls_refused"],8)
        self.assertGreater(r["verified_citations"],20)
        self.assertEqual([t["disposition"] for t in r["cases"]],
                         ["review-required","review-required","incomplete-evidence"])

    async def test_raw_stdout_protocol_and_boundaries(self):
        proc=await asyncio.create_subprocess_exec(sys.executable,"-B","-m","mcp_log_triage_lab.server",
                   cwd=ROOT,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        async def send(obj):
            proc.stdin.write(json.dumps(obj,separators=(",",":")).encode()+b"\n")
            await proc.stdin.drain()
        async def receive(i):
            while True:
                line=await asyncio.wait_for(proc.stdout.readline(),7)
                self.assertTrue(line and line.endswith(b"\n"))
                msg=json.loads(line)
                self.assertEqual(msg["jsonrpc"],"2.0")
                if msg.get("id")==i:
                    return msg
        try:
            await send({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                    "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"synthetic-test","version":"1"}}})
            self.assertEqual((await receive(1))["result"]["protocolVersion"],"2025-11-25")
            await send({"jsonrpc":"2.0","method":"notifications/initialized"})
            await send({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
            self.assertEqual(len((await receive(2))["result"]["tools"]),4)
            await send({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_policy","arguments":{"case_id":"maintenance"}}})
            msg=await receive(3)
            self.assertEqual(msg["result"]["structuredContent"]["result"]["case_id"],"maintenance")
            proc.stdin.close()
            await proc.stdin.wait_closed()
            out,err=await asyncio.wait_for(proc.communicate(),7)
            for line in out.splitlines():
                self.assertEqual(json.loads(line)["jsonrpc"],"2.0")
            self.assertEqual(proc.returncode,0)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.communicate()

class FixtureIntegrityTest(unittest.TestCase):
    def test_changed_fixture_refuses_import(self):
        with tempfile.TemporaryDirectory() as t:
            dst=Path(t)/"mcp_log_triage_lab"
            shutil.copytree(ROOT/"mcp_log_triage_lab",dst)
            with (dst/"fixture.jsonl").open("ab") as f:
                f.write(b"synthetic tamper\n")
            r=subprocess.run([sys.executable,"-B","-m","mcp_log_triage_lab.server"],
                             cwd=t,input=b"",capture_output=True,timeout=5)
            self.assertEqual(r.returncode,78)
            self.assertEqual(r.stdout,b"")
            self.assertEqual(r.stderr,b"Synthetic fixture integrity refusal\n")

if __name__=="__main__":unittest.main()
