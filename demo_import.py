"""Run the export importer and verify the actual MCP protocol with synthetic inputs."""
import asyncio
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT=Path(__file__).resolve().parent
def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def sha(x):
    return hashlib.sha256(x).hexdigest()

async def run_demo():
    with tempfile.TemporaryDirectory() as t:
        target=Path(t)/"normalized.jsonl"
        subprocess.run([sys.executable,"-B","-m","mcp_log_triage_lab.import_exports","--journal",str(ROOT/"examples/journal.jsonl"),
                        "--firewall",str(ROOT/"examples/firewall.log"),"--output",str(target)],cwd=ROOT,
                       check=True,capture_output=True,timeout=10)
        raw=target.read_bytes()
        assert raw==(ROOT/"examples/normalized.jsonl").read_bytes()
        assert not any(x in raw for x in (b"SYNTHETIC", b"fictional",b"192.0.2",b"198.51.100",b"203.0.113",b"2001:db8"))
        lines=raw.splitlines()
        params=StdioServerParameters(command=sys.executable,args=["-B","-m","mcp_log_triage_lab.reviewed_server",
                   "--dataset",str(target),"--approved-sha256",sha(raw)],cwd=str(ROOT))
        verified=0
        async with stdio_client(params) as (r,w):
            async with ClientSession(r,w) as session:
                init=await session.initialize()
                assert init.protocolVersion=="2025-11-25"
                listing=await session.list_tools()
                assert {x.name for x in listing.tools}=={"dataset_info","search_events","get_evidence"}
                async def call(name,args):
                    nonlocal verified
                    answer=await session.call_tool(name,args)
                    assert not answer.isError
                    packet=answer.structuredContent
                    receipt=packet["receipt"]
                    result=packet["result"]
                    assert receipt["dataset_sha256"]==sha(raw)
                    assert receipt["input_sha256"]==sha(canonical({"tool":name,"arguments":args}))
                    assert receipt["result_sha256"]==sha(canonical(result))
                    for cite in result.get("evidence",[]):
                        line=lines[cite["physical_line"]-1]
                        assert cite["raw_line"].encode()==line and cite["line_sha256"]==sha(line)
                        assert cite["normalized"]==json.loads(line)
                        verified+=1
                    return result
                info=await call("dataset_info",{})
                assert info["rows"]==12
                assert info["events"]==dict(Counter(json.loads(x)["event"] for x in lines))
                first=await call("search_events",{"source_alias":1,"limit":2})
                second=await call("search_events",{"source_alias":1,"limit":2,"after_line":first["next_after_line"]})
                assert [x["physical_line"] for x in first["evidence"]]==[1,2]
                assert [x["physical_line"] for x in second["evidence"]]==[8]
                center=await call("get_evidence",{"line":8,"context":2})
                assert len(center["evidence"])==5
                assert await call("get_evidence",{"line":8,"context":2})==center
                refused=0
                for name,args in [("search_events",{"query":"SYNTHETIC"}),("search_events",{"source_alias":True}),
                                  ("get_evidence",{"line":0}),("get_evidence",{"line":1,"context":3}),
                                  ("search_events",{"limit":21}),("dataset_info",{"path":"../restricted"})]:
                    result=await session.call_tool(name,args)
                    assert result.isError and "restricted" not in str(result.content) and "SYNTHETIC" not in str(result.content)
                    refused+=1
        return {"protocol":init.protocolVersion,"tools":len(listing.tools),"dataset_sha256":sha(raw),
                "rows":len(lines),"events":info["events"],"verified_citations":verified,
                "invalid_calls_refused":refused,"deterministic":True}
if __name__=="__main__":
    print(json.dumps(asyncio.run(run_demo()),sort_keys=True,indent=2))
