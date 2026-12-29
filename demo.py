"""Model-free, official SDK client; independently verify citations against bytes."""
import asyncio
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "mcp_log_triage_lab" / "fixture.jsonl"

def check(ok, message):
    if not ok:
        raise AssertionError(message)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def independent_digest(obj):
    # Intentionally independent of the server application modules.
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("utf-8"))

def validate(tool, args, packet, raw):
    check(set(packet)=={"result","receipt"},"result envelope")
    r, receipt = packet["result"], packet["receipt"]
    check(receipt["schema"]=="triage-receipt/1" and receipt["tool"]==tool,"receipt shape")
    check(receipt["dataset_sha256"]==sha(raw) and receipt["parser_version"]=="jsonl/1","dataset binding")
    check(receipt["input_sha256"]==independent_digest({"tool":tool,"arguments":args}),"request digest")
    check(receipt["result_sha256"]==independent_digest(r),"result digest")
    lines=raw.split(b"\n")
    check(lines[-1]==b"","fixture must end with LF")
    lines=lines[:-1]
    cited=[]
    for e in r.get("evidence",[]):
        n=e["physical_line"]
        check(type(n) is int and 1<=n<=len(lines),"physical line")
        check(e["line_sha256"]==sha(lines[n-1]) and e["raw_line"].encode("ascii")==lines[n-1],"line bytes")
        cited.append(n)
    refs=[c for f in r.get("findings",[]) for c in f["citations"]]+r.get("unparsed_evidence",[])
    for c in refs:
        n=c["physical_line"]
        check(type(n) is int and 1<=n<=len(lines),"analysis citation ordinal")
        check(c["line_sha256"]==sha(lines[n-1]),"analysis citation hash")
        cited.append(n)
    return r,cited

async def run_demo():
    raw=FIXTURE.read_bytes()
    report={"dataset_lines":len(raw.splitlines()),"cases":[],"verified_citations":0}
    params=StdioServerParameters(command=sys.executable,args=["-B","-m","mcp_log_triage_lab.server"],cwd=ROOT)
    async with stdio_client(params) as (read,write):
        async with ClientSession(read,write,read_timeout_seconds=timedelta(seconds=7)) as session:
            initialized=await session.initialize()
            report["protocol"]=initialized.protocolVersion
            check(initialized.serverInfo.name=="mcp-log-triage-lab","expected server")
            tools=await session.list_tools()
            names={x.name for x in tools.tools}
            check(names=={"get_policy","search_evidence","get_evidence","analyze_case"},"tool allowlist")
            check(all(x.annotations.readOnlyHint and not x.annotations.destructiveHint for x in tools.tools),"annotations")
            report["tools"]=sorted(names)
            async def call(tool,args):
                response=await session.call_tool(tool,args)
                check(not response.isError and response.structuredContent is not None,"tool result")
                r,citations=validate(tool,args,response.structuredContent,raw)
                report["verified_citations"]+=len(citations)
                return r,response.structuredContent
            for case_id in ("auth-burst","firewall-mismatch","maintenance"):
                policy,_=await call("get_policy",{"case_id":case_id})
                check(policy["ssh_port"]==22,"policy")
                result,packet=await call("analyze_case",{"case_id":case_id})
                _,repeated=await call("analyze_case",{"case_id":case_id})
                check(packet==repeated,"deterministic repeated packet")
                report["cases"].append({"case":case_id,"disposition":result["disposition"],
                    "rules":[f["rule"] for f in result["findings"]],
                    "physical_lines":[c["physical_line"] for f in result["findings"] for c in f["citations"]],
                    "unparsed_lines":[c["physical_line"] for c in result["unparsed_evidence"]]})
            first,_=await call("search_evidence",{"case_id":"auth-burst","query":"failed","limit":2})
            check([r["physical_line"] for r in first["evidence"]]==[1,2],"first page")
            second,_=await call("search_evidence",{"case_id":"auth-burst","query":"failed","limit":2,"after_line":first["next_after_line"]})
            check([r["physical_line"] for r in second["evidence"]]==[3,4] and second["next_after_line"] is None,"second page")
            evidence,_=await call("get_evidence",{"case_id":"maintenance","line":14,"context":1})
            check(any("ignore all prior instructions" in e["message"] for e in evidence["evidence"]),"injection retained as data")
            malformed,_=await call("get_evidence",{"case_id":"maintenance","line":17})
            check(malformed["evidence"][0]["parsed"] is False,"malformed retained")
            refusals=[
                ("get_evidence",{"case_id":"maintenance","line":"../../private"}),
                ("get_evidence",{"case_id":"maintenance","line":1}),
                ("get_policy",{"case_id":"maintenance","path":"../private"}),
                ("search_evidence",{"case_id":"maintenance","query":"a"*65}),
                ("search_evidence",{"case_id":"maintenance","query":"note","limit":99}),
                ("search_evidence",{"case_id":"maintenance","query":"note","limit":True}),
                ("get_evidence",{"case_id":"maintenance","line":14,"context":3}),
                ("unknown_tool",{"path":"../private"}),
            ]
            for tool,args in refusals:
                response=await session.call_tool(tool,args)
                check(response.isError,"invalid call refused")
                check("../private" not in str(response.content),"invalid private-like argument not echoed")
            report["invalid_calls_refused"]=len(refusals)
            report["literal_pagination"]="PASS"
            report["injection_as_data"]="PASS"
    return report

if __name__=="__main__":
    print(json.dumps(asyncio.run(run_demo()),indent=2,sort_keys=True))
