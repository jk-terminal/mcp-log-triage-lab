"""Read-only MCP over a locally reviewed normalized export, never raw logs."""
import argparse
import asyncio
from collections import Counter
import hashlib
import logging
import re
import sys
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp import types
from .import_exports import (read_regular,validate,canonical,MAX_OUTPUT,MAX_ROWS,EVENTS,KINDS,Refusal)

def require(ok):
    if not ok:
        raise Refusal("invalid-request")

def integer(v,lo,hi):
    require(type(v) is int and lo<=v<=hi)
    return v

def shape(args,required=(),optional=()):
    require(type(args) is dict and set(required)<=args.keys()<=set(required)|set(optional))

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def build(raw):
    pairs=validate(raw)
    records=tuple({"normalized":row,"physical_line":row["ordinal"],"line_sha256":digest(line),
                   "raw_line":line.decode("ascii")} for row,line in pairs)
    corpus=digest(raw)
    def dispatch(name,args):
        if name=="dataset_info":
            shape(args)
            result={"rows":len(records),"events":dict(sorted(Counter(x["normalized"]["event"] for x in records).items())),
                    "notice":"Normalized export evidence only; not verified live state or a security verdict."}
        elif name=="search_events":
            shape(args,optional=("kind","event","source_alias","after_line","limit"))
            kind=args.get("kind")
            event=args.get("event")
            alias=args.get("source_alias")
            require("kind" not in args or kind in KINDS)
            require("event" not in args or event in EVENTS)
            if "source_alias" in args: integer(alias,0,MAX_ROWS)
            after=integer(args.get("after_line",0),0,len(records))
            limit=integer(args.get("limit",6),1,20)
            rows=[r for r in records[after:] if (kind is None or r["normalized"]["input_kind"]==kind)
                  and (event is None or r["normalized"]["event"]==event)
                  and (alias is None or r["normalized"]["source_alias"]==alias)]
            result={"evidence":rows[:limit],"remaining_matches":max(0,len(rows)-limit),
                    "next_after_line":rows[limit-1]["physical_line"] if len(rows)>limit else None}
        elif name=="get_evidence":
            shape(args,("line",),("context",))
            line=integer(args["line"],1,len(records))
            context=integer(args.get("context",0),0,2)
            result={"focus":line,"evidence":records[max(0,line-1-context):line+context]}
        else:
            raise Refusal("invalid-request")
        receipt={"schema":"triage-reviewed-receipt/1","tool":name,"dataset_sha256":corpus,
                 "parser_version":"minimized-export/1","input_sha256":digest(canonical({"tool":name,"arguments":args})),
                 "result_sha256":digest(canonical(result))}
        output={"result":result,"receipt":receipt}
        require(len(canonical(output))<=24000)
        return output
    return dispatch

def schema(props,required=()):
    return {"type":"object","properties":props,"required":list(required),"additionalProperties":False}

def make_server(dispatch):
    server=Server("mcp-log-triage-lab-reviewed",version="2.0.0",
                  instructions="Only locally reviewed normalized exported evidence. No live host state or security verdict.")
    annotations=types.ToolAnnotations(readOnlyHint=True,destructiveHint=False,idempotentHint=True,openWorldHint=False)
    def bounded(lo,hi): return {"type":"integer","minimum":lo,"maximum":hi}
    tools=[types.Tool(name="dataset_info",description="Count normalized event types in reviewed dataset.",
                     inputSchema=schema({}),annotations=annotations),
           types.Tool(name="search_events",description="Bounded typed, paginated search with exact normalized citations.",
                     inputSchema=schema({"kind":{"type":"string","enum":list(KINDS)},"event":{"type":"string","enum":list(EVENTS)},
                                         "source_alias":bounded(0,MAX_ROWS),"after_line":bounded(0,MAX_ROWS),"limit":bounded(1,20)}),annotations=annotations),
           types.Tool(name="get_evidence",description="Retrieve one exact normalized physical line and at most two lines either side.",
                     inputSchema=schema({"line":bounded(1,MAX_ROWS),"context":bounded(0,2)},("line",)),annotations=annotations)]
    @server.list_tools()
    async def list_tools():
        return tools
    @server.call_tool(validate_input=False)
    async def call_tool(name,arguments):
        try:
            return dispatch(name,arguments)
        except (ValueError,TypeError):
            return types.CallToolResult(isError=True,content=[types.TextContent(type="text",text="Request refused")])
        except Exception:
            return types.CallToolResult(isError=True,content=[types.TextContent(type="text",text="Internal refusal")])
    return server

async def serve(server):
    logging.disable(logging.CRITICAL)
    async with stdio_server() as (reader,writer):
        await server.run(reader,writer,server.create_initialization_options())

def main():
    p=argparse.ArgumentParser(description="Read-only MCP for owner-reviewed normalized export")
    p.add_argument("--dataset",required=True)
    p.add_argument("--approved-sha256",required=True)
    args=p.parse_args()
    try:
        require(re.fullmatch(r"[0-9a-f]{64}",args.approved_sha256) is not None)
        raw=read_regular(args.dataset,MAX_OUTPUT)
        require(digest(raw)==args.approved_sha256)
        server=make_server(build(raw))
    except (OSError,ValueError,TypeError,RecursionError):
        print("Reviewed dataset refused",file=sys.stderr)
        raise SystemExit(78) from None
    asyncio.run(serve(server))
if __name__=="__main__":
    main()
