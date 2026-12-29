"""Optional disposable OpenSSH loopback comparison; never reads system logs."""
import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp_log_triage_lab.import_exports import minimize,write_private

ROOT=Path(__file__).resolve().parent
FAILURES=3
# Predetermined driver outcomes; all comparators must answer these questions.
EXPECTED={"failed_key_attempts":3,"accepted_publickey_count":1,
          "all_failures_same_source_as_acceptance":True}
# Independently written baseline, not imported from normalization rules.
AUTH_LINE=re.compile(rb"^(Failed|Accepted) publickey for [^ ]+ from ([^ ]+) port [0-9]+ ssh2(?:: .*)?$")
class LabRefusal(RuntimeError):
    pass

def require(condition,category):
    if not condition:
        raise LabRefusal(category)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def installed(name):
    result=shutil.which(name)
    require(result is not None,"missing-openssh-component")
    return result

def terminate(process):
    if process.poll() is not None:
        return
    try: os.killpg(process.pid,signal.SIGTERM)
    except ProcessLookupError: pass
    try: process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try: os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError: pass
        process.wait(timeout=3)

def collect(folder):
    """Capture only an owned temporary stderr file, never the host journal."""
    require(os.geteuid()!=0,"run-unprivileged")
    sshd,ssh,keygen=(installed(n) for n in ("sshd","ssh","ssh-keygen"))
    user=pwd.getpwuid(os.getuid()).pw_name
    require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,31}",user) is not None,"unsupported-local-account")
    version=subprocess.run([sshd,"-V"],capture_output=True,timeout=5)
    m=re.search(rb"OpenSSH_[0-9.]+p[0-9]+",version.stdout+version.stderr)
    require(m is not None,"unknown-openssh-version")
    for name in ("host","approved","wrong"):
        p=subprocess.run([keygen,"-q","-t","ed25519","-N","","-C","disposable-lab","-f",str(folder/name)],
                         capture_output=True,timeout=5)
        require(p.returncode==0,"key-generation-refused")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    config=folder/"sshd_config"
    config.write_text(f"""Port {port}
ListenAddress 127.0.0.1
AddressFamily inet
HostKey {folder/'host'}
PidFile {folder/'pid'}
AuthorizedKeysFile {folder/'approved.pub'}
UsePAM no
UseDNS no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
PermitRootLogin no
AllowUsers {user}
DisableForwarding yes
PermitTTY no
PermitTunnel no
PermitUserEnvironment no
StrictModes yes
MaxSessions 0
LogLevel VERBOSE
ForceCommand /bin/false
""")
    known=folder/"known_hosts"
    known.write_text(f"[127.0.0.1]:{port} "+(folder/"host.pub").read_text())
    pre=subprocess.run([sshd,"-t","-f",str(config)],capture_output=True,timeout=5)
    require(pre.returncode==0,"sshd-preflight-refused")
    effective=subprocess.run([sshd,"-T","-f",str(config)],capture_output=True,timeout=5)
    require(effective.returncode==0,"sshd-effective-config-refused")
    directives=effective.stdout.decode("ascii").splitlines()
    require([x for x in directives if x.startswith("listenaddress ")]==[f"listenaddress 127.0.0.1:{port}"]
            and "maxsessions 0" in directives and "disableforwarding yes" in directives
            and "passwordauthentication no" in directives,"sshd-effective-safety-refused")
    log=folder/"sshd.log"
    daemon=None
    def command(key):
        return [ssh,"-F","/dev/null","-T","-N","-p",str(port),"-o","BatchMode=yes","-o","ConnectTimeout=3",
                "-o","StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={known}","-o","GlobalKnownHostsFile=/dev/null",
                "-o","IdentitiesOnly=yes","-o","IdentityAgent=none","-o","PreferredAuthentications=publickey",
                "-o","ProxyCommand=none","-o","ProxyJump=none","-o","ControlMaster=no","-o","ClearAllForwardings=yes",
                "-i",str(folder/key),f"{user}@127.0.0.1"]
    def current():
        require(log.stat().st_size<=65536,"capture-cap")
        return log.read_bytes().splitlines()
    try:
        with log.open("wb") as stream:
            daemon=subprocess.Popen([sshd,"-D","-e","-f",str(config)],stdout=subprocess.DEVNULL,
                                    stderr=stream,start_new_session=True)
            for _ in range(40):
                if daemon.poll() is not None: break
                if any(b"Server listening on 127.0.0.1" in x for x in current()): break
                time.sleep(.1)
            require(daemon.poll() is None and any(b"Server listening on 127.0.0.1" in x for x in current()),"loopback-listener-refused")
            for _ in range(FAILURES):
                attempt=subprocess.run(command("wrong"),capture_output=True,timeout=6)
                require(attempt.returncode==255,"unexpected-wrong-key-outcome")
            with open(os.devnull,"wb") as sink:
                client=subprocess.Popen(command("approved"),stdin=subprocess.DEVNULL,stdout=sink,stderr=sink,start_new_session=True)
                try:
                    for _ in range(50):
                        if any(x.startswith(b"Accepted publickey ") for x in current()): break
                        if client.poll() is not None: break
                        time.sleep(.1)
                    require(any(x.startswith(b"Accepted publickey ") for x in current()),"approved-auth-not-observed")
                finally:
                    terminate(client)
            # Bound the capture to explicitly selected authentic SSH auth records.
            # Other stderr records are counted only; nothing raw is retained.
            all_lines=current()
            selected=[x for x in all_lines if x.startswith((b"Failed publickey ",b"Accepted publickey "))]
            require(len(selected)==FAILURES+1,"unexpected-auth-line-count")
    finally:
        if daemon is not None:
            terminate(daemon)
    require(daemon is not None and daemon.poll() is not None,"daemon-not-reaped")
    # Confirm owned listener stopped using only the same loopback endpoint.
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as check:
        check.settimeout(.3)
        require(check.connect_ex(("127.0.0.1",port))!=0,"listener-still-reachable")
    return selected,m.group().decode("ascii"),len(all_lines)-len(selected)

def baseline(lines):
    start=time.perf_counter_ns()
    records=[]
    for line in lines:
        m=AUTH_LINE.fullmatch(line)
        require(m is not None,"baseline-unrecognized-auth")
        action,ip=m.groups()
        records.append((action.decode("ascii"),ipaddress.ip_address(ip.decode("ascii"))))
    fail=[src for action,src in records if action=="Failed"]
    accepted=[src for action,src in records if action=="Accepted"]
    answers={"failed_key_attempts":len(fail),"accepted_publickey_count":len(accepted),
             "all_failures_same_source_as_acceptance":bool(fail and len(accepted)==1 and all(x==accepted[0] for x in fail))}
    return answers,(time.perf_counter_ns()-start)/1e6

def cli_baseline(lines):
    """Conventional grep counts and awk correlation; no shell or raw output."""
    start=time.perf_counter_ns()
    raw=b"\n".join(lines)+b"\n"
    grep=installed("grep"); awk=installed("awk")
    counts=[]
    for prefix in ("^Failed publickey ","^Accepted publickey "):
        r=subprocess.run([grep,"-c",prefix],input=raw,capture_output=True,timeout=5)
        require(r.returncode in (0,1),"grep-comparator-refused")
        counts.append(int(r.stdout))
    program="""$1=="Failed" && $2=="publickey" {failed[$6]++; n++}
$1=="Accepted" && $2=="publickey" {accepted++; ip=$6}
END {print (n>0 && accepted==1 && failed[ip]==n) ? 1 : 0}"""
    r=subprocess.run([awk,program],input=raw,capture_output=True,timeout=5)
    require(r.returncode==0 and r.stdout.strip() in (b"0",b"1"),"awk-comparator-refused")
    return {"failed_key_attempts":counts[0],"accepted_publickey_count":counts[1],
            "all_failures_same_source_as_acceptance":r.stdout.strip()==b"1"},(time.perf_counter_ns()-start)/1e6

async def compare(folder,raw):
    import sys
    normalized=folder/"normalized.jsonl"
    write_private(normalized,raw)
    lines=raw.splitlines()
    params=StdioServerParameters(command=sys.executable,args=["-B","-m","mcp_log_triage_lab.reviewed_server",
               "--dataset",str(normalized),"--approved-sha256",sha(raw)],cwd=str(ROOT))
    citations=0
    start=time.perf_counter_ns()
    async with stdio_client(params) as (reader,writer):
        async with ClientSession(reader,writer) as session:
            init=await session.initialize()
            async def search(event):
                nonlocal citations
                args={"event":event,"limit":20}
                answer=await session.call_tool("search_events",args)
                require(not answer.isError,"mcp-tool-refused")
                packet=answer.structuredContent
                result=packet["result"]; receipt=packet["receipt"]
                require(receipt["dataset_sha256"]==sha(raw) and receipt["result_sha256"]==sha(canonical(result))
                        and receipt["input_sha256"]==sha(canonical({"tool":"search_events","arguments":args})),"receipt-mismatch")
                require(result["remaining_matches"]==0,"unexpected-pagination")
                for evidence in result["evidence"]:
                    line=lines[evidence["physical_line"]-1]
                    require(evidence["line_sha256"]==sha(line) and evidence["raw_line"].encode("ascii")==line
                            and evidence["normalized"]==json.loads(line),"citation-mismatch")
                    citations+=1
                return result["evidence"]
            failed=await search("auth_failed")
            accepted=await search("auth_accepted")
            alias=[e["normalized"]["source_alias"] for e in accepted]
            answers={"failed_key_attempts":len(failed),"accepted_publickey_count":sum(e["normalized"]["method"]=="publickey" for e in accepted),
                     "all_failures_same_source_as_acceptance":bool(failed and len(alias)==1 and alias[0]>0
                       and all(e["normalized"]["source_alias"]==alias[0] for e in failed))}
    return answers,citations,init.protocolVersion,(time.perf_counter_ns()-start)/1e6

async def run(normalized_output=None):
    with tempfile.TemporaryDirectory(prefix="mcp-ssh-lab-") as t:
        folder=Path(t)
        lines,version,other_count=collect(folder)
        plain,plain_ms=baseline(lines)
        cli,cli_ms=cli_baseline(lines)
        # Explicit adapter; this is real sshd stderr, not a native journald export.
        exported=b"".join(canonical({"SYSLOG_IDENTIFIER":"sshd","MESSAGE":line.decode("ascii")})+b"\n" for line in lines)
        raw=minimize(exported,None)
        mcp,citations,protocol,mcp_ms=await compare(folder,raw)
        require(plain==cli==mcp==EXPECTED,"answer-mismatch")
        # Scope-limited checks against actual raw sensitive strings; schema is
        # also independently validated by the MCP startup.
        require(all(x not in raw for x in (b"127.0.0.1",b"SHA256:",b"disposable-lab",b"ssh2:")),
                "unexpected-raw-marker")
        require(len(raw.splitlines())==len(lines) and citations==len(lines),"coverage-or-citation-mismatch")
        if normalized_output is not None:
            write_private(normalized_output,raw)
        result={"service":"disposable unprivileged OpenSSH loopback","openssh":version,
                "capture":"actual daemon stderr, in-memory journal-shaped adapter","excluded_non_auth_line_count":other_count,
                "expected_answers":EXPECTED,"cli_filter_answers":cli,"plaintext_filter_answers":plain,"mcp_answers":mcp,"verified_citations":citations,"protocol":protocol,
                "normalized_sha256":sha(raw),"normalized_rows":len(raw.splitlines()),"selected_auth_records":len(lines),
                "raw_marker_checks":"PASS","incorrect_citations":0,
                "raw_filter_ms":round(plain_ms,3),"cli_filter_ms_including_process_start":round(cli_ms,3),"mcp_session_ms_including_startup":round(mcp_ms,3),
                "cleanup":"owned client/daemon reaped, loopback listener unreachable, temporary directory removed"}
    return result

if __name__=="__main__":
    parser=argparse.ArgumentParser(description="Disposable local OpenSSH integration acceptance, not a benchmark.")
    parser.add_argument("--run-loopback-lab",action="store_true",required=True)
    parser.add_argument("--normalized-output",type=Path,help="Optional new file for minimized service evidence only")
    args=parser.parse_args()
    try: result=asyncio.run(run(args.normalized_output))
    except (LabRefusal,OSError,ValueError,subprocess.SubprocessError,TimeoutError):
        # Do not echo OS messages, arguments, paths, credentials or raw logs.
        print("Controlled service lab refused or incomplete; no fixture claim.")
        raise SystemExit(2) from None
    print(json.dumps(result,indent=2,sort_keys=True))
