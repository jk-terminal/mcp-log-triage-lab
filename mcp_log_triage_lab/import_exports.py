"""Minimize owner-selected exported logs; never acquire live host logs."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_INPUT = 1024 * 1024
MAX_ROWS = 1000
MAX_LINE = 8192
MAX_OUTPUT = 512 * 1024
EVENTS = ("auth_failed","auth_accepted","firewall_allow","firewall_drop","unparsed")
KINDS = ("journal","firewall")
METHODS = ("publickey","password","keyboard-interactive","none")
SERVICES = ("ssh","other","unknown")
REASONS = ("recognized","unsupported")
FIELDS = {"ordinal","input_kind","input_line","event","source_alias","method","service","reason"}
AUTH = re.compile(r"^(Failed|Accepted) (publickey|password|keyboard-interactive) for (?:invalid user )?[^\s]{1,128} from ([0-9A-Fa-f:.]{1,45}) port ([0-9]{1,5}) ssh2(?:[: ].*)?$")
FIRE = re.compile(r"^(?:[\x20-\x7e]{0,160}? )?(?:\[UFW (BLOCK|ALLOW)\]|(FW_DROP|FW_ALLOW)) (.*)$")
SRC = re.compile(r"(?:^| )SRC=([0-9A-Fa-f:.]{1,45})(?: |$)")
DPT = re.compile(r"(?:^| )DPT=([0-9]{1,5})(?: |$)")
PROTO = re.compile(r"(?:^| )PROTO=(TCP|UDP)(?: |$)")

class Refusal(ValueError):
    pass

def require(ok):
    if not ok:
        raise Refusal("invalid-or-unsafe-input")

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def read_regular(path, cap):
    """Refuse symlink/FIFO/device and verify stable identity/size."""
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=cap)
        with os.fdopen(os.dup(fd),"rb") as f:
            raw=f.read(cap+1)
        after=os.fstat(fd)
        require(os.path.samestat(before,after) and before.st_size==after.st_size==len(raw)<=cap
                and before.st_ctime_ns==after.st_ctime_ns and before.st_mtime_ns==after.st_mtime_ns)
        return raw
    finally:
        os.close(fd)

def load_json(text):
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out)
            out[k]=v
        return out
    def no_constant(_):
        raise Refusal("invalid-json-constant")
    return json.loads(text,object_pairs_hook=unique,parse_constant=no_constant)

def source(value):
    return str(ipaddress.ip_address(value))

def raw_ip(value):
    try:
        return source(value)
    except ValueError:
        return None

def auth_record(text):
    try:
        obj=load_json(text)
    except (ValueError,RecursionError):
        return None,"malformed"
    if type(obj) is not dict:
        return None,"malformed"
    # Only a bounded string message and one exact SSH identifier are considered.
    # No fields from the object are copied into the normalized output.
    identifier=obj.get("SYSLOG_IDENTIFIER")
    msg=obj.get("MESSAGE")
    if type(identifier) is not str or type(msg) is not str:
        return None,"malformed"
    if any(ord(c)<32 or ord(c)==127 for c in identifier+msg):
        return None,"malformed"
    if identifier not in ("sshd","sshd-session"):
        return None,"unsupported"
    if not msg.isascii():
        return None,"unsupported"
    m=AUTH.fullmatch(msg)
    if not m:
        return None,"unsupported"
    action,method,ip,port=m.groups()
    ip=raw_ip(ip)
    if ip is None or not 1<=int(port)<=65535:
        return None,"malformed"
    return ("auth_failed" if action=="Failed" else "auth_accepted",ip,method,"ssh"),"recognized"

def fw_record(text):
    if not text.isascii() or any(not 32<=ord(c)<=126 for c in text):
        return None,"malformed"
    m=FIRE.fullmatch(text)
    if not m:
        return None,"unsupported"
    ufw,nft,fields=m.groups()
    ips=SRC.findall(fields)
    ports=DPT.findall(fields)
    protos=PROTO.findall(fields)
    # Duplicate tokens, even different/invalid values, are refused.
    if fields.split().count("SRC=")>0 or sum(x.startswith("SRC=") for x in fields.split())!=1:
        return None,"malformed"
    if sum(x.startswith("DPT=") for x in fields.split())!=1 or sum(x.startswith("PROTO=") for x in fields.split())!=1:
        return None,"malformed"
    if len(ips)!=1 or len(ports)!=1 or len(protos)!=1 or not 1<=int(ports[0])<=65535 or raw_ip(ips[0]) is None:
        return None,"malformed"
    service="ssh" if protos[0]=="TCP" and int(ports[0])==22 else "other"
    allow=ufw=="ALLOW" or nft=="FW_ALLOW"
    return ("firewall_allow" if allow else "firewall_drop",source(ips[0]),"none",service),"recognized"

def minimize(journal,firewall):
    aliases={}
    rows=[]
    for kind,raw,parse in (("journal",journal,auth_record),("firewall",firewall,fw_record)):
        if raw is None:
            continue
        require(type(raw) is bytes and 0<len(raw)<=MAX_INPUT)
        lines=raw.split(b"\n")
        if not lines[-1]:
            lines.pop()
        require(len(lines)<=MAX_ROWS-len(rows))
        for n,line in enumerate(lines,1):
            event,ip,method,service="unparsed",None,"none","unknown"
            reason="oversize" if len(line)>MAX_LINE else "malformed"
            if len(line)<=MAX_LINE:
                try:
                    text=line.decode("utf-8")
                except UnicodeError:
                    pass
                else:
                    record,reason=parse(text)
                    if record:
                        event,ip,method,service=record
            # Structural problems fail the complete import before output creation.
            # Only well-formed but unsupported records become placeholders.
            if reason in ("malformed","oversize"):
                raise Refusal(f"{kind}:{n}:{reason}")
            alias=0
            if ip is not None:
                alias=aliases.setdefault(ip,len(aliases)+1)
            rows.append({"ordinal":len(rows)+1,"input_kind":kind,"input_line":n,"event":event,
                        "source_alias":alias,"method":method,"service":service,"reason":reason})
    require(0<len(rows)<=MAX_ROWS)
    output=b"".join(canonical(r)+b"\n" for r in rows)
    require(len(output)<=MAX_OUTPUT)
    validate(output)
    return output

def validate(raw):
    """Independent strict normalized schema. This validates form, not provenance."""
    require(type(raw) is bytes and 0<len(raw)<=MAX_OUTPUT and raw.endswith(b"\n"))
    lines=raw[:-1].split(b"\n")
    require(1<=len(lines)<=MAX_ROWS)
    rows=[]
    current=0
    next_line={k:1 for k in KINDS}
    firewall_seen=False
    for i,line in enumerate(lines,1):
        require(len(line)<=256)
        try:
            row=load_json(line.decode("ascii"))
        except (ValueError,RecursionError):
            raise Refusal("invalid-normalized-row") from None
        require(type(row) is dict and set(row)==FIELDS and line==canonical(row))
        require(all(type(row[f]) is int for f in ("ordinal","input_line","source_alias")))
        require(row["ordinal"]==i and row["input_kind"] in KINDS)
        require(not firewall_seen or row["input_kind"]=="firewall")
        firewall_seen=firewall_seen or row["input_kind"]=="firewall"
        kind=row["input_kind"]
        require(row["input_line"]==next_line[kind])
        next_line[kind]+=1
        require(row["event"] in EVENTS and row["method"] in METHODS and row["service"] in SERVICES and row["reason"] in REASONS)
        alias=row["source_alias"]
        require(0<=alias<=current+1)
        if alias==current+1: current=alias
        if row["event"]=="unparsed":
            require(alias==0 and row["method"]=="none" and row["service"]=="unknown" and row["reason"]!="recognized")
        else:
            require(alias>0 and row["reason"]=="recognized")
            if kind=="journal":
                require(row["event"].startswith("auth_") and row["method"]!="none" and row["service"]=="ssh")
            else:
                require(row["event"].startswith("firewall_") and row["method"]=="none" and row["service"]!="unknown")
        rows.append((row,line))
    return rows

def write_private(path, data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

def main():
    p=argparse.ArgumentParser(description="Minimize explicitly selected exported logs; never reads live journal.")
    p.add_argument("--journal",type=Path)
    p.add_argument("--firewall",type=Path)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    try:
        require(args.journal is not None or args.firewall is not None)
        j=read_regular(args.journal,MAX_INPUT) if args.journal else None
        f=read_regular(args.firewall,MAX_INPUT) if args.firewall else None
        out=minimize(j,f)
        write_private(args.output,out)
        print("Review required. Normalized SHA256:",hashlib.sha256(out).hexdigest())
        print("Normalized rows:",len(validate(out)))
    except (OSError,ValueError,RecursionError) as error:
        safe=str(error) if isinstance(error,Refusal) else ""
        if re.fullmatch(r"(journal|firewall):[0-9]{1,4}:(malformed|oversize)",safe):
            print("Import refused:",safe,file=sys.stderr)
        else:
            print("Import refused; no raw record shown. If an output was started, do not use it.",file=sys.stderr)
        raise SystemExit(2) from None
if __name__=="__main__":
    main()
