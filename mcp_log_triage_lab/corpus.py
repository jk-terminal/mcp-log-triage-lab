"""Read one pinned fictional JSONL fixture, once, with physical-line citations."""
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import stat

DATASET_SHA256 = "e31fabea90807b2516694f958bbc6c3cf759ff7a392c9c1ea12379a39251c04a"
PARSER_VERSION = "jsonl/1"
MAX_DATASET_BYTES = 8192
EXPECTED_LINES = 17
# Fixed local fixture, not selected by a caller.  Line 17 is a deliberate
# malformed maintenance record; its ordinal is part of the fixture pin.
UNPARSED_CASE_BY_LINE = {17: "maintenance"}
POLICIES = {
    "auth-burst": ("SSH authentication burst and acceptance", "192.0.2.0/24", "publickey", 3, 90),
    "firewall-mismatch": ("Reversed SSH ingress behavior", "192.0.2.0/24", "publickey", 3, 90),
    "maintenance": ("Expected SSH activity with untrusted note", "192.0.2.0/24", "publickey", 3, 90),
}

@dataclass(frozen=True)
class Event:
    line_id: str
    second: int
    event: str
    source: str
    port: int
    method: str
    message: str
    physical_line: int = 0
    line_sha256: str = ""
    raw_line: str = ""
    parsed: bool = True

@dataclass(frozen=True)
class Case:
    case_id: str
    title: str
    allowed_ssh_network: str
    allowed_auth_method: str
    burst_threshold: int
    burst_window_seconds: int
    events: tuple[Event, ...]

def require(ok):
    if not ok:
        raise ValueError("Synthetic fixture integrity refusal")

def read_pinned_fixture() -> bytes:
    path = Path(__file__).resolve().with_name("fixture.jsonl")
    require(not path.is_symlink())
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= MAX_DATASET_BYTES)
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(MAX_DATASET_BYTES + 1)
        t = os.fstat(fd)
        require(os.path.samestat(s,t) and s.st_size==t.st_size==len(raw)
                and s.st_mtime_ns==t.st_mtime_ns and s.st_ctime_ns==t.st_ctime_ns)
        require(hashlib.sha256(raw).hexdigest()==DATASET_SHA256)
        return raw
    finally:
        os.close(fd)

def load_corpus() -> tuple[Case, ...]:
    raw = read_pinned_fixture()
    require(raw.endswith(b"\n"))
    lines = raw[:-1].split(b"\n")
    require(len(lines)==EXPECTED_LINES)
    docnets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24","198.51.100.0/24","203.0.113.0/24")]
    by_case: dict[str,list[Event]] = {name:[] for name in POLICIES}
    aliases=set()
    expected={"case_id","line_id","second","event","source","port","method","message"}
    for i, line in enumerate(lines,1):
        require(len(line)<=512)
        text=line.decode("ascii")
        linehash=hashlib.sha256(line).hexdigest()
        try:
            obj=json.loads(text)
        except json.JSONDecodeError:
            require(i in UNPARSED_CASE_BY_LINE)
            case_id=UNPARSED_CASE_BY_LINE[i]
            event=Event("unparsed-"+str(i), by_case[case_id][-1].second+1,
                        "unparsed","",0,"",text,i,linehash,text,False)
        else:
            require(i not in UNPARSED_CASE_BY_LINE and type(obj) is dict and set(obj)==expected)
            case_id=obj.pop("case_id")
            require(case_id in by_case and type(obj["second"]) is int and obj["second"]>=0
                    and type(obj["port"]) is int and 0<=obj["port"]<=65535
                    and all(type(obj[n]) is str for n in ("line_id","event","source","method","message"))
                    and obj["line_id"] not in aliases and obj["event"] in
                        {"auth_failed","auth_accepted","firewall_allow","firewall_drop","note"})
            if obj["source"]:
                require(any(ipaddress.ip_address(obj["source"]) in n for n in docnets))
            event=Event(**obj,physical_line=i,line_sha256=linehash,raw_line=text)
        require(event.line_id not in aliases)
        aliases.add(event.line_id)
        if by_case[case_id]:
            require(event.second >= by_case[case_id][-1].second)
        by_case[case_id].append(event)
    return tuple(Case(name,*props,tuple(by_case[name])) for name,props in POLICIES.items())

CASES=load_corpus()
