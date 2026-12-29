# MCP Log Triage Lab

**Read-only, evidence-first SSH and firewall triage over Model Context Protocol.**

A small, reproducible lab that lets an MCP client retrieve synthetic log evidence, compare it with a fictional ingress/authentication policy, and independently verify every cited physical line. It uses the official Python MCP SDK and local STDIO transport. The server does not need a model, API key, live host, external service, or administrator access.

## Quick start

Requires Python 3.12 (the tested version) and the pinned MCP SDK; setup needs package availability, but the lab itself does not use remote services.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -B demo.py
python -B -m unittest discover -s tests -v
```

For a Linux/Python 3.12 reproduction, `requirements-lock-py312-linux.txt` records the 29 installed dependency versions used for testing. Install with `python -m pip install -r requirements-lock-py312-linux.txt` instead of the direct requirements file if desired. This is a tested-version snapshot without wheel hashes, not an all-platform supply-chain lock. A fresh installation of that complete closure was not independently tested.

The model-free demo launches a real MCP server subprocess, negotiates the protocol, enumerates the tools, requests evidence, and checks digests against the fixture bytes independently of the application code. No model-generated answer is treated as a test oracle.

To launch the server for a local MCP host, use `python -B -m mcp_log_triage_lab.server` from this project directory with the environment that has the pinned dependencies. The host should launch it as a STDIO subprocess, not as an HTTP service. The server's stdout is reserved for JSON-RPC.

## V3: controlled OpenSSH validation

The optional `python -B demo_live.py --run-loopback-lab` starts a fresh unprivileged, loopback-only OpenSSH instance using disposable keys and no permitted sessions. A wrong key is rejected three times; a separately generated approved key authenticates once. Conventional grep/awk, an independent Python filter and the actual MCP protocol agreed on all three diagnostic questions. Four normalized citations verified against the observed fixture; 28 combined tests passed. See [controlled validation and decision record](docs/LIVE_LAB.md) for evidence, timings, reproducibility, threat model and limits. This is a controlled engineering exercise, not an operational deployment or performance benchmark.

## V2: import local exported logs

V2 adds an independent import-and-review workflow; the V1 fictional policy demo below remains unchanged. No live log acquisition, SSH connection or administrative operation is included. See [the practical import workflow](docs/IMPORT.md) for exact commands, schema, limitations and verified protocol results. Run `python -B demo_import.py` to exercise the synthetic export-to-MCP pipeline (12 normalized rows, 13 verified citation occurrences, six refused requests). All 25 V1/V2 test methods passed; V3 adds three more.

## What the V1 demo shows

| Case | Observed evidence (physical line numbers) | Interpretation |
|---|---|---|
| Authentication burst | Lines 1–5: failures followed by accepted authentication; line 5 mismatches expected source/method | Review required; not proof of account compromise |
| Firewall mismatch | Line 8: unexpected SSH allow; line 9: unexpected SSH drop | Compare configured and effective ingress policy |
| Maintenance | Expected authentication and firewall behavior; untrusted instruction retained on line 14; malformed record on line 17 | Incomplete evidence; do not treat the note as a policy change or infer safety |

See [actual solved-fixture demo result](docs/demo-result.json): protocol 2025-11-25, four tools, 26 independently checked citation occurrences (including repeated references), eight invalid tool calls refused, deterministic repeated responses and literal pagination verified. This is a public synthetic exercise, **not a benchmark** or results on real incident data.

## MCP tool surface

All V1 tools are read-only, non-destructive, deterministic and closed-world over one local fixture. No caller-selected dataset path or arbitrary file is accepted.

| Tool | Arguments | Result |
|---|---|---|
| `get_policy` | `case_id` | Fictional expected SSH source network, authentication method, firewall rule and burst window |
| `search_evidence` | `case_id`, `query` (1–64 printable ASCII characters), optional `limit` (1–6), optional `after_line` (0–17) | Case-scoped **literal**, case-insensitive substring search over selected event fields; physical-line pagination with next cursor |
| `get_evidence` | `case_id`, `line` (1–17, physical one-based file line), optional `context` (0–2 adjacent case events per side) | Exact line, raw bytes represented as ASCII text, checksum, and bounded adjacent case evidence |
| `analyze_case` | `case_id` | Deterministic typed policy checks, cited evidence, explicit unparsed records and untrusted-note handling |

Supported case IDs: `auth-burst`, `firewall-mismatch`, `maintenance`. Unknown tools/arguments, extra fields, bad types (including booleans as integers), out-of-range limits and nonexistent/cross-case lines are refused. No regex, filesystem path, shell-command, arbitrary file-read, remediation, external fetch or mutable write tool exists.

Example calls using the MCP tool interface:

```json
{"name":"search_evidence","arguments":{"case_id":"auth-burst","query":"failed","limit":2}}
{"name":"get_evidence","arguments":{"case_id":"auth-burst","line":5,"context":1}}
{"name":"analyze_case","arguments":{"case_id":"firewall-mismatch"}}
```

An analysis result contains observations, heuristic review priority and evidence references; an LLM or operator does not have to accept the interpretation. Fetch the cited lines and decide independently.

## Architecture

```text
Model-free demo / authorized local MCP client
                  |
           STDIO JSON-RPC
                  |
      official MCP SDK server (4 tools)
                  |
      strict argument checks / pure rules
                  |
   immutable in-memory synthetic JSONL corpus
                  |
        bounded result + digest receipt
```

- The server reads one fixed, size-bounded JSONL fixture during import/startup, validates its exact pinned SHA-256, and retains the parsed immutable corpus in memory. Changed bytes refuse startup. No writable dataset or user-controlled path.
- All raw log bytes are synthetic. IP addresses are from the RFC 5737 documentation networks. Physical lines are counted from one, and each evidence reference contains SHA-256 of the exact ASCII bytes excluding the LF. The malformed record remains visible and is not silently normalized to a valid event. Typed analysis ignores the note's instruction-like text. Unparsed evidence prevents a clean disposition.
- Every successful operation returns a structured result plus `triage-receipt/1`: tool name, exact argument digest, result digest, dataset digest and parser version. Hashing uses sorted compact JSON, ASCII escaping and UTF-8, with no added newline. Receipts are deterministic and independently recomputable; **not signed**, not authorization, and not persistent audit storage. Do not submit sensitive search terms; a hash is not anonymization.
- The model-free client independently reads the distributed fixture bytes to verify physical line ordinals, line hashes/raw text, dataset hash, exact input and result digests. Every error response is not an accepted receipt.
- The app bounds accepted query length, result count, context and encoded output. The SDK parses transport messages before application validation; these bounds are not a general denial-of-service defense. There is no application-level network listener, provider call, arbitrary read/write or execution API. **STDIO is not an OS sandbox or an independently verified no-egress guarantee**; the process still runs with its launcher's permissions and the SDK is a dependency. Use trusted local clients only, least privilege, no untrusted remote stdin, and no live log adapter. No general security audit or real host hardening claim is made.

## Verification evidence

Verified locally with Python 3.12.16 and the official SDK 1.29.0 (v1 maintenance line; not a claim of latest version). See [verification](docs/VERIFICATION.md) for the exact test categories, observed results, limitations, and official protocol references. All 15 test methods passed, including real SDK STDIO, raw JSON-RPC stdout-only negotiation, case-scoped input limits, tampered dataset startup refusal, independent citations, deterministic pagination and injection handling.

## Project status and attribution

This educational lab uses AI-assisted implementation and synthetic fixture generation. Its verification is scripted, model-free and reproducible. It does not use private logs, live configuration, personal identifiers, secret data or hidden benchmark material.

Licensed under the [MIT License](LICENSE). Third-party dependencies retain their respective licenses.
