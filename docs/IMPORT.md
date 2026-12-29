# V2: locally reviewed export ingestion

This extension adds a separate local importer and read-only MCP process. The original pinned synthetic policy lab is unchanged. The importer accepts owner-selected **already exported** plain files only. It does not call journalctl, read a live journal by default, run commands, contact a network service, or send telemetry. Run it as an ordinary local user. Do not export, transfer or process real data through a cloud workspace.

## Try with synthetic examples

From the project directory, using the same Python environment as V1:

    python -B demo_import.py
    python -B -m unittest discover -s tests -v

The demo creates a fresh private output file, imports the two synthetic exports, compares normalized bytes with the shipped synthetic reference, launches a real MCP subprocess with the exact reviewed dataset SHA, checks physical line citations and receipt digests independently against the fixture, and verifies rejection of invalid calls. It requires no account or model key.

## Owner-local workflow

1. In a private directory **outside the project checkout** on your own computer, select exported journal JSONL and/or firewall text. Neither input file is modified. Raw logs may be sensitive. Keep them local; never upload them, commit them, or give them to an AI client.
2. Run the importer with the exact selected paths and a new output filename:

       python -B -m mcp_log_triage_lab.import_exports \
           --journal /path/to/exported-journal.jsonl \
           --firewall /path/to/exported-firewall.log \
           --output /path/to/private/normalized.jsonl

   Either input flag may be omitted; at least one is required. Output is created exclusively with permissions 0600; existing output is refused. If any write failed, do not use the incomplete file.
3. **Review the normalized file locally**; inspect all lines. Confirm that it contains only the fields and categories documented below. Verify its SHA after review using `sha256sum /path/to/private/normalized.jsonl`. The importer also prints the output SHA. If bytes change, repeat review; do not approve an unexplained mismatch.
4. Configure your authorized local MCP host to launch this STDIO subprocess, substituting the exact reviewed digest:

       python -B -m mcp_log_triage_lab.reviewed_server \
           --dataset /path/to/private/normalized.jsonl \
           --approved-sha256 REPLACE_WITH_REVIEWED_SHA256

   The local launch explicitly binds the selected canonical normalized bytes. No MCP tool accepts a path or reads another file. The server independently validates the strict row schema and holds the immutable bytes' parsed records in memory. The digest is not a signature, provenance proof or authentication; it cannot prove a human completed review. The review is an operator responsibility. Do not use an untrusted host or expose the server remotely.

## Normalization

- Journal JSONL: one JSON object per physical input line. Recognizes only an exact sshd/sshd-session identifier and a narrow OpenSSH-style accepted/failed message for password, public key or keyboard-interactive authentication containing a valid source IP and port. Duplicate JSON keys, nonstandard JSON constants, malformed data, bad UTF-8, non-string or control-character messages cause the entire import to refuse before output creation.
- Firewall text: narrow UFW ALLOW/BLOCK prefixes or explicit FW_ALLOW/FW_DROP labels, with one SRC, one DPT and one TCP/UDP PROTO token. These are declared message labels, not authenticated firewall verdicts. Other deployments may have distinct formats and are intentionally unsupported; no fallback free-text extraction.
- One canonical normalized record per input line. Journal records are first, followed by firewall lines, regardless of actual chronological sequence. Fields are ordinal, input_kind, input_line, event, source_alias, method, service and reason. The only service labels are ssh, other or unknown. Input line numbers are physical export-file ordinals, not journal cursors. Well-formed but unsupported records remain visible as normalized unparsed placeholders, not as raw bytes. Structurally malformed or oversized records refuse the complete import. Recognized firewall labels with ambiguous or invalid required tokens also refuse.
- Exact timestamps, raw source/destination IPs, interface names, MACs, usernames, key fingerprints, hostnames, machine IDs, arbitrary text and all unrecognized fields are discarded. Source IPv4/IPv6 values are canonicalized and mapped in encounter order to integer aliases for this import only; zero means none. This preserves within-import source equality across the two exports without persisting the mapping. Exact port values are not retained.
- This is **data minimization, not anonymization**. Counts, event types, line numbers, ordering and equality patterns may still reveal information or permit inference/linkage. Input format can be spoofed. Identical source alias numbers across imports are not evidence of the same source. Inspect and protect normalized output as potentially sensitive; only transmit to a client if authorized and appropriate. Real audit provenance and temporal correlation are deliberately unavailable. No security conclusion is asserted.

Limits: each input is at most 1 MiB; a total of 1,000 lines; lines above 8,192 bytes refuse the complete import; canonical output at most 512 KiB. Final input path must be an ordinary regular file, not a symlink or FIFO; choose a trusted private parent directory. Reading rejects changes to the open file identity, size and timestamps detected during the read. It is not a general race/sandbox guarantee.

## V2 read-only tools

- dataset_info: aggregate event counts and total rows.
- search_events: optional exact kind, event, source_alias plus limit 1–20 and physical after_line cursor.
- get_evidence: one physical normalized line, context 0–2.

Each successful result has a recomputable receipt for the exact input and result, normalized corpus SHA and parser version. Evidence contains a physical normalized line SHA and canonical normalized raw line, never a raw export line. The original export is not accessible through this server. Query/request limits do not constitute transport-level denial-of-service defenses. STDIO does not create an OS sandbox, and an MCP client may itself communicate externally; the lab is not a verified no-egress environment.

## Measured result

[Recorded synthetic demo](import-demo-result.json): protocol 2025-11-25, 3 tools, 12 normalized rows (6 recognized, 6 unparsed), 13 independently checked citation occurrences and 6 invalid calls refused, repeat responses identical. All 25 combined test methods passed (15 V1 regression tests and 10 V2 tests), including actual SDK subprocess, malformed whole-import refusal and hostile records, metamorphic privacy equivalence, input caps, alias consistency, exclusive private output, symlink/FIFO refusal, tampered schema, wrong SHA and bounded tool inputs. No real system logs, performance benchmarks, security audit, live network test or remote model were used.
