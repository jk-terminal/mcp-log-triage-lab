# Verification record

The candidate was tested using Python 3.12.16 and the installed official MCP Python SDK 1.29.0 on Linux. The official package documentation identifies the v1 maintenance SDK, and the chosen pin is intentional for the 2025-11-25 initialization/tools protocol. The v2 API is not asserted compatible.

## Reproduce

```sh
python -B -m unittest discover -s tests -v
python -B demo.py
```

Actual observed result: **15/15 test methods passed**, including 12 pure core methods and three native local integration/integrity methods. A separate demo run produced [demo-result.json](demo-result.json), with the following verified outcomes:

- SDK subprocess negotiated 2025-11-25 and listed exactly four read-only tools.
- Model-free demo matched each successful receipt's canonical input/result digest and dataset SHA. It checked 26 citation occurrences against independently read physical JSONL bytes, including repeated references.
- Auth failure burst and acceptance pointed to lines 1–5. Firewall mismatch pointed to lines 8 and 9. Maintenance included a verbatim untrusted note and retained malformed line 17; the analysis reports incomplete evidence.
- Two literal search pages returned physical lines 1–2 then 3–4, without overlap.
- Eight invalid calls were refused with no path-like argument echoed in the result. Unit tests exercised additional wrong types, range, case and field failures.
- Repeated analysis returned identical structured packets. Raw JSON-RPC initialization, tools/list and tools/call via actual subprocess stdin/stdout succeeded and stdout contained only protocol messages.
- An isolated temporary copy of the package with changed fixture bytes failed actual server startup, exit 78, no stdout and only the fixed integrity refusal on stderr. Original fixture remains intact.

These are solved synthetic fixture tests, not detection accuracy results, real host tests, external model comparisons, benchmarks, formal security audits, or proofs of containment. The dependency snapshot records the installed Linux/Python closure; no fresh network installation or cross-platform run was performed. SDK framing/parsing behavior and OS privileges remain external trust boundaries.

## Sources

Primary upstream references used to choose and verify the transport and tool interface:

- [Official MCP SDK v1 documentation](https://py.sdk.modelcontextprotocol.io/v1/)
- [Official MCP Python SDK package, exact tested version](https://pypi.org/project/mcp/1.29.0/)
- [MCP 2025-11-25 transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [MCP 2025-11-25 tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- [RFC 5737 documentation IPv4 ranges](https://www.rfc-editor.org/rfc/rfc5737)

Implementation uses synthetic authored content, not copied upstream samples.
