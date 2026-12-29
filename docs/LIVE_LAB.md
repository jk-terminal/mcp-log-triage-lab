# V3: controlled OpenSSH validation and engineering decision

## Why this exists

The original fixture demonstrates the MCP contract and V2 demonstrates data minimization. Neither demonstrates that the parser accepts actual service-generated records. This isolated experiment closes part of that gap. It is not evidence of sustained use, a production incident, or a field deployment.

## Reproduce

With Python 3.12 and the pinned SDK installed as described in the README, the optional Linux experiment additionally needs OpenSSH server/client/keygen, grep, awk and ordinary permission to bind a local loopback port. Do not use sudo or change system configuration to make it work.

    python -B demo_live.py --run-loopback-lab
    python -B -m unittest discover -s tests -v

Optionally include `--normalized-output /path/to/private/new-file.jsonl` to save only the normalized four-row output. It creates a new 0600 file and refuses an existing filename. No key, account string, raw log, host identifier or log path is retained in that result. The included [normalized fixture](../examples/live-normalized.jsonl) was derived from an actual successful controlled run. The separate [recorded result](live-demo-result.json) came from a subsequent run producing the same normalized SHA.

The driver first validates an isolated sshd config and checks effective settings: exact IPv4 loopback listener, password login disabled, zero permitted sessions, and disabled forwarding. It generates independent temporary host, approved and wrong key pairs. The authorized public key file belongs to the temporary daemon configuration; it does not alter a live user's authorized_keys. The host key is pinned by this client. Three wrong-key attempts are made, then the approved key authenticates with no command, no requested session or forwarding. The held authentication-only client and exact owned daemon process group are stopped and reaped. The listener is checked unreachable and the temporary directory is removed. Failed preflight or runtime checks refuse the exercise instead of enabling privileged workarounds.

The service was executed as an unprivileged ordinary user with OpenSSH 10.0p2. The environment lacks a running systemd journal service. The input is authentic stderr from this disposable daemon, **not a native journald export**. Four lines with explicit accepted/failed public-key prefixes are selected, adapted in memory into journal-shaped records and minimized by the V2 importer. The raw log is temporary and never distributed. The experiment does not claim completeness of all stderr records or authenticity of arbitrary input files.

## Predetermined diagnostic questions

The driver specifies the expected outcomes before starting the daemon. An ordinary grep/awk comparator (two grep counts plus awk source grouping), a separate Python raw-text filter, and real MCP typed search all answer the same questions.

| Question | Expected | Plain CLI | Python | MCP |
|---|---:|---:|---:|---:|
| How many failed public-key attempts are present? | 3 | 3 | 3 | 3 |
| How many accepted public-key authentications? | 1 | 1 | 1 | 1 |
| Did all failures share the source of the accepted authentication? | Yes | Yes | Yes | Yes |

Coverage of selected auth records: 4/4 normalized; 15 other daemon stderr lines excluded. Four normalized line citations were independently verified against their bytes; zero incorrect citations observed in this run. Checks for selected raw IP and key-fingerprint markers passed. This is a limited check, not proof of absence of every possible disclosure. The source equality is within this run only, not a claim about source ownership. Each result is a byte-bound receipt, not a signature or proof of live state.

Plain filtering already solves the questions. Recorded single-run times: Python filter 0.067 ms, grep/awk including process startup 13.916 ms, MCP session including startup 1667.3 ms. Import and service acquisition are excluded from these times. The comparison is deliberately not a randomized, repeated or controlled performance benchmark; the startup costs are not equivalent, and one scripted operator made all runs. No speed advantage is claimed.

## Design and threat model

- **Decision:** keep both ordinary CLI and a separate read-only MCP evidence path. Prefer local log tools for uncomplicated one-off triage. MCP adds typed queries, limits, reviewed minimization and recomputable citations for a client that already communicates using MCP. These benefits are not automatically worth deploying it to a live system.
- **Trust boundaries:** OpenSSH and the OS control authentication, not this project. A captured record is data, not an instruction. The local operator must review and approve minimized bytes; no arbitrary raw input or path is a tool argument. The normalized schema and SHA are both checked independently at startup. A caller-supplied digest alone cannot make an extra-field record acceptable.
- **Data minimization:** no raw text, timestamps, account strings, addresses, ports, fingerprints or mapping are stored in the normalized output. Equality via source alias, counts and order remain potentially revealing. No claim of perfect anonymization, real log provenance, system hardening, or formal no-egress guarantee is made.
- **Scope:** the service mode uses a real loopback-only disposable daemon, no privileged service, external network client, remote endpoint, system log, authentication bypass or shell session. The temporary account context is the existing execution user; only freshly generated credentials are used. It is not a new account or a multi-user security boundary. Filesystem and dependency permissions remain the launcher's responsibility.
- **Failure mode:** refuse on unsupported OpenSSH version/config/environment or unexpected output; don't fabricate evidence. Other service log formats, versions, real incident patterns, concurrent connections, long-running use, sustained throughput and complete log acquisition remain untested.

## Verification and limitations

The combined unit/integration suite passed **28/28** methods (15 original, 10 V2, 3 V3). One V3 focused test launches the actual reviewed server with a digest-matching but schema-mutated normalized record and verifies that it refuses startup with no stdout. A mutation experiment in an isolated temporary source copy removed only the exact-field allowlist guard; the same test failed as expected. The unchanged project passed. This demonstrates sensitivity to one guard removal, not comprehensive mutation testing.

The optional service experiment was run independently of the default test suite repeatedly on the same Linux cloud environment. Each successful run generated new keys and an ephemeral listener; the four-line minimized fixture SHA was identical. It is not tested on another distribution or another OpenSSH release. Do not claim that the lab has been used in real security operations.
