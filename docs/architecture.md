# Deadhand architecture

## 1. Design axis

The system is split by **who must be trusted to decide**.

- **Deterministic core (Rust)** decides facts: what was observed, whether a signal repeated, whether a callback arrived, whether an invariant held, how a finding scores, whether a chain is reachable.
- **Cloud LLM** decides direction: which surface to explore, which hypothesis to pursue, how to explain a validated finding. It sees compact digests, deltas and snippets — never raw response bodies.

This is why a normal engagement does one LLM call per specialist decision instead of one per payload.

## 2. Engagement phases

```
ScopeGuard → Recon → Discovery → Credentials → IDOR → Surface → Hypothesis
           → Exploit (fuzz/race/FSM) → Validate → Browser → Triage → Report
```

| Phase | Deterministic work | LLM work |
|---|---|---|
| Scope | Parse scope, resolve target, reject private/metadata addresses | none |
| Recon | HTTP probe, DNS, TCP connect scan, SWC AST, HTML forms/links/scripts, secret scan | choose next surface action |
| Discovery | Probe a bounded wordlist, diff against a random 404 baseline, record unlinked endpoints | none |
| Credentials | Try default credential pairs on login forms, capture token/session, replay twice | none |
| IDOR | Group numeric object paths, fetch objects without auth, require distinct sensitive bodies and a 404 control | none |
| Surface | Materialize route/form leads into endpoint rows | none |
| Hypothesis | Build coverage matrix endpoint × class from parameter names/locations | prioritize hypotheses |
| Exploit | Differential micro-fuzz, race, FSM, OOB | interpret deltas, refine a payload, propose a chain step |
| Validate | Independent oracle, two runs for non-OOB, OOB correlation | none |
| Browser | Chrome/CDP loads the reflected XSS payload and observes execution | none |
| Triage | CVSS, dedupe key, capability edges, Dijkstra/k-shortest chains | narrative and prioritization |
| Report | Markdown/HTML/JSON/SARIF, case files, evidence redaction | executive narrative |

## 3. Data flow

```
HTTP response ──► dh-distill ──► structural summary + anomaly snippet + simhash
                     │
AST/HTML ──► dh-recon ──► leads (route/param/sink/taint/secret)
                     │
discovery wordlist ──► unlinked endpoints
login forms ──► default-credential oracle ──► session/token
numeric object paths ──► IDOR/BOLA oracle
endpoints + params ──► probe matrix (deterministic)
                     │
dh-fuzz ──► baseline, payload variants, delta matrix
                     │
dh-verify ──► oracle verdict (validated/rejected) ──► finding + evidence
                     │
browser/CDP ──► XSS execution evidence
dh-graph ──► capabilities/edges ──► candidate chains
                     │
dh-report ──► case files + engagement report
                     │
dh-store/SQLite + events.jsonl (resume, audit, panel)
```

## 4. Fuzz engine

`dh-fuzz` sends a complete matrix, not single payloads.

- Baseline: N samples with a benign control value, median/MAD for length and time, simhash.
- Payload grammar per class: SQL boolean pairs, SQL errors, time delays, XSS contexts with a nonce marker, traversal, SSTI arithmetic, command separators, OOB URL templates, redirects, SSRF.
- Every trial is interleaved with a control request; control drift is recorded.
- Per-variant measurements: status, length z-score, timing z-score, simhash distance, reflection context (script/attribute/URL/text), error signature, header delta, repeatability.
- Pair differential for SQL boolean: true/false median length, status and similarity.
- Strong signals get evidence transcripts; the LLM gets a compact report (top five signals) and the tool returns one JSON object.

## 5. Oracle policy

A signal is not a finding. The oracle is class-specific and independent:

- Non-OOB classes require the same signal in two independent probe runs.
- Repetition >= 3/5 is required except for `boolean_differential` (two independent runs) and `oob_hit`.
- XSS requires HTML content type, a reflection in an executable context, and no blocking CSP.
- Command injection requires a correlated OOB hit; echoed markers are not enough.
- SSRF requires the callback token to arrive with the expected token.
- Secret exposure requires two identical fetches and produces a replay credential used by later probes.
- Default credentials require two successful logins issuing the same token/session.
- IDOR/BOLA requires at least two unauthenticated objects with distinct bodies containing sensitive fields, plus a non-existent control returning 404.
- XSS execution is loaded in Chrome/CDP; a true `window.__dh_xss === 1` upgrades confidence to 0.99 and stores browser-execution evidence.

## 6. Out-of-band service

`dh-verify::OobServer` embeds an HTTP listener in the binary.

- 128-bit tokens map to engagement, probe and payload variant.
- `arm()` returns `{token, url, dns_name}`; `wait()` returns the correlated hit.
- `advertised_host` chooses the address the target must call (`127.0.0.1`, `host.docker.internal`, LAN IP).
- HTTP OOB is implemented. DNS OOB is planned: a UDP listener on 5353/53 plus optional NS delegation for real targets.

## 6.1 Discovery

A bounded wordlist (admin panels, API roots, debug/config/metrics, backups, GraphQL,
common files) is fetched concurrently through the same ScopeGuard. A random
non-existent path supplies the 404 baseline; an endpoint is recorded only when the
status differs or the length/SimHash distance is meaningful. Discovered endpoints are
then available to the credential, IDOR, exposure and fuzz stages.

## 6.2 Access control

The credentials oracle tries a small default-pair list on detected login endpoints,
accepts only a token/session or an explicit success page, and repeats the successful
pair. Session headers are replayed on admin-scoped probes.

The IDOR oracle groups numeric paths (`/api/users/{id}`), reads at least two concrete
objects without authentication, requires JSON bodies with distinct hashes and sensitive
fields, and requires a far-away object ID to return 404. The witness contains every
transcript.

## 7. Race engine

`dh-race` supports two release mechanisms:

- **H1 last-byte synchronization**: N TCP connections, each request sent except its final byte, a barrier, then final bytes released in a tight loop.
- **H2 single-packet multiplexing**: one h2c connection; HEADERS + DATA (body minus last byte) for each stream, then all final END_STREAM DATA frames concatenated and written together.

The oracle snapshots a state endpoint before and after, checks a typed invariant (`coupon_uses<=1`, `balance>=0`, `orders<=N`) and produces a witness. A validated race finding carries the full per-trial report, including status counts and jitter.

## 8. FSM engine

`dh-fsm` runs a bounded permutation of actions from a JSON model:

- states and transitions are declared;
- illegal transitions are still executed (that is how logic bugs are found);
- after each action the state endpoint is fetched and every invariant is evaluated;
- a violation yields the invariant, the witness sequence and the observed state;
- violations are deduplicated by invariant name.

## 9. Graph and chains

`dh-graph` materializes assets, endpoints, secrets, principals, capabilities and edges (reaches, leaks secret, grants principal, executes, uploads, transitions). Each edge has a confidence, required capability bitset, granted capability bitset and cost.

Dijkstra runs over `(node, capability_bitset)` states, so a path cannot use an edge whose precondition is not satisfied. Shortest paths to `rce`, `admin`, `data_read`, `file_read`, `xss` and `ssrf` become candidate chains. Validated findings add edges; a leaked admin token can grant `ADMIN`, making an authenticated command-injection endpoint reachable.

## 10. Storage and resume

`deadhand-data/engagements/<id>/` contains:

- `deadhand.db` — WAL SQLite with assets, endpoints, leads, probe runs, findings, evidence, chains, messages, approvals, work items, budgets;
- `events.jsonl` — append-only event log (one JSON object per line);
- `evidence/` — raw transcripts, race reports, exposure bodies, crash inputs later;
- `reports/` — MD/HTML/JSON/SARIF and per-finding case files.

Agent messages and tool events are persisted as they happen, so a crashed run can be inspected and resumed.

## 11. Security controls

- Scope enforcement at every tool boundary, including resolved IPs (rebinding check).
- Metadata/link-local blocking.
- Command checker: destructive patterns denied, remote shells/credential dumping require approval.
- Native fuzz isolated to local/scope targets, resource caps (roadmap).
- Evidence redaction for headers, cookies, JWTs, AWS keys, private keys and JSON secret fields.
- Budget caps: tokens, USD, wall clock, requests, steps.

## 12. Extension points

- New vulnerability class: add payload grammar in `dh-fuzz::payloads`, signal mapping in `dh-fuzz`, oracle acceptance in `dh-verify::oracle`, and a skill playbook.
- New tool: implement `dh_tools::Tool`, register it in `registry.rs`, and add it to an agent allowlist.
- New report format: add a renderer in `dh-report::render`.
- New graph edge: extend `EdgeKind`, `CapSet`, and the builder in `dh-graph`.
- New benchmark: wrap a target in `fixtures/` and add a runner under `bench/` (roadmap).
