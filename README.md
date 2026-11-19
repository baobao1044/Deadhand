# Deadhand

Native Rust control plane for autonomous, evidence-backed security audits.

Deadhand combines the two ideas that matter from modern agentic pentesting:

- **XBOW**: a finding is only real when it has been reproduced. Every confirmed finding carries a working proof, the request/response evidence, and a deterministic oracle verdict.
- **RedAmon**: recon → exploitation → validation → graph intelligence → reporting, with a persistent attack-surface graph and a coverage-driven work queue.

The implementation is deliberately **deterministic-first**. Rust owns parsing, fuzzing, differential measurement, out-of-band correlation, race execution, constraint checks, graph search and scoring. The cloud LLM is used only for strategic work: planning, payload creativity, triage narrative and writing. It never reads raw multi-megabyte bodies and it never decides whether a finding is valid.

## Status

A working vertical slice is implemented and exercised end-to-end against the bundled `vulnlab` fixture:

| Metric | Result |
|---|---|
| Validated findings | 9 |
| Distinct classes | SQLi, XSS, SSRF, command injection, path traversal, secret exposure, race condition, default credentials, IDOR |
| False positives on control endpoints | 0 |
| Unlinked endpoints discovered | 18 |
| XSS confirmed by Chrome execution | 1 |
| Attack chains | 6 (including `unauth → leaked admin token → admin → RCE`) |
| HTTP/2 race | 20 multiplexed streams, final DATA frames released together, `coupon_uses=20` |
| FSM exploration | 39 sequences, two invariant violations with witnesses |
| Reports | Markdown, self-contained HTML, JSON, SARIF 2.1.0 + 9 per-finding case files |
| Native panel | egui control panel over an engagement database |

`scripts/acceptance.sh` reruns the whole acceptance suite.

## Architecture

```
┌──────────────────── Deadhand Panel (egui) ────────────────────┐
│ Overview │ Probes │ Findings │ Surface │ Chains │ Events      │
│ live reload · evidence inspector · severity summary           │
└──────────────────────────────┬────────────────────────────────┘
                               │ reads SQLite
┌──────────────────────────────▼────────────────────────────────┐
│ Orchestrator                                                   │
│  recon → materialize leads → exposure → probes → race →        │
│  FSM (CLI) → graph → chains → SARIF/HTML/JSON/MD → panel       │
└───┬──────────┬───────────┬───────────┬───────────┬────────────┘
    │          │           │           │           │
 dh-recon   dh-fuzz     dh-verify    dh-race     dh-fsm
 SWC AST    differential oracles +    HTTP/1.1 &  permutation +
 + HTML     micro-fuzz   OOB HTTP     HTTP/2      invariants
    │          │           │           │           │
    └──────────┴───────────┴───────────┴───────────┘
        dh-store (SQLite + append-only event log)
        dh-graph (state graph + capability search)
        dh-report (MD/HTML/JSON/SARIF)
```

The LLM layer is intentionally outside the deterministic core:

```
cloud LLM (OpenAI-compatible)  →  Director, payload ideas, triage narrative, harness/code fix (later)
Rust deterministic core        →  everything that must be measured, reproduced or scored
```

## Repository layout

| Crate | Responsibility |
|---|---|
| `dh-core` | Domain types, scope guard, budget, config, CVSS 3.1, OOB contracts |
| `dh-store` | SQLite schema, event log, findings, evidence, sessions, work queue, chains |
| `dh-exec` | Native process executor, capability detection, destructive-command policy, rate limiting |
| `dh-distill` | Structural response reduction, entropy/simhash, error signatures, redaction |
| `dh-llm` | OpenAI-compatible client (streaming SSE, tool calls, JSON fallback), context compaction, mock |
| `dh-tools` | Tool registry: HTTP, DNS, TCP scan, shell, recon/AST, graph, parameter fuzzing |
| `dh-agent` | Thin ReAct loop with budgets, tool schemas, approval events and persistence |
| `dh-orchestrator` | Engagement phases, lead materialization, exposure replay, probe matrix, race, reporting |
| `dh-recon` | SWC JavaScript/TypeScript AST + HTML extraction: routes, params, sinks, taint flows, secrets |
| `dh-graph` | State-transition graph, capability bitsets, Dijkstra/k-shortest chain candidates |
| `dh-fuzz` | Differential micro-fuzzing engine: baseline, payload grammars, delta matrix, repeatability |
| `dh-verify` | Deterministic oracles, embedded OOB HTTP interaction server, secret exposure oracle |
| `dh-race` | Last-byte synchronization (HTTP/1.1) and minimal HTTP/2 single-packet multiplexing |
| `dh-fsm` | Bounded FSM permutation engine with JSON-path invariants and witnesses |
| `dh-report` | Case files and engagement reports in MD/HTML/JSON/SARIF |
| `dh-ui` | Native egui control panel |
| `deadhand` | CLI binary: `doctor`, `run`, `panel`, `report`, `race`, `fsm` |
| `fixtures/vulnlab` | Deliberately vulnerable local lab (bound to 127.0.0.1 only) |

## Quick start (Windows)

The repository ships a helper that puts the installed Rust toolchain and the WinLibs MinGW/LLVM toolchain on `PATH`:

```bash
scripts/with-toolchain.sh cargo build --release
```

Terminal 1 — local lab:

```bash
./target/release/vulnlab.exe
```

Terminal 2 — run an engagement without an API key, using the deterministic mock planner:

```bash
./target/release/deadhand.exe run \
  --target http://127.0.0.1:8088 \
  --mode auto \
  --llm mock
```

Open the panel:

```bash
./target/release/deadhand.exe panel
```

The panel forces the DX12 backend on Windows because some hybrid-GPU Vulkan/GL surfaces render blank.

Chrome or Edge is auto-detected for browser execution checks. Set `DEADHAND_CHROME=/path/to/chrome` to override; `deadhand doctor` reports the browser it found.

## Real engagement (cloud LLM)

Set an OpenAI-compatible endpoint and key:

```bash
export DEADHAND_API_KEY=...
./target/debug/deadhand.exe run --target https://target.example --mode supervised
```

`deadhand.toml` controls the endpoint, model, scope behavior, budgets and probe limits. The model is only called for planning/narrative; probe execution and validation stay local.

## Commands

| Command | Purpose |
|---|---|
| `deadhand doctor [--json]` | Check config, API key presence, shell and native tool availability |
| `deadhand run --target URL [--scope ENTRY]... [--mode auto\|supervised\|readonly] [--llm openai\|mock]` | Full engagement: recon, exposure, differential probes, race, graph, chains, reports |
| `deadhand panel [--db PATH]` | Native control panel; defaults to the latest engagement |
| `deadhand report --db PATH [--out DIR]` | Regenerate MD/HTML/JSON/SARIF and case files |
| `deadhand race --url URL --body BODY --state-url URL --reset-url URL --invariant EXPR [--mode h1\|h2]` | Last-byte synchronized race with a state invariant |
| `deadhand fsm --model fixtures/fsm/cart.json [--base URL]` | Bounded FSM permutation + invariant exploration |

### Race example

```bash
deadhand race \
  --url http://127.0.0.1:8088/checkout \
  --body "coupon=SAVE10&qty=1" \
  --header "content-type: application/x-www-form-urlencoded" \
  --state-url http://127.0.0.1:8088/checkout/state \
  --reset-url http://127.0.0.1:8088/checkout/reset \
  --invariant "coupon_uses<=1" \
  --connections 20 --trials 5 --mode h2
```

H2 mode opens one cleartext h2c connection, sends the complete HEADERS and most of the body as DATA frames for every stream, then releases all final END_STREAM DATA frames in one write. The fixture observes 20 simultaneous coupon redemptions; jitter in the test run was single-digit microseconds at the client write.

## What “validated” means

Every finding must pass an independent evaluator. The deterministic oracle decides, not the LLM.

| Class | Oracle |
|---|---|
| SQL injection | SQL error signature, boolean 2×2 differential, or reproducible timing delay |
| XSS | Marker reflection in an **executable HTML context**, HTML content type, and no blocking CSP |
| SSRF / blind RCE | Correlated OOB HTTP callback token, one hit is sufficient |
| Command injection | Correlated OOB callback (command output markers alone are not enough) |
| Path traversal | File-content marker (`root:x:`, `win.ini` sections) reproduced |
| SSTI | Arithmetic marker rendered (`{{7*7}}` → `49`) |
| Open redirect | `Location` header reaches a canary host |
| Secret exposure | Two fetches return the same key/value; credential replay demonstrates impact |
| Default credentials | Login succeeds with a default pair and issues a token/session; replayed twice |
| IDOR / BOLA | Two or more unauthenticated objects with distinct sensitive bodies; non-existent control returns 404 |
| XSS execution | Chrome/CDP loads the reflected payload and observes `window.__dh_xss === 1` |
| Race condition | State invariant violated under concurrent release with sequential control |
| Business logic / FSM | JSON-path invariant violation with a witness sequence |

Non-OOB oracles are run **twice**; both runs must agree. That is the main defense against false positives. JSON-reflected XSS is explicitly rejected because the response is not executable HTML.

## Findings on the fixture

| Class | Endpoint | Evidence |
|---|---|---|
| SQL injection | `GET /search?q=` | SQLite error signature, repeatable |
| Reflected XSS | `GET /profile?name=` | Marker reflected in script context |
| SSRF | `GET /fetch?url=` | OOB HTTP callback |
| Command injection | `GET /admin/export?file=` (replayed admin token) | OOB HTTP callback |
| Path traversal | `GET /admin/export?file=` | `win.ini` content marker |
| Secret exposure | `GET /api/debug/env` | `ADMIN_TOKEN` disclosed, replayed as `X-Admin-Token` |
| Default credentials | `POST /login` | `admin/admin` issues an admin token |
| IDOR / BOLA | `GET /api/users/{id}` | 3 objects readable without authentication |
| Race condition | `POST /checkout` (coupon) | `coupon_uses=20 > 1` under H2 single-packet release |

The graph then produces the chain:

```
anonymous → GET /api/debug/env → leaked ADMIN_TOKEN → admin
          → GET /admin/export → RCE
```

## Configuration

See `deadhand.toml`. Highlights:

```toml
[llm]
base_url = "https://api.deepseek.com/v1"
model = "deepseek-chat"
api_key_env = "DEADHAND_API_KEY"

[fuzz]
concurrency = 16
trials = 5
max_probes_per_run = 40
oob_wait_ms = 3000

[race]
mode = "h2"          # h2c single-packet; h1 is last-byte sync fallback
connections = 20
trials = 10

[oob]
http_bind = "0.0.0.0:8880"
advertised_host = "127.0.0.1"
```

## Safety and scope

- `ScopeGuard` checks every network operation at the tool boundary: host/port allowlist, resolved-IP validation, metadata/link-local blocking, DNS-rebinding check.
- Destructive shell patterns are denied; sensitive commands require approval in supervised mode.
- Findings and evidence live under `deadhand-data/engagements/<id>/`; evidence previews are redacted before reports.
- The fixture binds to `127.0.0.1` only and is intentionally vulnerable. Never expose it.

## Testing

```bash
scripts/with-toolchain.sh cargo fmt --all --check
scripts/with-toolchain.sh cargo clippy --workspace --all-targets -- -D warnings
scripts/with-toolchain.sh cargo test --workspace
scripts/acceptance.sh
```

`acceptance.sh` starts `vulnlab`, runs the full pipeline, asserts 9 validated findings (including default credentials and IDOR), checks 0 false positives on control endpoints, runs the H2 race, runs the FSM model, and validates report output.

## Roadmap

Implemented: deterministic recon, leads, graph chains, differential fuzzing, HTTP OOB, secret replay, validated findings, H2 single-packet race, FSM invariants, reports, native panel.

Next:

- Embedded DNS OOB listener (HTTP OOB is implemented; DNS needs port 53 or NS delegation for real targets).
- More classes: JWT none/weak-secret, file upload, XXE, GraphQL, host-header/cache attacks.
- Native LibAFL harness generation and crash triage for local binaries.
- Z3/JS→SMT constraint solving for rare branches.
- XBOW validation benchmark harness (104 challenges) and pass-rate scoring.
- CodeFix agent and MCP/REST integration.

## Authorized use

Deadhand is a security testing tool. Use it only against systems you own or have explicit authorization to test, inside the scope you configure. The scope guard is a safety rail, not a substitute for authorization.
