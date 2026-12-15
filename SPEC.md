# Production Specification: Sandboxed Inkling Agent Environment

## Purpose and Scope

This specification defines a production-grade, vendor-independent coding-agent environment built around LianYaoHu (炼妖壶), a deny-default macOS Seatbelt sandbox. The goal is to run our own RL pipeline, our own Inkling harness, and our own agent (Inkling 2 Mini plus harness adapter) inside an isolated perimeter, without depending on any vendor coding agent or vendor account.

Running locally without isolation is acceptable as a developer fallback, but the sandboxed environment is the production standard because filesystem, network, process, and credential boundaries are enforced by the operating system rather than by prompt compliance or trust.

Production-grade means tests, CI, logging, recovery, resource limits, and acceptance numbers — proven by criteria, not argument. Every section below ends with a binary **Done when** checklist. Every design choice is either settled in this document or explicitly marked `[pick]` with concrete options and a recommended default.

---

## 1. Threat Model

### 1.1 Trust Boundary and Assets

The Seatbelt perimeter is the hard security boundary. Everything inside the sandbox — the agent, the workspace repository, tool outputs, build scripts, and external text fetched into context — is treated as untrusted. Everything outside the sandbox — host credentials, personal files under `$HOME`, browser data, system sockets, raw API keys, and the host network stack — is protected.

### 1.2 Threats the Sandbox Must Stop

| Threat | Failure Mode | Required Containment |
| :--- | :--- | :--- |
| Key theft via reads | Agent or malicious repo script reads `~/.ssh`, cloud credentials, browser data, Keychain, or `.env` files and leaks them into prompts, logs, or outbound calls. | Default-deny `$HOME` reads; workspace-only read allowlist; hard-deny credential directories, browser profiles, and key/env file patterns; raw keys never enter the sandbox. |
| Prompt injection | Untrusted code, comments, tests, or tool output hijack the model into running destructive shell commands outside the workspace, exfiltrating files, or modifying host config. | Least-privilege filesystem writes (workspace + per-run scratch only); no direct internet access; no access to host dotfiles, shell profiles, or credentials; destructive/privileged syscalls denied. |
| Runaway commands | Infinite loops, fork bombs, runaway compilers, or disk-filling scripts hang the run or destabilize the host. | Per-command wall-clock timeout, per-run total timeout, process-group kill on expiry, CPU/memory/disk limits, and bounded process count. |
| Network exfiltration | Compromised command opens direct outbound TCP/UDP connections, tunnels data over DNS, or abuses macOS system sockets. | Deny-default networking; loopback (`127.0.0.1` / `::1`) only; system sockets denied; outbound traffic allowed only through an explicit host-side proxy allowlist (`BaoLianDeng` mixed/SOCKS port). |
| Fork bombs and FD exhaustion | Flapping proxy or transient network faults trigger lockstep retry storms that leak sockets, hit `EMFILE`, and crash unrelated processes. | Hard per-origin socket/FD cap (8, from `resilient-agent-client`) and global cap, strict timeouts on every request, decorrelated-jitter retry budget, per-origin circuit breaker rejecting load at zero socket cost while Open, and telemetry isolation. |

### 1.3 Read and Write Tightening

Current LianYaoHu rules allow reads across all of `$HOME` and writes across `$HOME`. Read access to all of `$HOME` is too broad because secrets live in readable files. Production rules tighten the profile as follows:

- **Default policy**: deny all filesystem reads, writes, network operations, and system sockets unless explicitly allowed.
- **Allowed reads**: strictly the explicit workspace directory for the run, the per-run scratch directory, and minimal read-only OS/runtime/toolchain paths required to execute builds and tests (system shared libraries, language runtimes, compiler toolchains, git). No blanket `$HOME` read rule.
- **Hard-denied paths (always denied, even if symlinked or nested under workspace)**: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, browser profile/data directories (Chrome, Safari, Firefox, Arc, Brave), macOS Keychain directories, host timezone and identity files, and any file matching `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, or `id_ed25519*`.
- **Allowed writes**: strictly the explicit workspace directory and the per-run scratch/temp directory. Host dotfiles, shell startup files, LaunchAgents, and parent directories outside the workspace are unwritable.
- **Explicitly out of scope**: account bans. Bans are account-level and invisible to a local sandbox. Owning the chain (my sandbox, my harness, open model) is what removes ban risk.

### 1.4 Decisions

- **Settled**: `$HOME` blanket read/write access is removed; workspace-only + minimal runtime reads with explicit credential and browser-data hard-denies is mandatory.
- **Settled**: Symlink traversal out of the workspace is blocked by canonical path resolution.
- `[pick]` **Workspace snapshot mode**: run directly on a dedicated git worktree inside the workspace root (recommended default) vs. copy-on-write APFS clone per run.

### Done when

- [ ] An automated escape-attempt suite inside LianYaoHu confirms reading `~/.ssh`, `~/.aws`, browser data, macOS Keychain, host identity files, and a planted `.env` file all fail with permission denied and every refusal is logged.
- [ ] An automated negative test confirms writing outside the workspace and scratch directory fails with permission denied.
- [ ] An automated negative test confirms direct non-loopback TCP, UDP, DNS, and macOS system socket connections fail closed, while loopback proxy traffic succeeds.
- [ ] An automated runaway-command and fork-bomb test (infinite loop + attempting to spawn 100 processes) terminates within the configured limit and leaves zero orphan processes.
- [ ] A flapping-proxy fault-injection test proves open FDs stay within the cap (8 per origin) and zero `EMFILE` errors occur.

---

## 2. Architecture

The system is strictly separated into four layers. Each layer has a written interface (inputs, outputs, errors) and can be replaced without touching the others.

### 2.1 Layers

1. **Sandbox (LianYaoHu)** — The boundary. macOS Seatbelt, deny-default. Guards the perimeter (filesystem, sockets, network, process group); does not care what runs inside.
2. **Harness (Inkling Harness)** — The shell. Owns tool-call dispatch and schema validation, retries with decorrelated jitter and exponential backoff, sensors (**compile, behaviour, style — always all three, in order**, short-circuiting on first failure), per-origin circuit breaker, connection pool with FD cap (8), concurrency semaphore, telemetry isolation, and structured event logging.
3. **Agent (Inkling 2 Mini + Adapter)** — The brain. Inkling 2 Mini + harness adapter (e.g., Pi-adapter / LoRA) + versioned prompt/policy bundle. Later: offline RL (GRPO with verifiable rewards from the sensors) improves the adapter first, weights second. Produces structured turn responses and tool requests; has zero direct OS or network privileges outside the harness.
4. **Frontend** — Installed after the agent runs inside. Talks only to the harness over loopback, never to the model directly and never executing workspace code directly. Launches and cancels runs, streams live harness/sensor/breaker status, renders trajectories and combined score-plus-cost reports, and presents the human RSI approval queue.

### 2.2 Interfaces Between Layers

| Boundary | Inputs | Outputs | Errors |
| :--- | :--- | :--- | :--- |
| Sandbox ↔ Harness | Workspace path, per-run scratch path, sanitized env (no raw keys), loopback proxy address, resource limits. | Structured exit code, signal status, append-only JSONL event stream. | Permission denied, timeout/SIGKILL, process-limit exceeded, socket denied. |
| Harness ↔ Agent | Anthropic-compatible Messages payload, tool schemas, remaining token/cost budget over loopback HTTP. | Assistant text, structured tool calls, token counts (input, cached, output), server timing. | Timeout, HTTP 4xx/5xx, malformed tool call, budget exhausted, breaker open. |
| Harness ↔ Network Egress | Outbound HTTP(S) requests on loopback routed through `resilient-agent-client` pool and host proxy (`BaoLianDeng` / KeyShield proxy). | Upstream response stream with host-injected auth headers for allowlisted origins. | `ECONNREFUSED`, TCP RST, connect/read/total timeout, retry-budget exhausted, circuit breaker Open. |
| Frontend ↔ Harness | Loopback API requests: start run, cancel run, rollback bundle, approve/reject RSI candidate, query runs/trajectories/metrics. | Live event stream, redacted JSONL trajectories, score/cost/latency/failure reports, active bundle manifest. | Invalid request, run not found, read-only policy violation, harness unavailable. |

### 2.3 Ordered Sensor Pipeline Contract

Every code-producing turn passes through all three harness sensors in strict order:

1. **Compile sensor**: syntax, typecheck, and build verification. If compile fails, behaviour and style do not run; the structured failure is returned to the agent.
2. **Behaviour sensor**: unit, integration, and task verifier execution. Runs only when compile passes. If behaviour fails, style does not run.
3. **Style sensor**: formatter and lint checks. Runs only when compile and behaviour pass.

The order is immutable across all tasks, harnesses, and RL rollouts.

### 2.4 Decisions

- **Settled**: Sensor execution order is always compile → behaviour → style with strict short-circuiting.
- **Settled**: Frontend talks only to the harness, never to the model directly.
- **Settled**: Claude (baseline) and Inkling 2 Mini (target) use the same Harness ↔ Agent Messages/tool-call contract.
- `[pick]` **Frontend surface**: local loopback web UI (recommended default) vs. TUI.
- `[pick]` **Inkling 2 Mini inference serving**: local `llama-server` on loopback vs. remote Tinker Anthropic-compatible route via loopback proxy vs. dual-mode behind one loopback provider contract (recommended default).

### Done when

- [ ] Each of the four layers has a written, versioned interface contract (inputs, outputs, errors) verified by automated contract tests.
- [ ] Swapping the agent between Claude and Inkling 2 Mini requires changing only the agent/provider configuration, with zero edits to the Seatbelt profile, sensor pipeline, or frontend.
- [ ] An automated harness test proves compile failure short-circuits behaviour and style, and behaviour failure short-circuits style.
- [ ] An automated test confirms the frontend talks only to the harness loopback API and never contacts the model or executes workspace files directly.

---

## 3. Production Criteria

### 3.1 Tests and CI

- **Four test tiers**: unit tests (tool dispatch, sensor order, retry budget, circuit breaker, redaction, versioning), layer-contract tests, sandbox escape-attempt suite (Section 1 threats), and resilience/soak tests (flapping-proxy fault injection and 24-agent concurrency queue replay).
- **CI gate**: CI runs all test tiers on every push across a macOS runner (Seatbelt profile + escape-attempt suite) and a harness runner (unit, contract, redaction, schema). Push/merge to `main` is allowed only on green.

### 3.2 Structured Logging

- Every tool call, sensor result, circuit-breaker transition, FD sample, token/cost measurement, and failure is recorded as an append-only structured JSONL event (the RSI loop consumes these directly).
- A mandatory redaction filter scrubs secret patterns and host-specific identifiers before any event is written to disk.

### 3.3 Failure Recovery

- **Clean restart**: killing the agent or harness mid-task restarts cleanly with no state loss beyond the current task; durable step checkpoints prevent replaying completed non-idempotent steps.
- **Process-group teardown**: every command runs in its own process group; timeout, cancellation, or crash terminates the entire group with zero orphan children.
- **Circuit breaker recovery**: per-origin Closed / Open / Half-Open state machine opens on repeated failure and half-opens after cooldown (~618 ms reference recovery in local fault-injection tests; configurable jittered cooldown in production) with a single probe.
- **Bounded requeue**: transient job failures follow the 3-requeue rule (maximum 3 attempts before terminal failure with diagnostics).

### 3.4 Resource Limits

| Control | Production Limit |
| :--- | :--- |
| Per-origin socket / FD cap | Hard cap of 8 sockets per origin (from `resilient-agent-client`) plus global pool cap; timed-out or errored sockets destroyed immediately, never returned to pool. |
| Per-request timeout | Strict connect, read, and total timeouts on every outbound request. |
| Retry policy | Decorrelated-jitter exponential backoff (250 ms base, 30 s cap) with sliding-window budget (at most 10 retries per origin per 60 s); idempotent-only retries; fail fast on exhaustion. |
| Circuit breaker | Trips to Open after 5 consecutive underlying network errors (RST, `ECONNREFUSED`, timeout); rejects work locally at zero socket cost while Open; single probe in Half-Open. |
| Telemetry isolation | Interactive RPCs and background telemetry run on isolated channels; background telemetry freezes while any breaker is Open. |
| Concurrency semaphore | Bounded concurrency semaphore so 24 agents queue cleanly and never stampede the proxy or FD table. |
| Token / cost budget | Explicit per-task token and USD cost ceiling; harness aborts cleanly when budget is reached. |
| Command compute limits | Per-command wall-clock timeout, per-run wall-clock cap, CPU/memory/disk limits, and max subprocess cap. |

### 3.5 Versioning and Rollback

- **Semantic versioning and changelog**: every release bundle carries a semantic version, changelog entry, and immutable manifest pinning Seatbelt profile, harness, Inkling 2 Mini weights, adapter checkpoint, prompt/policy config, and task-set version.
- **One-command rollback**: reverting to the previous adapter or harness bundle executes in a single atomic command without editing code or losing logs.

### 3.6 Secrets Management

- Keys are delivered strictly through a KeyShield-style controlled channel outside the sandbox boundary.
- Raw keys never appear in `.env` files inside the sandbox, never enter the repo, never enter sandbox environment variables, and never appear in trajectory logs.
- The host-side loopback proxy fetches credentials from the local vault and injects auth headers only for allowlisted origins.

### 3.7 Decisions

- **Settled**: Secrets are exclusively delivered via a KeyShield-style controlled channel; zero raw keys inside the sandbox or repo.
- **Settled**: FD cap starts at 8 per origin, 24-agent concurrency semaphore prevents stampedes, and per-task token/cost budgets are enforced by the harness.
- `[pick]` **Default per-command / per-run timeout**: 120 s per command / 20 min per task run (recommended default) vs. task-type-specific tiers.

### Done when

- [ ] Killing the agent mid-task, cutting the proxy, and feeding a malicious prompt each produce a logged, bounded failure — never a hang, never a leak, never a silent success.
- [ ] CI runs unit, integration/contract, and escape-attempt suites on every push and blocks merge on any red check.
- [ ] A 24-agent concurrency + proxy-flap soak test proves agents queue cleanly under the semaphore, FDs stay within the cap, and the breaker opens and recovers cleanly.
- [ ] A live rollback drill restores the previous harness/adapter bundle in one command with zero log loss.
- [ ] A canary secret test confirms zero raw keys exist inside the sandbox environment/filesystem and zero secrets appear in JSONL logs.

---

## 4. Acceptance

### 4.1 Fixed Task Set and Baseline Delta

- Run the exact same versioned, fixed, held-out task set inside the tightened LianYaoHu sandbox for both the baseline (Claude) and our target agent (Inkling 2 Mini + adapter).
- Every task verifier is validated before inclusion: reference solution passes, no-op fails, known-wrong solution fails, and reference replay is deterministic.
- Baseline runs first (Claude inside the sandbox); target runs second on the same tasks (with alternating order for paired bundle comparisons). The delta is the report.

### 4.2 Joint Reporting and Public Trajectories

- **No single vanity metric**: score, cost, latency, and failure list are always reported together in one artifact.
- **Required fields**: overall pass rate, per-task pass/fail verdict, per-sensor breakdown (compile, behaviour, style), input/cached/output tokens, USD cost, p50/p95 wall-clock latency, and explicit categorized failure counts (sandbox denial, tool error, compile, behaviour, style, timeout, breaker/infra fault, wrong final state). Zero failures may be dropped from the denominator.
- **Public trajectories**: full redacted JSONL trajectories are published alongside every acceptance report and tied to the exact pinned bundle manifest.

### 4.3 Decisions

- **Settled**: One command reproduces the full acceptance run and prints score, cost, latency, and failure list.
- **Settled**: Trajectories are public and redacted; failures are counted alongside successes.
- `[pick]` **Initial benchmark task set**: fixed subset of Terminal-Bench 2.1 plus repo-specific smoke tasks (recommended default) vs. custom-only task suite.
- `[pick]` **Minimum held-out task count for release sign-off**: 20 tasks (recommended default) vs. 50 tasks.

### Done when

- [ ] One command reproduces the acceptance run inside the sandbox and prints score, cost, latency, and the categorized failure list.
- [ ] Both Claude (baseline) and Inkling 2 Mini + adapter have completed the same fixed task set inside LianYaoHu and the paired delta report is checked in.
- [ ] Redacted JSONL trajectories for every pass and failure are public and verified free of secrets.

---

## 5. RSI Loop

### 5.1 Non-Negotiable Safety Invariant

**The public system never self-modifies live.** RSI is strictly lab-only until acceptance numbers justify promoting a new versioned bundle. Production runs execute against a read-only pinned bundle; no live process may edit prompts, policies, Seatbelt rules, or adapter weights.

### 5.2 Offline Loop Stages

Every RSI cycle executes in strict order:

1. **Failure logs**: ingest structured, redacted JSONL failure logs and sensor results from sandboxed runs.
2. **Classify**: bucket failures by root cause (compile, behaviour, style, tool-use, timeout, sandbox boundary, or breaker/infra) and filter tasks with validated verifiers.
3. **One change**: make exactly **one** atomic change per cycle (adapter, prompt, or harness — adapter changes before weight changes). Never bundle unrelated changes.
4. **Re-run**: re-run the same fixed held-out task set inside LianYaoHu paired against the active bundle; require zero regressions on previously passing tasks plus a measured improvement.
5. **Human approval**: human reviews the diff, measured delta (score, cost, latency, failure list), and sample trajectories, then records explicit sign-off to keep or revert. Rejected changes are archived with evidence.

### 5.3 GRPO Reward from Sensors

Offline RL (GRPO) uses deterministic sensor results inside the sandbox as verifiable rewards, improving the adapter first and weights second:

- **Compile gate**: compile failure yields floor reward (0.0); behaviour and style do not run and earn zero reward.
- **Behaviour reward**: passing compile + validated behaviour verifier earns the primary task reward.
- **Style bonus**: passing style adds a bounded bonus only after compile and behaviour pass, preventing style-gaming on broken code.
- **Task filtering**: train only on verifier-validated tasks where the base model produces mixed outcomes (sometimes passes, sometimes fails) so GRPO has genuine learning signal.

### 5.4 Decisions

- **Settled**: Public runtime is strictly read-only; RSI is offline and human-gated with one atomic change per cycle.
- **Settled**: Adapter changes precede weight changes; GRPO rewards derive strictly from the ordered compile → behaviour → style sensors on sandboxed rollouts.
- `[pick]` **GRPO reward weights**: 0.0 on compile fail / 0.85 on compile + behaviour pass / +0.15 style bonus (recommended default) vs. strict binary 0.0 / 1.0 requiring all three sensors.
- `[pick]` **Multi-task adapter merge**: rank-concatenation merge with 0.5 scaling weight (per `harness-adapter-tools`, recommended default) vs. single-adapter replacement per cycle.

### Done when

- [ ] Automated permission tests prove the active production bundle is read-only and cannot be modified by a running agent or harness.
- [ ] One full RSI loop completes offline with a measured delta on the fixed task set and a human sign-off (keep or revert) recorded in the repo.
- [ ] A sandboxed GRPO rollout run produces deterministic, verified sensor rewards (compile → behaviour → style) logged per rollout.

---

## 6. Roadmap

Each milestone is done when its acceptance check passes, not when code exists. No milestone starts while the prior milestone's boundary gate is red.

| Milestone | Scope | Exit Check |
| :--- | :--- | :--- |
| **1. Claude inside (baseline)** | Run Claude inside LianYaoHu via loopback proxy (`BaoLianDeng`); verify perimeter holds and record baseline numbers on the fixed task set. | Baseline acceptance report (score, cost, latency, failure list) + redacted trajectories checked in. |
| **2. Read tightening + escape suite in CI** | Remove `$HOME` blanket reads/writes; enforce workspace-only + minimal runtime reads, credential/browser-data hard-denies, and KeyShield-style secret proxy; wire escape-attempt suite into macOS CI. | Green macOS CI run where every Section 1 escape attempt fails and is logged. |
| **3. Inkling harness + agent inside** | Move Inkling harness (tool calls, retries, ordered compile → behaviour → style sensors, circuit breaker, FD cap 8, 24-agent semaphore) + Inkling 2 Mini + adapter into the same sandbox; run the same fixed task set. | Paired acceptance delta report (Inkling vs. Claude baseline) + public trajectories + green resilience soak test. |
| **4. Frontend installed** | Install and wire the frontend to the harness loopback API; daily-driver use for one week; review structured failure logs. | End-to-end operator walkthrough from frontend to trajectory/report, zero direct model calls, and 1-week failure log review recorded. |
| **5. First RSI loop (GRPO from sensors)** | Execute the first offline human-gated RSI cycle from real failure logs using sensor-derived GRPO rewards (adapter first) or single harness/prompt change; verify promotion and one-command rollback. | Measured acceptance delta, recorded human sign-off, versioned release bundle, and passed rollback drill. |

### Decisions

- **Settled**: Roadmap order is strictly 1 (Claude baseline inside) → 2 (read tightening + escape suite in CI) → 3 (Inkling harness + agent inside) → 4 (frontend installed + 1-week daily-driver review) → 5 (first RSI loop with GRPO sensor rewards).
- `[pick]` **Release tagging cadence**: semantic version tag after every milestone (recommended default) vs. tagging starting at Milestone 3.

### Done when

- [ ] Milestones 1 through 5 each have a checked-in, dated acceptance artifact linked from the repository root.
- [ ] Every open `[pick]` item in Sections 1–6 is resolved before Milestone 3 enters daily-driver use.
- [ ] The full stack (LianYaoHu + Inkling harness + Inkling 2 Mini + adapter + frontend + offline RSI loop) runs end-to-end with zero vendor coding-agent dependency.
