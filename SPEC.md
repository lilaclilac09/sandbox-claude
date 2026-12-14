# Production Specification: Sandboxed Inkling Agent Environment

## Purpose and Scope

This specification defines a production-grade, vendor-independent coding-agent environment built around LianYaoHu (炼妖壶), a deny-default macOS Seatbelt sandbox. The goal is to run our own RL pipeline, our own Inkling harness, and our own agent (Inkling 2 Mini plus harness adapter) inside an isolated perimeter, without depending on any vendor coding agent or vendor account.

Running locally without isolation is acceptable as a developer fallback, but the sandboxed environment is the production standard because filesystem, network, process, and credential boundaries are enforced by the operating system rather than by prompt compliance or trust.

Production-grade here is proven by checkable criteria, not argument. Every section below ends with a binary **Done when** checklist. Every design choice is either settled in this document or explicitly marked `[pick]` with concrete options and a recommended default.

---

## 1. Threat Model

### 1.1 Trust Boundary and Assets

The Seatbelt perimeter is the hard security boundary. Everything inside the sandbox — the agent, the workspace repository, tool outputs, build scripts, and external text fetched into context — is treated as untrusted. Everything outside the sandbox — host credentials, personal files under `$HOME`, system sockets, raw API keys, and the host network stack — is protected.

### 1.2 Threats the Sandbox Must Stop

| Threat | Failure Mode | Required Containment |
| :--- | :--- | :--- |
| Key theft via reads | Agent or malicious repo script reads `~/.ssh`, cloud credentials, Keychain, or `.env` files and leaks them into prompts, logs, or outbound calls. | Default-deny `$HOME` reads; workspace-only read allowlist; hard-deny credential directories and key/env file patterns; raw keys never enter the sandbox. |
| Prompt injection | Untrusted code, comments, tests, or tool output hijack the model into running destructive commands, exfiltrating files, or modifying host config. | Least-privilege filesystem writes (workspace + per-run scratch only); no direct internet access; no access to host dotfiles, shell profiles, or credentials; destructive/privileged syscalls denied. |
| Runaway commands | Infinite loops, fork bombs, runaway compilers, or disk-filling scripts hang the run or destabilize the host. | Per-command wall-clock timeout, per-run total timeout, process-group kill on expiry, bounded subprocess count, memory cap, and workspace disk quota. |
| Network exfiltration | Compromised command opens direct outbound TCP/UDP connections, tunnels data over DNS, or abuses macOS system sockets. | Deny-default networking; loopback (`127.0.0.1` / `::1`) only; system sockets denied; all external traffic must traverse a host-side allowlisting proxy. |
| FD exhaustion | Flapping proxy or transient network faults trigger lockstep retry storms that leak sockets, hit `EMFILE`, and crash unrelated processes. | Hard per-origin socket/FD cap (8) and global cap, strict timeouts, decorrelated-jitter retry budget, per-origin circuit breaker rejecting load at zero socket cost while Open, and telemetry isolation. |

### 1.3 Read and Write Tightening

Current LianYaoHu rules allow reads across all of `$HOME` and writes across `$HOME`. Read access to all of `$HOME` is too broad because secrets live in readable files. Production rules tighten the profile as follows:

- **Default policy**: deny all filesystem reads, writes, network operations, and system sockets unless explicitly allowed.
- **Allowed reads**: strictly the explicit workspace directory for the run, the per-run scratch directory, and minimal read-only OS/runtime/toolchain paths required to execute builds and tests (system shared libraries, language runtimes, compiler toolchains, git). No blanket `$HOME` read rule.
- **Hard-denied paths (always denied, even if symlinked or nested under workspace)**: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, macOS Keychain directories, host timezone and identity files, and any file matching `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, or `id_ed25519*`.
- **Allowed writes**: strictly the explicit workspace directory and the per-run scratch/temp directory. Host dotfiles, shell startup files, LaunchAgents, and parent directories outside the workspace are unwritable.
- **Non-goal**: the sandbox does not prevent vendor account bans (bans are account-level based on identity and usage patterns). Eliminating vendor dependency by owning the sandbox, harness, and open model is what removes ban risk.

### 1.4 Decisions

- **Settled**: `$HOME` blanket read/write access is removed; workspace-only + minimal runtime reads with explicit credential hard-denies is mandatory.
- **Settled**: Symlink traversal out of the workspace is blocked by Seatbelt path resolution against canonical paths.
- `[pick]` **Workspace snapshot mode**: run directly on a dedicated git worktree inside the workspace root (recommended default) vs. copy-on-write APFS clone per run.

### Done when

- [ ] An automated negative test inside LianYaoHu confirms reading `~/.ssh`, `~/.aws`, macOS Keychain, host identity files, and a planted `.env` file fails with permission denied.
- [ ] An automated negative test confirms writing outside the workspace and scratch directory fails with permission denied.
- [ ] An automated negative test confirms direct outbound TCP, UDP, DNS, and macOS system socket connections fail closed, while loopback proxy traffic succeeds.
- [ ] An automated runaway-command test (infinite loop + child-process spawn) terminates within the configured timeout and leaves zero orphan processes.
- [ ] A flapping-proxy fault-injection test proves open FDs stay within the cap and zero `EMFILE` errors occur.

---

## 2. Architecture

The system is strictly separated into four layers. Each layer has one responsibility and communicates only through explicit, versioned contracts so any layer can be replaced or tested in isolation.

### 2.1 Layers

1. **Sandbox (LianYaoHu)** — The OS boundary. Enforces the tightened Seatbelt profile, mounts only the workspace and scratch directory, strips host secrets from the environment, restricts networking to loopback, and manages process-group lifecycle. It is completely agnostic to which harness or model runs inside.
2. **Harness (Inkling Harness)** — The execution shell. Owns tool-call dispatch and argument validation, bounded retries with decorrelated jitter, the ordered sensor pipeline (**compile → behaviour → style**, always executed in that exact order and short-circuiting on first failure), per-origin circuit breakers, the per-origin FD/socket cap (8), telemetry isolation, and append-only structured trajectory logging.
3. **Agent (Inkling 2 Mini + Adapter)** — The decision layer. Consists of the Inkling 2 Mini model, the active harness adapter (e.g., Pi-adapter / LoRA), and the versioned prompt/policy bundle. It produces structured turn responses and tool requests; it has zero direct OS or network privileges outside the harness.
4. **Frontend** — The operator interface. Runs on loopback outside the untrusted workspace execution path. Launches and cancels runs, streams live harness/sensor/breaker status, displays trajectories and combined score-plus-cost reports, and presents the human RSI approval queue. It never executes workspace code directly.

### 2.2 Interfaces Between Layers

| Boundary | Direction | Contract |
| :--- | :--- | :--- |
| Sandbox ↔ Harness | Host → Sandbox | Passes workspace path, per-run scratch path, sanitized environment (no raw keys), loopback proxy address, and resource limits. Receives structured exit code, signal status, and append-only log stream. |
| Harness ↔ Agent | Bidirectional (loopback) | Anthropic-compatible Messages and tool-call schema over loopback HTTP. Request carries conversation turns, tool schemas, and budget hints; response carries assistant text, tool calls, token counts (input, cached, output), and server timing. |
| Harness ↔ Network Egress | Sandbox → Host Proxy | Loopback-only egress routed through the `resilient-agent-client` boundary (per-origin connection pool capped at 8 sockets, retry budget, circuit breaker, telemetry isolation) and host-side proxy (`BaoLianDeng` or KeyShield proxy) enforcing destination allowlist and header injection. |
| Frontend ↔ Harness | Bidirectional (loopback) | Local loopback API: read-only endpoints for run status, live events, redacted trajectories, metrics, and failure counts; explicit operator commands for start run, cancel run, rollback bundle, and approve/reject RSI candidate. |

### 2.3 Ordered Sensor Pipeline Contract

Every code-producing turn passes through the harness sensors in strict order:

1. **Compile sensor**: syntax, typecheck, and build verification. If compile fails, behaviour and style sensors do not run; the error is returned to the agent.
2. **Behaviour sensor**: unit, integration, and task verifier execution. Runs only when compile passes. If behaviour fails, style does not run.
3. **Style sensor**: formatter and lint checks. Runs only when compile and behaviour pass.

The order is immutable across all tasks, harnesses, and RL rollouts.

### 2.4 Decisions

- **Settled**: Sensor execution order is always compile → behaviour → style with strict short-circuiting.
- **Settled**: Claude (baseline) and Inkling 2 Mini (target) use the same Harness ↔ Agent Messages/tool-call contract so the sandbox and frontend do not change when swapping models.
- `[pick]` **Inkling 2 Mini inference serving**: local `llama-server` on loopback vs. remote Tinker Anthropic-compatible route via loopback proxy vs. dual-mode behind a single loopback provider contract (recommended default).
- `[pick]` **Frontend surface**: local loopback web UI (recommended default) vs. native macOS desktop wrapper.

### Done when

- [ ] All four layer contracts (Sandbox ↔ Harness, Harness ↔ Agent, Harness ↔ Network Egress, Frontend ↔ Harness) are documented as versioned schemas and validated by automated contract tests.
- [ ] Swapping the agent between Claude and Inkling 2 Mini requires changing only the agent/provider configuration, with zero edits to the Seatbelt profile, sensor pipeline, or frontend.
- [ ] An automated harness test proves that a compile failure prevents behaviour and style sensors from running, and a behaviour failure prevents style from running.
- [ ] An automated test confirms the frontend can start a run, stream events, and render a completed trajectory without executing any file from the workspace.

---

## 3. Production Criteria

### 3.1 Testing

Production readiness requires four automated test tiers:

- **Unit tests**: tool dispatchers, sensor ordering, retry-budget math, circuit-breaker state transitions, log redaction, and bundle version parsing.
- **Contract tests**: schema compatibility across all four layer interfaces.
- **Sandbox negative tests**: automated verification of every threat in Section 1 (credential reads, out-of-workspace writes, direct network/system sockets, runaway commands).
- **Resilience and soak tests**: flapping-proxy fault injection and high-concurrency replay (reusing the `resilient-agent-client` 24-agent replay and proxy-flapper methodology) verifying zero FD leaks, zero `EMFILE`, clean breaker trip/recovery, and zero duplicate side effects.

### 3.2 CI

- Every pull request runs automated CI across two required jobs: a macOS runner executing Seatbelt profile verification and sandbox negative tests, and a harness/agent runner executing unit, contract, redaction, and schema checks.
- Release tags additionally trigger the flapping-proxy soak test and paired acceptance smoke check.
- Merging to `main` is blocked if any required CI gate is red or skipped.

### 3.3 Structured Logging

- Every run writes an append-only structured JSONL log to a per-run artifact directory outside the workspace.
- Each event record includes monotonic timestamp, run ID, bundle version, turn index, layer, event type (tool call, tool result, sensor verdict, breaker transition, FD sample, model usage, error), duration, and token/cost accounting.
- A mandatory redaction filter runs before any log line is flushed to disk, scrubbing known secret patterns and host-specific identifiers.

### 3.4 Failure Recovery

- **Crash resume**: every completed tool call and turn is checkpointed to the durable step log so an interrupted run can resume or be audited cleanly without replaying non-idempotent side effects.
- **Process teardown**: every spawned command runs in its own process group; timeout, cancellation, or harness crash sends termination to the entire process group and verifies zero lingering children.
- **Bounded requeue**: failed jobs follow the 3-requeue rule (maximum 3 attempts across transient failures); after the third failure, the job transitions to terminal failure with full diagnostics rather than looping indefinitely.

### 3.5 Resource Limits

Network and FD resilience parameters are inherited directly from `resilient-agent-client`:

| Control | Production Limit |
| :--- | :--- |
| Per-origin socket / FD cap | Hard cap of 8 sockets per origin, plus global pool cap; timed-out or errored sockets destroyed immediately, never returned to pool. |
| Request timeouts | Strict connect, read, and total request timeouts on every outbound call. |
| Retry policy | Decorrelated-jitter exponential backoff (250 ms base, 30 s cap); sliding-window budget of at most 10 retries per origin per 60 s; idempotent-only retries; fail fast on budget exhaustion. |
| Circuit breaker | Per-origin Closed / Open / Half-Open state machine; trips to Open after 5 consecutive underlying network errors (RST, `ECONNREFUSED`, timeout); rejects work locally with zero socket cost while Open; 30–60 s jittered cooldown; single probe in Half-Open. |
| Telemetry isolation | Interactive agent RPCs and background telemetry/health checks run on isolated channels; background telemetry freezes whenever any breaker is Open; global hard switch can disable background polling entirely. |
| Command compute limits | Per-command wall-clock timeout, per-run total wall-clock cap, max concurrent subprocesses, memory cap, and workspace disk-quota cap. |

### 3.6 Versioning and Rollback

- **Pinned release bundles**: every production configuration is identified by an immutable bundle manifest pinning exact versions/hashes of the Seatbelt profile, harness binary/commit, Inkling 2 Mini weights, adapter checkpoint, prompt/policy config, and held-out task set.
- **Single-command rollback**: operators can revert the active production pointer to the previous known-good bundle in one atomic command (matching `inkling-rsi` promote/rollback semantics), preserving all run logs and requiring no code edits or rebuilds.

### 3.7 Secrets Management

- Secrets are delivered strictly through a KeyShield-style controlled channel running outside the Seatbelt boundary.
- Raw API keys never reside in workspace files, readable `$HOME` paths, sandbox environment variables, or trajectory logs.
- The host-side loopback proxy retrieves the required credential from the local vault and injects the auth header only on outbound requests to allowlisted origins.

### 3.8 Decisions

- **Settled**: Secrets are injected exclusively via a KeyShield-style host-side controlled channel; raw keys never cross into the sandbox.
- **Settled**: `resilient-agent-client` network limits (FD cap 8, 5-error circuit breaker, 10-retry/60 s budget, telemetry isolation) and the 3-requeue failure rule are mandatory production defaults.
- `[pick]` **Production concurrency envelope**: single-agent local workstation default with 24-agent replay as a release stress gate (recommended default) vs. continuous 24-agent multi-tenant SLA.
- `[pick]` **Per-command and per-run wall-clock caps**: 120 s per command / 20 min per task run (recommended default) vs. task-type-specific tiers.

### Done when

- [ ] CI runs on every PR with both the macOS Seatbelt negative-test job and the harness unit/contract job passing and enforced as required checks.
- [ ] A fault-injection soak test passes with FD count bounded at or below the cap, breaker tripping and recovering cleanly, and all recovery jobs succeeding within the 3-requeue limit.
- [ ] A structured JSONL log audit confirms every required field is present and a planted canary secret is completely redacted from all log files.
- [ ] A live rollback drill promotes a candidate bundle, triggers rollback in one command, and verifies the prior bundle hash is restored with zero log loss.
- [ ] Environment and filesystem inspection inside a running sandbox confirms zero raw API keys are readable by the agent process while authenticated model calls succeed via the KeyShield-style proxy.

---

## 4. Acceptance

Acceptance proves the environment works end-to-end under identical conditions for both the vendor baseline and our own stack.

### 4.1 Fixed Task Set and Execution Protocol

- Maintain a versioned, fixed benchmark task set whose tasks and verifiers are strictly disjoint from any training, adapter-tuning, or prompt-development data.
- Validate every task verifier before inclusion: reference solution earns maximum pass score, doing nothing fails, a known-wrong solution fails, and replaying the reference is deterministic.
- Execute the exact same task set inside the tightened LianYaoHu sandbox for both the baseline (Claude) and the target (Inkling 2 Mini + adapter).
- For paired comparisons between two bundles, run tasks in alternating order to prevent proxy latency or time-of-day drift from biasing results.

### 4.2 Joint Reporting: Score, Cost, and Failure Counts

Every acceptance report must publish all of the following together in a single artifact — score is never reported without cost, and pass rate is never reported without explicit failure counts:

| Metric Group | Required Fields |
| :--- | :--- |
| Score | Overall pass rate (passed / total), per-task pass/fail verdict, and per-sensor breakdown (compile, behaviour, style). |
| Cost | Total and per-task input tokens, cached input tokens, output tokens, estimated/actual USD cost, and wall-clock time (total, p50, p95). |
| Failures counted | Exact count of failed tasks and breakdown by failure category: sandbox denial, tool error, compile failure, behaviour failure, style failure, timeout, breaker/infrastructure fault, or incorrect final state. Zero failed runs may be dropped from the denominator. |

### 4.3 Public Trajectories

- Every accepted release publishes its full redacted JSONL trajectories alongside the combined score, cost, and failure-count summary table in the repository or linked public release artifacts.
- Each trajectory links directly to the exact pinned bundle manifest and task-set version that produced it, enabling independent audit and reproduction.

### 4.4 Decisions

- **Settled**: Score, cost, and explicit failure counts are always reported together; trajectories are public and redacted.
- **Settled**: Baseline and target always run the same fixed, held-out task set inside LianYaoHu.
- `[pick]` **Initial benchmark task set**: fixed subset of Terminal-Bench 2.1 plus repo-specific smoke tasks (recommended default) vs. custom-only task suite.
- `[pick]` **Minimum task count for release sign-off**: 20 held-out tasks (recommended default) vs. 50 held-out tasks.

### Done when

- [ ] A versioned, verifier-validated, held-out task set is checked into the repo and confirmed disjoint from all training data.
- [ ] Both Claude (baseline) and Inkling 2 Mini + adapter complete the full task set inside the tightened LianYaoHu sandbox.
- [ ] A single acceptance report publishes side-by-side pass rate, per-task verdicts, token/USD cost, p50/p95 wall time, and full categorized failure counts with zero omitted runs.
- [ ] Redacted JSONL trajectories for every run in the report are published and verified free of secrets.

---

## 5. RSI Loop

The Recursive Self-Improvement (RSI) loop turns real sandboxed failures into disciplined, auditable improvements to the harness, prompt/policy, or Inkling adapter.

### 5.1 Non-Negotiable Safety Invariant

**The public/production system never self-modifies live.** Production runs execute against a read-only, pinned bundle. Observations and failure logs are written to append-only storage only; no live process may edit prompts, rewrite policies, alter Seatbelt rules, or swap adapters on its own.

### 5.2 Offline Loop Stages

Every RSI iteration follows five strictly sequential stages:

1. **Failure logs**: ingest redacted JSONL trajectories and sensor outputs from production or benchmark sandbox runs.
2. **Classify**: categorize each failure by root cause (compile, behaviour, style, tool-call format, timeout, sandbox boundary, or infrastructure/breaker fault) and select candidate tasks that pass verifier validation and provide learning signal (tasks the current system sometimes solves or fails for a clear, addressable reason).
3. **One change**: author exactly **one** atomic candidate change per cycle — a single prompt/policy adjustment, a single harness/sensor fix, or a single adapter/LoRA update. Bundling multiple changes into one cycle is prohibited so causal attribution stays clear.
4. **Re-run**: evaluate the candidate offline inside LianYaoHu on the held-out task set, paired in alternating order against the active production bundle. Promotion eligibility requires zero regressions on previously passing tasks plus a measurable improvement on the target metric (pass rate, failure count, cost, or wall time).
5. **Human approval**: a human reviewer inspects the single-change diff, the paired score/cost/failure delta, and representative before/after trajectories, then explicitly approves promotion to a new versioned bundle or rejects it. Rejected candidates are archived with their evidence so dead ends are not repeated.

### 5.3 GRPO Reward from Sensors

Offline RL (GRPO) adapter training derives verifiable, deterministic scalar rewards directly from the ordered harness sensors inside the sandbox:

- **Compile gate**: if the compile sensor fails, the rollout receives the floor reward (0.0); behaviour and style sensors do not execute and contribute zero reward.
- **Behaviour reward**: if compile passes, the behaviour sensor runs the validated task verifier and supplies the primary task reward.
- **Style bonus**: if and only if both compile and behaviour pass, the style sensor supplies a bounded formatting/lint bonus. Style can never rescue a non-compiling or behaviourally wrong solution.
- **Task filtering**: GRPO trains only on tasks where the base model produces mixed outcomes (sometimes passes, sometimes fails) and whose verifiers pass all four validity checks (reference passes, no-op fails, wrong solution fails, replay deterministic).
- **Isolation**: all RL rollouts execute inside LianYaoHu with the same threat-model boundaries as production runs.

### 5.4 Decisions

- **Settled**: Public runtime is strictly read-only; every RSI promotion requires human sign-off and zero regressions on held-out passing tasks.
- **Settled**: Exactly one atomic change per RSI cycle.
- **Settled**: GRPO rewards come exclusively from the ordered compile → behaviour → style sensor pipeline on verified sandboxed rollouts.
- `[pick]` **GRPO reward tier weights**: 0.0 on compile fail / 0.85 on compile + behaviour pass / +0.15 style bonus (recommended default) vs. strict binary 0.0 / 1.0 requiring all three sensors to pass.
- `[pick]` **Adapter merge strategy across multi-task LoRAs**: rank-concatenation merge with 0.5 scaling weight (per `harness-adapter-tools`, recommended default) vs. single-adapter replacement per cycle.

### Done when

- [ ] Runtime permissions and an automated test confirm the active production bundle is read-only and cannot be modified by any agent or harness process.
- [ ] One complete offline RSI cycle is executed end-to-end: real failure logs → classified failure table → one atomic candidate change → paired held-out sandbox re-run with zero regressions → explicit human approval (or documented rejection) archived in the repo.
- [ ] An offline GRPO reward-generation run produces deterministic, verified sensor rewards (compile → behaviour → style) on filtered sandboxed rollouts and logs reward breakdowns per rollout.

---

## 6. Roadmap

Milestones execute strictly in order. No milestone begins while the previous milestone's boundary or acceptance gate is red.

| Milestone | Name | Scope | Exit Artifact |
| :--- | :--- | :--- | :--- |
| **M0** | Sandbox tightening (prerequisite) | Remove `$HOME` blanket reads/writes from LianYaoHu; enforce workspace-only + minimal runtime reads and hard-deny credential dirs and `.env`/key files; wire KeyShield-style loopback secret proxy; add automated negative security tests to macOS CI. | Green macOS CI run passing all Section 1 negative security tests. |
| **M1** | Claude inside (baseline) | Run Claude inside the tightened LianYaoHu sandbox via loopback proxy (`BaoLianDeng` + `resilient-agent-client` limits). Execute the fixed held-out task set and record baseline metrics. | Published baseline acceptance report (score, cost, failure counts) + redacted public trajectories. |
| **M2** | My agent inside | Move the Inkling harness (tool dispatch, retries, ordered compile → behaviour → style sensors, circuit breaker, FD cap 8) and Inkling 2 Mini + adapter inside the exact same sandbox. Run the identical fixed task set paired against M1. | Paired Claude-vs-Inkling acceptance report (score, cost, failure counts) + redacted public trajectories + green resilience soak test. |
| **M3** | Frontend installed | Install and wire the local loopback frontend to the sandboxed harness: run launcher/cancel, live sensor and circuit-breaker status, trajectory viewer, score/cost comparison view, and RSI approval queue. | Verified E2E operator walkthrough (<=5 steps) from frontend launch to rendered trajectory and score/cost report, with zero workspace code executed by the frontend. |
| **M4** | First RSI loop | Run the first complete offline, human-gated RSI cycle using real M2/M3 failure logs, sensor-derived GRPO rewards or single harness/prompt change, paired held-out re-run, human approval, and a verified promotion + rollback drill. | Audited RSI cycle record, promoted versioned bundle manifest, updated public leaderboard/trajectories, and passed rollback drill. |

### Decisions

- **Settled**: Milestone ordering is strictly M0 (sandbox tightening) → M1 (Claude baseline inside) → M2 (my agent inside) → M3 (frontend installed) → M4 (first RSI loop).
- **Settled**: M1 baseline numbers are frozen against the same task-set version used in M2 so comparisons remain apples-to-apples.
- `[pick]` **M1/M2 release cadence**: cut a tagged bundle after every milestone (recommended default) vs. continuous unversioned snapshots until M4.

### Done when

- [ ] M0 through M4 each have a checked-in, dated exit artifact linked from the repository root.
- [ ] Every open `[pick]` item in Sections 1–6 is resolved to a settled decision before M2 enters production use.
- [ ] The full stack (LianYaoHu + Inkling harness + Inkling 2 Mini + adapter + frontend + offline RSI loop) operates end-to-end with zero vendor coding-agent dependency.
