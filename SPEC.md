# SPEC: My Own Agent Environment, Production-Grade

Status: draft v0, 2026-12-14. Plan first, no code in this spec.
Every decision is made or marked **pick**.

## Goal

Move my own RL, my own harness, and my own agent into a sandbox I control,
independent of any vendor coding agent. Local run is acceptable; sandbox
is better because everything is isolated. Production-grade means: tests,
CI, logging, recovery, limits, and acceptance numbers — not vibes.
People say vibe coding cannot produce production-grade systems.
This spec is how we prove otherwise: by criteria, not argument.

## Layers

1. **Sandbox (LianYaoHu)** — the boundary. macOS Seatbelt, deny-default.
   Guards the perimeter; does not care what runs inside.
2. **Harness** — the shell. Tool calls, retries with jitter and backoff,
   sensors (compile, behaviour, style — always all three, in order),
   circuit breaker, connection pool with FD cap.
3. **Agent** — the brain. Inkling 2 Mini + my adapter. Later: my RL
   (GRPO with verifiable rewards from the sensors) improves the adapter
   first, weights second.
4. **Frontend** — installed last, talks to the harness, never to the
   model directly. **pick**: web UI vs TUI.

Done when: each layer has a written interface (inputs, outputs, errors)
and can be replaced without touching the others.

## Threat model

The sandbox must stop:
- Key theft via reads. Read access to all of $HOME is too broad:
  tighten reads to the workspace, hard-deny credential directories
  (~/.ssh, .env files, browser data), same as identity files today.
- Prompt injection turning into shell commands outside the workspace.
- Runaway commands: CPU, memory, disk, and process-count limits.
- Network exfiltration: loopback only by default; outbound through an
  explicit proxy allowlist (BaoLianDeng mixed/SOCKS port).
- Fork bombs and FD exhaustion: FD cap (start at 8, from
  resilient-agent-client), timeout on every request.

Explicitly out of scope: account bans. Bans are account-level and
invisible to a local sandbox. Owning the chain (my sandbox, my harness,
open model) is what removes ban risk.

Done when: a test suite of escape attempts (read ~/.ssh, write outside
workspace, open non-loopback socket, spawn 100 processes) all fail,
and the failures are logged.

## Production criteria

- Tests: unit + integration + escape-attempt suite; CI runs all of them
  on every push; push only on green.
- Logging: every tool call, sensor result, and failure recorded as
  structured events (the RSI loop eats these).
- Recovery: crash of agent or harness restarts cleanly; no state loss
  beyond the current task; circuit breaker opens on repeated failure
  and half-opens after cooldown (~618ms recovery is the reference).
- Limits: FD cap, per-request timeout, token/cost budget per task,
  concurrency semaphore (24 agents queue, they do not stampede).
- Versioning: semantic versions, changelog, rollback to previous
  adapter/harness in one command.
- Secrets: keys only via KeyShield-style controlled channel, never in
  .env inside the sandbox, never in the repo.

Done when: killing the agent mid-task, cutting the proxy, and feeding
a malicious prompt each produce a logged, bounded failure — not a hang,
not a leak, not a silent success.

## Acceptance

- Same fixed task set run inside the sandbox; score and cost reported
  together, no single most important index.
- Trajectories public; failures counted alongside successes.
- Baseline first: Claude inside the sandbox. Then my agent inside the
  same sandbox, same tasks. The delta is the report.

Done when: one command reproduces the acceptance run and prints
score, cost, latency, and failure list.

## RSI loop

Failure logs -> classify -> one change (adapter, prompt, or harness) ->
re-run the same task set -> human approval -> keep or revert.
RL (GRPO) uses sensor results as verifiable reward; adapter changes
before weight changes. The public system never self-modifies live;
RSI is lab-only until acceptance numbers say otherwise.

Done when: one full loop completes with a measured delta and a human
sign-off recorded in the repo.

## Roadmap

1. Claude runs inside the sandbox; boundary verified. (in progress)
2. Read tightening + escape-attempt suite green in CI.
3. My Inkling harness + agent inside; acceptance delta vs baseline.
4. Frontend installed; daily-driver use for one week; failure log review.
5. First RSI loop with GRPO reward from sensors.

Each milestone: done when its acceptance check passes, not when code exists.
