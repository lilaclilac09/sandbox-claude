# sandbox-claude

Record repo: a Seatbelt sandbox (LianYaoHu / 炼妖壶) for running coding agents,
and the plan to run my own Inkling harness + agent inside it instead of
depending on any vendor coding agent.

## Three layers

- **Sandbox (LianYaoHu)**: the boundary. macOS Seatbelt, deny-default.
  Reads allowed under $HOME, writes limited to $HOME, loopback only,
  system sockets denied, host timezone/identity files hard-denied.
  It does not care what runs inside; it only guards the perimeter.
- **Harness**: the shell. Tool calls, retries, sensors
  (compile / behaviour / style, always in order).
- **Coding agent**: the brain. Model + prompt deciding what to write.

## Why

- A sandbox does **not** prevent account bans. Bans are account-level
  (login location, call patterns, client). The sandbox is invisible to
  the vendor.
- The way out of bans is owning the chain: my sandbox, my harness,
  an open model (Inkling). No account, no ban.
- Safety note: read access to all of $HOME is too broad. Keys live in
  reads (.env, ~/.ssh). Tighten reads to the workspace and hard-deny
  credential directories, the same way identity files are denied.

## Plan

1. Run Claude inside the sandbox first; verify the boundary holds.
   Proxy via BaoLianDeng (find mixed/SOCKS port, clash-family default 7897):

   ```bash
   export HTTPS_PROXY=http://127.0.0.1:<PORT>
   export ALL_PROXY=socks5h://127.0.0.1:<PORT>
   cargo run -p lianyaohu-app -- --vpn none -- claude
   ```

2. Push my Inkling harness + Inkling agent into the same sandbox.
3. Install the frontend, run the same task set, compare numbers
   (score and cost together).
4. RSI loop on top: failure logs -> one change -> re-run -> human approval.
   Public system never self-modifies live.

## Related

- resilient-agent-client: network boundary (connection pool, FD cap 8,
  circuit breaker) for 24 concurrent agents through a flaky proxy.
- KeyShield: local-first secrets vault. Same principle: boundaries
  enforced by the system, not by trust.
- Harness adapters: Pi-adapter 44.2% -> 56.9% on Terminal-Bench 2.1.
