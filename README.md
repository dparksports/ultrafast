# ultrafast

**The svchost egress governor — block svchost's outbound traffic by default, unblock on demand, re-block automatically.**

- **Phase 0 (default):** shadow — observes everything the governor would act on and **blocks nothing**.
- **Phase 1 (opt-in):** enforcement, **seeded from AutoCommand's own blocked list** — the IPs you already decided to block in AutoCommand become the governor's enforced set, maintained in its own `UF-BLOCK` rule namespace with gates, expiry, and crash-safe reconcile.
- **Phase 2:** silent healing — foreground+retry opens a 10-minute gate, no dialogs.
- **UX layer:** activity stream (`--recent`), intent-based adding with 24-hour trial auto-undo (`--block-host`/`--block-ip`), `--unblock`, `--pause`, `--stop`, and a **GUI app** (tray + activity window) for non-technical users.

**ultrafast owns the blocked list.** AutoCommand's `blocks.txt` is imported **once** (read-only, never written, never consulted again) on the first run; from then on all appointments happen here: `--block-host`/`--block-ip` (trial-protected), the tray's *Block a site…* prompt, and `--block-proc <exe>` — the native process watchlist, where every address a watched process talks to becomes a governor target. A v3 `blocks-published.txt` is written next to the state on every change for observers (AutoCommand rendered observe-only); nothing ever reads it back. AutoCommand itself is untouched.

**Two exes, one product:** `ultrafast.exe` is the main app — tray + activity window in one process; the engine and every mutation run as *self-spawned hidden children of the same binary*, so the exe is complete on its own. `ultrafast-cli.exe` is the console front-end with the same verbs. They share the canonical state file and advisory lock, so CLI commands take effect within one engine tick. Download the zip, extract, **double-click `ultrafast.exe`** — an unelevated launch re-spawns itself with the UAC prompt; if you decline, the app runs honestly unelevated (status says so, tray offers *Elevate now*).

State, events and logs live in `%LOCALAPPDATA%\ultrafast\` — both binaries agree on that home regardless of launch directory. Logs rotate at 4 MiB so the always-appended streams stay bounded.

From [AutoCommand](https://github.com/dparksports/autocommand): most blocks land on svchost subprocesses, and the only user-visible fix needed is "unblock that one IP." ultrafast inverts the default: svchost egress is denied unless carved out, temporarily gated, or permanently allowed — with no dialogs in the user's way.

## Why svchost is special (and why naive blocking breaks the machine)

Every rule Windows Firewall can express about svchost applies to **all** of it — dozens of services share the one image, including DNS resolution (Dnscache), DHCP, and connectivity detection (NCSI). So the governor works at the granularity AutoCommand proved: **per remote IP, attributed to the service inside that svchost PID**, with mandatory carve-outs.

## What runs today (Phase 0)

Each pass, every 5 seconds:

1. **Which svchost, which services** — SCM (`EnumServicesStatusEx`, no WMI): service → PID, image check via `QueryFullProcessImageName`.
2. **What they're talking to** — the kernel TCP table (`GetExtendedTcpTable`, established + in-flight), owning PID per connection.
3. **What enforcement WOULD do** — the pure policy core: the would-block set minus carve-outs (DNS :53, DHCP, shared-CDN ranges — blocking one tenant's telemetry on a CDN edge blocks every tenant, banks included).
4. **Log, block nothing.** Decisions land in `ultrafast-shadow.jsonl`; a human-readable summary prints to stdout.

```text
$ ultrafast-cli --shadow --once
ultrafast — PHASE 0 SHADOW (observes only, blocks nothing)
would block 3 target(s), carve out 2 (5 observed):
  DiagTrack  20.50.10.1:443  [4182]
  ...
```

## Roadmap

| Phase | Delivers | Status |
|---|---|---|
| 0 | Shadow observation + decision log | **shipped** |
| 1 | Enforcement seeded from AutoCommand's blocked list; `UF-BLOCK` namespace; gates + expiry; journal-ahead state; crash reconcile | **shipped (opt-in)** |
| 2 | Silent healing: foreground+retry correlation → 10-minute gate (rate-capped, activity-gated, no dialogs; `--no-heal` to disable) | **shipped (rides with `--enforce`)** |
| 3 | Watch session: "a site isn't loading?" → observed block hits → ranked culprits → one-click permanent allow | planned |

## Phase 2 — silent healing

Rides with `--enforce` unless `--no-heal`. The signal needs no ETW/drop
events: a blocked IP shows up as a **stuck SYN_SENT from the foreground
process** — the kernel's own trace of "our block is breaking what the user
is doing right now." Every tick:

1. `GetForegroundWindow` → owning pid; `GetLastInputInfo` → is a human at
   the keyboard (≤ 30 s)?
2. the kernel TCP table's SYN_SENT rows for that pid, against the blocked set;
3. persistence across ticks (one stuck SYN is noise, two is the
   user-visible spinner);
4. guardrails, all tested: foreground-only (background processes never
   farm gates), input-activity gate, per-target budget (3 auto-gates per
   rolling hour — then the block stands and it's a human-tier decision),
   already-gated skipped, unblocked targets ignored;
5. journal-ahead as everywhere: state (gate + budget) persists before the
   rule comes out; expiry re-blocks automatically.

One console line is the entire user-visible footprint:
`auto-gate: 20.59.87.227 for 10 min — the app you were using was blocked; re-blocks automatically`

## Phase 1 — enforcement (opt-in)

```
# from an elevated shell (ultrafast-cli; ultrafast.exe takes the same verbs)
ultrafast-cli --enforce --from-autocommand            # enforce AutoCommand's blocked IPs
ultrafast-cli --enforce --from-autocommand --sweep    #   + adopt live svchost egress (carve-outs applied)
ultrafast-cli --gate 20.59.87.227 --for 10            # temporary 10-minute allow
ultrafast-cli --reblock 20.59.87.227                  # immediate re-block
ultrafast-cli --stop [--why text]                     # lift all UF rules, keep the blocked set, LOG the stop
ultrafast-cli --status                                # state + rule view (unelevated OK)
```

`--stop` (also the tray's *Stop ultrafast*) lifts every `UF-BLOCK` rule and keeps the blocked set listed; protection resumes when the engine next starts. Every stop is logged to the activity stream with its reason, so a protection gap is always inspectable later via `--recent` or the app's Changes section.

How it behaves:

- **The file is the bus** — the enforce loop re-reads state at the top of every tick, so mutations made by the CLI, tray or app (`--pause`, `--gate`, `--unblock`, `--block-host`, `--reblock`) take effect within one tick instead of being clobbered by the engine's older in-memory copy. An advisory state lock (`ultrafast-state.lock`, stolen after 30 s if a holder crashed) keeps load-save sections from interleaving across processes.
- **Canonical home** — state, events and the shadow log default to `%LOCALAPPDATA%\ultrafast\` in all three binaries, so the console, tray and app agree no matter which directory each was launched from; a legacy `./ultrafast-state.json` migrates itself there once. `--state`/`--events`/`--log` still override.
- **Seed, continuously** — `%LOCALAPPDATA%\AutoCommand\blocks.txt` is re-read **every tick** under `--from-autocommand` and the seeded set is reconciled both directions: an IP you block in AutoCommand is enforcing within seconds, and one you unblock there is released here (with its gate). Every add/remove lands in the activity stream (`by: autocommand`). Ownership is respected — the sync only ever adds/removes its own `SeedAutoCommand` entries; your `--block-host`/`--block-ip` decisions outrank it and are never touched. A torn or blank blocks.txt never mass-removes (the sync skips the tick and warns, and the status line labels the list's age). AutoCommand's classification rides along as provenance. `proc` records stay AutoCommand's own app-path enforcement — but ultrafast uses them as **intelligence**: when a blocked process name is observed talking to a new address, that address becomes a governor target (`autocommand-proc: <exe>` provenance).
- **Drift detector** — after planning, rules must match the effectively-blocked set. A few consecutive mismatched ticks (wedges, foreign tools deleting rules) surface as `protection degraded` in the status line and a `ProtectionDegraded` event; recovery is logged too. Silent under-protection is a bug this makes visible.
- **Backup & restore** — every material change writes a last-good snapshot (`%LOCALAPPDATA%\ultrafast\blocks-last-good.txt`) and a timestamped export into your synced folder (OneDrive/Dropbox, newest ten kept) — so a reinstalled AutoCommand or Windows restores with `ultrafast-cli --restore` (or `--export <file>` for a manual copy). User intent survives the round trip.
- **Site-shaped healing** — a foreground app blocked on several IPs at once (a bank page on a shared range, say) gets them all gated in one pass with ONE toast; when a target's hourly auto-gate budget runs out while the app still hurts, a single passive `HealCapped` toast points at the tray's 1-hour pause. No dialogs, ever.
- **Namespace** — one rule per target, named `UF-BLOCK <ip>` (outbound, any protocol, all profiles, block). The governor enumerates only its own prefix and never touches foreign rules — AutoCommand's `AC-BLOCK-*` rules coexist untouched.
- **Journal-ahead** — every state mutation hits `ultrafast-state.json` (atomic temp+rename) *before* the matching rule flip. A crash between the two leaves state authoritative; the next start's reconcile converges the rules to it, and any orphaned `UF-BLOCK` rule is adopted (kept blocked) — ambiguity always fails toward blocked.
- **Gates** — `--gate IP --for N` suppresses one target's rule for N minutes; the enforce loop re-blocks automatically on expiry. This is the Phase 2 silent-healing seam, manually driven for now.
- **Refusal, not failure** — enforce/gate/reblock without an elevated token exit with one plain-English line; shadow mode needs no elevation at all.

Verified: 71 unit tests (policy core + healer guardrails + planner convergence matrix + seed parser against the real blocks.txt line format + state lock + path resolution + log rotation + service-name joining), clippy `-D warnings`, and an unelevated smoke of the refusal/status paths. The COM enforcement path itself needs an elevated shell on a live machine — that's the first soak step.

## Known limits of Phase 0 (observed, not guessed)

- **TCP only.** The kernel owner table (`GetExtendedTcpTable`) sees TCP connections with owning PIDs — validated live against `Get-NetTCPConnection` on a quiet machine (both correctly reported 3 established, 0 svchost-owned).
- **DNS-over-HTTPS is not carved out.** The DNS carve-out matches remote port 53; a resolver reached over DoH (`:443`) classifies as ordinary egress. If a system is configured for DoH, blocking the resolver's IP breaks name resolution for everything — the CDN carve-out list often covers the big public resolvers, but that is incidental, not policy. A DoH-aware carve-out lands with the classification phase.
- **UDP remote endpoints are structurally invisible** in the owner tables: `GetExtendedUdpTable` lists *bound sockets* (local address/port + PID), never destinations — and DNS rides UDP. So UDP egress discovery (svchost telemetry over UDP, resolver traffic) needs ETW/WFP and lands with the hit-detection phase, where the DNS carve-out is also enforced at the rule level. Getting this limit on record early is exactly what the shadow phase is for.

## Security posture

- Runs elevated; **the policy core is pure and I/O-free** — pinned by unit/property tests, no unsafe anywhere in it.
- Rule namespace hygiene: Phase 1+ touches only `UF-*` rules, exact-prefix matched; foreign rules are never enumerated or removed.
- Crash safety (designed, lands with Phase 1): gate state is journaled **before** the firewall flip and reconciled at startup; a torn state file can only ever fail toward blocked.
- No shell-outs to `netsh`/`wevtutil` — typed API/COM calls only, so no locale-dependent parsing.
- Shadow log is append-only JSONL; nothing leaves the machine.

## Building

```powershell
cargo build --release   # ultrafast.exe (GUI: tray + window) + ultrafast-cli.exe
cargo test              # policy core tests
```

`ultrafast.exe` is the GUI app — tray shield + activity window in one process (closing the window hides it; the tray owns the lifetime). It runs the engine and every mutation by spawning *itself* hidden, so it never depends on a sibling exe. `ultrafast-cli.exe` is the console front-end. The release zip contains both plus this README and `soak.ps1`.

## Testing

**Unelevated checks** (any shell, safe): `ultrafast-cli --status`, `--recent`, and `--shadow --once` exercise the read paths; mutation verbs (`--stop`, `--gate`, `--block-ip`) refuse with one plain-English line and exit 2 — that refusal is itself the test.

**The elevated soak** (`soak.ps1`, in the zip and the repo) is the live end-to-end pass against scratch fixtures: a synthetic `blocks.txt` and a throwaway state file drive the *real* engine via the `--state`/`--events`/`--seed` flags, so your real state and rules are never touched — it even refuses to start if real `UF-BLOCK` rules are already registered. From an admin PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File soak.ps1
```

It asserts, with PASS/FAIL per line and a failure-count exit code: first sync and rule creation · sync add · sync remove · user blocks outranking the sync · blank/torn blocks.txt removing nothing · the gate cycle (lift → expire → re-block) · a blocked attempt landing in the activity stream (with a raw SYN probe; auto-gate firing or not is reported as info, by design) · pause/unpause landing within one engine tick · **drift: a hand-deleted rule self-heals, and an injected fault (--fault-inject, test-only) proves the degraded → recovered alarms fire** · crash reconcile with orphan-rule adoption · `--stop` lifting every rule while keeping the blocked set logged. Artifacts stay in `%TEMP%\ultrafast-soak`.

What only a human can check: the UAC accept/decline flows, toasts, the foreground healer (block a site, browse to it), and per-monitor DPI moves.

---

Copyright © 2026 Dan Park.
Released under the [Apache License 2.0](LICENSE).
Made with ❤️ in California.
