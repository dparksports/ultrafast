# ultrafast

**The svchost egress governor — block svchost's outbound traffic by default, unblock on demand, re-block automatically.** Currently a **Phase 0 shadow build**: it observes everything the governor would act on and **blocks nothing** — there is no firewall code in this build at all.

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
$ ultrafast --once
ultrafast — PHASE 0 SHADOW (observes only, blocks nothing)
would block 3 target(s), carve out 2 (5 observed):
  DiagTrack  20.50.10.1:443  [4182]
  ...
```

## Roadmap

| Phase | Delivers | Status |
|---|---|---|
| 0 | Shadow observation + decision log | **this build** |
| 1 | Enforcement: sweep → block → gate expiry → re-block; firewall via COM, `UF-*` rule namespace only; state journal-ahead of rule flips; startup reconcile | next |
| 2 | Silent healing: foreground+retry correlation → temporary gate (rate-capped, reputation-vetoed, passive notice only) | planned |
| 3 | Watch session: "a site isn't loading?" → observed block hits → ranked culprits → one-click permanent allow | planned |

## Known limits of Phase 0 (observed, not guessed)

- **TCP only.** The kernel owner table (`GetExtendedTcpTable`) sees TCP connections with owning PIDs — validated live against `Get-NetTCPConnection` on a quiet machine (both correctly reported 3 established, 0 svchost-owned).
- **UDP remote endpoints are structurally invisible** in the owner tables: `GetExtendedUdpTable` lists *bound sockets* (local address/port + PID), never destinations — and DNS rides UDP. So UDP egress discovery (svchost telemetry over UDP, resolver traffic) needs ETW/WFP and lands with the hit-detection phase, where the DNS carve-out is also enforced at the rule level. Getting this limit on record early is exactly what the shadow phase is for.

## Security posture

- Runs elevated; **the policy core is pure and I/O-free** — pinned by unit/property tests, no unsafe anywhere in it.
- Rule namespace hygiene: Phase 1+ touches only `UF-*` rules, exact-prefix matched; foreign rules are never enumerated or removed.
- Crash safety (designed, lands with Phase 1): gate state is journaled **before** the firewall flip and reconciled at startup; a torn state file can only ever fail toward blocked.
- No shell-outs to `netsh`/`wevtutil` — typed API/COM calls only, so no locale-dependent parsing.
- Shadow log is append-only JSONL; nothing leaves the machine.

## Building

```powershell
cargo build --release   # ~a few MB single exe, no runtime
cargo test              # policy core tests
```

## License

[Apache-2.0](LICENSE) — same as the AutoCommand family.
