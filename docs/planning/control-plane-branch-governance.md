# CFM / CFW control-plane branch governance

## Branch status on 2026-12-12 (UTC)

Use `main` for new changes. The [branch inventory](control-plane-branch-map.json)
records 30 comparisons against two reference branches. At the time of this
check, `main` was `b553dd8e901419d6a2fe57638d07f4cc3b14bb6f`.

| Area | Reference | Result |
| --- | --- | --- |
| Windows desktop and service | [#8](https://github.com/billlza/cfw-rs/pull/8) | Merged. `lza/cfw-0.5.0-windows` is the historical comparison target for the checkpoints. |
| Physical Wi-Fi identity | [#9](https://github.com/billlza/cfw-rs/pull/9) | Merged. The app uses OS network observations for local policy. |
| Mobile egress observer | [#10](https://github.com/billlza/cfw-rs/pull/10) | Merged. The standalone tool reports transfer observations and inventories vendor archives. |
| Windows recovery and routing | [#170](https://github.com/billlza/cfw-rs/pull/170) | Merged. Includes settings recovery, startup selection and diagnostic journal fixes. |

Of the 25 Windows checkpoints, 24 are ancestors of the #8 head. The remaining
one, `lza/cfw-0.5.0-windows-shell`, points to the same commit as that head,
`9f83e8a02bc8e7b688f42132482cad74d9c51ec1`. A separate ancestry check confirms
that this commit is in `main`. Both historical release refs and both refs
in the inventory's `independent_review_branches` group are also in `main`.
The group names describe how the audit compares refs. They do not determine
whether a pull request is open.

The remaining comparison concerns `lza/cfw-worker-retirement` at `c9a2b39c`.
It has six commits outside the #8 history, while the #8 side has 190.
Commit counts alone overstate the remaining work. For example, `git cherry`
identifies patch equivalents for `ef7869de` and `c9a2b39c` in `main`, which
already includes worker retirement handling and further tests. Compare
current behavior before proposing any additional changes.

### Earlier observation

On 2026-10-21, the Windows shell and integration refs both pointed to
`56505c013b8d6558d96241622b6574f22cbdeb02`. At that time the retirement
experiment had one unique commit and the integration branch had three.
The refs have since advanced. Recheck their current SHAs before making
branch decisions.

## Ownership and scope

The existing Rust cfw-controller crate provides **local Clash-compatible
controller/stream functionality**. It is not a remote administrator of M7 Pro,
a multi-tenant VPS authority or a billing/control-plane database.

CFM network automation can react to a physical interface; it does not thereby
certify that the interface is a NETGEAR MR7450, nor that a given IP belongs
to a cellular operator. Windows SCM authorization controls local Windows
services and **must not** become authority for VPS customer accounts.

The intended future remote system has clear independent boundaries:

1. **VPS admission/enforcement (not yet implemented)**: individual authenticated
   peers, atomic quotas, hard rate and connection limits, fail-closed service
   restart, revocation and a global carrier-data cutoff. These policies live
   on the VPS or trusted egress, not merely a laptop screen.
2. **UK cellular egress**: a vendor-supported M7 Pro Agent if such an execution
   path is independently demonstrated; otherwise a dedicated gateway or a
   temporary Mac egress PoC. No root/debug/program execution has been proven on
   MR7450-100EUS_01.15.
3. **Mac operator control surface**: query signed/read-only VPS telemetry,
   analyze anomalies, alert the operator, and eventually request authorized
   emergency policies. An offline Mac cannot disable the VPS rules.
4. **CFM / CFW users**: peer identity and traffic reporting must be separate
   from the client's local proxies and OS privilege boundary; no embedded
   shared administrator credentials or unauthenticated SOCKS listeners.

A monitoring result cannot establish that user traffic is lawful, and
unencrypted traffic contents are not a default monitoring input.

## Mythic Beasts deployment prerequisites

Mythic Beasts officially offers IPv6 on its VPS services while public IPv4 is
optional. Do **not** assume that this customer's VPS already has IPv4 or a
particular OS/image, WireGuard interface, firewall tool or free bandwidth.
The provider has documented web/serial/VNC out-of-band console recovery and
an authenticated VPS provisioning API. None of these facts establishes
permission to change this particular VPS without explicit account access.

Read-only validation before any deployment:

- Confirm actual VPS ID, OS/kernel, public IPv4/IPv6, upstream firewall and
  available monthly bandwidth **without sharing any login secret in Git**.
- Confirm a working out-of-band console/rescue path before firewall changes.
- Confirm whether mobile SIM service terms permit the intended sharing
  arrangement and whether UK immigration/commercial/communications rules
  allow the proposed activity. Do not open public peer registration yet.
- Confirm telemetry role only allows a fixed narrow observation command. A
  read-only observer must never be able to start/stop the data plane.
- Explicitly test both IPv4 and IPv6 traffic and the M7 Pro SIM uplink
  bottleneck. WireGuard transfer counters are not carrier-billed usage.

References:
- https://www.mythic-beasts.com/sales/ipv6/
- https://www.mythic-beasts.com/support/servers/consoles
- https://www.mythic-beasts.com/support/api/vps/quickstart

## Where to make changes

- Branch from the current `main` for product fixes. Leave the Windows
  milestones available for historical comparisons.
- Keep the observer, its tests and the offline firmware inventory under
  `tools/mobile-egress-guard/`. Changes to physical network detection belong
  to the desktop application and need their own platform validation.
- Review worker retirement changes against the current Windows implementation
  and its native tests. Preserve the existing cleanup guarantees.
- Keep VPS enforcement changes separate from monitoring. They require
  dedicated tests, an audit trail, explicit policy identity and approval
  before a production change. An observer test cannot certify enforcement.
- Before retiring a tracked ref, check for active worktrees and update the
  inventory deliberately. The audit fails if any named ref is missing.
  An ancestry result alone never authorizes branch deletion, force pushes,
  merging a draft or retagging a release.

## Reproduce branch ancestry without mutation

From a clone with all relevant remote-tracking refs already fetched:

    python3 tools/branch-governance/audit.py \
      --repository . \
      --manifest docs/planning/control-plane-branch-map.json \
      --remote origin \
      --strict

The tool reads local Git history. A missing ref fails the audit. With
`--strict`, any Windows checkpoint outside the Windows comparison branch
or historical release outside `main` also fails. The tool reports
experimental and independent review refs separately. Inspect their
`status` and commit counts even when the overall result is `expected_history`.
The output date comes from the inventory. Use the reported SHAs to identify
the actual inputs of a later run.

Check the Windows comparison branch against the current main branch separately.

    git merge-base --is-ancestor origin/lza/cfw-0.5.0-windows origin/main
    git cherry origin/main origin/lza/cfw-worker-retirement

The unit tests use disposable local Git histories. The workflow additionally
fetches public branch refs into its runner and repeats the strict audit.
Neither check exercises a router, a VPS or a production deployment.
