# Backlog

One or two items are taken per automatic run, top first unless research says otherwise.

## Done

- [x] Fail open: any KV or internal error passes the request to the origin (2026-12-18).
- [x] Self-named attack-tool user-agents and "not-found canary" paths count as strikes
      (2026-12-18; source: ThreatDefence, Wiz, Elastic write-ups, see RESEARCH.md).

## Open

- [ ] KV write budget: cap writes per minute so an attacker cannot exhaust the free-tier daily write
      limit; degrade to in-memory counting. (More urgent now: tool user-agents add a write per request.)
- [ ] Bait credentials: a decoy username/password pair that flags any visitor who later submits it
      to a real login path.
- [ ] Honey paths in robots.txt and a hidden HTML link, since agents read both.
- [ ] Stronger visitor identity than IP alone (ASN plus user-agent and header-order hash) for
      visitors that rotate addresses. (Source 2026-12-18: Elastic reports frameworks return from new
      proxies and user-agents after a block.)
- [ ] Optional push of flagged addresses into a Cloudflare WAF IP list so blocking happens at the
      edge without the Worker.
- [ ] Configurable decoy set per stack (WordPress, Laravel, Node, Django) and randomised bait values.
- [ ] Structured JSON logs and a daily summary to the alert webhook.
- [ ] Add an MIT LICENSE only if Djuro has asked for it in intel/inbox.md. (Not asked as of 2026-12-18;
      no intel/inbox.md exists.)

## New ideas from research

- [ ] Make bait less recognisable: the AWS decoy uses the well-known documentation example key id,
      and every planted key has the fixed `dg_live_` prefix; a deception-aware agent can spot both.
      Generate key ids per visitor and use stack-typical key shapes. (Source: CSA note, ARTEX-ymh
      fork analysis, 2026-12-18.) Needs care: the prefix is how planted keys are found again.
- [ ] Mapping signature: API-docs fetch (swagger/openapi) followed at once by an invented path
      should count double. (Source: Wiz via SOC Prime.)
- [ ] Client-mix signal: three or more client families (curl, Python, browser, Go) from one visitor
      within a minute as a strike. (Source: Elastic.)
- [ ] "Fake win" decoys: decoy login that accepts the bait credentials and serves a slow, empty
      admin page, to spend agent budget. Passive only. (Source: CSA, Microsoft.)
- [ ] Decoy runtime-config paths (`/env.js`, `/assets/config.json`) as opt-in decoys; not on by
      default because real single-page apps serve them. (Source: ThreatDefence.)
- [ ] Shadow-mode caveat: a blocked visitor returning from a new address starts at zero strikes;
      document this in README once identity work lands.

## Rejected

- Hack-back / counter-exploitation lures (ArtexPot style). Offensive and legally risky; out of scope.
- Counting `.js.map` 404s as strikes: browsers with developer tools open request them.
