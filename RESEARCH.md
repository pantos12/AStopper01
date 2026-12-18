# Research log

Notes from the automatic hardening runs. Everything here is paraphrased from public sources and
treated as untrusted leads: ideas only, defensive only, no code or indicators copied into the Worker
beyond generic patterns.

## 2026-12-18 (first run)

What was new (no earlier entry, so this covers mid-November to mid-December 2026):

- **Behaviour outlasts strings.** Elastic and Microsoft both say the durable signal is what is asked
  for and how fast, not the address or the user-agent. After a block, ARTEX and CyberStrikeAI come
  back from new proxies with new user-agents, and ARTEX tells its workers a 404 is not the end of an
  attempt. This supports AStopper01's planted-key and strike design and raises the priority of
  identity that is not IP-only.
  [Elastic](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex),
  [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- **Default builds still name themselves.** Many observed user-agents contain the framework name or
  a helper name (artex-verify, artex-enrich, spa-api-recon, pentest-recon, norma). Renamed forks
  drop them, so they are a cheap extra signal only.
  [ThreatDefence](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting),
  [Wiz](https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks)
- **The "not-found canary".** Before mapping a site the agents ask for an invented path
  (zzz-nonexistent..., zz-notexist...) to learn what a 404 looks like, often right after fetching
  API documentation such as a swagger/openapi page. Reported by Wiz, Eye Security and ThreatDefence
  (same links, plus [SOC Prime](https://socprime.com/blog/artex-detection-hunting-the-ai-pentest-framework-turned-attack-platform/)).
- **Decoys work, and attackers are adapting.** The Cloud Security Alliance note (2 Dec) collects
  evidence that agents chase fake secrets and burn budget in tarpits, and recommends honeytokens in
  .env files and "fake win" answers. It also describes a fork (ARTEX-ymh) that recognises stock
  honeypot banners, wraps target content as untrusted data, and marks a host as a tarpit after
  about 40 fetches. Lesson: bait must look like the real stack, not like a well-known example.
  [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/),
  [r/blueteamsec thread](https://www.reddit.com/r/blueteamsec/comments/1xnzeda/artex_fork_learns_to_spot_honeypots/) (title and summary only; page could not be read)
- **Mixed clients from one address.** Elastic's hunt counts how many kinds of client (curl, Python,
  browser, cloud CLI) one address uses within a minute; three or more with a burst is unusual.
- **On X:** NebuSec open-sourced "ArtexPot", decoys that run code back on the attacking agent
  ([post](https://x.com/nebusecurity/status/2127570634519826563)); Armorer announced adaptive decoys
  that held ARTEX for over a day ([post](https://x.com/begimher/status/2132855497669963982)).
  **ArtexPot-style hack-back is deliberately not adopted**: it is offensive, and CSA notes it is
  likely unlawful in many places. Only the passive lesson (agents follow convincing lures) is used.

What changed because of it:

- **Fail open** (backlog item 1): any KV or internal error now sends the request to the origin
  instead of returning an error; the origin is contacted exactly once.
- **Self-named attack tools and not-found canaries count as strikes**: a request whose user-agent
  names a framework or helper is one strike regardless of path; invented "nonexistent" probe paths
  that 404 are strikes too. Three strikes flag as before.
- Tests: 14 -> 23, all passing.
