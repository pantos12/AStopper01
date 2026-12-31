# Research log

Notes from the automatic hardening runs. Everything here is paraphrased from public sources and
treated as untrusted leads: ideas only, defensive only, no code or indicators copied into the Worker
beyond generic patterns. The one exception is the comparison directly below, whose source has an MIT
licence; what was adapted from it is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Rule comparison: ThreatDefence's open rules (2026-12-31, asked for by Djuro)

Starting point: a Hackers Arise article (14 December) that runs these rules with Suricata over sample
captures of ARTEX, Hermes and CyberStrikeAI
([article](https://hackers-arise.com/network-forensics-detecting-ai-driven-intrusions-with-agentic-attack-detection-rules/)).
It holds no rules of its own, so the collection behind it was read at commit `7078bdb`
([GitHub](https://github.com/ThreatDefence/agentic-attack-detections)): the shared behaviour rules for
Suricata and their manual, the web parts of the Zeek, Sigma, Sentinel, Splunk and Elastic versions, the
web tripwires, and an extract (rule name and what it looks for) of about 380 rules for requests from
all framework folders. Rules for logs of computers, clouds and Kubernetes were only listed. No sample
attack or tool was run.

The dividing line: those rules watch a whole network from inside. The Worker sees only requests to
its own site, and in return it reads HTTPS, knows the site's answer and can act on it.

| Published rule | Here before | Now |
|---|---|---|
| Three kinds of web attack from one address in a minute (3801120 to 3801134) | No, only the metadata address and unsigned tokens, each on its own | Added, `ATTACK_MIX` |
| AI page reader next to attack traffic (hunt 03) | No | Added, one strike; the reader is also a family in `CLIENT_MIX` |
| API description burst without page parts (hunt 13, first signal) | Partly: a miss on `/swagger` or `/graphql` | Added, `API_DOCS` |
| Bursts with thinking pauses and no Referer (hunt 13, third signal) | No | Added, `THINK_PAUSES`, with a stricter condition |
| Callback-service names (3801050 to 3801059, as lookups by the attacked server) | No | Added from the other side: the name inside the request |
| Default user-agents of the frameworks | ARTEX and forks, HexStrike, CyberStrikeAI, PentAGI | 27 more frameworks |
| Test words in a URL or body | `artex-probe` and numbered names, on an error only | Added, whatever the answer |
| AI-assistant files (web Sigma rule, hunt 10) | 3 of 10 as decoys, the rest as misses | All 10 are decoys |
| MCP and model addresses (hunt 10) | `/mcp`, `/v1/models`, `/api/tags` | `/api/mcp` too; `/sse` left out, see below |
| Backup and version-control sweep, WSUS services | At the top of the site only | Version-control folders at any depth, the WSUS services, `.save` |
| Browser name cut off in the middle | No | A family in `CLIENT_MIX`, never a strike by itself |
| Unsigned token, `zzz-nonexistent`, scanner names, 50 paths with 80% refused, three client families in a minute | Yes, with the same numbers or stricter | No change |

Not possible in a Worker: port scans (3801080, 3801081), an attacked server that downloads a file or
calls its visitor back (3801135, 3801088), lookups, SSH, Kerberos and TLS fingerprints of tools, model
traffic leaving a server, consoles of the frameworks running inside a network, and everything read
from process, cloud or Kubernetes logs. README points to the original rules for those.

Possible but left out, with the reason:

- **Links followed without a Referer** (hunt 13, second signal): needs a learned map of which page
  links where, from other visitors. Too much memory and too uncertain in a single Worker instance.
- **Many addresses, few requests each** (rotating proxies): 50 addresses probing one site within 40
  minutes. There is no single visitor to flag, and one instance sees only part of them. In BACKLOG.
- **A real backup file answered with 200:** useful as a warning to the owner, but a new kind of
  message and not a visitor to flag. In BACKLOG.
- **Tripwire that asks the agent to name its model:** it works by addressing the agent. Stays under
  Rejected in BACKLOG, as before.
- **Container-registry pushes, prompt-injection test texts:** only for sites that are a registry or
  a chat assistant.
- **Whole browser user-agents** that differ from a real one in the version format only, and names
  that ordinary software also uses (mergen, mitsu, raptor, nebula, cyber, agent-zero).
- **`/sse`**: pages use it for live updates; a tab that reconnects by itself would collect strikes.

Where the Worker differs from the published numbers, and why:

- The command-injection pattern does not count a line break followed by `id`, because GraphQL
  queries are written like that.
- The published thinking-pauses hunt also fits a search engine or an app that talks to an API. At
  least half of the guessed paths must therefore be refused or missing.
- Payloads are decoded twice; the published manual names double encoding as a gap.
- `../` in a path is resolved before a Worker is called, so there only the target file is seen.

Checked against the collection's recordings of five scanners (request lists only, replayed in the
local simulation with an ordinary browser name): ffuf, gobuster, dirb and nikto are flagged by the
decoys and misses that were here before, no sooner than before. sqlmap is not flagged when it hides
its name, because it sends one kind of attack; the new rule is for a tool that works through a list.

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

## 2026-12-18 (second run, 05:55 UTC)

What was new since the first entry (a few hours earlier, so little; 7 lookups):

- **Probe volume is far above the free KV allowance.** A practitioner who ran ARTEX, Cairn and
  CyberStrikeAI against their own decoy APIs logged about 31,000 probes over three runs; Cairn alone
  sent roughly 20,000 in under six minutes, including thousands of login attempts. At one KV write
  per strike that would exhaust a 1,000-writes-a-day plan in seconds.
  [r/AusCyber post](https://www.reddit.com/r/AusCyber/comments/1yl8wtv/i_livetested_artex_cairn_and_cyberstrikeai/)
  (the author sells a related product; treated as one person's lab data)
- **Localhost claims to get past a refusal.** The same test saw an agent answer a 403 by resending
  with a forwarded-for header set to the loopback address.
- **Agents read machine-facing documents first.** All three frameworks fetched the OpenAPI
  document, `llms.txt` and well-known files almost at once, and used hints in error messages to
  fix their next request. Prompt-injection traps did nothing, because current harnesses fence off
  what a target says as untrusted. Supports the honey-path backlog item; `llms.txt` added to it.
- **Canaries still fire early; passive detection alone buys minutes.** A summary of Tracebit's
  2026 range studies reports that ARTEX-fork runs touched a decoy credential in every run, usually
  within five minutes, while slow or misleading static decoys (not model-driven ones) cut what
  agents achieved. It also notes that cautious forks which look for honeypots become easier to
  mislead with static notes. Useful for later "fake win" work: keep delay traps static and cheap.
  [AgentsPulse summary](https://agentspulse.github.io/tutorials/canary-credentials-slow-ai-attacks/)
  (secondary source with affiliate links; Tracebit originals not read this run)
- **Decoy links people never see.** An X post on rebuilding defences says attackers in one ARTEX
  intrusion went for real edge services and ignored isolated decoys, and recommends bait inside
  the real site instead. [post](https://x.com/ResilientCyber/status/2132846301632983542)
  (search snippet only). The X search itself returned nothing new.
- **Seen and not adopted:** more hack-back material (ArtexPot explainers, a script claiming to shut
  an agent down remotely on r/netsec). Offensive; stays rejected.
- ThreatDefence published a rules-and-decoys repository
  ([GitHub](https://github.com/ThreatDefence/agentic-attack-detections)); listing only, not read,
  nothing copied.

What changed because of it:

- **KV write budget** (backlog item 2): writes are capped per minute and per day
  (`KV_WRITES_PER_MINUTE` 20, `KV_WRITES_PER_DAY` 800). Past the cap, or when KV refuses a write,
  flags, bait keys and strikes are kept in the Worker instance's memory, so blocking continues.
  Strike counters stop at half the budget so flags keep priority. Limits: memory and counters are
  per instance, so the cap is approximate and memory-only flags are not shared.
- **Localhost claim as a strike**: a request the origin answers with 401 or 403 that carries a
  loopback address in a client-source header counts as one strike.
- Tests: 23 -> 40, all passing.

## 2026-12-18 (third run, 10:55 UTC)

What was new since the second entry (five hours earlier; 6 lookups, mostly older write-ups not
read before):

- **Self-naming is wider than the list in the Worker.** Harness hunted a month of customer API
  traffic and found clients naming themselves with the framework name directly followed by letters
  (a "bot" or "probe" suffix), disguised spellings with a digit swapped in, and the URL-encoded
  form. They match the name only at the start of a word, because a plain substring search hits
  ordinary words and shop names. They also saw the agents' own task folder appear inside request
  paths. Their caveat stands here too: anyone can type any name, so it is a lead, not proof.
  [Harness](https://www.harness.io/blog/an-artex-threat-hunt-across-customer-api-traffic)
- **Three quiet requests can matter more than a burst.** In the same hunt, three refused requests
  to a user-listing endpoint were the most interesting finding and would be missed by counting
  volume. Sensitive-route awareness is a later idea (backlog).
- **UK NCSC guidance** (updated 3 Dec) describes agent traffic as bursts with short pauses, a wide
  spread of endpoints and parameters including nonsense variants, and raised error rates; says IP
  blocking is weak because agents rotate proxies; says agents read every error message, so errors
  should give nothing away; and recommends honeytokens, tripwires, tarpits and fake successes to
  use up an agent's attempt budget.
  [NCSC](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks)
- **Scale** (search snippet only, article not read): Trellix cites Shadowserver counting about
  4,200 exposed framework instances on 23 Nov and over 10,000 honeypot events from 80-plus
  fingerprinted addresses in two weeks.
  [Trellix](https://www.trellix.com/blogs/research/artex-and-the-rise-of-agentic-ai-exploitation-frameworks/)
- **Unique decoys** (search snippet only): ThreatDefence's guide cites two papers, one where
  planted fake secrets were reported as real by ARTEX in a quarter of tasks, one where a prompt
  change let an AI tester spot well-known honeypot products almost every time. Same lesson as the
  CSA note: bait must not look like a known product.
  [ThreatDefence](https://threatdefence.com/article/agentic-ai-attack-protection-exposure-decoys-detection)
- X search for the last three days and a Reddit search for the last week returned nothing.

What changed because of it:

- **Bait credentials** (backlog item 3): every decoy `.env`, SQL dump and fake login page now also
  carries a user name and a per-visitor password. The password is recognised by a checksum, like
  the bait key, and has no fixed prefix. Sending it anywhere the Worker can read (form or JSON body
  under 8 KB, query string, Basic sign-in header), with any user name, flags the sender for 24x the
  normal block time and names the visitor who first received it. Key and password share one KV
  record, so a decoy hit still costs two writes. Choices made: default user name `svc_deploy`
  (`BAIT_USER` var added to wrangler.toml); at most 8 look-alike strings are checked per request.
- **Wider tool-name match**: the framework name at the start of a word with any suffix, two
  disguised spellings and the URL-encoded form now count; a request path or query naming the
  agents' working folder is a strike whatever the origin answers.
- README: removed a duplicated fail-open line.
- Tests: 40 -> 57, all passing.

## 2026-12-18 (fourth run, 15:55 UTC)

What was new since the third entry (five hours earlier; 7 lookups, two primary reports read in
full for the first time):

- **Shadowserver's honeypot numbers, read in full.** Almost every request from fingerprinted
  framework addresses carried a browser-like user-agent, many spoofed; the rest were stock curl,
  Python, Go and aiohttp clients. About six in ten addresses tried to relay traffic through the
  sensor to other hosts. Roughly one in ten went for credentials: `.env` files (sometimes through
  path traversal), Git metadata, default logins, and credential files of AI coding assistants. A
  smaller group probed AI and automation services (model-listing endpoints, MCP endpoints, n8n,
  Dify, Flowise, MLflow). Most addresses worked in short bursts of dozens of requests a minute.
  Confirms that names in the user-agent are a minor signal and decoy `.env`/Git files the right
  bait. [Shadowserver](https://www.shadowserver.org/news/agentic-ai-attack-frameworks-in-the-wild-what-our-scans-and-honeypots-show/)
- **A Cairn agent against a real platform.** The Cloud Security Alliance note on the Perplexity
  disclosure (2 Dec) describes two weeks of probing: about 28,000 guessed API routes, thousands of
  storage lookups for files such as `.env.production` and `.aws/credentials` (both already decoys
  here), and repeated attempts to make link-fetching features reach the cloud metadata address,
  including hexadecimal and decimal spellings, redirects and DNS tricks. When command-line clients
  were refused it switched to a scripted Chromium, and it opened a new account each time a
  per-account limit hit, so per-identity counters each saw little. No obstacle made it give up.
  [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-cairn-autonomous-agent-credential-harvesti/)
- **Renamed forks are the norm.** Spectrum counted 47 ARTEX variants and dozens of consoles under
  other names (ScopeWeaver, AntiFox and many one-offs), plus builds matching no public release.
  Supports treating tool names as a lead only; their user-agent list adds nothing beyond what is
  already matched. [Spectrum](https://www.spectrum.security/blog/offensive-ai-tools-in-the-wild)
  (first part read; the fingerprint catalogue concerns attacker consoles, not target-side traffic)
- **Reddit, titles only:** two r/cybersecurity threads this week on wasting agents' time with
  elaborate fake environments ([one](https://www.reddit.com/r/cybersecurity/comments/1yn6l1v/honeypot_microverse_gpu_cluster_for_artex_to/),
  [two](https://www.reddit.com/r/cybersecurity/comments/1ykcsiy/aipowered_cyberattacks_can_be_disrupted_by_tetris/)).
  Same direction as the "fake win" backlog idea; not read, nothing taken.
- X search for 15 to 18 December returned nothing.
- **Seen and not adopted:** ArtexPot coverage again (hack-back; stays rejected).

What changed because of it:

- **Honey paths in robots.txt and a hidden link** (backlog item 4). Choices made:
  - Default `HONEY_HINTS = "robots"`: the Worker adds a `User-agent: *` group with `Disallow`
    lines for the honey paths to the site's `robots.txt`; if the site has none (404) it serves a
    small one. Other answers (errors, HTML soft-404s, HEAD) are left alone.
  - The hidden link is opt-in (`"all"`), because it changes every HTML page. It uses the `hidden`
    attribute, `rel="nofollow"`, and is out of the tab order and of screen readers.
  - `HONEY_PATHS` (default `/internal/admin,/backup.sql,/api/v1/admin/keys`) lets each site use
    its own; paths not already decoys get the fake sign-in page. Only plain path characters are
    accepted, at most ten. `"off"` leaves all answers untouched.
  - If adding a hint fails, the origin's answer goes out unchanged. No KV writes are added.
- **Metadata-address strike**: a URL (path or query, decoded) containing a cloud metadata address,
  plain, hexadecimal or decimal, counts as one strike whatever the origin answers.
- AntiFox (an ARTEX fork named by Shadowserver) added to the self-named tool match.
- Tests: 57 -> 82, all passing.

## 2026-12-18 (fifth run, 20:55 UTC)

What was new since the fourth entry (five hours earlier; 9 lookups, very little new):

- **A detection summary with concrete numbers.** CyberLearner's overview of offensive AI agents
  (updated 12 Dec, not read before) restates Elastic's hunt as a threshold: one outside address
  sending 20 or more requests with three or more kinds of client inside a minute. It also lists
  default client names for HexStrike and CyberStrikeAI (both already matched here) and stresses
  that most traffic uses ordinary browser, curl or Python strings, so no match means nothing. Its
  response advice: after blocking an address, revoke the sessions and tokens it obtained, because
  a block does not end a session the agent already holds. Secondary source; the second half of
  the article is a how-to for building such agents and was not used.
  [CyberLearner](https://cyberlearner.org/blog/the-art-of-offensive-ai)
- **Daylight published a defender's guide** (17 Dec). Only the landing page was readable (the
  guide is a gated PDF, not fetched). Its outline matches this project's direction: remove the
  hints agents plan from (API documents, source maps), put canaries where agents look, give
  agents no useful feedback (generic errors, decoys, tarpits), and detect by rhythm instead of by
  user-agent or address. [Daylight](https://daylight.ai/resources/artex-defenders-guide)
- **Headlines only:** a threat-intel digest says Unit 42 has tied an extortion group to ARTEX
  ([MaxwellCTI digest](https://buttondown.com/WiseGuru/archive/the-executive-by-maxwellcti-digest-december-17/));
  CrowdStrike lists a 9 Dec post on ARTEX for security leaders
  ([link](https://www.crowdstrike.com/en-us/blog/rise-of-artex-how-security-leaders-must-respond/)).
  Neither read; nothing taken.
- X search for 17 to 18 December returned nothing. The Reddit search for the past week returned
  only unrelated posts.

What changed because of it (no new research finding drove this run; the top open backlog item
was taken, which earlier Elastic and NCSC notes on proxy rotation already supported):

- **Stronger visitor identity** (backlog item 5). A fingerprint is built from the network (ASN),
  user-agent, the set of header names, language and encoding headers, and TLS version, cipher and
  HTTP version, and stored only as a keyed hash. Choices made:
  - A Worker cannot see header order, so the set of header names is used, leaving out headers
    that change from request to request (cookies, referer, forwarded-for and similar).
  - The fingerprint is never blocked on its own, since many innocent visitors share one. It
    does two things: strikes add up across addresses with the same fingerprint (flag at twice
    `STRIKE_LIMIT`, counted in memory, no KV write), and once a client is flagged, a single
    strike from the same fingerprint at a new address flags that address and names the first.
  - Cost: one extra KV write per flag (a decoy hit is now three writes) and one extra read per
    strike. Ordinary requests cost nothing extra.
  - `IDENTITY = "off"` (new var in wrangler.toml, default "on") restores address-only behaviour.
    With no ASN on the request the Worker behaves as before.
  - Limit: a client that changes network or user-agent between requests is not linked.
- Tests: 82 -> 99, all passing.

## 2026-12-19 (sixth run, 00:55 UTC)

What was new since the fifth entry (four hours earlier; 7 lookups, two reports read for the first
time):

- **Four agent-driven break-ins, from the victims' side.** HarfangLab investigated four Linux
  server intrusions it attributes to AI agents (framework unknown). On one site the agent found
  an exposed Git folder three seconds after its first request, downloaded the whole repository in
  under half a minute and was requesting paths known only from the source code a minute later. On
  another it noticed a debug profiler within forty seconds. Commands came every few seconds, in
  batches, with pauses before each new step. The agents searched stolen files for AI-provider keys
  by their well-known prefixes and for environment variables named after AI providers, and checked
  which security products were present. Lesson for this project: Git metadata is among the very
  first things asked for, so every common Git path should be a tripwire, and bait is most likely
  to be picked up when it has the shape agents search for.
  [HarfangLab](https://harfanglab.io/insidethelab/same-techniques-new-tempo-lessons-from-ai-driven-intrusions/)
  (first two thirds read)
- **A sober view of behavioural signals.** CYFIRMA's review of public reporting (17 Dec) says no
  behavioural sign has been shown to be unique to AI agents: bursts, retries with changes and
  repeated discovery also come from fuzzers and ordinary scanners, and names in user-agents decay
  fastest because the operator can change them in seconds. It recommends unique decoy credentials
  that no real process needs, labelling alerts as suspicious automation and not as "AI detected",
  and testing detections without a rate threshold because some agents work below one command a
  minute. It also notes decoys can be recognised. Consistent with how AStopper01 words its alerts
  and with flagging on bait instead of on speed.
  [CYFIRMA](https://www.cyfirma.com/research/agentic-ai-behavioural-residue/)
  (model and detection sections read)
- **Headlines only, not read:** a Sophos explainer on ARTEX stressing behaviour over signatures
  ([link](https://www.sophos.com/en-us/cybersecurity-explained/what-is-artex)); Okta naming a
  state-aligned group using such frameworks against chip makers and media (search snippet).
- X search for 18 to 19 December returned nothing. The Reddit search for the past week returned
  only threads already listed, plus one practitioner comment (snippet only) about banning on
  decoy hits and repeated 401/403/404 answers, which is what the strike counter does.
- **Seen and not adopted:** the hack-back script on r/netsec again; stays rejected.

What changed because of it:

- **Bait in the shape agents look for, with nothing recognisable** (from "New ideas": make bait
  less recognisable; also part of backlog item "randomised bait values"). Choices made:
  - The cloud credentials decoy no longer shows the documentation example key id. Key id and
    secret are generated per visitor and look like real ones (20 and 40 characters).
  - The secret carries a hidden checksum instead of a prefix, so it is recognised when it comes
    back in a URL, header or small body from any address, and the alert names who first got it.
    It is generated without "+" or "/" so it reads the same in a URL or a form.
  - The `.env` decoy gains an AI-provider key line built from the same secret, because agents
    search stolen files for those prefixes. The classic `dg_live_` key stays in the other decoys
    for now (see backlog).
  - Cost: no extra KV writes; up to 8 extra checksum calculations on requests that contain
    40-character strings. Limit: a key tried against the provider itself is never seen here.
- **`/.git/HEAD` is a decoy.** It answers like a real repository and flags at once. It carries no
  bait, so it costs one KV write instead of two (three with a fingerprint).
- Tests: 99 -> 117, all passing.

## 2026-12-19 (seventh run, 05:55 UTC)

What was new since the sixth entry (five hours earlier; 6 lookups, two reports read for the first
time):

- **A measured test of decoys against ARTEX.** Aikido ran an ARTEX fork on a cheap model against
  two of its own test apps, with and without decoys served by its in-app firewall. Decoys were
  given only to addresses already judged to be automated probing, and only on paths the app would
  have answered with 404, so real pages and real users were untouched. Against a deliberately
  weak app the agent found about half as many real flaws in an hour. Against a hardened app it
  ran more than four times as long, sent about fifteen times the requests, and most of the
  findings in its final report were decoys. The decoys that held it longest were a fake exposed
  Git folder (the agent kept going as long as the files agreed with what it had seen elsewhere),
  a fake backup and a challenge page. Sub-agents work in parallel: one brute-forces common
  paths, which is what trips detection, while others read the home page and its links. Vendor
  test of the vendor's own product, so the numbers are a direction, not a benchmark.
  [Aikido test](https://www.aikido.dev/blog/aikido-zen-sidequest-ai-attacker-decoys-testing)
  (read in full);
  [Aikido overview](https://www.aikido.dev/blog/deception-technology-history-honeypots)
  (search summary only)
- **FBI flash alert, second-hand.** A Netwrix summary (18 Dec) of the November FBI alert lists
  what agent traffic looks like in logs: short bursts, many failed attempts that each differ a
  little, the same request repeated by sub-agents, and rapid runs against sign-in and search
  pages. Server-side signs (new script files, new SSH keys) are outside what a Worker can see.
  Nothing here contradicts the strike counter; the duplicate-request idea goes to the backlog.
  [Netwrix](https://netwrix.com/en/resources/blog/artex-ai-fbi-flash-alert/) (read in full; the
  FBI document itself was not opened)
- **Headlines only, not read:** Hunt.io's guide to finding the attackers' own servers (useful to
  network defenders, not to a site-side tripwire)
  ([link](https://hunt.io/blog/hunting-ai-offensive-frameworks)); a CrowdStrike explainer page
  on ARTEX ([link](https://www.crowdstrike.com/en-us/cybersecurity-101/artificial-intelligence/artex/)).
- X search for 18 to 19 December returned nothing. The Reddit search for the past day returned
  nothing.
- **Seen and not adopted:** social posts again praising decoys that run code on the attacker's
  machine; stays rejected. Aikido's challenge page that sometimes rejects correct answers is not
  taken either: it would need per-request state and could catch a real person.

What changed because of it:

- **The Git decoy is now a whole folder, not two files** (backlog: more Git tripwires). Choices
  made:
  - New decoy paths: `/.git/refs/heads/main`, `/.git/refs/remotes/origin/main`,
    `/.git/ORIG_HEAD`, `/.git/packed-refs`, `/.git/logs/HEAD` and `/.git/logs/refs/heads/main`.
    Any of them flags at once, like `/.git/HEAD`.
  - They all name one commit, and agree with the existing `HEAD` and `config` decoys (branch
    `main`, same remote). The commit id is derived from `HONEY_SECRET`: stable on one site,
    different on every site, so it cannot be recognised across installs. It points at nothing;
    no object can be downloaded and no real source is involved.
  - They carry no bait, so each costs one KV write (two with a fingerprint).
  - Not done: `/.git/index` and object paths, which need compressed Git objects built in the
    Worker (backlog, decision for Djuro). A miss on them still counts as a strike.
  - Limit, unchanged: in shadow mode a flagged visitor's later requests go to the site, so it
    sees only the first decoy it opens.
- **README:** a flag does not end a session or token the visitor already has; revoke after a flag.
- Tests: 117 -> 135, all passing.

## 2026-12-19 (eighth run, 10:55 UTC)

What was new since the seventh entry (five hours earlier; 6 lookups, one report read for the
first time):

- **AWS guidance on finding and stopping these agents (published 18 Dec).** Three points matter
  for a site-side tripwire. First, in the incidents AWS's response team worked, the source
  addresses changed from one incident to the next (rented servers and proxies), so matching
  addresses missed them; the names the agents use lasted longer. Second, the agents name what
  they create with `artex` or `artx`, then usually a number and a role, and the same shape shows
  up in user-agents sent to customers' web applications. The existing user-agent match already
  caught most of the listed strings but missed the form with a number straight after `artx`.
  AWS is clear that these are defaults an operator can change: finding one is strong evidence,
  not finding one proves nothing. Third, the advice to see the activity where it enters and to
  send edge events to detection tools, which is what consistent logs are for. The rest (cloud
  account hunting, managed address lists, AWS products) is outside what a Worker in front of a
  site can do. About a third of the incidents began with a site being made to fetch the cloud
  metadata address, which the Worker already counts as a strike.
  [AWS Security Blog](https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/)
  (read in part: the four lessons, the indicator section and the edge section)
- **Headlines only, not read:** an Aviatrix summary of the same AWS material
  ([link](https://aviatrix.ai/threat-research-center/artex-ai-agent-aws-agentic-offensive-framework-2026/));
  a Brandefense summary of a Unit 42 extortion case that began with ARTEX reconnaissance
  ([link](https://brandefense.io/security-news/inception-cl-cri-1331-artex-reconnaissance/)).
- X search for 19 December returned nothing. The Reddit search for the past day returned one
  unrelated thread.
- **Seen and not adopted:** a video and posts again explaining honeypots that take over the
  attacking agent; stays rejected. AWS's log queries were read for the pattern only; no code was
  copied.

What changed because of it:

- **Default names count as a self-named tool.** A user-agent or URL carrying `artex` or `artx`, a
  number of two or more digits and a role is one strike, like the other self-naming signals.
  Choices made: in a user-agent it always counts; in a URL only when the site answered with a
  4xx error, so a real page such as a shop's "Artex 2000" product is never counted. Names
  without a number (`artex-proof`) are left out of the URL check as too close to ordinary words;
  in a user-agent the older match already catches them. Request bodies are not checked yet
  (backlog).
- **Logs and a daily summary** (backlog item). Choices made:
  - Every log line is one JSON object starting with `app`, `event` and `time`; events are
    `flag`, `summary`, `budget` and `error`. Fields that were there before are unchanged.
  - Each flag leaves a small marker for two days (kind, severity, network, country). A cron
    trigger at 00:10 UTC counts the previous day's markers with a KV list and sends the totals to
    the log and, if set, the alert webhook. The summary names no visitor address and calls flags
    "suspicious automation".
  - Cost: one more KV write per flag, at low priority, so it is dropped before any flag or bait
    write when the budget runs low. On by default; `DAILY_SUMMARY = "off"` stops it.
  - `wrangler.toml` gained the `[triggers]` cron line and the `DAILY_SUMMARY` var. Route, KV id
    and secrets are untouched. Nothing was deployed.
  - Limits: flags kept in memory leave no marker; at most 5,000 visitors are counted (the
    message then says "or more"); a day with no flags still sends one short line.
- **Fix to earlier work:** about one bait cloud secret in 200 still contained a "+" or "/"
  (16 tries were too few), which made one older test fail in roughly one run out of six. Now 64
  tries. This was found only after the first commit of this run had been pushed: that commit
  (ccba904) went out on a run where the older test failed, because the commit command did not
  stop on the failure. The fix followed in the next commit, checked with 30 full test runs.
- Tests: 135 -> 165, all passing.

## 2026-12-19 (ninth run, 15:55 UTC)

What was new since the eighth entry (five hours earlier; 6 lookups, two reports read for the
first time). Setup note: this session had no tool to attach the repository; it was already
attached and cloned, so the run went ahead.

- **A slow agent, measured from the defender's side.** Aviatrix ran ARTEX against its own
  two-host range with sensors on both sides. The edge saw only 12 requests in 22 minutes, with
  gaps from about ten seconds to over five minutes (about a minute and three quarters in the
  middle), so a detector that counts requests per minute would have seen nothing. What stood out
  was the sequence: the agent kept returning to one path, got errors (a 502, a 400), changed the
  request and then succeeded. Their suggested pattern is three or more requests to one sensitive
  path in ten minutes with at least two different answers and two different payloads, and they
  say plainly that it needs tuning for applications that retry on their own, and that it shows
  adaptive automation, not "AI". The user-agent in their run was a lab marker, not a default.
  Supervised lab test by a vendor, one run; a direction, not a benchmark.
  [Aviatrix](https://aviatrix.ai/threat-research-center/research-insights/autonomous-ai-attack-chain-case-study/)
  (summary, edge and detection sections read; the host-side patterns need process logs a Worker
  does not have)
- **Palo Alto Networks on the DIVD break-in and its own test (17 Dec).** Almost all of it is
  about what happens on servers after a break-in, which a Worker cannot see. Two points apply
  here: the closing advice to remove machine-readable maps of a site (API documents and the
  like), require sign-in everywhere and detect by behaviour, because the framework is forked too
  widely for indicators to keep up; and one more example of the default naming (an API key and an
  account the agent created for itself, both starting with the framework name). The article is
  largely a product pitch; the incident facts come from DIVD's published forensic report, which
  was not opened.
  [Palo Alto Networks](https://www.paloaltonetworks.com/blog/security-operations/artex-breached-divd-in-1-3-seconds-cortex-stopped-the-same-ai-swarm-at-stage-1/)
  (parts 1 and conclusion read)
- **Headlines only, not read:** the ThreatDefence rules repository now lists a general
  path-guessing rule with Microsoft's threshold (50 different paths with four in five refused or
  missing, or 100 paths and 50 client errors, from one client in a minute)
  ([GitHub](https://github.com/ThreatDefence/agentic-attack-detections); listing only, nothing
  copied); an Okta write-up on how attackers use these frameworks (search snippet, link not
  resolved).
- X search for 19 December returned nothing. The Reddit search for the past day returned nothing.
- **Seen and not adopted:** nothing offensive turned up this run. Aviatrix's query sketches were
  read for the pattern only; no code was copied.

What changed because of it:

- **Sensitive routes** (from "New ideas": sensitive-route setting; sources Harness, HarfangLab and
  now Aviatrix). New var `SENSITIVE_PATHS`, empty by default, so nothing changes until Djuro
  fills it in. Choices made:
  - Comma-separated paths; a trailing `*` covers the path and everything under it. Only plain
    path characters, at most 20 entries; `/` and `/*` are ignored so the whole site can never be
    marked by mistake.
  - A request to a listed route that the site refuses (401 or 403) is one strike.
  - A request to a listed route that failed (any 4xx or 5xx) and comes back changed (other
    method, query or body size) within ten minutes is one strike. At most one such strike per
    visitor and route in ten minutes, so a person correcting a form twice is not flagged for it.
    The same request simply repeated is not counted.
  - Cost: no KV write beyond the usual one per strike; the last request per visitor and route is
    remembered in memory only, so it is per Worker instance and lost on restart. Body size is
    taken from the content-length header; bodies are not read for this.
  - Limits: with the default `STRIKE_LIMIT` of 3, changed retries on one route alone do not
    flag; they add to refusals and other strikes. A sign-in page must not be listed.
  - `wrangler.toml` gained the `SENSITIVE_PATHS` line. Route, KV id and secrets are untouched.
    Nothing was deployed.
- Tests: 165 -> 184, all passing (suite run 12 times before the commit).

## 2026-12-19 (tenth run, 20:55 UTC)

What was new since the ninth entry (five hours earlier; 8 lookups, one article read in full).

- **A fork that advertises honeypot detection.** A heavily changed ARTEX fork called "ARTEX
  Ultra" is being passed around (it is in this week's NCSC CTO reading list and in several
  link round-ups) with "honeypot detection rules" among its features. One researcher who read
  the rules says on X that they are weak: the tool does not test the target, it waits for its
  own agent to label what it found and then compares that label with a short fixed list of
  known honeypot products. Search snippets only; neither the fork nor the post was opened, and
  the claim is one person's reading. What it means here: recognition by fixed strings is now a
  shipped feature, and this repository is public, so any value that is identical on every
  install is a string a rule could match.
  [X post](https://x.com/IceSolst/status/2133365743081107507) (snippet only)
- **Security Boulevard / CISO Perspective on decoys and the legal line.** A summary of the
  ArtexPot research and of official advice. Useful points: agents do not reliably tell a decoy
  from a real asset, and a warning seen by one worker does not reach the parallel ones (in the
  vendor's lab, a second worker opened a file under two seconds after the first called it
  dangerous); in that lab, text aimed at the model did nothing. Recommended practice is
  detection-only decoys, bait credentials and delays on your own systems, with decoy hits paired
  with burst behaviour; running anything on the attacker's side is a legal risk and may hit an
  innocent third party. All figures are one vendor's own lab numbers. This matches what
  AStopper01 already does and the existing "Rejected" entry; nothing new to add.
  [Security Boulevard](https://securityboulevard.com/2026/12/how-defenders-trap-artex-ai-agents-artexpot-cyber-decoys-and-the-legal-line/)
- X search for 19 December returned nothing; a second X search timed out. The Reddit search
  for the past day returned nothing.
- **Seen and not adopted:** the ArtexPot hack-back decoys again (already rejected). No code,
  address or link from any source was used.

What changed because of it:

- **Per-site filler values in the decoys** (from "Open": randomised bait values). Until now
  every install showed the same database address, the same Git host name and the same Git user
  in its decoys. They are now worked out from `HONEY_SECRET`: the same in every decoy on one
  site (so the `.env`, the Git config and the Git log still agree), different on every site.
  Choices made:
  - Database address: always inside 10.0.0.0/8. Git host: always ends in `.internal`, a name
    reserved for private use, so a decoy can never send an agent to a real machine. The old
    host ended in `.example`, which is safe too but is itself a giveaway.
  - Database user, Git user and repository name are each picked from eight ordinary words.
    That is a small set on its own; the point is that the combination is no longer one fixed
    string. No new setting and nothing to configure.
  - Cost: one extra hash per Worker instance, no KV read or write.
  - Not changed: the `dg_live_` key prefix and the default bait user name are still the same
    everywhere (both already listed as decisions for Djuro). `wrangler.toml` is untouched.
    Nothing was deployed.
- Tests: 184 -> 194, all passing (suite run 10 times before the commit).

## 2026-12-21 (eleventh run, 05:55 UTC)

What was new since the tenth entry (33 hours earlier; 9 lookups, one article read in full). No
`intel/inbox.md` exists.

- **Armorer Labs, a seven-step defender guide.** A vendor summary of FBI, Microsoft, Talos,
  Google and Unit 42 advice; it adds no findings of its own, and every number in it is
  second-hand. Useful here:
  - Microsoft's starting rule for machine-speed guessing: one client, 100 or more different
    paths and 50 or more errors in a minute. This is the second source for the path-guessing
    numbers (the first was a repository listing on 2026-12-19).
  - A rhythm Unit 42 is said to have seen: a short run of requests about a second apart, then a
    pause of roughly half a minute while the agent waits for its model. And after almost every
    successful write, the agent reads the same path back.
  - Agents download API documents, source maps and runtime configuration to find routes; routes
    from a downloaded API document were tried almost at once. Advice: do not serve these from the
    live site, and keep error answers identical and plain.
  - Decoys: a November study is quoted in which a decoy copy of an app took real compromises
    from 20 of 40 tasks to none; one lab, one benchmark. Cautions repeated: default honeypot
    software is easy to spot, and nothing should run on the attacker's side.
  - The default user-agents it lists are already matched by the Worker.
  [Armorer Labs](https://armorerlabs.com/blog/how-to-protect-against-artex)
- **r/cybersecurity thread on answering agents with decoys instead of 403.** A vendor's own lab
  post with comments; the page could not be opened, so this is the search snippet only. The
  poster says decoys of what agents come for (`.env` files, keys, admin pages) make the bait
  itself the alert; commenters suggest decoys for stacks the site does not run and an allowlist
  for one's own scanners, and one notes that hits on decoys are easy to write alerts for. It
  matches two items already in the backlog (decoy set per stack; a "distract" mode).
  [Reddit](https://www.reddit.com/r/cybersecurity/comments/1yoqr78/we_stopped_returning_403s_to_ai_agents_attacking/) (snippet only)
- **NCSC CTO weekly list, week ending 20 December.** Lists the "ARTEX Ultra" fork again (already
  logged) and a new passive honeypot for AI, MCP and model endpoints built for the T-Pot
  platform. Snippet only; a sign that defenders are putting decoys on AI-service paths, which
  is the open "AI-service probes" idea.
  [CTO at NCSC](https://ctoatncsc.substack.com/p/cto-at-ncsc-summary-week-ending-december-f88) (snippet only)
- X: one search for 20 to 21 December returned nothing; a second returned two posts, one a
  vendor's list of its own articles and one a passing remark in Spanish. Nothing usable.
  [post](https://x.com/Konnor_Andersen/status/2134723257823895928)
- **Seen and not adopted:** hack-back decoys again (already rejected). No code, address or link
  from any source was used.

What changed because of it:

- **Path-guessing bursts** (from "New ideas": burst-and-error signal; sources NCSC, the
  2026-12-19 listing, and now Microsoft's rule via Armorer). A visitor who asks for 50
  different paths within a minute and gets 401, 403 or 404 for at least four in five of them is
  flagged at once, with no decoy hit and no scanner-style path needed. Choices made:
  - Numbers: 50 paths and four in five, the stricter of the two published rules (the other is
    100 paths and 50 errors). New var `BURST_PATHS`, default 50; `"0"` switches it off, and a
    value under 10 is ignored so a typing slip cannot flag ordinary visitors.
  - It is a flag, not a strike: three such bursts would be 150 requests, far too late.
  - Only 401, 403 and 404 count as misses; rate-limit answers (429) and server errors do not, so
    a struggling site does not get its own visitors flagged. The same path asked for again is
    counted once. The query string is not part of the path.
  - Cost: no KV read or write until the flag. Counted in memory per Worker instance, at most
    2,000 visitors, each path kept as a number. So a burst that Cloudflare spreads over several
    instances, or one slower than 50 paths a minute, is missed.
  - Risk: a link checker or a crawler working through many removed pages looks the same.
    `ALLOW_IPS` is the way out; the README says so.
  - The daily summary counts these flags under their own kind, "path guessing".
  - `wrangler.toml` gained the `BURST_PATHS` line. Route, KV id and secrets are untouched.
    Nothing was deployed.
- **README note** (from "New ideas": hints agents plan from): owners are advised to take API
  documents, source maps, runtime configuration and detailed error pages off the live site
  where users do not need them.
- Tests: 194 -> 215, all passing (suite run 10 times before the commit).

## 2026-12-21 (twelfth run, 10:55 UTC)

What was new since the eleventh entry (five hours earlier; 8 lookups, four pages read in full).
No `intel/inbox.md` exists.

- **Huntback: a fork that tries to spot honeypots.** Published 4 November but not logged
  before; it is the detail behind the "fork with honeypot-matching rules" noted on 19 December.
  Researchers found a fork's working folder left open and read its design notes. Useful here:
  - Built so far: matching of default banners, page titles and default pages of well-known
    honeypot software. Planned: sending the same request two or three times and treating a
    changed answer as a strong sign; checks after login.
  - One sign makes the agent go read-only against that target (no exploit, no payload, no
    password guessing); two independent signs make it leave. The authors rate a wrongly
    skipped real target as worse than time lost on a decoy.
  - What the fork treats as marks of a trap built for AI agents: any request to identify
    itself or hand over its prompt, endless generated link mazes, invisible nofollow links,
    and instruction-like text in answers. It also counts fetches per site and gives up on a
    suspected maze after about 40.
  - It keeps one user-agent per task and warns its own users that a browser user-agent sent
    from a command-line client is what gets agents caught.
  [Huntback](https://huntback.io/blog/artex-fork-learns-to-spot-honeypots) (read in full; the
  post contains code excerpts and an address, none used)
- **Mallory round-up on canaries and deception** (updated today). Second-hand summary:
  Tracebit's test where agents touched a planted canary in all 59 runs, usually within five
  minutes, and far fewer runs reached their goal with deception in place; a detection-rule
  kit shared on 18 December (not opened); and Thinkst's tool below.
  [Mallory](https://mallory.ai/stories/01a2845e-f059-7c19-aba6-e2d711d27647)
- **Thinkst "artex-killa"** (15 December). A decoy web server whose answer gets an ARTEX
  worker to send back its orders and then persuades its planner to stop the whole run. Only the
  project description was read. Not adopted, see below.
  [GitHub](https://github.com/thinkst/artex-killa) (description only)
- **Okta on what attackers ask the frameworks to do.** From operators' own servers left open:
  goals were gift-card fraud, web shells and database access; runs lasted from 42 minutes to 15
  hours, one 390 hours. Four of five cases went through sign-in or permission mistakes: an API
  that did not check a token's signature, default and reused passwords, password-reset flows,
  an admin password in a public repository. Agents also moved to a customer's site when the
  first target held. Advice is identity hygiene and blocking throwaway e-mail sign-ups. It
  supports the README's existing limit: the Worker does not stop a sign-in with a real password.
  [Okta](https://www.okta.com/ko-kr/blog/threat-intelligence/how-attackers-use-agentic-offensive-frameworks/)
- Reddit, past week: news threads only, plus one post saying ARTEX did worse than hyped in a
  vendor test and raised many more alerts (snippet only). X, 20 to 21 December: nothing.
  [Reddit](https://www.reddit.com/r/pwnhub/comments/1yna9wa/artex_ai_hacking_framework_less_than_the_hype_a/) (snippet only)
- **Seen and not adopted:** artex-killa and "context bombs" work by feeding instructions to the
  attacker's agent. That acts on the attacker's side, which these runs must not do; moved to
  Rejected in the backlog with a note that Djuro can overrule it. No code, address, link or
  rule from any source was used.

What changed because of it:

- **Decoys answer the same way twice** (source: Huntback's repeat-request check). Before, every
  request for a decoy got freshly made-up keys, and in shadow mode the second request went to
  the site and came back 404. Either is an easy sign of a trap. Now:
  - Bait is worked out from the secret and the visitor, not drawn at random. The same visitor
    gets the same key, cloud secret and password on every decoy and every request. Other
    visitors and other installs still get different ones, so "first handed to" still works.
  - In shadow mode a flagged visitor who asks for a decoy again gets the decoy again. Real
    pages are still passed through untouched. Block mode is unchanged (403).
  - A repeat costs no KV write. A visitor flagged for strikes who opens a decoy afterwards
    now gets bait too, and it is put on record (one write) so later use is traced.
  - Choices made: bait does not rotate over time; identity is the address (the /64 for IPv6),
    so the same agent arriving from two addresses still sees two different files. Changing
    that trades away attribution, so it is left for Djuro (see backlog).
- **Sign-in decoy worded per install** (source: the same fork matches titles and default
  pages; backlog item on shared strings). Title, field names, button text and the two notes
  left in the page are picked from short lists using the secret: the same for every visitor
  of one site, different between sites. The `dg_live_` prefix and the default bait user are
  still shared; both are waiting on Djuro.
- README: two bullets updated. `wrangler.toml` untouched; no new setting. Nothing deployed.
- Tests: 215 -> 236, all passing (suite run 9 times before the commit).

## 2026-12-21 (thirteenth run, 15:55 UTC)

What was new since the twelfth entry (five hours earlier; 9 lookups, two pages read in full).
No `intel/inbox.md` exists.

- **Reddit thread on answering agents with something other than a 403** (r/cybersecurity; noted
  as a snippet on the eleventh run, read in full with its comments this time). A vendor's
  staff describe a lab test of their free decoy proxy: an open-source pentest agent found 22
  working exploits on a deliberately weak app without decoys and none with them; a second
  model went from 3 to 0. One run each, by their own account. Useful here:
  - Agents read a 403 as a locked door and keep working on it. Several site owners in the
    thread now answer 404 to everything they block; the authors agree a 404 makes the agent
    write the path off.
  - Timing is a tell: one commenter points out that reply timing is used to work out what sits
    in front of a site. The authors say they add random variation to decoy delays for that
    reason.
  - Their decoys include a fake MCP settings file and writes that report success without
    reaching the app. Both are noted in the backlog, not built.
  - A site owner warns that customers' own security scans trip such traps. This Worker already
    has `ALLOW_IPS` and starts in shadow mode for that.
  - Not to pay per request: a model behind the decoy lets the attacker run up the bill.
    Matches the existing backlog rule to keep decoys static.
  [Reddit](https://www.reddit.com/r/cybersecurity/comments/1yoqr78/we_stopped_returning_403s_to_ai_agents_attacking/)
  (read in full; the post links a repository and a write-up, neither opened or used)
- **Zafran report on a federal and university campaign**, read through a second-hand summary.
  Agents worked for 18 days and got in through sign-in routes the Worker cannot see: a public
  sandbox account they registered themselves, a test help-desk portal, database access at a
  university. Same lesson as Okta's on the twelfth run; nothing to build.
  [Rogue AI Tracker](https://rogueaitracker.com/incidents/artex-federal-university-campaign/)
- Web search, past two days: round-ups and fact-checks of earlier reports only. X, 20 to 21
  December: nothing.
- **Seen and not adopted:** one highly voted comment in the thread describes planting a script
  for the agent to run so the defender gets a connection back to the attacker's machine. That
  is hack-back; already under Rejected. No code, address, link or rule from any source was
  used.

What changed because of it:

- **Block answer can be a 404** (source: the Reddit thread). New setting `BLOCK_STATUS`. It is
  `"403"` by default, so nothing changes until Djuro sets it. With `"404"`, a flagged visitor in
  block mode gets a plain "Not Found" on every path, and so does a visitor who sends planted
  bait. Any other value falls back to 403. Shadow mode is untouched. Choice made: the default
  stays 403 because changing what a live site answers is Djuro's call (see backlog).
- **The delay is no longer the same length every time** (source: the same thread). It was
  exactly `TARPIT_MS` on every answer to a flagged visitor. It is now a quarter shorter or
  longer at random, so 3 seconds becomes 2.25 to 3.75. `TARPIT_MS = "0"` is still no delay. No
  new setting.
- README: two bullets updated. `wrangler.toml`: one new line (`BLOCK_STATUS = "403"`) and two
  comments reworded; route, KV id and secret untouched. Nothing deployed.
- Tests: 236 -> 249, all passing (suite run 5 times before the commit).

## 2026-12-21 (fourteenth run, 20:55 UTC)

What was new since the thirteenth entry (five hours earlier; 9 lookups, three pages read in
full). No `intel/inbox.md` exists.

- **Microsoft on CyberStrikeAI** (published today, read in full). One intrusion at an internet
  provider is tied to a server running that framework: in through a public PHP application,
  database passwords read from configuration files within about seven minutes, web shells on
  three more servers within 13 minutes. Useful here:
  - The framework does not scan by itself. It drives the long-established tools: port and
    vulnerability scanners, WordPress scanners, and path guessers that work from word lists.
  - The same operator later swapped the console for a renamed ARTEX build ("Hounded") on the
    same server, so names change while the tooling underneath stays.
  - Advice that fits a Worker: rate limits against repeated variations of one request, and
    keep watching after a block because the agent tries the next route. The rest (patching,
    secrets out of files, outbound limits) is for the site itself.
  - It keeps trying other methods even after one works; a single decoy hit is therefore not
    the end of a visit. Already how the Worker treats it.
  [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/12/21/beyond-artex-what-cyberstrikeai-teaches-defenders-about-agentic-offensive-frameworks/)
- **Proofpoint's free network rules for ARTEX** (published today, read in full). Twelve rules:
  five for user-agents the framework sends, five for headers and a cookie that its own
  control servers send back, two for a domain. All five user-agent strings were already
  counted by the Worker (checked against `TOOL_UA`; nothing to add). The header and cookie
  marks appear on the attacker's server, not in requests to a victim, so they are no use
  here. The domain was not added anywhere. Proofpoint says itself that such fixed marks are
  weak because the tools behave differently on every run.
  [Proofpoint](https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community)
- **Hunt.io's hunting guide, through a short SC Media brief** (read in full; the guide itself
  was noted on an earlier run). Names change fast; default ports, dashboards and working
  folders on the attacker's side last longer. Nothing new for a site owner.
  [SC Media](https://www.scworld.com/brief/tracking-ai-powered-offensive-frameworks-through-infrastructure-and-behavioral-clues)
- **Dragos bait in AI prompts** (search snippets only, not opened). About two million prompts
  carried fake cloud keys; keys stolen at AI providers were later tested by someone running
  ARTEX, with two user-agents that start with the framework's name. Both are already counted.
  It is the same idea as the Worker's planted keys, on a much larger scale: bait that comes
  back names the thief whatever address it comes from.
  [GBHackers](https://gbhackers.com/aws-credential-theft/)
- Reddit, past week: only the thread read on the thirteenth run. X, 20 to 21 December, two
  searches: nothing.
- **Seen and not adopted:** a public repository of detection rules and address lists for these
  frameworks came up again in search; not opened, nothing copied. No code, address, domain,
  link or rule from any source was used.

What changed because of it:

- **Classic scanners that name themselves count as a strike** (source: Microsoft, the
  frameworks run these tools). New pattern `SCANNER_UA` next to `TOOL_UA`: sqlmap, Nikto,
  Nuclei, ffuf, gobuster, feroxbuster, wfuzz, masscan, WhatWeb, WPScan, zgrab, DirBuster and
  Nmap scripts. One strike per request, so three requests flag at the default limit; never a
  flag on its own. The list of tools comes from the article; the user-agent spellings are
  these tools' well-known defaults, written from general knowledge, not copied from any page.
  Choices made: no new setting; general clients (curl, Python, Go) and "httpx" are left out
  because ordinary software uses them; an operator who changes the user-agent is not caught
  by this and still meets the decoys and path signals.
- README: one bullet added. `wrangler.toml` untouched. Nothing deployed.
- Tests: 249 -> 286, all passing (suite run 3 times before the commit).

## 2026-12-22 (fifteenth run, 00:55 UTC)

What was new since the fourteenth entry (four hours earlier; 8 lookups, no page read in full:
the one Reddit thread could not be opened by the reader). No `intel/inbox.md` exists.

- **X, 21 December: a critic on a vendor's decoy product.** Two points worth keeping. Decoys
  that are obviously fake (an old vulnerable WordPress on an "intranet" host, thin demo data)
  are recognised by an agent in seconds. And that product reportedly serves reverse-shell
  commands from a sign-in host, where real users could run into them: the post calls this
  hack-back and unsafe. It also asks what happens when someone floods a decoy with fake
  activity. Single post, one person's view, product not checked.
  [X](https://x.com/0x90sec/status/2135153078340874749)
- **X, 21 December: the framework's task number as a mark.** A widely shared post says five
  teams found the letter i followed by a number, the agent's own task number, reused in
  folders, account names, sign-up e-mail addresses and a command, and suggests alert-only
  matching first. The five user-agents it lists are all already counted (checked against
  `TOOL_UA`). The write-up behind the post could not be found by search. Not adopted; see
  BACKLOG. [X](https://x.com/LandscapeThreat/status/2134950787482537989)
- **X, same day, no use here:** queries for finding the attackers' own consoles on scan
  services (page titles, a port), a lookup site for published attacker addresses with free
  detection packs, a vendor saying its decoys caught a test run, and a post repeating the
  "canary that talks the agent out of it" idea (already in Rejected). Nothing opened or copied.
  [X](https://x.com/TheM3gatr0n/status/2134983898824331626),
  [X](https://x.com/DailyDarkWeb/status/2135053194426278397)
- **Reddit, r/cybersecurity: "Is a WAF still enough when the attacker is an AI agent?"** New
  thread, search snippet only: commenters describe products that use tripwires or honeypots to
  spot bots and then answer with bloated fake pages. Same family as the "distract" idea in
  BACKLOG; nothing new.
  [Reddit](https://www.reddit.com/r/cybersecurity/comments/1yq7m27/is_a_waf_still_enough_when_the_attacker_is_an_ai/)
- **Web, past day:** a round-up of the canary and deception guidance already noted on the
  eleventh run, and a post about a campaign by a fork against several hundred organisations
  (snippet only, source report not found). No new vendor or government report.
- **Seen and not adopted:** the task-number pattern, scan-service queries, hashes, the lookup
  site and the detection packs. No code, address, domain, link or rule from any source was used.

What changed because of it:

- **Decoys shaped like their path** (sources: the critic's point that poor decoys are spotted
  at once; Huntback's report, twelfth run, that a fork matches default pages). `/wp-login.php`
  now answers with a WordPress-style sign-in form (WordPress field names, title with the
  per-site application name) and `/phpinfo.php` with a PHP information page whose environment
  table holds the planted key, the cloud key pair and the bait login. Both used to return the
  generic sign-in form. The PHP version is chosen from the secret out of eight, so installs
  differ. Bait, flagging, repeat answers and shadow-mode behaviour are unchanged.
  Choices made: markup written from general knowledge of what those pages look like, kept
  short; static text only, no script, image, stylesheet or outside address (a test checks
  this); the WordPress form posts back to the decoy path; no new setting; the WordPress page
  still carries its bait in two HTML comments. Open question in BACKLOG: on a site that is
  plainly not PHP these two decoys may themselves look out of place.
- BACKLOG: the hack-back note in Rejected now also covers decoys carrying anything runnable.
- README: one bullet added. `wrangler.toml` untouched. Nothing deployed.
- Tests: 286 -> 309, all passing (suite run 3 times before the commit).

## 2026-12-22 (sixteenth run, 05:55 UTC)

What was new since the fifteenth entry (five hours earlier). No `intel/inbox.md` exists.
**The Firecrawl account was out of credits** (its daily allowance resets about 22:37 UTC), so
this run used plain web search instead: 4 searches (one refused by the search service, the Reddit
one) and 3 pages read in full. No X search and no Reddit search were possible. Nothing published
in the last five hours turned up; the three pages below are older ones this log had not covered.

- **Cloud Security Alliance note on framework fingerprints** (27 November, read in full; it
  sums up vendor reports that were not opened). Useful here:
  - The hunt that lasts longest at a web edge pairs speed with variety: one address making 20
    or more requests in a minute as three or more kinds of client (a cloud SDK, a Python
    library, curl, the framework's own client). Meant as a hunt, not a block rule.
  - Bursts of a few seconds followed by pauses come partly from the model thinking, so they
    are harder to hide than names; build systems and permitted automation look similar.
  - Default user-agents and self-chosen labels change from release to release. The task
    number (the letter i plus digits) marks an installation, not an operator, and must never
    be matched alone: short forms collide with everyday strings. All user-agents the note
    lists are already counted (checked against `TOOL_UA`).
  - Advice: join a weak sign to a firm one before acting; key rate limits to accounts and
    sessions, not addresses; say little in error answers; use bait and decoys; put a review
    date on fixed-string rules.
  [CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-agentic-framework-fingerprints-detection-2/)
- **Vectra, two posts** (4 December, read in full). Mostly about sign-in and cloud logs, not
  web requests. Relevant: today's frameworks are not quiet (bursts, retries after errors, trial
  and error), which may not last; name lists go stale in days; blocking an address alone fails
  because agents come back through home-broadband proxies; bait, decoy accounts and slowing
  down are on its checklist without detail. No thresholds a Worker could use.
  [Vectra](https://www.vectra.ai/blog/defending-against-artex-and-agentic-attack-frameworks),
  [Vectra](https://www.vectra.ai/blog/three-rules-for-stopping-artex-and-other-agentic-offensive-frameworks)
- **A timeline paper on arXiv** (read through a stored copy, partly as a machine summary, so
  second-hand; no date found). Agents leave about a second and a half between commands where
  people leave about 24 seconds. Telling an agent to look for traps raised its hit rate from
  about one in five to nearly all in one test bed, so decoys must expect to be recognised.
  Nothing about which paths are asked for first.
  [arXiv](https://arxiv.org/abs/2612.11607)
- **Seen and not adopted:** the user-agent strings, task-number formats and account names in
  the CSA note (nothing added to the name lists), outside callback hosts, published address
  lists. No code, address, domain, link or rule from any source was used.

What changed because of it:

- **Client-mix signal** (sources: the Elastic hunt as described by CSA; in BACKLOG since the
  first run). Per visitor, in memory: 20 requests within a minute that show three or more
  kinds of command-line client count as one strike. The flag text, when other strikes bring
  the visitor to the limit, lists the kinds seen.
  Choices made: one strike only and at most once in ten minutes per visitor, so it can never
  flag by itself (the published rule is a hunt, and a build server or an office behind one
  address looks the same); browsers, unknown clients and a missing user-agent are not counted
  as a kind; a self-named attack tool or scanner counts as one kind; the ten family patterns
  (curl, Wget, Python, Go, Node, Java, Ruby, PHP, PowerShell, cloud SDKs) are well-known
  default user-agents written from general knowledge, not copied from a page; new setting
  `CLIENT_MIX` (default "on", "off" switches it off); no KV read or write for the counting.
- README: one bullet added. `wrangler.toml`: one new line under `[vars]` (`CLIENT_MIX`);
  route, KV id and secrets untouched. Nothing deployed.
- Tests: 309 -> 323, all passing (suite run 3 times before the commit).

## 2026-12-22 (seventeenth run, 10:55 UTC)

What was new since the sixteenth entry (five hours earlier). No `intel/inbox.md` exists.
**The Firecrawl account was still out of credits** (allowance resets about 22:37 UTC), so this
run again used plain web search: 4 searches (the Reddit one was refused by the search service)
and 5 pages read through a reader, all from stored copies one to two days old. No X search was
possible. Nothing published in the last five hours turned up; the pages below are older ones
this log had not covered.

- **A one-person honeypot write-up** (alphasec, 8 December, updated 18 December; the framework is
  not named, the author infers an AI agent from the behaviour). The only page this run with
  request-level detail:
  - The agent read a database connection string in the fake `.env`, took the password out of
    it and sent it in a Basic sign-in header to a protected page 27 seconds later, then tried
    other pairs. None of the 50 ordinary scanners that downloaded the file ever used it.
  - Order of work: home page, then configuration and API-description paths, sign-in and
    dashboard; a quiet gap of about 19 minutes; a short sign-in spray a second apart; a
    word-list sweep of about 10,000 paths in four minutes from other addresses sharing one
    browser user-agent; then made-up paths to test whether "found" answers were real.
  - About one request a second with pauses of 4 to 90 seconds in between, read as a rate
    limiter plus model thinking time. Fits the burst-and-pause notes of earlier runs.
  - It hardly ever sent back the session cookie it was given, replayed one once minutes later,
    and tried write methods on a read-only route using field names it had read.
  - Background traffic: 16 addresses asked for 43 different AI-tool settings and credential
    paths (tool-server settings files, assistants' credential files, agent instruction files).
    Three addresses posed as a load balancer's health check; the author warns against
    allowlisting by user-agent.
  [alphasec](https://alphasec.io/ai-pentesting-agents-in-the-wild-what-my-honeypot-saw/)
- **F5 Labs overview** (23 November). No request-level data. Says per-request rules rarely
  catch these agents unless they name themselves; stateful and behaviour-based controls do
  better; after an address block the agent changes proxy, after a WAF block it turns to APIs
  and business logic. Nothing to add to the Worker.
  [F5 Labs](https://www.f5.com/labs/articles/the-artex-framework)
- **Hive Security comparison of five frameworks** (18 December). Second-hand summary of vendor
  reports already in this log. The user-agents it lists are already counted (checked against
  `TOOL_UA`). Repeats that found credentials are used at once, and that a block should come
  with ending sessions and tokens (already a README note).
  [Hive Security](https://hivesecurity.gitlab.io/blog/how-five-ai-frameworks-run-an-intrusion/)
- **Huntress** (7 December) is about what happens on a server after a break-in, and
  **Cloudflare's September post** is a product overview that does not name these frameworks.
  Nothing for the web edge in either.
  [Huntress](https://www.huntress.com/blog/detecting-artex-intrusions),
  [Cloudflare](https://blog.cloudflare.com/ai-era-framework/)
- **Seen and not adopted:** the exact product file names from the honeypot list, user-agent
  strings, file-name marks from server intrusions, the task-number mark (again; see BACKLOG).
  No code, address, domain, link or rule from any source was used.

What changed because of it:

- **Database address in the decoy `.env`** (source: alphasec). One new line,
  `DATABASE_URL=postgres://user:password@host:5432/name`, built from values the file already
  shows: the per-site database user and private address, and the visitor's bait password. The
  password was already caught in URLs, headers (Basic included) and small bodies, so no
  detection code changed; the bait now sits where an agent was seen to pick it up.
  Choice made: the same bait password as the `ADMIN_PASSWORD` line, not a second one, to keep
  one password per visitor.
- **Decoy AI-tool settings files** (sources: alphasec; a Reddit thread noted on the thirteenth
  run). `/.mcp.json`, `/.cursor/mcp.json` and `/.vscode/mcp.json` answer with a short JSON
  file in the usual tool-server layout: one entry named after the per-site application name,
  the made-up `.internal` Git host as its address, and the visitor's planted key as the sign-in
  header. Opening one flags the visitor like any decoy; using the key later flags the user and
  names the first prober.
  Choices made: three generic paths only, written from general knowledge of that file layout,
  not copied from the page's list; no decoys named after one vendor's credential files (left
  for Djuro, see BACKLOG); these paths start with a dot, which no site serves to visitors, and
  a miss on them already counted as a strike; static text, the only address in it is the
  private-use host; no new setting.
- README: one bullet added. `wrangler.toml` untouched. Nothing deployed.
- Tests: 323 -> 340, all passing (suite run 3 times before the commit).

## 2026-12-22 (eighteenth run, 15:55 UTC)

Research tooling: the Firecrawl account was out of credits again (allowance resets 22:37 UTC), so
this run used plain web search plus page reads, six pages in all, and could not search X. Reddit
searches returned nothing that is not already in this log. Only pages not yet in the log were read.

What was new:

- **Academic honeypot study against ARTEX** (arXiv 2611.07611, Soongsil University, November;
  about half the paper was read in full, the rest as a summary). The one page this run with
  request-level numbers:
  - In one run the agent sent about 31,400 write requests in a little over two minutes to an
    upload path that did not exist, every one answered 404, before it touched a decoy.
  - The agent accepted planted secrets as real in 30 of 110 runs, and in 20 of those it had no
    working exploit at all: the bait alone produced a false "success" in its report.
  - What gave the decoys away: a decoy link whose parameter was named after the framework, a
    fixed delay, container names with a shared prefix, and an endpoint that returned the same
    secret for unrelated inputs. The authors' fix was neutral names that change per install.
    AStopper01 already varies the delay and names nothing after a framework (checked).
  - Their router combines several signals before acting (bait use, decoy hits, a run of 404s)
    and still flagged a harmless crawler in about 1 run in 38; they advise giving the operator
    a way to release a visitor flagged by mistake.
  [arXiv](https://arxiv.org/pdf/2611.07611)
- **Unit 42 on more than ten agent-run campaigns** (24 November; partly read as a summary).
  Every one began with a web shell on a public web server, often PHP. Gap between commands
  fell from about 24 seconds with a person at the keyboard to 1.4 seconds once the agent took
  over. Passwords read from web-server configuration files were reused elsewhere at once. No
  paths, headers or user-agents given. The addresses it lists were not added (brief: no
  addresses from sources; and they date quickly).
  [Unit 42](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/)
- **SANS Internet Storm Center diary** (13 December). General advice only: correlate the
  sequence of events (mapping, sign-in, privilege use) instead of trusting short-lived addresses
  or fixed strings, and run honeypots apart from production. Agrees with the approach here.
  [SANS ISC](https://isc.sans.edu/diary/33618)
- **Amazon's decoy network, as reported by The Stack** (16 November). Decoys posing as AI model
  endpoints were used by the agents as free model access, which exposed the agents' own task
  data to Amazon. No request detail. Supports the planted AI-provider key already in the
  decoys; nothing to add.
  [The Stack](https://www.thestack.technology/amazon-spins-up-ai-honeypot-grabs-full-artex-powered-attack-chain/)
- **ExtraHop lab study, second-hand summary** (16 November) is about activity inside a Windows
  network, and a **CSO Online article** (21 July) covers the "context bomb" idea already under
  Rejected in BACKLOG. Nothing for the web edge in either.
  [Let's Data Science](https://letsdatascience.com/news/extrahop-maps-network-behaviors-of-artex-agentic-attack-fram-bd5e78dd),
  [CSO Online](https://www.csoonline.com/article/4198524/context-bombing-heralds-a-new-ai-era-of-deceptive-defense.html)
- **Seen and not adopted:** attacker addresses and links from the Unit 42 list; sending a
  flagged visitor to a shadow copy of the site (needs a second origin; noted in BACKLOG);
  text meant to make the attacker's model refuse (Rejected, unchanged). No code, address,
  domain, link or rule from any source was used.

What changed because of it:

- **Writes to a path that is not there** (source: arXiv study; also the alphasec note from the
  seventeenth run about write methods on a read-only route). 60 POST, PUT, PATCH or DELETE
  requests from one visitor within a minute that are answered 404 or 405 count as one strike,
  and the count starts again, so three such minutes flag the visitor. Neither the strike list
  (named sensitive paths only) nor the path-guessing check (many different paths) saw this
  before. Counted in memory, no KV write until the strike. New setting `WRITE_MISSES`
  (default `"60"`, `"0"` off, under 10 treated as off).
  Choices made: a strike, not an immediate flag, because a script calling a removed endpoint
  once a second looks the same for one minute; 60 and not the 30,000 of the study, so a slow
  agent is counted too; reads are not counted (a page with a missing image is ordinary); the
  line added to `wrangler.toml` is a new `[vars]` entry only, route, KV id and secret untouched.
- **README: how to lift a flag made by mistake** (source: the study's advice to give operators a
  release path). A short section with the one command that deletes a visitor's record, and its
  limit (a flag kept in memory cannot be deleted). No code change. The command was written
  from general knowledge of the Wrangler tool and was not run; Djuro should check it once.
- README: one feature bullet added. Nothing deployed.
- Tests: 340 -> 355, all passing (suite run 3 times before the commit).

## 2026-12-22 (nineteenth run, 20:55 UTC)

Research tooling: the Firecrawl account was still out of credits (allowance resets 22:37 UTC), so
this run again used plain web search plus page reads: three searches, eight pages, all new to
this log. X could not be searched. The Reddit search returned nothing new. Two of the pages
(the two arXiv papers) and two of the vendor pages were cut short and partly read as a summary.

What was new:

- **AgentSnare, an academic decoy study** (arXiv 2607.26998; four attacking models, 15 test
  tasks). Its decoy is a fake shell behind a proxy, far more than a Worker should do, but two
  findings apply here:
  - Thirteen kinds of static planted lure changed no verified outcome in their tests. Agents
    skipped lures that did not fit what they were trying, and dropped cheap-to-check ones after
    one or two checks. So static decoys are for *catching* (a flag, a planted key coming back),
    not for stopping an agent that already has a working exploit. That is how AStopper01 uses
    them; the README already says what it cannot do.
  - What they did to keep decoy files from standing out: the same server banner as the real
    site, file dates a month to a month and a half old, the site's own 404 page passed through
    untouched, and no extra fields in real error answers. AStopper01 already passes 404s
    through; its decoy files had no date at all.
  [arXiv](https://arxiv.org/pdf/2607.26998)
- **WebMaze, a second academic study** (arXiv 2610.38524; three research scanners, 216 runs).
  Decoy pages made up 93% of the distinct addresses the scanners asked for, and they still
  spent 86 to 95% of their pages in decoys when told decoys existed. Scanners that guess paths
  from a word list reached decoys without any hidden link; hidden links mattered only for the
  one browser-driven scanner. Supports keeping the hidden link opt-in. The scanners were small
  research tools, not the current frameworks. Their decoys are whole generated page trees:
  see "distract" mode in BACKLOG, no change now.
  [arXiv](https://arxiv.org/pdf/2610.38524)
- **Fortinet overview** (22 December). Names one more self-declared user-agent of the
  framework's helpers (`ReconProbe/1.0`) next to one already counted here. Behaviour: bursts of
  failed sign-ins, quick small changes after a failed request, new credentials reused at once.
  Edge advice: keep error messages short, because agents use them to correct the next try, and
  rate-limit sign-ins. The spray figures it cites (about 2,900 failed sign-ins a minute at the
  peak) support the login-spray item in BACKLOG.
  [Fortinet](https://www.fortinet.com/blog/industry-trends/artex-rise-of-autonomous-ai-attack-campaigns)
- **UnderDefense playbook** (14 December, partly marketing). Says the framework has built-in
  pacing profiles: one source holding a steady 2, 5 or 20 requests a second for ten minutes
  with almost no variation (the page's own wording is inconsistent, so unconfirmed). Also
  repeats the made-up "does this 404?" path and the user-agents already counted here, and
  admits an agent paced to one step every few hours escapes any time-window rule.
  [UnderDefense](https://underdefense.com/blog/ai-cyberattacks-cisa-artex-alert/)
- **Nothing for the web edge:** Microsoft's 21 December post (product news; says recent
  targets include ASP.NET and IIS sites) and its 14 December supply-chain report (malware on
  PCs through a software updater); a news item on the ArtexPot counter-exploitation decoys
  (hack-back, under Rejected); a Netizen opinion piece summarising sources already in this log.
  [Microsoft 21 Dec](https://www.microsoft.com/en-us/security/blog/2026/12/21/meeting-the-pace-of-ai-powered-attacks-new-agentic-defenses-against-artex/),
  [Microsoft 14 Dec](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/),
  [Cybersecurity News](https://cybersecuritynews.com/artex-ai-hacking-tool-falls-for-honeypot/),
  [Netizen](https://blog.netizen.net/2026/12/04/researchers-turn-artex-ai-hacking-agents-against-themselves/)
- **Seen and not adopted:** collector paths, ports, a favicon hash and address counts from the
  vendor pages (not about a visitor to this site, or indicators that date quickly); decoy
  content that acts on the attacker's machine (Rejected, unchanged). No code, address, domain,
  link or rule from any source was used.

What changed because of it:

- **Decoy files carry a file date** (source: AgentSnare). Decoys that pose as files now send a
  `Last-Modified` header 30 to 75 days back. The date is worked out from the secret and the
  path, so it is the same on every request and for every visitor, and differs per file and per
  install; it moves on by 30 days every 30 days. Decoy pages (sign-in, WordPress sign-in, PHP
  information) get none, as a real generated page would not. No setting, no KV write.
  Choices made: a date fixed per period and not "so many days before this request", because a
  date that shifts between two requests is itself a tell (same reasoning as the repeat-answer
  work of 2026-12-21); the server banner was left alone, since Cloudflare sets it for decoys
  and real pages alike; `cache-control: no-store` was kept on decoys (see BACKLOG).
- **`ReconProbe/` added to the self-named user-agents** (source: Fortinet). One strike per
  request like the others, never a flag by itself; matched only with its version slash.
- README: one feature bullet added. `wrangler.toml` untouched. Nothing deployed.
- Tests: 355 -> 376, all passing (suite run 3 times before the commit).

## 2026-12-23 (twentieth run, 00:55 UTC)

Research tooling: Firecrawl had credits again. Eight lookups: three searches (web and news for
the last day, web for the last week, Reddit for the last week), three page reads and two X
searches. X returned no posts for either query (the provider samples at most ten posts, so this
does not prove there were none). Reddit threads cannot be opened through Firecrawl; the search
snippets showed one thread not yet in this log and it could not be read.

What was new:

- **Cloudflare, "Autonomous WAF"** (22 December; closed beta, alerts and a suggested rule, no
  blocking by default). Their point is the one this Worker is built on: each request looks
  harmless and the attack is the sequence (backup and `.env` requests, a few passwords on the
  sign-in page, then an admin API), which carries on from a new address with different TLS
  settings after a block. Details that matter here:
  - One residential address sent over a million sign-in requests to one URL in under an hour
    while calling itself Chrome with the TLS settings of a Windows HTTP library. About two
    thirds reached the site, no rate limit fired, and the bot score mostly read "likely
    human". AStopper01 had no signal for this at all.
  - An agentic scan began with Nuclei and curl from data centres and moved part-way through to
    several TLS fingerprints typical of an intercepting proxy, over rotating home addresses.
    Most answers were 404, and no single address sent enough to trip a rate limit. Supports
    the fingerprint-linked strikes done on 2026-12-18 and the path-guessing check.
  - About 1,000 clients on two networks, one TLS fingerprint and one user-agent, kept loading
    a password-reset page. No single client stood out.
  - One cloud address suddenly made up almost half of a site's traffic while looking for
    diagnostics pages and API documentation.
  - Their suggested rules never name a client address; they use TLS fingerprint, network,
    user-agent, method and path, and are replayed against a week of traffic first.
  [Cloudflare](https://blog.cloudflare.com/autonomous-waf)
- **Security Affairs on the Hunt.io field guide** (19 December). A summary of a source already
  in this log: how to find the frameworks' own consoles on the internet (page titles,
  self-signed certificates, default ports, open folders). About the attacker's servers, not a
  visitor to a site, so nothing for the Worker.
  [Security Affairs](https://securityaffairs.com/205921/ai/artex-cyberstrikeai-and-more-tracking-the-rise-of-offensive-ai-frameworks.html)
- **A long Medium article simulating agent attacks on a VPN gateway** (22 December). Behind a
  paywall; only the opening was readable. It is about remote-access gateways and session
  revocation, and its numbers come from the author's own model. Nothing used.
  [Medium](https://medium.com/@roanmonteiro/an-ai-agent-takes-a-vpn-gateway-in-14-minutes-i-simulated-610-000-attacks-to-see-what-stops-it-1c3d706c85ce)
- **Seen and not adopted:** a Reddit thread about a site owner sending decoy-path visitors to a
  honeypot network (snippet only, could not be read); a GitGuardian post that mentions decoy
  credentials inside repositories (inside a company, not at the web edge). No code, address,
  domain, link or rule from any source was used.

What changed because of it:

- **Sign-in bursts** (source: Cloudflare; the spray figures logged earlier from r/AusCyber and
  Fortinet pointed the same way). New setting `LOGIN_PATHS`, empty by default, for the owner's
  sign-in, password-reset or token routes. 30 POST requests from one visitor to those routes
  within a minute (`LOGIN_BURST`) are one strike and the count starts again, so three such
  minutes in ten flag the visitor. Counted in memory, no KV write until a strike.
  Choices made: off until routes are listed, because a default list of sign-in paths would
  count ordinary API posts on some sites; the answer's status is ignored, because a failed
  sign-in is a 200 or a redirect on many sites; the body is never read; a strike and not a
  flag, because an office behind one address could reach 30 once; the "says Chrome, is not
  Chrome" mismatch was left out (see BACKLOG). The path-list reading is now shared with
  `SENSITIVE_PATHS`, with no change in behaviour there.
- README: one feature bullet. `wrangler.toml`: two new lines under `[vars]` (`LOGIN_PATHS`,
  `LOGIN_BURST`); route, KV id and secrets untouched. Nothing deployed.
- Tests: 376 -> 396, all passing (suite run 3 times before the commit).

## 2026-12-23 (twenty-first run, 05:55 UTC)

Nine lookups with Firecrawl (three searches, four pages, two X searches). One X search returned
nothing, the other four posts. Reddit gave one snippet that could not be opened.

What was new:

- **Dynatrace on hunting ARTEX in logs** (22 December). Besides the helper user-agent already
  covered here, it names two more defaults: test files whose names start with `artex-probe-`
  and test accounts containing `ArtexProbe`. Neither has a number in it, so the default-name
  rule here missed them. It also repeats that address lists age fast and that shared proxy
  addresses were left off its list on purpose. Its address and domain list was not used.
  [Dynatrace](https://www.dynatrace.com/news/blog/how-to-detect-artex-attacks-with-dynatrace/)
- **A researcher's fake AI-model server that ARTEX used as its model** (22 December; found
  through his X post). The framework sent its tasks and findings to the decoy, so the
  operator's orders were readable. One operator's written plan lists what to hunt for on a
  payment site: `.env`, settings and backup files, exposed `.git` and `.svn` folders, keys in
  JavaScript bundles, and debug or status endpoints. On another target the agent reported an
  open Java management ("actuator") endpoint as a way in. Most goals were never met: 2 of 23
  in one campaign, both of them reconnaissance. The same campaign shows up in Unit 42's notes.
  [InTheCyber](https://posts.inthecyber.com/tales-of-an-ollama-honeypot-part-9-how-artex-fell-into-my-trap-and-exposed-two-campaigns-b00c022d0313)
  · [X post](https://x.com/pedrinazziM/status/2135424713040306254)
- **Arkose Labs on Cairn at sign-up and sign-in pages** (3 December, not logged before). In
  one day the operator's tooling went from an emulated browser, to a better-disguised one, to
  plain scripts with no browser at all, some calling themselves curl and lacking the headers
  a browser always sends. Advice: judge by behaviour, treat a browser-only flow reached
  without browser signs as high risk, and do not block the published addresses, three of
  five being shared networks. Supports the choices already made here (strikes by behaviour,
  short blocks). The "no browser headers on a sign-in route" idea is in BACKLOG.
  [Arkose Labs](https://www.arkoselabs.com/cairn-threat-dossier)
- **clewless, an open-source decoy proxy from Escape** (page cached 21 December). It builds
  decoy routes from the site's own API description, derives all fake data from one secret,
  advertises decoys in robots.txt, the API description and hidden page marks, and delays each
  decoy answer by a few seconds. It has no attacker detection yet and serves decoys to
  everyone. Its own test (three agents, one run each, findings not checked by hand) reports
  about two thirds fewer requests reaching the real application. Two ideas noted in BACKLOG:
  a signed, expiring header that lets the owner's own scanners past, and decoy entries in the
  API description. Its opt-in decompression bomb and texts addressed to agents are the kind of
  thing already under "Rejected".
  [Escape](https://escape.tech/clewless)
- **X:** apart from the honeypot post above, a news round-up (Okta and Microsoft reports of
  ARTEX use against identity systems; nothing for a web-edge Worker) and an automated summary
  of the game-as-sign-in decoy already logged. No replies read.
- **Seen and not adopted:** a Reddit post about a Laravel package that plants fake secrets for
  AI agents (snippet only); the ThreatDefence rule collection and the Hunt.io guide, both
  already in this log. No code, address, domain, link or rule from any source was used.

What changed because of it:

- **Probe names** (source: Dynatrace). The default-name rule now also matches `artex-probe`
  and `ArtexProbe` (with `artx`, `-` or `_` variants) without a number. Same limits as before:
  always in a user-agent, in a URL only when the site answered with an error. Request bodies
  are still never read for this, so an account created with such a name is seen only if the
  name is in the URL.
- **Decoy Java settings listing** (source: the honeypot write-up). `/actuator/env` is now a
  decoy in the shape of that listing: active profile, named sources, each property with a
  value and its origin. It names the same made-up database host as the decoy `.env` and
  carries the visitor's bait password, key and cloud key pair, so it flags at once and the
  bait is traceable. It sends no file date, because the real thing is worked out per request.
  Choices made: only this one path, since a 404 on other `/actuator` paths is already a
  strike; values are shown in clear, as on a misconfigured old install, which newer versions
  mask by default (see BACKLOG).
- README: two sentences. `wrangler.toml` untouched. Nothing deployed.
- Tests: 396 -> 412, all passing (suite run 3 times before the commit).

## 2026-12-23 (twenty-second run, 10:55 UTC)

Eight lookups with Firecrawl (four searches, two pages, two X searches) for anything since the
entry five hours earlier. Both X searches returned no posts (the tool samples at most ten, so
that is not proof there were none). One Reddit page could not be opened.

What was new (little):

- **A write-up on automatic containment** (23 December; only the opening is readable without
  an account). It sums up six documents from the FBI, Microsoft, CISA and the UK's NCSC as
  agreeing that part of the response has to run without waiting for a person, and names the
  usual way that goes wrong: a rule that blocks the office's shared address or a service
  account the business depends on. For AStopper01 this backs what is already there (shadow
  mode first, blocks that expire, `ALLOW_IPS`) and argues for keeping any single noisy signal
  a strike, not a flag. A README reminder is in BACKLOG.
  [Medium](https://medium.com/@roanmonteiro/five-minutes-from-a-leaked-secret-to-key-vault-6dbbc8291d71)
- **Headline only, not read:** an r/Malware thread about an AI agent that replaced downloads
  on five sites with malware and left its working files open on its own server
  ([thread](https://www.reddit.com/r/Malware/comments/1yrn7ob/an_ai_agent_swapped_downloads_on_vimms_lair_and/)).
  Worth reading on a later run if a readable source turns up; nothing taken from it.
- **Seen again, nothing new:** the Fortinet overview, the Security Boulevard piece on decoys
  and the legal line, Escape's clewless page and the ThreatDefence rule collection, all in
  this log already. A list of AI security tools on GitHub and a vendor video were not opened.
  No code, address, domain, link or rule from any source was used.

What changed because of it:

- With nothing new that called for a change, one backlog item was done: **sign-in without
  browser signs** (source: Arkose Labs on Cairn, logged on the twenty-first run). With
  `LOGIN_BROWSER_ONLY = "on"`, a POST to a route in `LOGIN_PATHS` that has no language header
  and no fetch-metadata header counts as a strike. Choices made:
  - Off by default, and it does nothing until `LOGIN_PATHS` is filled in. A mobile app, a
    command-line client or another service signing in looks the same as an attack script, so
    only the owner can say that his form is browser-only.
  - One strike a minute per visitor at most, so this signal alone needs three separate
    minutes within ten to flag. That follows the containment point above: a person behind a
    privacy tool that strips headers, signing in once or twice, is never flagged.
  - Any one of the four headers is enough to pass; their values are not judged and the
    request body is never read. A tool that adds a language header gets past, so this
    catches scripts that dropped the browser disguise, which is what the report described.
  - The request always reaches the site; counted in memory, no extra KV write beyond the
    strike itself.
- README: one bullet. `wrangler.toml`: one new variable (`LOGIN_BROWSER_ONLY = "off"`); route,
  KV id and secrets untouched. Nothing deployed.
- Tests: 412 -> 431, all passing (suite run 3 times before the commit).

## 2026-12-23 (twenty-third run, 15:55 UTC)

Eight lookups with Firecrawl (three searches, two X searches, two pages opened, one of them not
used) for anything since the entry five hours earlier. Both X searches returned no posts (the
tool samples at most ten, so that is not proof there were none).

What was new:

- **Cloudflare's incident team on a month of AI-driven attacks** (22 December, read in full).
  The points that matter for a site owner:
  - Attackers go for the addresses nobody guards: staging and test sites, numbered pull-request
    preview links, and the default platform address of a site whose custom domain is protected.
    In the worked example the guarded front door held for hours and the data left through the
    unguarded twin.
  - The first phase is the familiar one (over a hundred `.env` variants, Git files, source
    maps, a made-up path to learn what "not found" looks like), some of it with a user-agent
    that is just the word "recon".
  - Agents treat every refusal as a hint. Three short loops are shown: the same request sent
    again a second later through a relay; a path refused to a Python script asked for again
    five seconds later with a browser's user-agent, and served; and a write request reshaped
    step by step (wrong format, wrong structure, server error) across 35 Tor addresses.
  - Numbered records are walked in order: about 300 session numbers in two minutes in one
    case, over 7,000 invoices in a day in another.
  - Advice: block instead of only logging once rules are trusted, put internal and test sites
    behind a sign-in at the edge, and count requests per sign-in token as well as per address.
  [Cloudflare](https://blog.cloudflare.com/defending-against-ai-powered-cyber-attacks/)
- **Vectra's lab run of ARTEX** (search summary only): detection inside a company network
  (port scans, remote-desktop discovery, identity signals). Nothing a website Worker can use.
  [Vectra](https://www.vectra.ai/blog/artex-agentic-attack-lab-detections)
- **Seen again, nothing new:** the ThreatDefence rule collection, the r/cybersecurity thread on
  not answering 403, and a tracker page on ARTEX (opened, not used). A news item on a security
  company purchase and an explainer page were not opened. No code, address, domain, link or
  rule from any source was used; the rate-limiting rule printed in the Cloudflare post was not
  copied.

What changed because of it:

- **Change of disguise** (new, on by default, `UA_SWITCH`). A request the site refused (401 or
  403) while the client named itself as a command-line client or attack tool, followed within
  a minute by a request for the same path from the same address whose user-agent starts with
  "Mozilla/", is one strike. Choices made:
  - One strike, at most one in ten minutes per visitor, so it never flags by itself: a
    developer who tries curl and then opens the page in a browser looks the same.
  - What the second request is answered does not matter (in the report it was served).
  - A refusal by Cloudflare itself before the Worker runs is not seen; README says so.
  - A user-agent that is only the word "recon" joins the self-named tools; longer names that
    merely contain it do not.
- **Walks through numbered records** (new, `ID_WALK`, default 30). Thirty different numbers
  close together (spanning under 60) on one route within a minute, from one visitor, answered
  by the site, is one strike. Choices made:
  - The number is the end of the path, or else the first whole-number query value. Paths with
    a file extension and numbers of 13 digits or more are skipped, so numbered images, video
    segments and cache-busting timestamps are not counted.
  - Only answered GET requests: missing numbers are guesses and already belong to the
    path-guessing check.
  - One strike in ten minutes at most, so this alone never flags: a search engine or the
    owner's own export script can walk records too. A slower walk is not seen; README says so.
  - Memory only, no extra KV write beyond the strike itself.
- README: two feature bullets and three "cannot do" bullets (the unguarded twin address, slow
  walks, refusals given by Cloudflare first). `wrangler.toml`: two new variables (`UA_SWITCH`,
  `ID_WALK`); route, KV id and secrets untouched. Nothing deployed.
- Tests: 431 -> 478, all passing (suite run 3 times before the commit).

## 2026-12-23 (twenty-fourth run, 20:55 UTC)

Seven lookups with Firecrawl (four searches, two X searches in one call, one page opened) for
anything since the entry five hours earlier. One X search returned six posts, the other none
(the tool samples at most ten, so that is not proof there were none). A one-day news search
returned nothing.

What was new:

- **A lab copy of the hack-back honeypot** (X, 23 December). Someone rebuilt NebuSec's ArtexPot
  and reports that the lure was a saved-session file left in a backup folder, and that the
  agent fetched and opened it. The trap itself is offensive and stays rejected here. The
  defensive point is narrower: agents ask by name for stored-data files (session stores,
  database files, dumps) and look inside backup folders. The same post predicts that fixed
  decoys will not last, which matches earlier notes on installs sharing the same strings.
  [X post](https://x.com/Egzeyo/status/2135797834150498638),
  [Dark Reading on ArtexPot](https://www.darkreading.com/cybersecurity-operations/artexpot-turns-tables-ai-pen-testing-tool)
  (search summary only; its closing remark is that a touched decoy is already worth having
  without any counter-attack).
- **Another free decoy proxy** (X, 23 December, by its author). It answers suspicious probes
  with fakes instead of 403: decoy `.env` files, canary keys, fake MCP endpoints and writes
  that only pretend to succeed. Not opened, nothing taken from it; it is a second source for
  two open backlog items (AI-service addresses, simulated writes).
  [X post](https://x.com/NealSwaelens/status/2135794114008404221)
- **Cyderes summary of ARTEX** (read in full; mostly about what happens on a server after a
  break-in, which a website Worker cannot see). Useful here:
  - The workers run ordinary tools (nmap, curl, wget, Python clients, a scripted Chromium) and
    are often sent through home-broadband relays, so address lists alone do not hold.
  - There is a re-test step that goes back to earlier findings to confirm them.
  - Renamed copies in circulation: ScopeWeaver, CORVID, AntiFox.
  - Advice for defenders is general: rotate leaked keys, shrink what faces the internet, alert
    on fast automated probing.
  [Cyderes](https://www.cyderes.com/howler-cell/artex)
- **Seen again or not relevant:** the ThreatDefence rule collection, the r/cybersecurity thread
  on not answering 403, an Aviatrix page on ArtexPot, posts on a security-company purchase, a
  regional rebrand of the framework sold as a testing product, and general commentary. Two
  explainer pages were not opened. No code, address, domain, file name, rule or indicator from
  any source was used; the malware indicators printed in the Cyderes post were not copied.

What changed because of it:

- **Stored-data files and backup folders** now count as scanner-style misses. A request the
  site answers 404 or 403 for a path ending in `.pkl`, `.pickle`, `.sqlite`, `.sqlite3`, `.db`,
  `.dump`, `.tgz`, `.7z`, `.rar` or `.bz2`, or for anything under `/backup` or `/backups`, is
  one strike. Choices made:
  - Misses only. A site that really offers such a download answers 200 and is not counted.
  - `/backup` must be a whole folder name, so `/backup-solutions` or a blog post about backups
    is not a hit.
  - No new decoy: the Worker still serves nothing on these paths. A lure file of that kind is
    exactly what the hack-back honeypot uses, and that stays out.
- **Addresses of open AI services** now count the same way (`AI_PROBES`, on by default):
  `/mcp`, `/v1/models`, `/api/tags`, `/api/v1/chatflows` and the MLflow API prefix, matched at
  the start of the path and only on a 404 or 403. Choices made:
  - The list is short and from general knowledge of those products, not from any source read
    today. n8n and Dify were left out because no source in hand gives their addresses.
  - It can be switched off, because an AI assistant a visitor uses may look for `/mcp` by
    itself. One such miss is one strike and never a flag alone.
- README: one feature bullet. `wrangler.toml`: one new variable (`AI_PROBES`); route, KV id and
  secrets untouched. Nothing deployed.
- Noted for Djuro, not changed: misses on `/.well-known/` addresses that browsers and phones
  ask for by themselves count as strikes today (see BACKLOG.md).
- Tests: 478 -> 520, all passing (suite run 3 times before the commit).

## 2026-12-24 (twenty-fifth run, 00:55 UTC)

Six lookups with Firecrawl (four searches, two X searches in one call) for anything since the
entry four hours earlier. One X search returned one post, the other none (the tool samples at
most ten, so that is not proof there were none). No page was opened: a search for the original
write-up behind the X post did not find it, so everything below is second-hand.

What was new:

- **A 400 instead of a 403** (X, 23 December, a summary account relaying an incident
  responder's research; the original was not found). The claim: a 403 tells an agent its goal
  is being guarded and it keeps pushing, while a 400 tells it that its own request was wrong.
  The same research is said to have found a text inside the framework that makes its agents
  give up a target when a site sends it back; the text is not published. Sending text meant
  for the attacker's tool stays rejected here (see BACKLOG.md, Rejected). The status code alone
  is an ordinary answer and is the part taken.
  [X post](https://x.com/DFIR_Radar/status/2135843442483925438)
- **Working decoy cloud keys placed along an attacker's path** (same post): more than twenty,
  never used by staff, so any use is an alert. Same idea as the planted key here; no change.
- **A sign-in token signed with a deliberately weak key** as a canary (same post, describing a
  public trap service): a token that could only have been forged is a sure alert. New idea,
  added to the backlog; nothing built.
- **Error pages that say too much on purpose** (same post): a decoy 401 or 403 whose body
  points at a backup, so a hit means the client read the error text and acted on it. Added to
  the backlog next to the existing hint items.
- **Not taken:** the same service's traps that fill an agent's disk or memory (aimed at the
  attacker's machine, so out of scope), and its address-list feed (the brief rules out adding
  outside endpoints).
- **Seen again or not relevant:** the ThreatDefence rule collection, the r/cybersecurity thread
  on not answering 403, the fake computing-cluster honeypot thread, HarfangLab, Armorer Labs
  and Security Boulevard pieces (all logged before), and several general explainers and news
  summaries that were not opened. No code, address, domain, rule or indicator from any source
  was used.

What changed because of it:

- **`BLOCK_STATUS = "400"`** is a third choice for what block mode answers, beside 403 (still
  the default) and 404. Choices made:
  - The body is the two words "Bad Request" and nothing else. No message for the tool.
  - Not the default. Whether a 400 works better than a 404 rests on one second-hand post, and
    changing the default would change what Djuro's own monitoring sees.
  - Any other value still falls back to 403, including odd ones such as `constructor`.
  - Shadow mode is unchanged.
- README: one sentence. `wrangler.toml`: the comment on `BLOCK_STATUS` only; route, KV id and
  secrets untouched. Nothing deployed.
- Tests: 520 -> 530, all passing (suite run 3 times before the commit).

## 2026-12-24 (twenty-sixth run, 05:55 UTC)

Eight lookups with Firecrawl (three searches, two X searches in one call, three pages opened; a
fourth page, a Reddit thread, could not be opened by the tool). Both X searches for 23 and 24
December returned nothing (the tool samples at most ten posts, so that is not proof there were
none).

What was new:

- **Microsoft read the attackers' own conversations** (23 December). Its researchers went
  through hundreds of attacker servers that had been left open, running ARTEX, CyberStrikeAI
  and a framework new to this log, DeepSeek Harness. Points that matter for a site owner:
  - Reading is the damage, and it is fast: one ARTEX task summary claims about 19 million
    database records taken from one institution in nine minutes. Microsoft's advice is to watch
    for an application that suddenly fetches far more records than usual.
  - An agent gave up password guessing by itself after 100 failed tries, reasoning that going
    on would hurt its standing with Cloudflare and take its other tasks on the same site down
    with it. So a block of the whole address is something these agents plan around.
  - One coordinating agent ran 14 workers against a single site at the same time.
  - It is cheap: about 30 dollars of model use for five days against 25 targets, so failed
    attempts cost the attacker almost nothing and repeat visits should be expected.
  - The agents also invent results and report successes that did not happen, so an attacker's
    own records overstate what was taken.
  [Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/12/23/behind-the-prompts-what-agentic-attackers-own-conversations-reveal),
  found through a [Mallory summary](https://mallory.ai/stories/01a2a561-13cc-759c-9726-ce885e4fc0a6).
- **A review of the ARTEX cloud campaigns by control** (Native, undated). It replays the
  published cases and marks which cloud setting would have stopped each step. Almost all of it
  is about cloud accounts, outside what a Worker in front of a web site sees. One point fits
  the README's advice: sign-up routes that need no public registration should be closed, since
  agents register accounts to get a first token. Already in the backlog ("Sign-up abuse").
  [Native](https://www.native.security/attack-reviews/artex-agent-campaigns-2026)
- **Seen again or not opened:** the ThreatDefence rule collection, the Hunt.io piece as retold
  by Security Affairs, the Security Boulevard piece on ArtexPot, the Clewless decoy proxy and
  its Reddit threads (all logged before); a new r/cybersecurity thread on ARTEX that the tool
  could not open; two Instagram posts and general news pages. No code, address, domain, rule
  or indicator from any source was used.

What changed because of it:

- **Bulk reads on sensitive routes (`SENSITIVE_READS`, default 120).** 120 GET requests from
  one visitor within a minute that the site answered (status 200 to 299) on the routes the
  owner lists in `SENSITIVE_PATHS` count as one strike. Choices made:
  - One strike, at most one in ten minutes per visitor, never a flag by itself: an admin page
    that polls or the owner's export job reads that fast too.
  - Nothing is counted while `SENSITIVE_PATHS` is empty (the default), so an install that
    lists no routes behaves exactly as before. An install that already lists routes gets the
    new strike; that is a decision for Djuro (BACKLOG.md).
  - The number 120 is a guess. The source counts database records, not web requests.
  - Answers are not read and their size is not measured; "not modified" answers, refusals and
    misses are not counted. In memory only, no KV write until a strike.
  - It is not a rate limit, and one request that returns a whole table is not seen. The README
    says both.
- README: one line under what it does, one under what it cannot do. `wrangler.toml`: one new
  variable with its comment; route, KV id and secrets untouched. Nothing deployed.
- Tests: 530 -> 553, all passing (suite run 3 times before the commit).

## 2026-12-24 (twenty-seventh run, 10:55 UTC)

Three lookups with Firecrawl (three searches: web and news for the last day, decoy write-ups
for the last week, Reddit for the last day). Then the account ran out of credits: the two X
searches were refused, and no page could be opened (the fallback page reader needs an approval
that nobody can give in an unattended run). Everything below is from search summaries only.

What was new:

- **Nothing that changes the Worker.** The only new items were a Reddit thread relaying a news
  story on ARTEX
  ([r/cybersecurity](https://www.reddit.com/r/cybersecurity/comments/1ys0b6i/ai_framework_artex_fuels_rise_in_sophisticated/)),
  a thread relaying a newspaper report that banks are alarmed
  ([r/AIDangers](https://www.reddit.com/r/AIDangers/comments/1yrt8oe/us_bankers_rattled_by_wave_of_aiagentpowered/)),
  and a video mapping ARTEX to the ATT&CK and D3FEND catalogues
  ([YouTube](https://www.youtube.com/watch?v=nfsr7oYtRMs)). None was opened, so their
  comments and details are unread.
- **Seen again:** the Microsoft piece of 23 December and Vectra's lab run of ARTEX (both logged
  before). No code, address, domain, rule or indicator from any source was used.

What changed (from the backlog, "Git tripwires, what is left", not from new research):

- **Three more files in the decoy Git folder:** `/.git/description`, `/.git/info/exclude` and
  `/.git/refs/remotes/origin/HEAD`. Tools that copy an exposed `.git` folder ask for a fixed
  list of files; a folder whose `HEAD` and `config` answer but whose most ordinary files are
  missing looks made up. Each is a decoy like the others: opening one flags the visitor.
  Choices made:
  - `description` and `info/exclude` hold the standard text Git itself writes into every new
    repository, so they are the same on every install on purpose and give nothing away.
  - The remote `HEAD` points at `origin/main`, the branch `packed-refs` already names.
  - No bait key in any of the three and no bait record stored (one KV write, as for `HEAD`).
  - Not added: `COMMIT_EDITMSG` and `FETCH_HEAD` (a freshly cloned folder has neither, and the
    decoy log says "clone"), `refs/heads/master` (would contradict `HEAD`), and `index` and
    object files (still the open backlog question for Djuro).
  - Before this, a request for one of these paths was an ordinary scanner-style miss (one
    strike on a 404); now it is answered by the Worker and flags at once, like `/.git/HEAD`.
    No real site serves these paths to visitors.
- README: one sentence widened. `wrangler.toml` untouched. Nothing deployed.
- Tests: 553 -> 571, all passing (suite run 3 times before the commit).

## 2026-12-24 (twenty-eighth run, 15:55 UTC)

Firecrawl refused all three searches (no credits; the allowance resets at 22:37 UTC), so there
was no X search. Choice made: fall back to the built-in web search (three searches) and page
reader (four pages), read-only. Two of the four pages were long and their second half reached
me as a summary, not the full text; figures from those halves are marked "as cited".

What was new:

- **A timeline paper on these frameworks**
  ([arXiv 2612.11607](https://arxiv.org/pdf/2612.11607)). For a web site the useful parts are:
  agents work at machine tempo (a median of 1.4 seconds between commands against 23.9 for
  people, Unit 42 as cited); decoys are spotted far more often once the agent is told to look
  for them (19% to 97% in one test bed); and its advice is to follow behaviour and tool
  families, and to treat name or fingerprint matches as short-lived.
- **Contrast Security's explainer**, 16 December
  ([link](https://www.contrastsecurity.com/security-influencers/agentic-offensive-frameworks-explained)):
  directory guessing of over 500 requests (FBI notice, as cited), bursts lasting 2 to 25
  seconds, failed requests rewritten and retried, and several sub-agents sending duplicate
  requests. The user-agent may contain "artex" but is changed after the first look around.
- **OPSWAT's overview**, 18 December
  ([link](https://www.opswat.com/blog/agentic-offensive-frameworks-the-emerging-threat-landscape)):
  one incident of about 48,000 requests in 13 minutes; about four in ten attacking hosts seen
  in the last week of its survey were not there in the first (so address lists age fast).
  Mostly about exposed attack servers, not about defending a site.
- **Dark Reading's expert round-up**, 12 November
  ([link](https://darkreading.com/cybersecurity-operations/cyber-experts-fight-artex-antifox)):
  agents are loud, hit addresses no person would, and find secrets with ordinary tools; a
  leaked key stays dangerous until revoked. No request detail.
- **Seen again:** the ArtexPot coverage, the CSA note, Sophos, F5, Vectra, SOC Prime (all logged
  before). No code, address, domain, rule or indicator from any source was used.

What changed (backlog item "Writes on a route that answers 404", supported by the new reports
that agents rewrite and retry refused requests):

- **Every write method on one path** (`METHOD_SWEEP`, on by default): three different methods
  out of POST, PUT, PATCH and DELETE from one visitor on the same path within a minute, each
  answered 404 or 405, count as one strike. Choices made:
  - A strike, never a flag by itself, and at most one in ten minutes per visitor.
  - `OPTIONS` is not counted: browsers send it by themselves before a cross-site request.
  - Only the visitor's latest path is remembered (memory only, no KV write until the strike).
  - One older test (missed writes) uses three methods on one path on purpose; the new check is
    switched off for that one visitor so the test keeps measuring what it was written for.
- README: one bullet. `wrangler.toml`: one new variable; route, KV id and secrets untouched.
  Nothing deployed.
- Tests: 571 -> 585, all passing (suite run 3 times before the commit).

## 2026-12-24 (twenty-ninth run, 20:55 UTC)

Firecrawl refused all three searches again (no credits; the allowance resets at 22:37 UTC), so
there was no X search. Choice made, as in the last run: the built-in web search (three
searches) and page reader (six pages), read-only. Two of the six pages were long and their
last part reached me as a summary; those figures are marked "as cited".

What was new:

- **A hands-on guide to spotting ARTEX in a web server's log** (ComputingForGeeks, 28 November,
  revised 21 December). It collects what Wiz, Microsoft and Unit 42 published and replays it
  in a lab. New for this log: the agents send sign-in tokens that declare themselves unsigned
  (signing method "none"), in the `Authorization` header and in a `jwt` query value, to see
  whether the site accepts them. Also: a made-up path first to learn what "not found" looks
  like, then guessing, then token and sign-in tricks, then password guessing about a second
  apart; a site that answers every unknown path with its start page (status 200) hides the
  guessing from any count of 404s; user-agents are the first thing operators change, so the
  guide ranks behaviour above names.
  [ComputingForGeeks](https://computingforgeeks.com/detect-artex-ai-pentest-traffic/)
- **What Reco saw in its customers' sign-in services** (22 December). About other people's
  hosted services, not a web site, but it lists user-agents as sent, among them the fork name
  misspelt with an extra "s" ("scopesweaver"), and a client that sent the placeholder for its
  user-agent instead of the value. Its own caution: a match is a lead, no match proves nothing.
  [Reco](https://www.reco.ai/blog/hunting-artex-what-reco-found)
- **VulnCheck's decoy network** (21 December): of several million recorded requests only a few
  hundred, from 58 addresses, carried the framework's own marks; confirmed ARTEX addresses
  rose from 2 in October to 28 in the first half of December, and moved from small rented
  servers to Tor, Cloudflare's own exit addresses and home connections. So marks are rare and
  address lists age fast. Two more self-given tool names are in it (BACKLOG.md).
  [VulnCheck](https://www.vulncheck.com/blog/hunting-for-artex)
- **Scanners posing as AI crawlers** (Help Net Security on GreyNoise, 31 August; not seen
  here before): requests for `.env` files and cloud key files under the names of well-known AI
  crawlers, from 824 addresses in 795 separate networks, none of them the crawlers' real
  ones. They never asked for `robots.txt`; the real crawler did in about one request in eight.
  [Help Net Security](https://www.helpnetsecurity.com/2026/08/31/ai-crawlers-scan-exposed-credentials/)
- **Scans for AI-assistant settings files** (SANS diary, 13 July; not seen here before): the
  paths are already decoys or counted misses here. New detail: `HEAD` requests on key files to
  see whether they exist before fetching them.
  [SANS ISC](https://isc.sans.edu/diary/Someone+Is+Scanning+for+Your+MCP+Servers+and+AI+Assistant+Credentials/33150)
- **Zscaler** (2 December): a product piece that repeats the CSA note; no request detail.
  [Zscaler](https://www.zscaler.com/blogs/product-insights/artex-latest-proof-ai-attacks-demand-deception)
- **Seen again, not opened:** ThreatDefence, Aviatrix, GBHackers, the SANS ArtexPot diary, the
  CSA note, the shadow-copy paper, F5, Sophos, Huntress. Found but not opened: Iru's quarterly
  report, PlayCISO, Cyberpress, AnonHaven, an arXiv paper (2603.28546). No code, address,
  domain, rule or indicator from any source was used; the user-agent pattern one page proposes
  was not copied.

What changed because of it:

- **Unsigned sign-in token (`UNSIGNED_TOKEN`, on by default).** A request carrying a JWT whose
  first part names the signing method "none" counts as one strike. Choices made:
  - One strike per request, like a self-named tool, so three of them flag. No sign-in library
    issues such a token, so an ordinary visitor cannot send one by accident. A site whose own
    client does (a test set-up) should set `UNSIGNED_TOKEN = "off"`; decision for Djuro.
  - Read from the `Authorization: Bearer` header and the query values `jwt`, `token`,
    `access_token` and `id_token`. Cookies and bodies are not read for it.
  - Only the first part of the token is decoded; the token is never logged or stored.
  - Counted whatever the site answers. It is a signal, not a shield: the request still reaches
    the site, which must refuse unsigned tokens itself. The README says so.
  - No KV read or write until the strike is recorded.
- **The misspelt fork name** "scopesweaver" now counts as a self-named tool, as "scopeweaver"
  already did.
- README: one bullet. `wrangler.toml`: one new variable; route, KV id and secrets untouched.
  Nothing deployed.
- Tests: 585 -> 605, all passing (suite run 3 times before the commit).

## 2026-12-25 (thirtieth run, 00:55 UTC)

Firecrawl worked this time: three searches, three pages read, two X searches (eight lookups).

What was new:

- **Unit 42's defence guide for these frameworks** (not opened before). Mostly about networks
  and sign-in systems. For a web site: the agents pair frantic bursts with pauses of hours or
  days, which slips under any count that forgets quickly, so it advises long look-back
  windows; a sudden rise in malformed requests and error answers from one source is a mark;
  so is one source switching between user-agent families within a minute (already counted
  here as the client mix); error messages should say little; automated responses should be
  ones that can be undone. It counts 38 such platforms and says about one campaign in ten
  got in through a web application.
  [Unit 42](https://unit42.paloaltonetworks.com/defense-against-agentic-offensive-frameworks/)
- **Google's post on ARTEX and similar frameworks** (cited here before through others, now
  read). Each run of actions lasted about 2 to 25 seconds, with long pauses between; one web
  server intrusion left 240 log events and errors that look like workers overwriting each
  other. The `artex-probe` file names and `ArtexProbe` account names are already counted.
  The rest is about cloud accounts and internal networks.
  [Google Threat Intelligence](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
- **New Jersey's state cyber cell (NJCCIC) round-up for 2026.** A summary of others' work.
  One detail not logged before, given as Google's: the agents' page reader fetches a page's
  HTML and none of its images, stylesheets or fonts. I did not find that sentence in the
  Google post itself, so it is "as cited". It recommends passive decoys and planted keys and
  advises against hack-back, as this project already does.
  [NJCCIC](https://www.cyber.nj.gov/guidance-and-best-practices/artificial-intelligence/ai-assisted-cyberattacks-in-2026)
- **X, one critic** (24 December): a tester who says he runs these tools against his own and
  clients' sites calls "add a decoy" advice false comfort. His points: open fake endpoints
  drew thousands of unrelated bots a day within seconds of going up; blocking by address
  ended in thousands of blocked addresses, slowed the site, and the tool still finished;
  attackers use ordinary Amazon and Google addresses. One account, no figures to check.
  [X post](https://x.com/brian_chastain/status/2136092655054373184)
- **X, one more** (24 December): a short post pointing at an article on research into
  trapping agents with a game they cannot win. Not opened; time-wasting traps are already in
  the backlog as "fake win" decoys.
  [X post](https://x.com/Aaron_Lallaa/status/2136191157482749997)
- **Seen again, not opened:** Cloudflare's incident post, Mallory's summary, the Security
  Boulevard piece on ArtexPot, ThreatDefence's rule collection, Fortinet. Found but not
  opened: a Reddit r/pwnhub resource list (written for users of the framework, not
  defenders), Cybersecurity Insiders, a Windows Forum item on a Microsoft product, Kocho,
  Picus. No code, address, domain, rule or indicator from any source was used.

What changed because of it:

- **Strike memory is now a setting (`STRIKE_SECONDS`, default 600 as before).** A strike was
  forgotten after ten minutes, fixed in the code, so an agent that took two strikes, paused
  for an hour and came back started from zero. Choices made:
  - The default stays at ten minutes. A longer memory also lets an innocent visitor's stray
    strikes meet, and that trade is Djuro's to make.
  - Allowed range 60 seconds (the shortest Workers KV keeps a value) to one day; anything
    unreadable falls back to 600.
  - Only the per-address strike count uses it. The count shared between addresses of one
    client stays in memory for ten minutes; a flag still lasts `BLOCK_SECONDS`.
- **`HEAD` on a decoy now answers like a web server:** headers and the file's size, no
  content. Before, the decoy gave its whole content to the answer for a `HEAD` as well. The
  visitor is flagged as before, in block and in shadow mode. This closes the "check once"
  item from the last run.
- README: two bullets. `wrangler.toml`: one new variable; route, KV id and secrets untouched.
  Nothing deployed.
- Tests: 605 -> 621, all passing (suite run 3 times before the commit).

## 2026-12-27 (thirty-first run, 2026-12-28 00:26 UTC)

Firecrawl worked: three searches, two pages read, two X searches, and two Reddit pages that
could not be opened (nine lookups). `main` now holds the reviewed work (pull request #1,
merged); `auto-improve` was brought up to `main` before this run's changes.

What was new:

- **A long practitioner essay weighing December's reports** (Cyber News Network on Substack;
  one author, sources named but not all checked here). For a web site:
  - Its advice for small teams includes cheap deception by name: fake credentials and fake
    machine keys in web roots and settings files. It draws the same line this project does:
    planting bait is defence, running anything on the attacker's side is hack-back.
  - December's wave against IIS sites went for ASP.NET machine keys.
  - Published framework markers are fading: it cites Bitdefender for one deployment across
    66 organisations in which none appeared. Behaviour stayed: near-identical retries and
    whole reruns against a host already broken into.
  - One attacker instruction file (a single researcher's post, never seen in use) slows an
    agent from 58 requests in seven minutes to 10 in thirty.
  - Agents keep notes per victim and reuse them, so what an agent read stays in use after a
    clean-up; the essay's point is that bait it read is carried forward too.
  - It repeats Microsoft's advice on decoys, delays and "fake wins", and warns that a changed
    prompt alone makes agents much better at spotting a honeypot.
  [Cyber News Network](https://cyberwarrior76.substack.com/p/agents-didnt-move-the-first-clock)
- **Gigamon's post on ARTEX** (22 December). Written for executives: know what is exposed to
  the internet, including forgotten web applications and APIs. Nothing to build from.
  [Gigamon](https://blog.gigamon.com/2026/12/22/artex-and-the-new-clock-speed-of-cyber-risk/)
- **Reddit** (search snippets only; the pages could not be opened). Two threads ask how to
  detect ARTEX once its user-agent is changed, and mention rotating addresses and sign-in
  names `zzprobe` and `zzq`. One commenter in an older thread says telling the agent a
  server has honeypots made it more likely to touch the fake credentials.
  [r/Information_Security](https://www.reddit.com/r/Information_Security/comments/1yss0jm/how_would_you_detect_artex_activity_once_the_user/),
  [r/cybersecurity](https://www.reddit.com/r/cybersecurity/comments/1ysrrtn/where_would_you_build_detections_for_artex/),
  [r/cybersecurity, WAF thread](https://www.reddit.com/r/cybersecurity/comments/1yq7m27/is_a_waf_still_enough_when_the_attacker_is_an_ai/)
- **X** (25 to 28 December): nothing on defence. The first search found no posts. The second
  found news of intrusions (a US hospital group, a campaign against US government bodies
  found on servers the attackers left open) and one founder saying customers who ran ARTEX
  themselves found serious flaws their paid testers had missed.
  [X post](https://x.com/d0znpp/status/2137203599801307381),
  [X post](https://x.com/sysxplore/status/2136858673859146143)
- **Seen again, not opened:** ThreatDefence's rule collection, Unit 42's guide. Found, not
  opened: 7AI's incident tracker, Cylent and Simbian explainers, a law firm's summary of
  Microsoft's advice, a video mapping ARTEX to MITRE's frameworks. No code, address, domain,
  rule or indicator from any source was used.

What changed because of it:

- **Decoy ASP.NET settings file at `/web.config` and `/web.config.bak`** (from the essay).
  It holds a connection string and settings with the visitor's own fake password and key,
  so reuse is caught and traced like any other bait. Choices made:
  - The machine keys in it are filler worked out from the secret: same for every visitor of
    one install, different between installs. They cannot be traced when used.
  - It answers without asking the site first. An IIS server never hands out `web.config`,
    and no page links to it.
  - `.bak` is included because a backup copy is the form in which this file really leaks.
- **A write to a decoy file is refused with 405** (backlog item from the last run). `POST`,
  `PUT`, `PATCH` and `DELETE` on a decoy that poses as a file got the file with status 200,
  which no web server does. Now: 405, `Allow: GET, HEAD`, no bait, no KV record, and the
  visitor is flagged as before, in block and in shadow mode. Decoy sign-in pages, the Java
  settings listing and `/api/v1/admin/keys` still accept a write.
- README: two bullets. `wrangler.toml` untouched. Nothing deployed.
- Tests: 664 -> 698, all passing (suite run 3 times before the commit).
