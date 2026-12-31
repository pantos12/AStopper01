# Backlog

One or two items are taken per automatic run, top first unless research says otherwise.

## Done

- [x] Comparison with ThreatDefence's open rules, asked for by Djuro (2026-12-31; table in
      RESEARCH.md). Added: three kinds of attack in a minute and an attack next to an AI page reader
      (`ATTACK_MIX`), API descriptions collected without a page (`API_DOCS`), guessing with thinking
      pauses (`THINK_PAUSES`, covers most of "Rhythm signal" and "Pages without their parts" below),
      callback-service names, the names of 27 more frameworks, their test words, seven more
      AI-assistant decoys, version-control folders at any depth, and `/api/mcp`.
- [ ] Left from that comparison. Decisions for Djuro: whether three kinds of attack should flag at
      once (now one strike per round, so three rounds); whether the owner should get a warning when
      the site itself answers 200 with a real backup or key file; whether to count probes across all
      visitors, to notice an agent that changes its address with every request. The small body is now
      read once and shared, so "Default-name follow-up" below no longer needs that work first.

- [x] Fail open: any KV or internal error passes the request to the origin (2026-12-18).
- [x] Self-named attack-tool user-agents and "not-found canary" paths count as strikes
      (2026-12-18; source: ThreatDefence, Wiz, Elastic write-ups, see RESEARCH.md).
- [x] KV write budget: per-minute and per-day caps, in-memory fallback when over budget or when a
      write fails (2026-12-18, second run).
- [x] Refused request that claims to come from localhost counts as a strike (2026-12-18, second
      run; source: r/AusCyber live test, see RESEARCH.md).
- [x] Bait credentials: a bait user name and per-visitor password in the decoys; submitting the
      password anywhere flags the sender and names the first prober (2026-12-18, third run).
- [x] Tool names without a separator, disguised or URL-encoded, and the agents' working folder in
      a request path or query, count as strikes (2026-12-18, third run; source: Harness hunt).
- [x] Honey paths in robots.txt (on by default) and a hidden HTML link (opt-in, `HONEY_HINTS =
      "all"`); own paths via `HONEY_PATHS` (2026-12-18, fourth run).
- [x] A URL pointing at a cloud metadata service counts as a strike; AntiFox added to the
      self-named tools (2026-12-18, fourth run; sources: CSA Cairn note, Shadowserver).
- [x] Stronger visitor identity than IP alone: network (ASN) plus user-agent, header set and TLS
      settings; strikes add up across addresses, a flagged client's next strike from a new
      address flags at once; never blocks on the fingerprint alone (2026-12-18, fifth run;
      source: Elastic, NCSC on proxy rotation).
- [x] Bait less recognisable, part one: per-visitor cloud key id and secret with a hidden
      checksum, AI-provider key line in the `.env` decoy; `/.git/HEAD` decoy (2026-12-19, sixth
      run; sources: CSA note, HarfangLab).
- [x] More Git tripwires: branch files, `packed-refs`, `ORIG_HEAD` and the logs are decoys that
      all name one made-up commit per site (2026-12-19, seventh run; sources: HarfangLab, Aikido).
- [x] README note: blocking an address does not end a session or token already obtained
      (2026-12-19, seventh run; source: CyberLearner).
- [x] Structured JSON logs (same `app`, `event`, `time` fields on every line) and a daily summary
      to the log and the alert webhook, from a cron trigger (2026-12-19, eighth run; source: AWS
      guidance to send edge events to detection tools).
- [x] The frameworks' default "artex/artx + number + role" names count as a self-named tool: in a
      user-agent always, in a URL only on an error answer (2026-12-19, eighth run; source: AWS).
- [x] Sensitive-route setting (`SENSITIVE_PATHS`, empty by default): a refused request, or a
      changed retry after an error, on a route the owner lists is a strike (2026-12-19, ninth
      run; sources: Harness hunt, HarfangLab, Aviatrix case study).
- [x] Randomised bait values, part one: database address, Git host, Git user, database user and
      repository name in the decoys are worked out from the secret, so installs no longer share
      them (2026-12-19, tenth run; source: reports of a fork with honeypot-matching rules).
- [x] Path-guessing bursts: 50 different paths in a minute with four in five refused or missing
      flag a visitor at once; counted in memory, `BURST_PATHS` to change or switch off
      (2026-12-21, eleventh run; sources: NCSC, Microsoft's rule via Armorer Labs).
- [x] README note: take API documents, source maps and runtime configuration off the live site
      where users do not need them (2026-12-21, eleventh run; sources: Palo Alto Networks,
      Armorer Labs).
- [x] Decoys answer the same way twice: bait is worked out from the secret and the visitor, so
      a repeat request returns the same file; in shadow mode a flagged visitor keeps getting the
      decoy instead of the site's 404 (2026-12-21, twelfth run; source: Huntback on a fork that
      re-sends a request and treats a changed answer as a honeypot sign).
- [x] Shared strings, part two: the decoy sign-in page's title, field names, button and comment
      wording are chosen from the secret (2026-12-21, twelfth run; source: Huntback, the fork
      matches page titles and default pages).
- [x] Block answer can be a 404 instead of a 403 (`BLOCK_STATUS`, default still `"403"`); the
      delay for flagged visitors varies by a quarter either way instead of being the same every
      time (2026-12-21, thirteenth run; source: r/cybersecurity thread on not answering 403).
- [x] Classic scanners that name themselves in the user-agent (sqlmap, Nikto, Nuclei, ffuf,
      gobuster and others) count as a strike, like a framework name (2026-12-21, fourteenth
      run; source: Microsoft on CyberStrikeAI).
- [x] Decoys shaped like their path: `/wp-login.php` answers with a WordPress-style sign-in form,
      `/phpinfo.php` with a PHP information page that lists the bait as environment variables;
      PHP version chosen from the secret (2026-12-22, fifteenth run; sources: Huntback, an X post
      on how fast agents spot poor decoys).
- [x] Client-mix signal: 20 requests in a minute from one address as three or more kinds of
      command-line client is one strike, at most once in ten minutes, never a flag by itself;
      counted in memory, `CLIENT_MIX = "off"` switches it off (2026-12-22, sixteenth run;
      sources: Elastic's hunt as described in the CSA fingerprints note, Vectra).
- [x] Database address with the bait password in the decoy `.env` (2026-12-22, seventeenth run;
      source: alphasec honeypot write-up, the agent took a password from such a line and tried
      it on a sign-in page 27 seconds later).
- [x] Decoy AI-tool settings files: `/.mcp.json`, `/.cursor/mcp.json` and `/.vscode/mcp.json`
      answer with a tool-server entry that carries the planted key (2026-12-22, seventeenth run;
      sources: alphasec, 16 addresses asked for 43 such paths; Reddit, 2026-12-21).
- [x] Writes to a path that is not there: 60 POST, PUT, PATCH or DELETE requests in a minute
      answered 404 or 405 are one strike per run (`WRITE_MISSES`); README section on lifting a
      flag made by mistake (2026-12-22, eighteenth run; source: arXiv 2611.07611, one run sent
      about 31,400 such writes in two minutes).
- [x] Decoy files carry a `Last-Modified` date worked out from the secret and the path; decoy
      pages carry none. `ReconProbe/` added to the self-named user-agents (2026-12-22,
      nineteenth run; sources: AgentSnare paper, Fortinet).
- [x] Sign-in bursts: 30 POST requests from one visitor in a minute to the routes listed in
      `LOGIN_PATHS` are one strike per run (`LOGIN_BURST`); off until routes are listed
      (2026-12-23, twentieth run; sources: Cloudflare's stateful-detection post, and the earlier
      r/AusCyber and Fortinet spray figures).
- [x] Probe names: `artex-probe-...` files and `ArtexProbe...` accounts count like the other
      default names (2026-12-23, twenty-first run; source: Dynatrace).
- [x] Decoy Java settings listing on `/actuator/env` with per-visitor bait (2026-12-23,
      twenty-first run; source: InTheCyber honeypot write-up).
- [x] Sign-in without browser signs: opt-in strike (`LOGIN_BROWSER_ONLY = "on"`) for a POST to
      a route in `LOGIN_PATHS` with no language and no fetch-metadata header, at most one a
      minute per visitor (2026-12-23, twenty-second run; source: Arkose Labs, logged on the
      twenty-first run).
- [x] Change of disguise: a request the site refused to a self-named script that comes back within
      a minute, same address and path, as a browser is one strike, at most one in ten minutes
      (`UA_SWITCH`, on by default); a user-agent that is only the word "recon" counts as a
      self-named tool (2026-12-23, twenty-third run; source: Cloudflare incident write-up).
- [x] Walks through numbered records: 30 different numbers close together on one route within a
      minute, answered by the site, is one strike, at most one in ten minutes (`ID_WALK`). Covers
      the "fast variations of one route" idea for the numbered case (2026-12-23, twenty-third
      run; source: Cloudflare incident write-up).
- [x] Stored-data files and backup folders count as scanner-style misses: `.pkl`, `.pickle`,
      `.sqlite`, `.sqlite3`, `.db`, `.dump`, `.tgz`, `.7z`, `.rar`, `.bz2`, and anything under
      `/backup` or `/backups`, on a 404 or 403 only (2026-12-23, twenty-fourth run; source: an X
      post about a lab copy of a hack-back honeypot whose lure was a saved-session file in a
      backup folder. Only the "agents ask for such files" idea was taken; the trap itself stays
      rejected).
- [x] AI-service probes, the path part: `/mcp`, `/v1/models`, `/api/tags`, `/api/v1/chatflows`
      and the MLflow API prefix count as scanner-style misses on a 404 or 403, matched at the
      start of the path; `AI_PROBES = "off"` stops it (2026-12-23, twenty-fourth run; sources:
      Shadowserver item below, and an X post about a decoy proxy that fakes MCP endpoints).
- [x] `BLOCK_STATUS = "400"`: block mode can answer a plain "Bad Request" (2026-12-24,
      twenty-fifth run; source: X post relaying incident-response research, see RESEARCH.md).
- [x] Bulk reads on sensitive routes: 120 answered GET requests from one visitor within a minute
      on the routes in `SENSITIVE_PATHS` is one strike, at most one in ten minutes
      (`SENSITIVE_READS`; 2026-12-24, twenty-sixth run; source: Microsoft "Behind the prompts",
      see RESEARCH.md).
- [x] Every write method on one path: three different ones out of POST, PUT, PATCH and DELETE
      answered 404 or 405 on one path within a minute is one strike, at most one in ten
      minutes (`METHOD_SWEEP`, on by default) (2026-12-24, twenty-eighth run; source: alphasec,
      logged earlier).
- [x] Review before the first merge to main (2026-12-25). Fixed: misses under `/.well-known/` and
      refusals by a real `/graphql` counted as strikes; decoys replaced a real `/wp-login.php`,
      `/admin/login` or `/config.json`; another website could get visitors flagged with an embedded
      picture or link; a page with many missing pictures counted as path guessing; people with the
      same phone and mobile network shared one fingerprint; strikes could be lost while KV lagged
      or after a spell over budget; a very long address could use up the CPU limit; an unreadable
      `BLOCK_SECONDS` gave a flag that never ended; refusals could be cached.
- [x] Decoys answer every method alike (2026-12-27). A `POST`, `PUT`, `PATCH` or `DELETE` to a
      decoy that poses as a file now answers 405 with `Allow: GET, HEAD`, no bait and no KV
      record; the visitor is flagged as before. Decoy pages (sign-in, WordPress, PHP info, the
      Java listing) and `/api/v1/admin/keys` still accept a write.
- [x] Decoy ASP.NET settings file (2026-12-27): `/web.config` and `/web.config.bak`, with the
      per-visitor bait password and key and filler machine keys. (Source: Cyber News Network
      essay, 2026-12, "fake machine keys in web roots and config files".)

## Open

Before adding a signal, write down which real visitor could trigger it and add a test for that visitor.

- [ ] Optional push of flagged addresses into a Cloudflare WAF IP list so blocking happens at the
      edge without the Worker.
- [ ] Configurable decoy set per stack (WordPress, Laravel, Node, Django). (Randomised filler
      values were done on 2026-12-19, WordPress- and PHP-shaped pages on 2026-12-22; see Done.
      Left: a setting to switch off decoys that do not fit the site, and Laravel, Node and
      Django shaped ones.)
- [ ] Add an MIT LICENSE only if Djuro has asked for it in intel/inbox.md. (Not asked as of 2026-12-18;
      no intel/inbox.md exists.)

## New ideas from research

- [ ] Make bait less recognisable, part two: the classic planted key still has the fixed
      `dg_live_` prefix in the `.env`, Git, JSON, SQL and sign-in decoys. Part one (cloud and AI
      key with a hidden checksum) was done on 2026-12-19. Decision for Djuro: drop `dg_live_`
      entirely in favour of checksum-only keys, or keep it as an easy string to search logs for.
- [ ] Mapping signature: API-docs fetch (swagger/openapi) followed at once by an invented path
      should count double. (Source: Wiz via SOC Prime.)
- [ ] "Fake win" decoys: decoy login that accepts the bait credentials and serves a slow, empty
      admin page, to spend agent budget. Passive only. (Source: CSA, Microsoft.)
- [ ] Decoy runtime-config paths (`/env.js`, `/assets/config.json`) as opt-in decoys; not on by
      default because real single-page apps serve them. (Source: ThreatDefence.)
- [ ] Shadow-mode caveat: a blocked visitor returning from a new address starts at zero strikes;
      document this in README once identity work lands.
- [ ] Write budget follow-ups: skip the strike write for a self-named tool that is one request
      from being flagged anyway; consider a Durable Object or the Cache API for a counter shared
      between instances (the current cap is per instance). Needs Djuro's view on staying KV-only.
- [ ] Keep any future delay or "fake win" decoy static (no model calls, no per-request cost).
      (Source: AgentsPulse summary of Tracebit studies.)
- [ ] Bait password follow-ups: the default bait user name is the same on every install (owner can
      set `BAIT_USER`; could be derived from the secret instead); the 8-check cap means a body
      padded with look-alike strings can hide a bait password; bodies of 8 KB or more are not read.
- [ ] Plain decoy error pages: decoys and blocks already reveal little; review that no answer
      hints at what was detected. (Source: NCSC, agents read every error.)
- [ ] Honey hints follow-ups: decoy `llms.txt` entry and a decoy OpenAPI document (agents fetch
      both first; source r/AusCyber live test); derive the default honey paths from the secret so
      installs do not all advertise the same three; skip flagging Cloudflare-verified search
      crawlers on honey paths if the plan exposes that signal. Decision for Djuro: whether the
      hidden link should be on by default.
- [ ] Relay attempts: requests that try to use the site as a proxy (a full URL for another host
      in the request line, or CONNECT) as a strike. (Source: Shadowserver, six in ten framework
      addresses tried it.) Needs a check of what Cloudflare passes through to a Worker.
- [ ] AI-service probes, what is left: n8n and Dify paths (not added: no source in hand gives
      their exact addresses), and a decoy that answers on `/mcp` instead of only counting the
      miss. Decision for Djuro: keep `AI_PROBES` on by default? An AI assistant a visitor uses
      may look for `/mcp` on a site by itself; that is one strike, never a flag alone. (Source:
      Shadowserver.)
- [ ] Headless-browser fallback: agents switch to a scripted Chromium when command-line clients
      are refused, so user-agent and client-family signals weaken; favours bait and path signals.
      (Source: CSA Cairn note.) No change needed now; keep in mind for the identity item.
- [ ] Identity follow-ups: header order is not visible to a Worker, so the header set is used;
      the shared strike count is in memory per instance; a client that changes network or
      user-agent per request is not linked. Decision for Djuro: whether a flagged fingerprint
      should also be tarpitted (slowed, not blocked) on its first request from a new address.
- [ ] Git tripwires, what is left: `/.git/index` and object paths (`/.git/objects/...`) are not
      decoys yet; a miss on them counts as an ordinary strike. (Done 2026-12-24, twenty-seventh
      run: `/.git/description`, `/.git/info/exclude` and `/.git/refs/remotes/origin/HEAD` are
      decoys now. Not added: `COMMIT_EDITMSG` and `FETCH_HEAD`, which a freshly cloned folder
      does not have, and `refs/heads/master`, which would contradict the decoy `HEAD`.) Serving believable objects means
      building compressed Git objects in the Worker. Decision for Djuro: worth the extra code?
      (Sources: HarfangLab; Aikido, 2026-12-19.)
- [ ] Decoys for flagged visitors only, on paths the site answers 404: after a flag, shadow mode
      could answer further misses with static decoys (fake backup, fake Git files) instead of
      passing them on, to spend the agent's time without touching real pages. One vendor test
      measured several times longer runs and reports made mostly of decoy findings. Decision for
      Djuro: this is a third mode between shadow and block ("distract"). Static content only.
      (Source: Aikido test, 2026-12-19.)
- [ ] Decoy source map (`.js.map`) offered only to already flagged visitors; agents fetch source
      maps hoping to read client logic. Not a strike for ordinary visitors (see Rejected).
      (Source: Aikido test.)
- [ ] Duplicate-request signal: the same unusual request arriving twice within seconds from one
      visitor (sub-agents repeating each other). Weak on its own; a possible half strike.
      (Source: FBI flash alert as summarised by Netwrix, 2026-12-19.)
- [ ] Source-reading follow-up: an agent that has read source code asks for real but unlinked
      paths within a minute. The sensitive-route setting (done 2026-12-19) catches it only when
      those paths are listed and refuse the request. (Source: HarfangLab.)
- [ ] Alert wording: keep calling flags "suspicious automation", never "AI detected". Already the
      case; keep it that way in the daily summary. (Source: CYFIRMA.)
- [ ] Daily summary follow-ups. Decisions for Djuro: keep it on by default (one more KV write per
      flag, and a new `[triggers]` cron line in `wrangler.toml` that takes effect on his next
      deploy), and whether a day with no flags should still send a message (it does now, as a
      sign the Worker is alive). Not done: counts of strikes that never reached a flag, and
      flags kept in memory while over the write budget.
- [ ] Default-name follow-up: the same "artex/artx + number + role" names inside a small request
      body (a sign-up form is where an agent would type one). Needs the body read once and shared
      between the bait check and the strike counter. (Source: AWS, 2026-12-19.)
- [ ] Edge blocking note for the WAF-list item: AWS and others now ship managed address lists
      for these frameworks, but AWS itself says addresses changed from one incident to the next
      and names lasted longer. Supports pushing only our own flagged addresses, short-lived.
- [ ] Sensitive-route follow-ups. Decisions for Djuro: which routes to list in
      `SENSITIVE_PATHS` (it is empty, so the new signals are off until he fills it in); whether
      a changed retry should count more than once per route in ten minutes (now once, to spare
      people correcting a form; one vendor run showed an agent needing only a handful of
      requests). Not done: comparing request bodies by content instead of by size; a shared
      count between Worker instances. (Source: Aviatrix, 2026-12-19.)
- [ ] Strings still shared by every install, now that a fork ships honeypot-matching rules: the
      `dg_live_` key prefix, the default bait user `svc_deploy`, the three default honey paths,
      the wording of the decoy sign-in page and its comments, and the fixed decoy path list.
      Decision for Djuro: drop `dg_live_` for checksum-only keys (the single most recognisable
      string left). (Source: X post on the "ARTEX Ultra" rules, snippet only, 2026-12-19.)
- [ ] Path-guessing follow-ups. Decisions for Djuro: keep the default at 50 paths (the other
      published rule is 100 paths and 50 errors, which flags later but is safer for sites with
      many dead links), and whether search crawlers he relies on need an `ALLOW_IPS` entry.
      Not done: a count shared between Worker instances.
- [ ] Rhythm signal: a short run of requests about a second apart, then a pause of about half
      a minute, repeated. Weak on its own and needs per-request timing in memory; a possible
      half strike next to other signals. (Source: Unit 42 as summarised by Armorer Labs,
      2026-12-21; second-hand.)
- [ ] Read-back signal: a successful write to a route in `SENSITIVE_PATHS` followed at once by
      a read of the same path, several times over. Second-hand and common in real apps too, so
      only alongside other strikes. (Source: Armorer Labs summary, 2026-12-21.)
- [ ] Repeat-answer follow-ups. Decisions for Djuro: bait is per visitor, so an agent that
      fetches the same decoy from two addresses still sees two different keys (one key per site
      would fix that but lose "who was it first handed to"; the client fingerprint could be a
      middle way); and in block mode a decoy answers 200 once and 403 afterwards, which is also
      a change between two requests ("distract" mode above would cover it). Not done: the bait
      never rotates for a visitor; the strike-flagged visitor's first decoy hit in shadow mode
      raises no second alert. (Source: Huntback, 2026-12-21.)
- [ ] Hidden link is a known trap sign: the same fork lists invisible nofollow links,
      requests for self-identification and instruction-like text in answers as marks of an
      anti-AI trap. The opt-in hidden link uses `hidden` and `rel="nofollow"` and the fixed text
      "Admin". Decision for Djuro: drop `nofollow` (robots.txt already keeps good crawlers
      away) and vary the text, or leave the opt-in as is. The Worker never asks a client to
      identify itself and puts no instructions in answers; keep it that way. (Source: Huntback.)
- [ ] One signal makes that fork go read-only (no exploit, no payload, no password guessing)
      and two make it leave. For a site owner that is a good outcome, so being recognised as a
      decoy is not a failure here; being unrecognised matters only for catching bait use later.
      No change needed. (Source: Huntback.)
- [ ] Sign-up abuse: agents register accounts with throwaway e-mail addresses and reuse
      credentials from demo tenants. Out of the Worker's reach unless the owner names a sign-up
      route; a README note at most. (Source: Okta, 2026-12-21.)
- [ ] Block answer follow-ups. Decision for Djuro: make `BLOCK_STATUS = "404"` the default
      (site owners in the thread prefer it; the cost is that his own monitoring would see 404
      where it saw 403, and a blocked person gets "Not Found" with no hint why). Not done: a
      404 that copies the site's own 404 page, which would be harder to tell apart but needs a
      request to the origin for every blocked request. (Source: Reddit, 2026-12-21.)
- [ ] Decoy AI-tool settings file (`/.mcp.json` and similar) with per-visitor bait in it; one
      free decoy proxy ships this. Belongs with the "AI-service probes" item above. (Source:
      Reddit, 2026-12-21.)
- [ ] Writes that report success without reaching the site, for flagged visitors only. Belongs
      to the "distract" mode decision above; risky if a real user is ever flagged, since their
      form would appear to save. (Source: Reddit, 2026-12-21.)
- [ ] Scanner user-agent follow-ups. Decision for Djuro: whether his own uptime or security
      scans use one of the listed tools (their addresses then belong in `ALLOW_IPS` before
      block mode). Not done: tools that use a browser user-agent by default (dirsearch, ZAP)
      or a random one (newer Nuclei) are only caught by the path signals. (Source: Microsoft,
      2026-12-21.)
- [ ] Repeated variations of one request (same path, parameter values changing quickly) as a
      strike on any route, not only those in `SENSITIVE_PATHS`. Needs per-visitor counting in
      memory and care with search forms and paging. (Source: Microsoft, 2026-12-21.)
- [ ] New fork names without a known user-agent: "Hounded" (a renamed ARTEX) and NyxStrike (a
      HexStrike derivative). Not added to the name list: no report says what they send, and
      "hounded" is an ordinary word. Add only when a source gives the string. (Sources:
      Microsoft; a rule repository's summary in search results, 2026-12-21.)
- [ ] Shaped-decoy follow-ups. Decisions for Djuro: a site that is plainly not PHP now offers
      a WordPress sign-in and a PHP information page, which a careful agent can read as a trap
      (the fork in the Huntback report turns read-only on one such sign, which still protects
      the site); a `DECOY_STACK` setting would let him drop the ones that do not fit. Not done:
      the WordPress page carries the bait in two HTML comments, which a real one never has; the
      pages have no styling. (2026-12-22.)
- [ ] Task-number mark: one widely shared X post says five teams found the framework's own task
      number (the letter i and three or more digits) reused in folder names, account names,
      sign-up e-mail addresses and a command. Not adopted: single second-hand source, the
      write-up behind it could not be found, and "i" plus digits in a URL or form is far too
      common on ordinary sites to count as a strike. The author also says alert-only first. If a
      vendor report confirms it, it could become a log-only note on sign-up routes listed in
      `SENSITIVE_PATHS`. (Source: X, 2026-12-21.)
- [ ] Decoy abuse: a critic points out that a decoy can be fed fake activity to bury real alerts
      or use up its storage. Here the write budget and the in-memory fallback cover storage;
      alerts are not rate-limited per minute. Possible small item: cap webhook alerts per minute
      and fold the rest into the daily summary. (Source: X, 2026-12-21.)
- [ ] Client-mix follow-ups. Decisions for Djuro: whether his own build or monitoring jobs
      reach the site from one address with several tools (they belong in `ALLOW_IPS`; the signal
      is one strike only, so on its own it changes nothing). Not done: a count shared between
      Worker instances; counting a browser user-agent next to two tool families; requests to
      decoys and by already flagged visitors are not counted. (2026-12-22.)
- [ ] Self-labels need an anchor: the CSA note warns that "probe", "pentest-" and similar words
      also appear in sanctioned tests and ordinary names, and that the task-number mark (the
      letter i plus digits) collides with everyday strings unless it has four to seven digits
      and sits next to a framework word. The Worker already asks for the framework name before
      the number (`TOOL_NAME`); "pentest-recon" in `TOOL_UA` is the one bare self-label. Keep it
      as a strike only. Confirms the 2026-12-21 decision not to adopt the bare task number.
      (Source: CSA, 2026-11-27, read 2026-12-22.)
- [ ] Review date for fixed strings: the same note advises giving exact-string rules an expiry
      or review date because defaults change with releases. Possible small item: a dated comment
      on `TOOL_UA` and `SCANNER_UA`, reviewed every few months. (Source: CSA.)
- [ ] Fast variations of one route: one report counts 60 or more variants of a route in two
      minutes. Adds a number to the "Repeated variations of one request" item above.
      (Source: arXiv timeline paper, second-hand, 2026-12-22.)
- [ ] Research tooling: on 2026-12-22 the Firecrawl account had no credits left, so that run
      used plain web search and could not search X. Decision for Djuro: run less often (five
      runs a day find little that is new) or add credits.
- [ ] AI-tool decoy follow-ups. Decision for Djuro: whether to add decoys named after specific
      AI products' credential files (the honeypot saw requests for several vendors' files by
      name; the three added so far are the generic tool-server settings file). Not done: the
      instruction files agents read (`/AGENTS.md` and similar) and the agent-card paths under
      `/.well-known/`, which some real sites now publish, so they cannot be decoys by default.
      (Source: alphasec, 2026-12-22.)
- [ ] Stateless visitor: the honeypot's agent sent almost every request without the session
      cookie it had been given (169 sessions in 170 requests), then replayed one cookie minutes
      later against another path and tried made-up cookie values. A possible signal for sites
      that set a session cookie: many requests that never return it. Needs the cookie name as a
      setting; people with cookies blocked look the same. (Source: alphasec.)
- [ ] Do not trust a health-checker user-agent: background scanners posed as a load balancer's
      health check. The Worker has no user-agent allowlist; keep it that way (`ALLOW_IPS` is by
      address only). No change needed. (Source: alphasec.)
- [ ] Research tooling, again: the Firecrawl account was out of credits on the seventeenth run
      too (third run in a row for X search). Same decision for Djuro as above.
- [ ] Missed-writes follow-ups. Decisions for Djuro: keep it a strike (three minutes of
      hammering before a flag) or flag at once above a much higher number, say 600 in a minute;
      and check the Wrangler command in the new README section once against his installed
      version. Not done: a count shared between Worker instances; the earlier "three or more
      different write methods refused on one path" idea is only covered when the total reaches
      60. (2026-12-22, eighteenth run.)
- [ ] Release tool: lifting a flag is a manual KV delete. A signed "release" link in the alert
      would be easier but adds a route that changes state; left as a decision for Djuro.
      (Source: arXiv 2611.07611.)
- [ ] One secret for unrelated inputs is a tell: the study's agent called an endpoint a mock
      when it returned the same value whatever was sent. Here each decoy path has its own
      shape and bait is per visitor, but the honey paths all answer with the same sign-in page.
      Possible small item: vary the honey-path answer by path. (Source: arXiv 2611.07611.)
- [ ] Shadow copy of the site for flagged visitors (the study routes them to an isolated copy).
      Needs a second origin, so out of reach for a single Worker; belongs to the "distract"
      mode decision above. (Source: arXiv 2611.07611.)
- [ ] Research tooling, fourth run in a row: Firecrawl out of credits at 15:55 UTC, no X
      search. Same decision for Djuro as above.
- [ ] Decoy-file header follow-ups: decoys still send `cache-control: no-store`, which a plain
      file on a web server would not; dropping it risks a browser or proxy keeping a visitor's
      bait. No `ETag` or `Accept-Ranges` either. Decision for Djuro: leave as is (safe) or
      mimic a static file more closely. (Source: AgentSnare paper, 2026-12-22.)
- [ ] Steady-pace signal: one visitor holding an almost constant request rate (reported as 2, 5
      or 20 a second) for minutes. Belongs with the "Rhythm signal" item; a monitoring probe
      looks the same, so a strike at most. Source wording was inconsistent; unconfirmed.
      (Source: UnderDefense, 2026-12-22.)
- [ ] Static lures do not stop an agent that already has a working exploit (13 kinds tested, no
      change in outcome). No change needed: the decoys here are for catching, and the README
      says so. Weighs against spending effort on "fake win" pages. (Source: AgentSnare paper.)
- [ ] Sign-in burst follow-ups. Decisions for Djuro: which routes to list in `LOGIN_PATHS` (it
      is empty, so the check is off until he fills it in; the password-reset route belongs
      there too), and whether 30 a minute suits his site. Not done: a count shared between
      Worker instances; the same client spread thinly over many addresses (one report: about
      1,000 clients with one TLS fingerprint and user-agent on a password-reset page), which
      the per-address count does not see; a client that says it is a browser while its TLS
      settings say otherwise (needs a table of browser TLS fingerprints that would date
      quickly). (2026-12-23, twentieth run; source: Cloudflare.)
- [ ] Sudden-share signal: one address or one client fingerprint suddenly making up a large
      part of all traffic. Needs the site's own baseline, which a Worker with per-instance
      memory does not have; Cloudflare is building this into its WAF (closed beta, alerts and
      a suggested rule, no blocking yet). No change; worth a README pointer once it is
      generally available. (Source: Cloudflare, 2026-12-22.)
- [ ] Edge rules should not name an address: Cloudflare's own suggested rules are built from
      TLS fingerprint, network, user-agent, method and path, never the client address, because
      addresses are shared and rotated. Weighs on the open "push flagged addresses into a WAF
      IP list" item: short-lived entries only, or leave it out. Decision for Djuro. (Source:
      Cloudflare, 2026-12-22.)
- [ ] Research tooling: Firecrawl worked again on the twentieth run. X search ran twice and
      returned no posts; it samples at most ten, so that is not proof there were none. Reddit
      pages cannot be read through it (search snippets only).
- [ ] Decoy `/actuator/env` follow-ups. Decisions for Djuro: a site that really runs a Java
      management interface on that path would have it replaced by the decoy (it should not be
      public anyway, but he should know); current versions mask values with asterisks unless
      told otherwise, so clear values say "old or misconfigured", which is the lure but also
      a possible tell; a plainly non-Java site offering it is the same question as the PHP
      decoys above. Not done: `/actuator` index, `/actuator/heapdump`, `/.svn/` decoys.
      (2026-12-23, twenty-first run; source: InTheCyber honeypot.)
- [ ] Probe names in request bodies: accounts created as `ArtexProbe...` are only seen when
      the name is in the URL; bodies are not read for names. Reading sign-up bodies would need
      the owner to list the sign-up route. (Source: Dynatrace.)
- [ ] Bare sign-in follow-ups. Decisions for Djuro: whether to switch `LOGIN_BROWSER_ONLY`
      on (only if nothing but browsers uses his sign-in form; it needs `LOGIN_PATHS` filled in
      first), and whether one strike a minute is the right pace. Not done: judging header
      values (a tool that adds any language header passes); the same check on sign-up routes.
      (2026-12-23, twenty-second run; source: Arkose Labs.)
- [ ] Automatic blocking can hurt the owner: one write-up on automated containment gives the
      usual failure as a rule that blocks the office's shared address on a Monday morning.
      AStopper01 already keeps blocks short and has `ALLOW_IPS`; still open is a README line
      telling the owner to put the office and monitoring addresses there before leaving
      shadow mode. Related to the "pass for the owner's own scanners" item. (Source: Medium,
      R. B. Monteiro, 2026-12-23; opening section only, the rest is behind a paywall.)
- [ ] Pass for the owner's own scanners: a signed header that expires, instead of `ALLOW_IPS`
      only. Adds a secret to manage; decision for Djuro. (Source: Escape, clewless.)
- [ ] Decoy entries in the site's API description, covered by the "Honey hints follow-ups"
      item; one more tool now does it. (Source: Escape, clewless.)
- [ ] Disguise and record-walk follow-ups. Decisions for Djuro: keep `UA_SWITCH` on by default
      (a developer who tries curl and then a browser gets one strike); keep `ID_WALK` at 30 a
      minute and at one strike in ten minutes, or let a long walk flag by itself (stricter, but
      a search engine or his own export script could then be blocked). Left out: walks slower
      than 30 a minute (the write-up's invoice case averaged about five a minute), numbers that
      are not the first whole-number query value, and walks spread over several addresses.
      (Source: Cloudflare, 22 December.)
- [ ] The unprotected twin: the write-up's worst case ran through the site's default platform
      address and numbered preview links, which a Worker route never sees. README now says so.
      Idea: a start-up check or README checklist that lists the addresses to switch off; nothing
      the Worker can do by itself. (Source: Cloudflare, 22 December.)
- [ ] Error ladder outside `SENSITIVE_PATHS`: one visitor getting 415, then 400, then 500 on the
      same write route while changing the request each time, from many addresses. The changed-
      retry strike sees this only on listed routes and per address; a fingerprint-keyed version
      for any write route is a possible next step. (Source: Cloudflare, 22 December.)
- [ ] Same request twice, a second apart, directly and through a relay (same client fingerprint,
      new address) after a redirect or refusal. Fits the open "duplicate-request signal" item.
      (Source: Cloudflare, 22 December.)
- [ ] Count per sign-in token, not per address: advice to rate-limit by `Authorization` header
      or session cookie. Out of scope for a decoy Worker (it would have to remember tokens);
      README points to a Cloudflare rate-limiting rule instead. (Source: Cloudflare, 22 December.)
- [ ] More renamed copies named in a vendor summary: CORVID (new here; ScopeWeaver and AntiFox
      are already in the user-agent list). Not added: no source gives what it sends, and it is
      an ordinary word. (Source: Cyderes.)
- [ ] The frameworks re-test: one write-up says ARTEX has a step that goes back to earlier
      findings to confirm they still work. A visitor in shadow mode who returns to the same
      decoy hours later is therefore a strong sign. Check what the "repeat-answer" work already
      covers before adding anything. (Source: Cyderes.)
- [ ] Simulated writes for flagged visitors (a new open-source decoy proxy advertises them):
      same idea as the open "writes that report success" item; second source, no change.
      (Source: X post by its author, 23 December; the project itself was not opened.)
- [ ] Block answer, 400 or 404 as the default: a second-hand report says a 400 makes agents
      back off where a 403 makes them push. `BLOCK_STATUS = "400"` now exists but 403 stays the
      default. Decision for Djuro, together with the older "Block answer follow-ups" item.
      (Source: X post, 23 December; original write-up not found.)
- [ ] Forged-token canary: a decoy sign-in token signed with a deliberately weak key, so a
      token that later arrives with changed contents and a valid signature can only be a
      forgery. Needs signing and checking code in the Worker and a clear rule for where tokens
      are read; not small. (Source: same X post, describing a public trap service.)
- [ ] Decoy error text that says too much: a decoy 401 or 403 whose body mentions a honey
      path, so a later hit on that path shows the client read the error text. Fits the "Honey
      hints follow-ups" item; opt-in only, since real visitors can see error pages. (Source:
      same X post.)
- [ ] Bulk-read follow-ups. Decisions for Djuro: keep the default at 120 a minute (a guess; no
      source gives a number for reads through a web route, the published case counts database
      records, not requests) and keep it on for installs that already list `SENSITIVE_PATHS`.
      Not built: measuring answer size (`Content-Length` is often absent and the body must not
      be read), and a longer window for slow exports. Source: Microsoft, 2026-12-23.
- [ ] Guessing stops by itself at about 100 tries: in one recovered session the coordinating
      agent called off password guessing after 100 failures, on its own, to protect its
      standing with Cloudflare and its other tasks on the same site. Two leads: `LOGIN_BURST`
      at 30 a minute already sits well under that; and a block of the whole address is what
      such an agent tries to avoid, which supports block mode over shadow once the logs look
      clean. Nothing to build. Source: Microsoft, 2026-12-23.
- [ ] Many workers, one address: the same session ran 14 worker agents against one site at
      once. A count of requests in flight per visitor is not possible without shared state;
      the existing per-minute counts already add the workers up when they share an address.
      Noted only. Source: Microsoft, 2026-12-23.
- [ ] New framework name without a known user-agent: "DeepSeek Harness" (Microsoft,
      2026-12-23). No request detail is published, so nothing was added to the name lists;
      goes with the "New fork names" item above.
- [ ] Research tooling, 2026-12-24 10:55 UTC: Firecrawl ran out of credits after three searches
      (X search and page reads refused), and the built-in page reader needs an approval nobody
      is there to give in an unattended run. Two leads were left unread: Vectra's lab run of
      ARTEX (logged before from a summary; about company networks, probably little for a web
      site) and a new r/cybersecurity thread on ARTEX. Decision for Djuro: add Firecrawl
      credits or run less often than every five hours.
- [ ] Method-sweep follow-ups. Decisions for Djuro: keep `METHOD_SWEEP` on by default (a REST
      client calling a removed endpoint with three kinds of write in one minute would get one
      strike; none is known); whether to count `OPTIONS` sent without an `Origin` header as a
      fourth method (a browser's preflight always carries one). Only the visitor's latest path
      is remembered, so an agent alternating between two paths is missed.
- [ ] Decoys are recognised when the agent is told to look: one test bed reports agents
      spotting a honeypot 19% of the time by default and 97% once instructed to watch for
      deception. Supports the behaviour strikes (which need no decoy) and the open items on
      strings shared by every install. Nothing to build. Source: arXiv 2612.11607 (timeline
      paper, from a partly summarised read), 2026-12-24.
- [ ] Machine tempo as a signal: a median gap of 1.4 seconds between an agent's commands
      against 23.9 for a person (Unit 42, as cited in the same paper), and "over 500 requests"
      of directory guessing (FBI notice, as cited by Contrast). The path-guessing check (50
      paths a minute) already sits far below that; goes with the "Rhythm signal" item.
- [ ] Sub-agents repeat each other: several workers of one run overwrote each other's work and
      sent duplicate requests (Contrast, 2026-12-16). A second source for the open
      "Duplicate-request signal" item.
- [ ] Research tooling, 2026-12-24 15:55 UTC: Firecrawl had no credits from the first call (all
      three searches refused; resets 22:37 UTC), so no X search again. This run used the
      built-in web search and page reader instead, which worked unattended. Decision for
      Djuro: add Firecrawl credits, run less often, or make the built-in search the default.
- [x] Unsigned sign-in token: a JWT that names its signing method "none" is one strike per
      request (`UNSIGNED_TOKEN`, on by default). Done 2026-12-24, twenty-ninth run. (Source:
      ComputingForGeeks, citing Wiz.)
- [x] Misspelt fork name "scopesweaver" counts as a self-named tool. Done 2026-12-24. (Source:
      Reco.)
- [ ] Unsigned-token follow-ups. Decisions for Djuro: keep it on by default and at one strike
      per request (three flag), or cap it at one strike a minute. Not done: tokens in cookies
      or request bodies; other token tricks (a token signed with the site's public key, an
      empty signature on a token that names a real method), which cannot be told from an
      honest token without the site's key.
- [ ] Sites that answer every unknown path with status 200 (single-page apps): path guessing
      and scanner-style misses count 404 and 403 only, so on such a site they see nothing.
      Idea: learn the size of the "not found" page from the visitor's own made-up first path
      and treat same-sized answers as misses. `Content-Length` is often absent and bodies must
      not be read, so not small. Decision for Djuro: does his site do this? (Source:
      ComputingForGeeks.)
- [ ] Malformed sign-in callback: a request to an OAuth callback route with a `state` value
      that cannot be decoded, sent to see how the site fails. Would need the owner to list the
      callback route; fits the "changed retry" check if he adds it to `SENSITIVE_PATHS`.
      (Source: same, citing Wiz.)
- [ ] Crawler name without the crawler's habits: a visitor calling itself a well-known AI
      crawler that asks for key files and never for `robots.txt`. The key-file requests are
      already decoys or counted misses whatever the name. Not built: checking crawler
      addresses against the vendors' published ranges (an outside list to fetch and keep
      current; Cloudflare's verified-bot signal does this better). README pointer at most.
      (Source: Help Net Security on GreyNoise.)
- [x] `HEAD` on key files to test whether they exist before fetching: checked on 2026-12-25
      (thirtieth run). The decoy handed its whole content to the `Response` on a `HEAD`; it now
      sends the headers and the size only, and still flags. (Source: SANS ISC diary 33150.)
- [ ] More self-given tool names with no second source: "ArtexFleet-Recon" (already caught by
      the framework-name rule), an "ai-mass-rce" user-agent and two look-alike names. Not
      added: one source, and they change fastest. Goes with the "New fork names" item.
      (Source: VulnCheck.)
- [ ] Research tooling, 2026-12-24 20:55 UTC: third run today with no Firecrawl credits (resets
      22:37 UTC), so no X search. The built-in search and page reader were used again.
      Decision for Djuro, unchanged: add credits, run less often, or make the built-in search
      the default.
- [x] Strike memory setting: `STRIKE_SECONDS` (default 600 as before, 60 to 86400). Done
      2026-12-25, thirtieth run. (Source: Unit 42 on bursts paired with long pauses; GTIG's
      2 to 25 second bursts.)
- [ ] Strike memory follow-ups. Decision for Djuro: raise `STRIKE_SECONDS` on his site (six
      hours would join bursts either side of a typical pause; the price is that three stray
      strikes from one address over six hours flag it). Not done: remembering a first strike
      much longer than later ones; joining bursts by anything other than address and client
      fingerprint (the shared fingerprint count still lives ten minutes, in memory).
- [ ] Pages without their parts: one state advisory, citing Google, says the agents' page
      reader fetches the HTML of a page and none of its images, stylesheets or fonts. Idea: a
      visitor with many answered pages in a few minutes and not one request for a page part is
      one strike. Not built: command-line clients, feed readers, link previewers and search
      crawlers do the same, and a browser with a warm cache asks for few parts; the detail
      is not in the Google post itself as far as this run could read it. Would need a second
      source and Djuro's view. (Source: NJCCIC, 2026-12.)
- [ ] Error-rate spike: Unit 42 lists a sudden rise in malformed requests and 4xx/5xx answers
      from one source as a mark. Path guessing, missed writes, method sweeps and the changed
      retry cover parts of it; a plain "share of error answers in a minute" count for one
      visitor is not built. Goes with the "Error ladder" item above. (Source: Unit 42.)
- [ ] Decoys attract ordinary bots too: a practitioner who runs these tools against his own
      and clients' sites says open fake endpoints drew thousands of unrelated bots a day, and
      that address blocking ended in thousands of blocked addresses while the tool still
      finished. For AStopper01: the daily summary could say how many flags were decoy hits by
      plain scanners and how many carried a framework mark, so the owner sees the difference;
      the README already says blocking an address does not end a session. Decision for
      Djuro: is the alert webhook getting too noisy on his site? (Source: X post, 2026-12-24.)
- [ ] Reversible responses only: Unit 42 and the state advisory both say automated responses
      should be limited to ones that can be undone. AStopper01 already only blocks for a set
      time; nothing to build. Keep in mind for the WAF-list item (entries must expire).
- [ ] Research tooling, 2026-12-25 00:55 UTC: Firecrawl worked (three searches, three pages,
      two X searches; the second X search found nothing).
- [ ] `web.config` decoy follow-ups. Decisions for Djuro: a site that is plainly not ASP.NET
      now offers a `web.config` (same question as for the PHP decoys; a per-stack decoy set
      would settle both). Not built: the machine keys in it are filler, the same for every
      visitor, so a forged ASP.NET page state signed with them cannot be traced to who took
      them; `/web.config.old`, `/appsettings.json` and `/appsettings.Production.json` (the
      newer ASP.NET settings files) are not decoys yet.
- [ ] Decoy write refusal, what is left: `OPTIONS` on a decoy file still answers 200 with the
      file; a decoy listed only in `HONEY_PATHS` is a sign-in page and accepts every method.
- [ ] Slow agents: one essay cites a single researcher's post about an attacker instruction
      file that throttles an agent from 58 requests in seven minutes to 10 in thirty. No sign
      it ran against anyone. If it does, every count per minute here goes quiet; decoys, bait
      and a longer `STRIKE_SECONDS` still work. Nothing built. Goes with "Strike memory
      follow-ups". (Source: Cyber News Network essay, 2026-12.)
- [ ] Known marks go missing: the same essay says, citing Bitdefender, that a hunt for the
      published ARTEX markers would have missed one deployment across 66 organisations, and
      that what stayed constant was behaviour (near-identical retries, whole reruns against
      a host already broken into). Supports keeping name lists short here and weighting
      behaviour; "reruns" goes with the "frameworks re-test" item. Nothing built.
- [ ] Told about decoys, the agent went looking: one Reddit commenter says telling the agent
      "this server has honeypots" made it more likely to touch the fake credentials. Search
      snippet only (Reddit pages could not be opened this run); one account. Sits against the
      "Decoys are recognised when the agent is told to look" item. Nothing built.
- [ ] Probe account names `zzprobe` and `zzq`: two Reddit threads ask how to detect ARTEX
      once its user-agent is changed and mention these sign-in names with rotating addresses.
      Snippets only, not opened, no second source, so not added. Like "Probe names in
      request bodies", it would mean reading sign-in bodies on `LOGIN_PATHS`.
- [ ] Research tooling, 2026-12-28 00:26 UTC: Firecrawl worked (three searches, two pages, two
      X searches). Reddit pages are refused by Firecrawl's page reader; the structured Reddit
      providers cost extra credits and were not used.

## Rejected

- Hack-back / counter-exploitation lures (ArtexPot style), including scripts that claim to shut an
  attacking agent down remotely. Offensive and legally risky; out of scope.
- Counting `.js.map` 404s as strikes: browsers with developer tools open request them.
- Answers that talk an attacking agent into revealing its orders or stopping itself (Thinkst's
  artex-killa, "context bombs"). It works by sending instructions to the attacker's agent, which
  is acting on the attacker's side; the brief for these runs rules that out. Listed here so
  Djuro can overrule it: it is passive text, not code, and two vendors report strong results.
- Decoys that carry anything a visitor could run (one vendor's decoy product is criticised on X
  for serving reverse-shell commands on a sign-in host where real users could meet them). Same
  reason as above, plus the risk to ordinary visitors. AStopper01 decoys stay static text.
- Traps that fill the attacking agent's disk or memory (archive bombs, file floods; offered by a
  public trap service). Aimed at the attacker's machine; out of scope.
- Pulling a third party's list of caught addresses into the Worker. The brief rules out adding
  outside endpoints, and it would make blocking depend on someone else's data.
