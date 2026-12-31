# AStopper01

A Cloudflare Worker that sets traps for AI hacking agents. It serves decoy files and logins that real visitors never open, then flags or blocks whoever touches them.

**Status:** passes 735 checks in a local simulation. It hasn't run on a live site yet.

**How it was built:** I chose the idea and the direction. Claude (AI) wrote most of the code, and the commit history shows which commits are its.

## In short

```text
visitor -> Worker -> your site
             |
             +- opens a decoy (/.env, fake admin page) -> flagged
             +- uses a planted fake key or password    -> flagged, tied to where it was planted
             +- probes like a scanner                  -> strikes, then flagged
```

- **Shadow mode first.** By default it only logs, so you can see who would have been blocked.
- **Fails open.** If the guard breaks, visitors still reach the site.
- **Every trap is unique.** The fake details differ per install and per visitor, so a tool can't learn them from this repository.

```sh
node test.mjs   # no packages to install
```

Why it works this way, with sources: [RESEARCH.md](RESEARCH.md). Every rule and every known gap is listed below.

## What it does

- Serves decoy files (`/.env`, fake admin pages, the files of an exposed Git folder) that real visitors never open. The Git decoys (`config`, `HEAD`, the branch files, `packed-refs`, the logs, and the small `description`, `info/exclude` and remote `HEAD` files that folder-copying tools also ask for) all name the same made-up commit, so the folder looks real from every file, and there is no source behind it to download.
- Fills the decoys with made-up details (database address, Git host, account names) worked out from your secret, so they are the same across your site and different from every other install. An attack tool cannot recognise the decoys by a fixed string from this repository.
- Answers the same way twice. Each visitor's fake keys are worked out from your secret and the visitor's address, so asking for a decoy again returns the same file, in `shadow` mode too. Attack tools re-check a find, and a file that changes or vanishes between two requests gives a trap away. The decoy sign-in page (title, field names, the notes left in it) is worded differently on every install.
- Baits the places agents were seen looking. The decoy `.env` holds a database address with a password in it (one honeypot run showed an agent lifting such a password and trying it on a sign-in page within half a minute), and `/.mcp.json`, `/.cursor/mcp.json`, `/.vscode/mcp.json`, `/.claude/.credentials.json`, `/.claude/settings.json` and four similar paths answer as an AI coding tool's settings or sign-in file with a fake key. Using either anywhere on your site flags the sender.
- Asks your site first on addresses real sites use. `/wp-login.php`, `/admin/login` and `/config.json` answer as decoys only when your site has nothing there (404 or 410), so a real WordPress sign-in, admin page or app settings file keeps working. A site that answers every address with its start page therefore shows no decoy on these three; the others still work.
- Does not blame visitors for what another page did. A picture, frame or link on someone else's site can make a real visitor's browser ask for `/.env` here. Browsers say so in their `Sec-Fetch` headers; such a request flags nobody for its address or form and is logged as `embedded`. An attack tool can copy those headers to keep its probing unflagged, but a planted key it sends in a sign-in header or cookie still flags it.
- Decoys look like what their path promises. `/wp-login.php` answers with a WordPress-style sign-in form and `/phpinfo.php` with a PHP information page whose environment table holds the fake keys; the PHP version shown differs per install. Both are static text: nothing runs, nothing is loaded from elsewhere. `/actuator/env` answers like the settings listing of a Java application's management interface, with the same made-up database address as the decoy `.env` and the visitor's bait in it.
- Dates its decoy files. Decoys that pose as files (`.env`, the Git files, the dump, the JSON files) carry a `Last-Modified` date one to two and a half months back, the same on every request and different per file and per install, as a file left on a server would. Decoy pages (sign-in, PHP information) carry none.
- Gives every prober a unique fake API key and a fake login (user name `svc_deploy` by default, set `BAIT_USER` to change it). If the key or the password is used again from any address, on any path including your real sign-in form, the new address is flagged and tied back to the original one.
- Also plants a fake cloud key (key id and secret, different for every visitor) and a fake AI-provider key in the shape agents search for. Neither has a fixed prefix or a well-known example value; both are recognised by a hidden checksum when they come back.
- Scores behaviour, not names: 3 scanner-style misses in 10 minutes flag a visitor even with no decoy hit. Misses under `/.well-known/` are not counted, because browsers and phones ask for some of those by themselves (`security.txt` still is), and neither is a 403 from a real `/graphql`.
- Counts clients that name themselves as an attack tool (for example `artex-verify/1.0`, also disguised spellings), requests that mention the agents' own working folder, and the made-up "does this 404?" paths agents send before mapping a site.
- Counts the classic scanners the frameworks run when they name themselves in the user-agent (sqlmap, Nikto, Nuclei, ffuf, gobuster, feroxbuster, wfuzz, masscan, WhatWeb, WPScan, zgrab, DirBuster, Nmap scripts): one strike per request, like a framework name. Everyday clients such as curl or Python libraries are not counted. Put your own scanner's address in `ALLOW_IPS`.
- Counts the default names of 27 further attack frameworks and their helpers in the user-agent, and the made-up test words they put in an address or a small body to recognise their own test in the answer, whatever your site answered. A page or a search about one of these tools is not counted. Adapted from [ThreatDefence's open rules](https://github.com/ThreatDefence/agentic-attack-detections).
- Counts the default names the frameworks give to what they create (`artex` or `artx`, a number, a role, such as `artx-8478-check`): always in a user-agent, and in a URL only when your site answered with an error, so a real page with such a name is never counted. The same goes for the test files and accounts named `artex-probe-...` or `ArtexProbe...`.
- Counts misses on stored data and on open AI services like any other scanner-style miss. Stored data: database files, saved-session files, dumps and archives (`.db`, `.sqlite`, `.pkl`, `.dump`, `.7z` and similar) and anything under `/backup` or `/backups`. AI services: the addresses agents try in the hope of an AI tool left open without a password (`/mcp`, `/api/mcp`, `/v1/models`, `/api/tags` and two management addresses of AI workflow tools). Only a 404 or 403 counts, so a site that really offers such a file or runs such a service is not affected. `AI_PROBES = "off"` stops counting the AI-service addresses, for example if AI assistants your visitors use look for `/mcp` on your site.
- Counts a refused request that claims to come from localhost (a common trick to get past a 403) as a strike, like a scanner-style miss.
- Advertises decoy paths where only machines look. By default it adds `Disallow` lines for the paths in `HONEY_PATHS` to your `robots.txt` (or serves a small one if your site has none). Well-behaved crawlers stay away; an agent that follows them is flagged at once. Set `HONEY_HINTS = "all"` to also add one link people cannot see to every HTML page, or `"off"` to leave your site's answers untouched.
- Counts a URL that points at a cloud metadata service (plain or disguised address) as a strike: it is an attempt to make your site fetch its own cloud credentials.
- Counts an address of a callback service (such as a name under `oast.fun` or `oastify.com`) in the URL, a small body or a header as a strike: a tester uses one to learn whether a hidden flaw worked.
- Notices three different kinds of attack from one visitor within a minute, whatever the tool calls itself: a file read, SQL injection, request forgery, command injection, script injection, template injection or an unsigned sign-in token. One strike per round of three, so a visitor who keeps working through the list for three rounds is flagged. It looks at the address and at bodies under 8 KB, for the attack itself and not single words. One request with several kinds in it counts once, and repeating it does not count, so a form that saves an article about attacks every few seconds is left alone. `ATTACK_MIX = "off"` switches it off. This is not a firewall: the requests still reach your site.
- Notices one of those attacks from a visitor who read pages with an AI agent's page reader (Claude Code, Qwen Code, Kimi CLI, opencode) in the hour before. One strike, at most one in ten minutes. Reading pages with such a tool is never counted by itself. Also switched by `ATTACK_MIX`.
- Notices a client that collects your site's descriptions: three of `robots.txt`, the sitemap, OpenAPI or Swagger files and GraphQL within five minutes, without one style, script or picture. One strike, at most one in ten minutes, never a flag by itself. A browser that shows your API documentation loads page parts and is not counted. `API_DOCS = "off"` switches it off.
- Notices guessing with thinking pauses, for agents too slow for the next rule: within 15 minutes ten or more different paths, at least half of them refused or missing, five or more pauses of 2 to 60 seconds, and almost no `Referer`. One strike, at most one in ten minutes, never a flag by itself, because a search engine that comes back for pages you removed can look the same. `THINK_PAUSES = "off"` switches it off.
- Flags path guessing at machine speed: a visitor who asks for 50 different paths within a minute (`BURST_PATHS`) and gets a refusal or a 404 for at least four in five of them. No person browses like that, and it needs no decoy hit and no scanner-style path. Missing pictures, styles, scripts and fonts are not counted, so a page full of dead images flags nobody. Counted in memory, so it costs no KV write. `BURST_PATHS = "0"` switches it off.
- Notices a mix of clients: one address that makes 20 requests within a minute as three or more kinds of command-line client (curl, a Python library, a Go client, a cloud SDK and so on) gets one strike, at most once in ten minutes. Never a flag by itself, because a build server or an office behind one address can look the same; browsers are not counted. Counted in memory. `CLIENT_MIX = "off"` switches it off.
- Notices hammering on a path that is not there: 60 POST, PUT, PATCH or DELETE requests from one visitor within a minute that are answered 404 or 405 (`WRITE_MISSES`) count as one strike, and each further 60 as another. A broken form is not flagged by it; an agent that keeps writing to a guessed upload or API path for minutes is.
- Notices every write method being tried on one path: three different ones out of POST, PUT, PATCH and DELETE from one visitor on the same path within a minute, each answered 404 or 405 (`METHOD_SWEEP`). One strike, at most one in ten minutes per visitor, so it never flags anyone by itself. A broken form repeats one method and is not counted; the preflight `OPTIONS` a browser sends is not counted either. `METHOD_SWEEP = "off"` switches it off.
- Notices a sign-in token that says it is unsigned: a JWT whose first part names the signing method "none", sent in the `Authorization` header or in a `jwt`, `token`, `access_token` or `id_token` query value. Agents try this hoping the site accepts a token nobody signed; no sign-in library hands one out. One strike per request, whatever the site answers, so three of them flag. Cookies and request bodies are not read for it, and the token is never logged. It does not protect a site that accepts such tokens (the request still reaches it; the site itself must refuse them). `UNSIGNED_TOKEN = "off"` switches it off.
- Notices password guessing on your sign-in routes: list them in `LOGIN_PATHS` (for example `/login,/api/auth/*`; empty by default, which switches this off). 30 POST requests from one visitor to those routes within a minute (`LOGIN_BURST`) count as one strike, and each further 30 as another, whatever your site answered. Someone mistyping a password stays far below that. If many people sign in from one office address at the same moment, raise the number or put that address in `ALLOW_IPS`. This is not a rate limit: the requests still reach your site until the visitor is flagged, so keep your own sign-in limits.
- Optionally notices a sign-in sent by a script: with `LOGIN_BROWSER_ONLY = "on"`, a POST to a route in `LOGIN_PATHS` that carries none of the headers a browser always sends (a language, the `Sec-Fetch` set) is one strike, at most one a minute per visitor. It is off by default because a mobile app, a command-line client or another service signing in looks exactly the same; switch it on only if your sign-in form is used from browsers alone. A tool can add those headers, so this catches the lazy ones, not all.
- Notices a change of disguise: a request your site refused (401 or 403) while the client named itself as a script (curl, a Python library and so on) that comes back within a minute, from the same address and for the same path, calling itself a browser. One strike, at most one in ten minutes per visitor, so it never flags anyone by itself: a developer who tries curl and then opens the page in a browser looks the same. `UA_SWITCH = "off"` switches it off. A user-agent that is just the word `recon` now counts as a self-named tool.
- Notices a walk through numbered records: 30 different numbers close together on one route within a minute (`ID_WALK`), such as `/invoice/1`, `/invoice/2` and so on, or `?invoice=1`, `2`, `3`. Only GET requests your site answered are counted; files with an extension (numbered images, video segments) and 13-digit timestamps are not. One strike, at most one in ten minutes per visitor, never a flag by itself, because a search engine or your own export script can do the same. `"0"` switches it off.
- Slows flagged visitors down and sends an alert to a Slack or Teams webhook. The delay is `TARPIT_MS`, a quarter shorter or longer at random, so it cannot be recognised by its length.
- Logs every event as one JSON line that starts with `app`, `event` (`flag`, `summary`, `budget`, `embedded` or `error`) and `time`, so a log tool needs one filter.
- Sends a daily summary shortly after midnight UTC to the log and the alert webhook: how many visitors were flagged the day before, by severity and kind, with the top networks and countries. No visitor address is in it. It costs one more KV write per flag; `DAILY_SUMMARY = "off"` stops it. The time is the `crons` line in `wrangler.toml`.
- `shadow` mode logs only: real pages are never refused, and the decoys keep answering. `block` mode returns 403, or 404 with `BLOCK_STATUS = "404"`: an attacking agent reads a 403 as a locked door worth more tries and a 404 as nothing there. `BLOCK_STATUS = "400"` answers a plain "Bad Request" instead, which reads as the tool's own mistake. Monitoring tools that watch for 403 will then see the other number.
- Fails open: if KV or the guard breaks, requests go to your site untouched.
- Lets you name your own sensitive routes (`SENSITIVE_PATHS`, for example `/api/users,/api/export,/admin/api/*`; empty by default). A request there that your site refuses (401 or 403) is a strike, and so is a failed request that comes back changed within ten minutes (at most one such strike per visitor and route in that time). This catches slow agents that never trip a rate limit. Do not list a sign-in page: people mistype passwords. Put your own admin tools in `ALLOW_IPS`.
- Notices bulk reading on those routes: 120 GET requests from one visitor within a minute that your site answered (`SENSITIVE_READS`) on the routes in `SENSITIVE_PATHS` count as one strike, at most one in ten minutes, so it never flags anyone by itself. Published cases show agents taking out millions of records in minutes through requests that each look ordinary. An admin page that polls or your own export job can read that fast too: put them in `ALLOW_IPS` or raise the number. `"0"` switches it off. It is not a rate limit, and it does not look at how much each answer holds.
- Remembers a strike for ten minutes by default. Attack agents work in bursts of seconds with pauses of hours between them, so strikes from separate bursts do not add up unless the memory is longer: `STRIKE_SECONDS` sets it (60 to 86400 seconds). A longer memory also gives an innocent visitor's stray strikes more time to reach `STRIKE_LIMIT`, so the default is unchanged.
- Answers `HEAD` on a decoy the way a web server does: the file's headers and size, no content. Tools use `HEAD` to check that a file is there before fetching it; the visitor is flagged all the same.
- Refuses a write to a decoy file the way a web server does: `POST`, `PUT`, `PATCH` or `DELETE` on a decoy that poses as a file (`.env`, the Git files, the dump, `web.config`) answers 405 with no content, and the visitor is flagged all the same. A file that accepts a `DELETE` with status 200 is a sign of a trap. The decoy sign-in pages and the decoy API route still accept a `POST`.
- Offers a decoy ASP.NET settings file at `/web.config` and `/web.config.bak`: a connection string and settings holding the per-visitor fake password and key, and machine keys that are filler worked out from your secret. December's attacks on IIS sites went for exactly those keys. A real IIS server never hands out `web.config`, so only a scanner asks.
- Recognises a returning client by more than its address: network (ASN), user-agent, the set of headers it sends and its TLS settings. Strikes add up across addresses that share all of these (flag at twice `STRIKE_LIMIT`), and once a client is flagged, one more strike from a matching client at a new address flags that address at once. The fingerprint is never blocked on its own, because many innocent visitors share one, and a request that looks like an everyday browser in full gets none: everyone with the same phone on the same mobile network would share it. `IDENTITY = "off"` switches it off.
- Budgets its own KV writes (`KV_WRITES_PER_MINUTE`, `KV_WRITES_PER_DAY`) so a flood of probes cannot use up the daily allowance. Over budget it keeps counting in memory.

## What it cannot do

- Stop the very first request.
- Stop an attacker who signs in with a real stolen password and never probes.
- Protect a visitor who follows a link to a decoy address placed on your own pages (a forum post, a comment), or whose browser is too old to send `Sec-Fetch` headers. Either one is flagged.
- See a bait password inside a request body of 8 KB or more, or one sent in a form the Worker does not read (for example hashed by the client before sending).
- See most attacks as attacks. The three-kinds rule knows common spellings only, needs three kinds within a minute from one address, and does not see `../` in a path (it is resolved before the Worker runs) or anything past the first 8 KB. A tool that sends one kind all day, as a database scanner does, is not seen by it. Keep Cloudflare's own firewall rules on.
- See your server or your network. Whether an attacked server then downloads a file, calls back to the attacker or scans its neighbours shows only in network or server logs. [ThreatDefence's rules](https://github.com/ThreatDefence/agentic-attack-detections) cover that side for Suricata, Zeek, Splunk, Sentinel and Elastic, and can run next to this Worker.
- Tell a crawler that ignores `robots.txt` from an attacker: both are flagged when they open a honey path. Add crawlers you rely on to `ALLOW_IPS` if that happens.
- See a planted cloud or AI key that is tried against the provider instead of against your site: the Worker only sees requests to your own domain.
- End a session an agent already has: blocking an address does not cancel a login or token obtained before the flag. After a flag, revoke sessions and rotate any real secret the visitor could have reached.
- Count every flag in the daily summary on a very busy day: the summary's marker is the first write dropped when the write budget runs low, and at most 5,000 visitors are counted.
- Protect an address the Worker is not in front of. It only sees requests to the route in `wrangler.toml`. If the same site also answers at a default platform address (`*.workers.dev`, `*.pages.dev`, a pull-request preview link, the server's own IP address) or on a staging or test subdomain, an agent can go there and nothing here notices. Switch those addresses off or put them behind a sign-in; one published incident ran entirely through such a second address.
- Stop a slow walk through numbered records, or one made with a stolen sign-in: `ID_WALK` counts a minute at a time and adds one strike. Records that are numbered in order and handed to anyone who asks need fixing in the site itself; a Cloudflare rate-limiting rule that counts per sign-in token instead of per address also helps.
- Stop a bulk download: `SENSITIVE_READS` adds one strike and the requests keep reaching your site until the visitor is flagged. One request that returns a whole table is a single read and is not seen at all. Limit page sizes and export rights in the site itself.
- See a refusal Cloudflare itself gives before the Worker runs (for example Browser Integrity Check), so a change of disguise after such a refusal is not counted.
- Block instantly worldwide: Workers KV can take up to about a minute to sync.
- Follow an attacker who changes network, user-agent or client between requests (for example through home-connection proxies or a scripted browser): the fingerprint then changes too. Planted keys and passwords still follow them.
- Count a path-guessing burst that Cloudflare spreads over several Worker instances, or one that stays slower than `BURST_PATHS` paths a minute: that count is per instance and in memory. A link checker or a crawler that asks for many pages that no longer exist looks the same; put yours in `ALLOW_IPS`.
- Share flags between Worker instances while over the write budget: memory is per instance and is lost on restart, and the write counters are per instance too, so the cap is approximate.

## If someone is flagged by mistake

A flag ends by itself after `BLOCK_SECONDS` (24 times longer for planted-key use). To lift one sooner, delete the visitor's record; the flag alert and the log line name the visitor (an address, or for IPv6 the first half followed by `::/64`):

```
npx wrangler kv key delete "block:203.0.113.7" --binding GUARD --remote
```

Then add the address to `ALLOW_IPS` if it is one of your own tools. Allow up to a minute for KV to sync. A flag that was kept in memory because the write budget was used up cannot be deleted this way; it ends with its timer or when the Worker instance restarts.

## Deploy

Use a domain you own that is proxied through Cloudflare.

```sh
npx wrangler kv namespace create GUARD     # paste the id into wrangler.toml
npx wrangler secret put HONEY_SECRET       # any long random string, hidden input
# set your domain under routes in wrangler.toml
npx wrangler deploy
```

Agents plan from what a site hands them: API documents (OpenAPI, Swagger), source maps, runtime configuration files and detailed error pages. Where your users do not need these, do not serve them from the live site. The Worker cannot do this for you.

On the free Workers plan the Worker stops for the day after 100,000 requests. Open the route in the Cloudflare dashboard and set it to fail open, so that your site is then served without the guard instead of showing Cloudflare's error page.

Run in `shadow` for a week, review the logs, then set `MODE = "block"`. Put your office's and monitoring tools' addresses in `ALLOW_IPS` before you do.

## Test

```sh
node test.mjs
```

Status: passes its local simulation. Not yet proven on a live site.

Licensed under the MIT License. See LICENSE. Parts adapted from other projects are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
