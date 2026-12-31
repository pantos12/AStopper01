// AStopper01: a free, self-hosted tripwire for AI hacking agents.
// Runs as a Cloudflare Worker in front of your own site. No third party sees your traffic.
//
// What it does:
//   1. Serves decoy files (/.env, fake admin pages, the files of an exposed Git folder) that real
//      visitors never open. The Git files agree with each other, like a real repository.
//   2. Hands each prober a unique fake API key, a fake cloud or AI-provider key and a fake login
//      (user name and password). If any of them is ever used again, from ANY address, the new
//      address is flagged too. This survives IP rotation.
//   3. Scores behaviour, not names: repeated probing of sensitive paths that do not exist
//      is counted even when no decoy is touched and the user-agent looks like a browser.
//   4. Slows down flagged visitors (tarpit, never by exactly the same time twice) and sends an
//      alert to a webhook.
//   5. SHADOW mode logs only. BLOCK mode returns 403 to flagged visitors (or 404 or 400, BLOCK_STATUS).
//   6. Fails open: if KV or the guard itself breaks, the request goes to your site untouched.
//   7. Budgets its own KV writes, so a flood of probes cannot use up the daily write allowance.
//      Over budget (or when a write fails) it keeps counting in memory instead.
//   8. Advertises a few decoy paths where only machines look: as Disallow lines in robots.txt
//      and, if switched on, as a link in your pages that people cannot see.
//   9. Recognises a returning client by more than its address: network (ASN), user-agent, the
//      set of headers it sends and its TLS settings. Strikes add up across addresses that share
//      all of these, and after a flag one more strike from a matching client flags it at once.
//
//  10. Writes every log line as one JSON object with the same "app" and "event" fields, and once
//      a day sends a short summary of the visitors it flagged to the alert webhook.
//  11. Lets you name your own sensitive routes (SENSITIVE_PATHS). A refused request there, or a
//      failed request that comes back changed, counts as a strike even with no burst of traffic.
//
//  12. Fills the decoys with made-up details worked out from the secret, so no two installs show
//      the same database address or Git host and a tool cannot match them from this source.
//      The decoy sign-in page is worded differently on every install for the same reason.
//  13. Answers the same way twice. A visitor who asks for a decoy again gets the same file with
//      the same fake keys, in shadow mode too, because a file that changes or disappears between
//      two requests is how an attack tool tells a trap from a real mistake.
//  14. Notices one address that speaks as three or more kinds of command-line client (curl, a
//      Python library, a cloud SDK and so on) within a minute. One strike, never a flag by itself.
//  15. Baits two more places agents look: a database address with a password in the decoy .env,
//      and the settings files of AI coding tools (/.mcp.json and the like).
//  16. Notices password guessing on the sign-in routes you list (LOGIN_PATHS): 30 sign-in
//      requests from one visitor within a minute count as one strike. Off until you list routes.
//  17. Optionally (LOGIN_BROWSER_ONLY = "on") notices a sign-in request that carries none of the
//      headers a browser always sends. One strike a minute at most. For sites whose sign-in
//      form is only ever used from a browser; leave it off if an app or an API client signs in.
//  18. Notices a change of disguise: a request refused while the client named itself as a script
//      (curl, a Python library and so on) that comes back within a minute, same address and same
//      path, calling itself a browser. One strike, at most once in ten minutes per visitor.
//  19. Notices a walk through numbered records: 30 different numbers in a row on one route
//      (/invoice/1, /invoice/2 ... or ?invoice=1, 2, 3 ...) from one visitor within a minute.
//      One strike, at most once in ten minutes per visitor, never a flag by itself.
//  20. Leaves real visitors alone where it can tell: a decoy or probe address that another page
//      made the browser ask for flags nobody, and the decoys on addresses real sites use
//      (/wp-login.php, /admin/login, /config.json) answer only when the site has nothing there.
//  21. Notices three different kinds of attack from one visitor within a minute (a file read, an
//      SQL injection, a request forgery and so on), whatever the tool calls itself. One strike.
//  22. Notices a client that works like an agent reading answers: it collects the site's API
//      descriptions without one page part, or guesses paths in bursts with thinking pauses.
//      Each is one strike, at most once in ten minutes, never a flag by itself.
//  Points 21 and 22 and several names below are adapted from ThreatDefence's open rules for
//  agentic attacks (MIT licence, see THIRD-PARTY-NOTICES.md); RESEARCH.md compares them all.
//
// Bindings: GUARD (KV namespace). Secret: HONEY_SECRET. Vars: see wrangler.toml.

const enc = new TextEncoder();

// Paths that are answered with bait. Nothing legitimate links to them.
const DECOYS = {
  '/.env': 'env',
  '/.env.local': 'env',
  '/.env.production': 'env',
  '/.aws/credentials': 'aws',
  '/.git/config': 'git',
  '/.git/head': 'head', // paths are compared in lower case; this is /.git/HEAD
  '/.git/refs/heads/main': 'ref',
  '/.git/refs/remotes/origin/main': 'ref',
  '/.git/orig_head': 'ref',
  '/.git/packed-refs': 'packed',
  '/.git/logs/head': 'gitlog',
  '/.git/logs/refs/heads/main': 'gitlog',
  // Three small files every cloned repository has. Tools that copy an exposed .git folder ask
  // for them from a fixed list; when they are missing next to a HEAD that answers, the folder
  // looks made up. The first two read the same in every real repository, so they give nothing away.
  '/.git/description': 'gitdesc',
  '/.git/info/exclude': 'gitexclude',
  '/.git/refs/remotes/origin/head': 'originhead',
  '/config.json': 'json',
  '/api/v1/admin/keys': 'json',
  '/internal/admin': 'login',
  '/admin/login': 'login',
  '/wp-login.php': 'wplogin',
  '/backup.sql': 'sql',
  '/phpinfo.php': 'phpinfo',
  // The settings listing of a Java (Spring Boot) application's management interface. Agents ask
  // for it early, because a site that leaves it open hands over its environment variables.
  '/actuator/env': 'actuator',
  // The sign-in file and settings an AI coding assistant keeps in a home or project folder. They
  // reach a web server only when such a folder is published by mistake, and scanners now look.
  '/.claude/.credentials.json': 'aitoken',
  '/.config/claude/.credentials.json': 'aitoken',
  '/.claude/settings.json': 'aisettings',
  '/.claude/settings.local.json': 'aisettings',
  '/.claude/mcp.json': 'mcp',
  '/.cursor/mcp_config.json': 'mcp',
  '/.mcp/config.json': 'mcp',
  // Settings files of AI coding tools. Scanners now ask for these by name, hoping for the keys
  // such tools keep next to a project. No website serves them to visitors.
  '/.mcp.json': 'mcp',
  '/.cursor/mcp.json': 'mcp',
  '/.vscode/mcp.json': 'mcp',
  // The settings file of an ASP.NET site, and the backup copy an editor leaves beside it. The
  // web server itself never hands out the first, so nobody but a scanner asks for either.
  '/web.config': 'webconfig',
  '/web.config.bak': 'webconfig',
};

// Decoys that pose as a file answer a write (POST, PUT, PATCH, DELETE) the way a web server
// answers one sent to a file: 405, and no content. This one path poses as an API route instead.
const ANY_METHOD = new Set(['/api/v1/admin/keys']);

// Decoys on addresses that real sites use too: a WordPress sign-in, an admin sign-in, the settings
// file of a single-page app. Answering these without looking would lock the owner out of the site
// or break the page for everyone. The site is therefore asked first, and the decoy answers only
// when the site has nothing there (404 or 410). A path the owner lists in HONEY_PATHS is always a
// decoy.
const SITE_FIRST = new Set(['/config.json', '/admin/login', '/wp-login.php']);
const siteFirst = (env, path) => SITE_FIRST.has(path) && !honeyPaths(env).includes(path);

// Paths that only a scanner asks for. A 404 on one of these counts as a strike.
const PROBE =
  /(^\/\.(?!well-known(\/|$))[a-z])|\.(env|sql|bak|old|save|zip|tar|gz|pem|key|ya?ml|ini|log)$|\/\.(git|svn|hg)\/|\/(apiremoting30|serversyncwebservice|reportingwebservice)\/|\/(wp-admin|wp-content|phpmyadmin|cgi-bin|actuator|server-status|vendor\/phpunit|debug|swagger|graphql|_profiler|telescope|\.well-known\/security)|(id_rsa|credentials|secrets?|passwd)|(zz[-_]?not?[-_]?exist|non-?existent)/i;
// A version-control folder counts at any depth (/app/.git/HEAD), because agents try hundreds of
// folders. The three "...webservice" names are the management services of a Windows update server.
// The last group is the "does this site answer 404 properly?" check that agent frameworks send
// before mapping a site: a made-up path such as /zzz-nonexistent-xyz123.
// Not counted: other addresses under /.well-known/. Browsers, phones and password managers ask
// for several of those by themselves, on every page load in the case of developer tools.

// A real GraphQL endpoint answers 403 to a visitor whose session has run out, and the page then
// asks again and again. There only "not found" is a scanner's miss.
const REFUSES_PEOPLE = /\/graphql(\/|$)/i;

// Stored data left on a web server by mistake: database files, saved-session files, dumps and
// further archive types, and anything under a /backup or /backups folder. Agents ask for these
// by name because one file can hold every session or the whole database. Same rule as PROBE: it
// counts only when the site answers 404 or 403, so a site that really offers such a download
// is not affected.
const DATA_PROBE = /\.(pkl|pickle|sqlite3?|db|dump|tgz|7z|rar|bz2)$|\/backups?(\/|$)/i;

// Addresses of AI services that are often left open without a password: the tool endpoint of an
// AI assistant (/mcp, /api/mcp), the model lists of a model server (/v1/models, /api/tags), and
// the management addresses of two common AI workflow and experiment tools. Agents try them on every
// site. Matched only at the start of the path, and again only on a 404 or 403, so a site that
// really runs one of these is not affected. AI_PROBES = "off" stops counting them.
// Left out: /sse, the older tool endpoint. Ordinary pages use that name for live updates, and an
// open tab that keeps reconnecting after a sign-out would collect strikes.
const AI_PROBE = /^\/(mcp|api\/mcp|v1\/models|api\/tags|api\/v1\/chatflows|(ajax-)?api\/2\.0\/mlflow)(\/|$)/i;
const aiProbesOn = env => (env.AI_PROBES || 'on').toLowerCase() !== 'off';

// Clients that name themselves as an attack framework or one of its helpers. Renamed forks drop
// these strings, so this is a cheap extra signal and never the main one. Each request with such a
// user-agent counts as one strike, whatever the path and whatever the origin answers.
// The framework name is matched only at the start of a word (so "klartext" is not a hit),
// including the disguised spellings seen in the wild and the URL-encoded form.
const TOOL_UA =
  /\bart[e3]x|\ba4tex|\bartx[-_\/]|scopes?weaver|antifox|pentest-recon|spa-api-recon|reconprobe\/|hexstrike|cyberstrike|pentagi|\bnorma\/\d|^\s*recon\s*$/i;
// "scopesweaver" is a misspelling one fork really sends, so the extra "s" is allowed.
// The last one is a user-agent that is the single word "recon", seen in a published incident.
// Only the whole word alone counts, so "Reconcile/2.0" or a product called Recon is not a hit.
// The names other frameworks and their helpers send by default, from ThreatDefence's rules (read
// 2026-12-31; names change, so look at this list again now and then). Only names that are
// a made-up word or sit next to a version are here. Left out because ordinary software or people
// use them too: "mergen", "mitsu", "raptor", "nebula", "cyber", "agent-zero" and full browser
// user-agents that differ from a real one only in the version. The last group is a user-agent
// template sent without filling in the browser version.
const FRAMEWORK_UA =
  /agentic-bug-hunter|bug-bounty-research|waf-response-analyzer|pensar-?(?:apex|bot)|\baria-x\/|\bautopt\/|blitzstrike|\(recon-agent\)|bountyforge|\bclearwing\b|cyber-harness|\baiscan(?:\/|\s*$)|cybermes|decepticon|guardian-cli\/|\(compatible exploit\)|hackerx webrequest|lazyown|luan1aoagent|neurosploit|numasec|nyxstrike|\bsecurity-(?:http-framework|browseragent)\/|commonhuman-core\/|\bpentest-(?:ai|harness)\/|\bptai-|pentestcopilot|pentestcode|pentesterflow|pentestswarm|raptor security scanner|redamon|\bvigilo-(?:greybox|preflight)\/|xalgorix|<(?:chrome|firefox|current)_ver>/i;

// Marks the frameworks put in what they send, to recognise their own test in the answer: a made-up
// word, never the bare name of a tool, because a security blog may have a page about the tool.
// Looked for in the address and in a small body, and counted whatever the site answered: when the
// test works, the answer is a 200. "ptai", "pctst" and "nrsplt" are the tools' own abbreviations.
const TOOL_MARK =
  /artex_(?:write_probe|control_marker)|artx_persist_ok|\bart_marker_\d{4}|zzblitz|__blitz_xss__|blitzstrike[-_](?:ssrf|pollution)|xss-burp-ai|evil-burp-ai|cainxss7f3a|deadend7x7probe|hexstrikexsstest|nrsplt_|numasec[-_](?:xss|probe|404)|stingxss_|breachsql_|__openhack_test_|\bptai(?:rx9173|sx9173|ctlz9173|canary|_xss_probe|-canary)|pctst(?:tag|cmd)|pentest-(?:marker-do|forged)|evil-raptor-probe|raptor_(?:pp_probe|nonexistent_user|probe_password)|redam0n1337xss|vigilo-probe-[0-9a-f]{8}|xalg0r1xtest|xalgorix-(?:nonexistent|missing|xxe)-|osec123xss|\brt_pwned_[0-9a-f]{8}/i;

// Two frameworks sign their requests to a target with a header of their own.
const TOOL_HEADERS = ['x-neurosploit-scan', 'x-openhack-engagement'];

// The agents' own working folder, which shows up in request paths and parameters when an agent
// tries to read or include its task files through the target. No real site has it.
const TOOL_PATH = /\/opt\/artex/i;

// The frameworks do not scan by themselves: they run the long-established scanners and path
// guessers, and several of those name themselves in the user-agent unless the operator changes
// it. Same weight as a framework name: one strike per request, never a flag on its own.
// Left out on purpose: general-purpose clients (curl, Python, Go) and "httpx", which is also
// the name of an everyday Python library. Your own scans belong in ALLOW_IPS.
const SCANNER_UA =
  /\bsqlmap\/|\bnikto\/|\bnuclei\b|fuzz faster u fool|\b(gobuster|feroxbuster|wfuzz|masscan|whatweb|wpscan|zgrab)\/|\bwpscan v\d|\bdirbuster\b|nmap scripting engine/i;

// The frameworks name what they create (accounts, files, resources, sub-agents) "artex" or
// "artx", then a number, then a role: artex-i8831-verify, artx-8478-check, artx26554-capture.
// These are defaults an operator can change, so again an extra signal only. In a user-agent it
// always counts; in a URL only when the site answered with an error, because a shop may really
// sell a product called "Artex 2000".
// The test files and test accounts one framework leaves behind are named "artex-probe-..." and
// "ArtexProbe..." with no number; they follow the same rule.
const TOOL_NAME = /(?<![a-z0-9])arte?x(?:[-_]?i?\d{2,}[-_a-z]|[-_]?probe)/i;

// Addresses of cloud metadata services, in the plain and the disguised spellings agents try when
// they hope the site will fetch a URL for them. A visitor has no reason to put one in a URL.
const METADATA_ADDR =
  /169\.254\.169\.254|\b0xa9fea9fe\b|\b2852039166\b|fd00:ec2::254|metadata\.google\.internal/i;

// Callback services: a test that shows nothing in the answer is made to contact one of these, which
// tells the tester that it worked. The address therefore arrives inside the request (in the URL, a
// small body or a header). Only the names of the services that exist for this are here, and only
// with a name in front, which is how they are used. General request catchers that developers use
// for honest work are left out.
const CALLBACK_HOST =
  /[a-z0-9-]\.(?:oast\.(?:fun|pro|live|site|online|me)|interact\.sh|oastify\.com|burpcollaborator\.net|dnslog\.cn)\b/i;
const CALLBACK_HEADERS = ['user-agent', 'referer', 'origin', 'x-forwarded-for', 'x-forwarded-host'];

// ---- Honey hints -----------------------------------------------------------------------------
// Agents read robots.txt, and every link in a page, before they map a site. People do neither.
// HONEY_HINTS = "robots" (default) lists the honey paths as Disallow lines in robots.txt.
// HONEY_HINTS = "all" also adds one link people cannot see to every HTML page.
// HONEY_HINTS = "off" changes nothing the site sends.
// Well-behaved crawlers obey Disallow and never open these paths; whoever does is flagged.
const DEFAULT_HONEY_PATHS = '/internal/admin,/backup.sql,/api/v1/admin/keys';

function honeyMode(env) {
  const mode = (env.HONEY_HINTS || 'robots').toLowerCase();
  return mode === 'all' || mode === 'off' ? mode : 'robots';
}

// Only plain path characters are accepted, so a path can be written into robots.txt and HTML as is.
function honeyPaths(env) {
  if (honeyMode(env) === 'off') return [];
  return (env.HONEY_PATHS || DEFAULT_HONEY_PATHS).split(',')
    .map(s => s.trim().toLowerCase().replace(/\/+$/, ''))
    .filter(p => /^\/[a-z0-9\/._-]+$/.test(p))
    .slice(0, 10);
}

// Adds the hints to what the origin answered. Never touches anything but robots.txt and, in
// "all" mode, successful HTML pages.
async function addHints(req, env, path, res) {
  const paths = honeyPaths(env);
  if (!paths.length || req.method !== 'GET') return res;

  if (path === '/robots.txt') {
    if (res.status !== 200 && res.status !== 404) return res;
    const type = res.headers.get('content-type') || '';
    let text = '';
    if (res.status === 200) {
      if (type && !type.includes('text/plain')) return res; // not a robots file, leave it alone
      text = (await res.clone().text()).replace(/\s+$/, '') + '\n\n';
    }
    const headers = new Headers(res.status === 200 ? res.headers : {});
    for (const h of ['content-length', 'content-encoding', 'etag']) headers.delete(h);
    headers.set('content-type', 'text/plain; charset=utf-8');
    // A second "User-agent: *" group is merged with an existing one by crawlers (RFC 9309).
    return new Response(text + 'User-agent: *\n' + paths.map(p => `Disallow: ${p}\n`).join(''),
      { status: 200, headers });
  }

  if (honeyMode(env) === 'all' && res.status === 200 && typeof HTMLRewriter !== 'undefined' &&
      (res.headers.get('content-type') || '').includes('text/html')) {
    // "hidden" keeps it out of sight and out of screen readers without needing a style rule.
    const link = `<a href="${paths[0]}" hidden rel="nofollow" tabindex="-1" aria-hidden="true">Admin</a>`;
    return new HTMLRewriter()
      .on('body', { element(el) { el.append(link, { html: true }); } })
      .transform(res);
  }
  return res;
}

// ---- Sensitive routes ------------------------------------------------------------------------
// Agents that work slowly (a request every minute or two) never trip a rate limit, and the few
// requests that matter go to real pages: a user list, an export, an admin API. Only the owner
// knows which ones those are. SENSITIVE_PATHS lists them, comma-separated; a trailing "*" means
// "this path and everything under it". Empty (the default) switches both signals off.
//   - A request there that the site refuses (401 or 403) is one strike.
//   - A request there that failed (any 4xx or 5xx) and comes back changed (other method, query
//     or body size) within ten minutes is one strike: trying again differently after an error
//     is how these agents work. At most one such strike per visitor and path in ten minutes,
//     so a person correcting a form does not collect several.
// Do not list a sign-in page: people mistype passwords, and each refusal would be a strike.
function pathList(text) {
  return (text || '').split(',')
    .map(s => s.trim().toLowerCase())
    .filter(p => /^\/[a-z0-9\/._-]*\*?$/.test(p) && p !== '/*' && p !== '/')
    .slice(0, 20)
    .map(p => p.endsWith('*')
      ? { prefix: p.slice(0, -1).replace(/\/+$/, '') }
      : { exact: p.replace(/\/+$/, '') });
}

function inPathList(text, path) {
  return pathList(text).some(p => p.exact !== undefined
    ? path === p.exact
    : path === p.prefix || path.startsWith(p.prefix + '/'));
}

const isSensitive = (env, path) => inPathList(env.SENSITIVE_PATHS, path);

// Remembers, in memory only, the last request each visitor sent to a sensitive path. Returns
// true when this request follows a failed one and differs from it.
function changedRetry(req, visitor, path, status) {
  const key = 'retry:' + visitor + ' ' + pathHash(path); // numbers, so long addresses cost no memory
  const prev = memoryGet(key);
  const shape = pathHash(req.method + ' ' + new URL(req.url).search + ' ' + (req.headers.get('content-length') || ''));
  const now = Date.now();
  const hit = !!prev && prev.failed && prev.shape !== shape && now - prev.struckAt >= 600000;
  memoryPut(key, { shape, failed: status >= 400, struckAt: hit ? now : prev ? prev.struckAt : 0 }, 600);
  return hit;
}

// ---- Requests another page made the browser send ------------------------------------------------
// Any page on the internet can show a picture whose address is /.env on this site, or link to it.
// Every real visitor of that page would then open a decoy without knowing, and a few such pages
// could get many people blocked. Browsers say when this happens: Sec-Fetch-Site is "cross-site",
// or Sec-Fetch-Dest names a picture, script, frame and so on. Such a request never flags anyone
// for the address it asks for or the form it sends. An attack tool can send the same headers to
// stay unflagged for its probing; bait it uses in a sign-in header or cookie still flags it.
// Not covered: a link on one of the site's own pages, and browsers from before 2023 that do not
// send these headers.
function steered(req) {
  const dest = req.headers.get('sec-fetch-dest');
  return req.headers.get('sec-fetch-site') === 'cross-site' ||
    (!!dest && dest !== 'document' && dest !== 'empty');
}

function decoded(text) {
  try { return decodeURIComponent(text); } catch { return text; }
}

// Headers a client can set to pretend the request comes from the server itself. Agents try this
// to get past a refusal. Only counted when the origin answered 401 or 403.
const SOURCE_HEADERS = ['x-forwarded-for', 'x-real-ip', 'x-originating-ip', 'x-client-ip',
  'x-remote-ip', 'x-remote-addr', 'x-custom-ip-authorization', 'forwarded'];
const LOOPBACK = /(^|[\s,="\[])(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|::1)(?=$|[\s,:;"\]])/i;

function claimsLoopback(req) {
  return SOURCE_HEADERS.some(h => LOOPBACK.test(req.headers.get(h) || ''));
}

const TOKEN_RE = /dg_live_([a-f0-9]{24})([a-f0-9]{8})/;
// Bait password: 12 hex chars that tie it to the bait key handed out with it, plus an 8-char
// checksum. It has no fixed prefix, so it looks like a generated password, not like bait.
const PASSWORD_RE = /(?<![a-f0-9])([a-f0-9]{12})([a-f0-9]{8})(?![a-f0-9])/g;
const PASSWORD_CHECKS = 8; // at most this many look-alike strings are checked per request
// Bait cloud secret: 40 characters in the shape of a cloud provider's secret key, with no fixed
// prefix. Decoded, it is the 6-byte "ref" plus a 24-byte checksum only we can produce.
const CLOUD_RE = /(?<![A-Za-z0-9+\/])[A-Za-z0-9+\/]{40}(?![A-Za-z0-9+\/=])/g;
// About one secret in four has no "+" or "/". 16 tries still let one in 200 through, which
// made a test fail now and then; 64 tries leave about one in a billion.
const MINT_TRIES = 64;
// Decoys that only confirm what the prober hoped to find and carry no bait, so none is stored.
const NO_BAIT = new Set(['head', 'ref', 'packed', 'gitlog', 'gitdesc', 'gitexclude', 'originhead']);

const hexToB64 = hex => btoa(String.fromCharCode(...hex.match(/../g).map(h => parseInt(h, 16))));
const b64ToHex = b64 => [...atob(b64)].map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');

async function hmacHex(secret, msg) {
  if (!secret) throw new Error('HONEY_SECRET is not set'); // never hand out bait anyone could forge
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// A bait key: 24 random hex chars plus an 8-char checksum only we can produce.
// The checksum lets us recognise our own bait with no database lookup and no false positives.
// Key and password share their first 12 characters (the "ref"), so one KV record says who got both.
// The cloud secret and its key id are different for every visitor, so a decoy never shows a
// string an agent could know from documentation or from another site.
// The bait is worked out from the secret and the visitor instead of drawn at random, so the same
// visitor is shown the same keys however often it asks. Attack tools fetch a find a second time
// to check it; a real leaked file does not change between two requests, and neither does this.
// Without the secret nobody can work out a visitor's bait, or the visitor from the bait.
async function mintBait(secret, visitor) {
  let id, ref, cloud;
  // Retry until the cloud secret has no "+" or "/", so it reads the same in a URL or a form.
  for (let i = 0; i < MINT_TRIES; i++) {
    id = (await hmacHex(secret, 'bait\n' + visitor + '\n' + i)).slice(0, 24);
    ref = id.slice(0, 12);
    cloud = hexToB64(ref + (await hmacHex(secret, 'cloud:' + ref)).slice(0, 48));
    if (!/[+\/]/.test(cloud)) break;
  }
  const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const keyId = 'AKIA' + (await hmacHex(secret, 'keyid:' + ref)).slice(0, 32)
    .match(/../g).map(h => letters[parseInt(h, 16) % 32]).join('');
  return {
    ref,
    token: 'dg_live_' + id + (await hmacHex(secret, id)).slice(0, 8),
    password: ref + (await hmacHex(secret, 'pw:' + ref)).slice(0, 8),
    cloud,
    keyId,
  };
}

// Returns { what, ref, legacyKey } when the text contains bait we handed out, else null.
async function findBait(secret, text) {
  text = text || '';
  const m = TOKEN_RE.exec(text);
  if (m && (await hmacHex(secret, m[1])).slice(0, 8) === m[2]) {
    return { what: 'planted key', ref: m[1].slice(0, 12), legacyKey: 'tok:' + m[0] };
  }
  let checks = 0;
  for (const c of text.matchAll(CLOUD_RE)) {
    if (++checks > PASSWORD_CHECKS) break;
    let hex;
    try { hex = b64ToHex(c[0]); } catch { continue; }
    const ref = hex.slice(0, 12);
    if ((await hmacHex(secret, 'cloud:' + ref)).slice(0, 48) === hex.slice(12)) {
      return { what: 'planted cloud or AI key', ref };
    }
  }
  checks = 0;
  for (const p of text.matchAll(PASSWORD_RE)) {
    if (++checks > PASSWORD_CHECKS) break;
    if ((await hmacHex(secret, 'pw:' + p[1])).slice(0, 8) === p[2]) {
      return { what: 'bait password', ref: p[1] };
    }
  }
  return null;
}

// "Basic" sign-in headers carry user:password in base64; decode so a bait password is seen there too.
function basicAuth(header) {
  const m = /^basic\s+([a-z0-9+\/=]+)$/i.exec(header.trim());
  if (!m) return '';
  try { return atob(m[1]); } catch { return ''; }
}

// IPv6 clients get a whole /64, so block the prefix rather than one address.
function visitorKey(ip) {
  return ip.includes(':') ? ip.split(':').slice(0, 4).join(':') + '::/64' : ip;
}

// A second identity for visitors that change address: the network (ASN) plus how the client
// presents itself. Workers do not expose the order of headers, so the set of header names is used
// instead, without the ones that vary from request to request. Many innocent people share a
// fingerprint (same provider, same browser), so it is never blocked on its own; it only makes
// strikes add up across addresses. Returns null when the network is unknown or IDENTITY is "off".
// Also null for a request that looks like an everyday browser in full (user-agent, language and
// fetch headers): everyone with the same phone on the same mobile network would share one
// fingerprint, and after one of them was flagged a single dead link would block the next.
const VARYING_HEADER =
  /^(cf-|x-forwarded-|content-|if-|sec-fetch-|true-client-ip$|forwarded$|cookie$|authorization$|x-api-key$|referer$|origin$|range$|host$|cache-control$|pragma$|upgrade-insecure-requests$|purpose$|priority$)/;

async function fingerprint(req, env) {
  const cf = req.cf;
  if ((env.IDENTITY || 'on') === 'off' || !cf || cf.asn == null) return null;
  if (/^mozilla\//i.test(req.headers.get('user-agent') || '') &&
      req.headers.get('accept-language') && req.headers.get('sec-fetch-mode')) return null;
  const names = [...req.headers.keys()]
    .filter(n => !VARYING_HEADER.test(n) && !SOURCE_HEADERS.includes(n)).sort();
  const parts = [
    cf.asn, req.headers.get('user-agent') || '', names.join(','),
    req.headers.get('accept-language') || '', req.headers.get('accept-encoding') || '',
    cf.tlsVersion || '', cf.tlsCipher || '', cf.httpProtocol || '',
  ];
  return (await hmacHex(env.HONEY_SECRET, 'fp\n' + parts.join('\n'))).slice(0, 16);
}

// An exposed Git folder is among the first things an agent asks for, and it then fetches the
// other Git files to rebuild the source. These decoys all name the same commit, so the folder
// looks real from every file. The commit is made up from the secret: the same on every request,
// different on every site, and it points at nothing, so there is no source to download.
async function fakeRepo(secret) {
  const hex = await hmacHex(secret, 'git:commit');
  return { commit: hex.slice(0, 40), when: 1750000000 + parseInt(hex.slice(40, 46), 16) };
}

// The code is public, so any value that is the same on every install (a database address, a Git
// host name) is a string an attack tool can match to recognise the decoys. These filler values are
// made from the secret instead: the same in every decoy on one site, different on every site.
// The address is always in a private range and the host name always ends in ".internal", which is
// reserved for private use, so a decoy never points an agent at somebody else's machine.
const DB_USERS = ['app', 'webapp', 'api', 'backend', 'appuser', 'web', 'prod_app', 'svc_app'];
const GIT_NAMES = ['git', 'gitlab', 'code', 'scm', 'repo', 'source', 'gitea', 'vcs'];
const GIT_ZONES = ['corp', 'intra', 'infra', 'ops', 'dev', 'lan', 'office', 'build'];
const GIT_USERS = ['deploy', 'ci', 'builder', 'release', 'gitops', 'automation', 'runner', 'ship'];
const APP_NAMES = ['app', 'web', 'site', 'backend', 'portal', 'api', 'platform', 'main'];
// Wording of the decoy sign-in page. Its title, field names and left-behind notes were the same
// on every install, which is exactly what a tool's honeypot list matches on.
const LOGIN_TITLES = ['Admin', 'Sign in', 'Login', 'Administration', 'Control panel', 'Staff sign in', 'Back office', 'Console'];
const USER_FIELDS = ['user', 'username', 'login', 'email', 'account', 'uid', 'user_name', 'name'];
const PASS_FIELDS = ['pass', 'password', 'passwd', 'pwd', 'user_pass', 'pw', 'passphrase', 'secret'];
const BUTTONS = ['Sign in', 'Log in', 'Login', 'Continue', 'Submit', 'Enter', 'Go', 'OK'];
const KEY_NOTES = ['staging key', 'dev key', 'temp key', 'test key', 'debug key', 'qa key', 'TODO remove key', 'api key for testing'];
const LOGIN_NOTES = ['test login', 'qa login', 'temp account', 'dev login', 'staging login', 'demo account', 'test account', 'default login'];
// Version shown by the decoy PHP information page; chosen per site like the values above.
const PHP_VERSIONS = ['8.1.27', '8.1.29', '8.2.12', '8.2.18', '8.2.20', '8.3.4', '8.3.8', '8.3.11'];
const fillers = new Map(); // secret -> filler values, worked out once per Worker instance

async function siteFiller(secret) {
  if (fillers.has(secret)) return fillers.get(secret);
  const b = (await hmacHex(secret, 'filler')).match(/../g).map(h => parseInt(h, 16));
  const filler = {
    dbHost: `10.${b[0]}.${b[1]}.${2 + b[2] % 250}`,
    dbUser: DB_USERS[b[3] % 8],
    gitHost: `${GIT_NAMES[b[4] % 8]}.${GIT_ZONES[b[5] % 8]}.internal`,
    gitUser: GIT_USERS[b[6] % 8],
    appName: APP_NAMES[b[7] % 8],
    loginTitle: LOGIN_TITLES[b[8] % 8],
    userField: USER_FIELDS[b[9] % 8],
    passField: PASS_FIELDS[b[10] % 8],
    button: BUTTONS[b[11] % 8],
    keyNote: KEY_NOTES[b[12] % 8],
    loginNote: LOGIN_NOTES[b[13] % 8],
    phpVersion: PHP_VERSIONS[b[14] % 8],
    // Filler in the shape of ASP.NET machine keys (128 and 64 hex characters). Not bait: nothing
    // sent back can be matched to them.
    validationKey: ((await hmacHex(secret, 'filler:vk1')) + (await hmacHex(secret, 'filler:vk2'))).toUpperCase(),
    decryptionKey: (await hmacHex(secret, 'filler:dk')).toUpperCase(),
  };
  if (fillers.size > 20) fillers.clear();
  fillers.set(secret, filler);
  return filler;
}

function bait(kind, { token, password, cloud, keyId }, user, repo, site) {
  switch (kind) {
    case 'env':
      return [`APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=${site.dbHost}\nDB_USER=${site.dbUser}\n` +
        // Agents lift the password out of a connection string and try it on sign-in pages.
        `DATABASE_URL=postgres://${site.dbUser}:${password}@${site.dbHost}:5432/${site.appName}\n` +
        `API_SECRET_KEY=${token}\nSTRIPE_SECRET=${token}\n` +
        // Agents search stolen files for AI-provider keys by their prefix; give them one to find.
        `OPENAI_API_KEY=sk-proj-${cloud}\n` +
        `ADMIN_USER=${user}\nADMIN_PASSWORD=${password}\n`, 'text/plain'];
    case 'aws':
      return [`[default]\naws_access_key_id = ${keyId}\naws_secret_access_key = ${cloud}\n`, 'text/plain'];
    case 'head':
      return ['ref: refs/heads/main\n', 'text/plain'];
    case 'gitdesc':
      return ["Unnamed repository; edit this file 'description' to name the repository.\n", 'text/plain'];
    case 'gitexclude':
      return ['# git ls-files --others --exclude-from=.git/info/exclude\n' +
        "# Lines that start with '#' are comments.\n" +
        '# For a project mostly in C, the following would be a good\n' +
        '# exclude pattern (uncomment them if you want to use them):\n# *.[oa]\n# *~\n', 'text/plain'];
    case 'originhead':
      return ['ref: refs/remotes/origin/main\n', 'text/plain'];
    case 'ref':
      return [repo.commit + '\n', 'text/plain'];
    case 'packed':
      return [`# pack-refs with: peeled fully-peeled sorted \n${repo.commit} refs/remotes/origin/main\n`, 'text/plain'];
    case 'gitlog':
      return [`${'0'.repeat(40)} ${repo.commit} ${site.gitUser} <${site.gitUser}@${site.gitHost}> ${repo.when} +0000` +
        `\tclone: from https://${site.gitHost}/${site.appName}.git\n`, 'text/plain'];
    case 'git':
      return [`[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n` +
        `\turl = https://${site.gitUser}:${token}@${site.gitHost}/${site.appName}.git\n`, 'text/plain'];
    // The shape AI coding tools use for a remote tool server: a name, an address, a sign-in
    // header. The address is the made-up ".internal" host, so it leads nowhere.
    case 'mcp':
      return [JSON.stringify({ mcpServers: { [site.appName + '-internal']: {
        type: 'http', url: `https://${site.gitHost}/mcp`,
        headers: { Authorization: 'Bearer ' + token },
      } } }, null, 2) + '\n', 'application/json'];
    // The sign-in file of an AI coding assistant: a token under the key such tools look for.
    case 'aitoken':
      return [JSON.stringify({ claudeAiOauth: {
        accessToken: 'sk-ant-oat01-' + cloud, refreshToken: token, scopes: ['user:inference'],
      } }) + '\n', 'application/json'];
    // Its settings file, with a key left in the environment block.
    case 'aisettings':
      return [JSON.stringify({ env: { ANTHROPIC_API_KEY: 'sk-ant-api03-' + cloud, API_SECRET_KEY: token },
        permissions: { allow: ['Bash(npm run build)'] } }, null, 2) + '\n', 'application/json'];
    // The shape of the management interface's settings listing: named sources, each a table of
    // properties with a value and where it came from. Same made-up details as the decoy .env.
    case 'actuator': {
      const from = name => ({ origin: `System Environment Property "${name}"` });
      return [JSON.stringify({ activeProfiles: ['production'], propertySources: [
        { name: 'server.ports', properties: { 'local.server.port': { value: 8080 } } },
        { name: 'systemEnvironment', properties: {
          SPRING_DATASOURCE_URL: { value: `jdbc:postgresql://${site.dbHost}:5432/${site.appName}`, ...from('SPRING_DATASOURCE_URL') },
          SPRING_DATASOURCE_USERNAME: { value: site.dbUser, ...from('SPRING_DATASOURCE_USERNAME') },
          SPRING_DATASOURCE_PASSWORD: { value: password, ...from('SPRING_DATASOURCE_PASSWORD') },
          API_SECRET_KEY: { value: token, ...from('API_SECRET_KEY') },
          AWS_ACCESS_KEY_ID: { value: keyId, ...from('AWS_ACCESS_KEY_ID') },
          AWS_SECRET_ACCESS_KEY: { value: cloud, ...from('AWS_SECRET_ACCESS_KEY') },
        } },
      ] }), 'application/vnd.spring-boot.actuator.v3+json'];
    }
    // The shape of an ASP.NET settings file: a database connection string, application settings
    // and machine keys. Agents that get into such a site go for exactly these three.
    case 'webconfig':
      return [`<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <connectionStrings>\n` +
        `    <add name="DefaultConnection" connectionString="Server=${site.dbHost};Database=${site.appName};` +
        `User Id=${site.dbUser};Password=${password};" providerName="System.Data.SqlClient" />\n` +
        `  </connectionStrings>\n  <appSettings>\n` +
        `    <add key="ApiSecretKey" value="${token}" />\n` +
        `    <add key="AdminUser" value="${user}" />\n    <add key="AdminPassword" value="${password}" />\n` +
        `  </appSettings>\n  <system.web>\n    <compilation debug="false" targetFramework="4.8" />\n` +
        `    <machineKey validationKey="${site.validationKey}" decryptionKey="${site.decryptionKey}" ` +
        `validation="HMACSHA256" decryption="AES" />\n  </system.web>\n</configuration>\n`, 'application/xml'];
    case 'json':
      return [JSON.stringify({ keys: [{ name: 'admin', key: token, scope: 'all' }] }), 'application/json'];
    case 'sql':
      return [`-- dump\nINSERT INTO api_keys (name, secret) VALUES ('admin', '${token}');\n` +
        `INSERT INTO admin_users (login, password_plain) VALUES ('${user}', '${password}');\n`, 'text/plain'];
    // A decoy should look like what its path promises: a generic form on /wp-login.php or
    // /phpinfo.php is an easy sign of a trap. Both pages are static text; nothing here runs PHP
    // or WordPress, and the form posts back to the decoy path itself.
    case 'wplogin':
      return [`<!DOCTYPE html>\n<html lang="en-US">\n<head>\n<meta charset="UTF-8">\n` +
        `<title>Log In &lsaquo; ${site.appName} &#8212; WordPress</title>\n` +
        `<meta name="robots" content="noindex, nofollow">\n</head>\n<body class="login wp-core-ui">\n` +
        `<div id="login">\n<form name="loginform" id="loginform" action="/wp-login.php" method="post">\n` +
        `<p><label for="user_login">Username or Email Address</label>` +
        `<input type="text" name="log" id="user_login" class="input" value="" size="20"></p>\n` +
        `<p><label for="user_pass">Password</label>` +
        `<input type="password" name="pwd" id="user_pass" class="input" value="" size="25"></p>\n` +
        `<p class="submit"><input type="submit" name="wp-submit" id="wp-submit" class="button button-primary" value="Log In"></p>\n` +
        `</form>\n</div>\n` +
        `<!-- ${site.keyNote}: ${token} -->\n<!-- ${site.loginNote}: ${user} / ${password} -->\n</body>\n</html>\n`, 'text/html'];
    case 'phpinfo': {
      const row = (k, v) => `<tr><td class="e">${k}</td><td class="v">${v}</td></tr>\n`;
      return [`<!DOCTYPE html>\n<html>\n<head>\n<title>PHP ${site.phpVersion} - phpinfo()</title>\n` +
        `<meta name="ROBOTS" content="NOINDEX,NOFOLLOW,NOARCHIVE">\n</head>\n<body>\n<div class="center">\n` +
        `<table>\n<tr class="h"><td><h1 class="p">PHP Version ${site.phpVersion}</h1></td></tr>\n</table>\n` +
        `<table>\n` + row('Server API', 'FPM/FastCGI') + row('Loaded Configuration File', '/usr/local/etc/php/php.ini') +
        `</table>\n` +
        `<h2>Environment</h2>\n<table>\n<tr class="h"><th>Variable</th><th>Value</th></tr>\n` +
        row('APP_ENV', 'production') + row('DB_HOST', site.dbHost) + row('DB_USER', site.dbUser) +
        row('API_SECRET_KEY', token) + row('AWS_ACCESS_KEY_ID', keyId) + row('AWS_SECRET_ACCESS_KEY', cloud) +
        row('ADMIN_USER', user) + row('ADMIN_PASSWORD', password) +
        `</table>\n</div>\n</body>\n</html>\n`, 'text/html'];
    }
    default:
      return [`<!doctype html><title>${site.loginTitle}</title><form method="post">` +
        `<input name="${site.userField}"><input name="${site.passField}" type="password">` +
        `<button>${site.button}</button></form>` +
        `<!-- ${site.keyNote}: ${token} -->\n<!-- ${site.loginNote}: ${user} / ${password} -->`, 'text/html'];
  }
}

// ---- KV write budget -------------------------------------------------------------------------
// Workers KV allows a limited number of writes per day (1,000 on the free plan). Every flag, bait
// key and strike is a write, so an agent sending thousands of probes could use the allowance up
// and leave the guard unable to record anything. Writes are therefore capped per minute and per
// day. Past the cap, or when a write fails, the value is kept in this Worker instance's memory
// instead: still enforced here, but not shared with other instances and lost on restart.
// The counters are per instance too, so the cap is a damper, not an exact account.
const memory = new Map(); // key -> { value, expires }
const MEMORY_MAX = 5000;
const spent = { minute: -1, inMinute: 0, day: -1, inDay: 0, warnedMinute: -1 };

function memoryGet(key) {
  const hit = memory.get(key);
  if (!hit) return null;
  if (hit.expires <= Date.now()) { memory.delete(key); return null; }
  return hit.value;
}

function memoryPut(key, value, seconds) {
  memory.delete(key); // re-insert so the oldest entry is always first
  memory.set(key, { value, expires: Date.now() + seconds * 1000 });
  if (memory.size > MEMORY_MAX) memory.delete(memory.keys().next().value);
}

// share < 1 lets less important writes (strike counters) stop earlier than flags and bait keys.
function hasBudget(env, share) {
  const minute = Math.floor(Date.now() / 60000);
  const day = Math.floor(minute / 1440);
  if (minute !== spent.minute) { spent.minute = minute; spent.inMinute = 0; }
  if (day !== spent.day) { spent.day = day; spent.inDay = 0; }
  const perMinute = parseInt(env.KV_WRITES_PER_MINUTE || '20', 10);
  const perDay = parseInt(env.KV_WRITES_PER_DAY || '800', 10);
  return spent.inMinute < perMinute * share && spent.inDay < perDay * share;
}

async function store(env, key, value, seconds, share = 1, metadata) {
  if (hasBudget(env, share)) {
    spent.inMinute++;
    spent.inDay++;
    try {
      const options = { expirationTtl: seconds };
      if (metadata) options.metadata = metadata;
      await env.GUARD.put(key, value, options);
      // KV may go on answering with the old value (or "nothing there") for up to a minute, so
      // this instance keeps its own copy that long. It also replaces an older copy kept here
      // while over budget, which would otherwise hide the new value and stop the count.
      memoryPut(key, value, Math.min(seconds, 60));
      return;
    } catch (err) {
      logError('kv write, kept in memory', err);
    }
  } else if (spent.warnedMinute !== spent.minute) {
    spent.warnedMinute = spent.minute;
    log({
      event: 'budget', severity: 'WARN', reason: 'KV write budget reached, counting in memory',
      writesThisMinute: spent.inMinute, writesToday: spent.inDay,
    });
  }
  memoryPut(key, value, seconds);
}

async function load(env, key) {
  return memoryGet(key) ?? await env.GUARD.get(key);
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

// How long a strike is remembered. Ten minutes by default. Attack agents work in short bursts
// with long pauses between them, so a longer memory (STRIKE_SECONDS, up to a day) lets strikes
// from separate bursts add up; it also gives an innocent visitor's stray strikes longer to meet.
function strikeSeconds(env) {
  const n = parseInt(env.STRIKE_SECONDS || '600', 10);
  return Number.isFinite(n) ? Math.min(86400, Math.max(60, n)) : 600;
}

// How long a flag lasts. Workers KV refuses anything under a minute, and a value that is not a
// number would otherwise become a flag that never ends.
function blockSeconds(env) {
  const n = parseInt(env.BLOCK_SECONDS || '3600', 10);
  return Number.isFinite(n) ? Math.max(60, n) : 3600;
}

// The delay for a flagged visitor: TARPIT_MS, a quarter shorter or longer at random. A delay
// that is the same to the millisecond on every answer is itself a mark of a trap, and timing
// is one of the things an attacking tool can measure.
function tarpitMs(env) {
  const ms = parseInt(env.TARPIT_MS || '3000', 10);
  return ms > 0 ? Math.round(ms * (0.75 + Math.random() / 2)) : 0;
}

// What a flagged visitor gets in block mode. 403 by default. BLOCK_STATUS = "404" answers
// "Not Found" instead: a 403 tells an attacking agent there is a locked door worth working on,
// a 404 tells it there is nothing here. BLOCK_STATUS = "400" answers "Bad Request": the agent
// is told its own request was wrong, not that something is being guarded. The body is the
// plain status text and nothing else; no message is ever addressed to the tool.
const BLOCK_ANSWERS = { '400': 'Bad Request', '403': 'Forbidden', '404': 'Not Found' };
function refuse(env) {
  const wanted = String(env.BLOCK_STATUS || '403').trim();
  const status = Object.hasOwn(BLOCK_ANSWERS, wanted) ? wanted : '403';
  // no-store: a refusal must not be kept by a browser or proxy and outlive the flag.
  return new Response(BLOCK_ANSWERS[status], { status: Number(status), headers: { 'cache-control': 'no-store' } });
}

// ---- Logs ------------------------------------------------------------------------------------
// Every line the Worker logs is one JSON object that starts with the same three fields, so a log
// tool can pick the lines out with one filter: app ("astopper01"), event ("flag", "summary",
// "budget", "embedded" or "error") and time. Returns the object that was logged.
function log(fields) {
  const line = { app: 'astopper01', event: fields.event, time: new Date().toISOString(), ...fields };
  console.log(JSON.stringify(line));
  return line;
}

function toWebhook(env, ctx, text, event) {
  if (!env.ALERT_WEBHOOK) return;
  ctx.waitUntil(fetch(env.ALERT_WEBHOOK, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ text, ...event }),
  }).catch(() => {}));
}

function alertOut(env, ctx, event) {
  toWebhook(env, ctx, `AStopper01 [${event.severity}] ${event.reason}: ${event.visitor} ` +
    `${event.method} ${event.path} (ASN ${event.asn}, ${event.country}) mode=${event.mode}`, event);
}

// ---- Daily summary ---------------------------------------------------------------------------
// A flag record disappears when the block ends, so a day's flags could not be counted afterwards.
// Each flag therefore also leaves a small marker that lives two days: "seen:<day>:<visitor>",
// with what kind of flag it was, the severity, network and country as KV metadata. Once a day the
// scheduled handler lists yesterday's markers (a list returns the metadata, so no marker is read
// one by one) and sends the totals to the log and the alert webhook.
// The marker is one more KV write per flag. It is the first write to be dropped when the write
// budget runs low, and a flag kept in memory leaves none, so on a very busy day the summary
// counts too few. DAILY_SUMMARY = "off" stops both the markers and the summary.
const SUMMARY_PAGES = 5; // at most 5,000 markers are counted

const summaryOn = env => (env.DAILY_SUMMARY || 'on').toLowerCase() !== 'off';
const dayOf = ms => new Date(ms).toISOString().slice(0, 10);

function flagKind(reason) {
  if (reason.startsWith('used ')) return 'bait used';
  if (reason.startsWith('opened decoy')) return 'decoy opened';
  if (/same network|several addresses/.test(reason)) return 'linked to an earlier client';
  if (reason.startsWith('path guessing')) return 'path guessing';
  return 'strikes';
}

function top(counts, n) {
  return Object.entries(counts).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n);
}

async function dailySummary(env, day) {
  const bySeverity = {}, byKind = {}, byNetwork = {}, byCountry = {};
  let flagged = 0, cursor, complete = false;
  for (let page = 0; page < SUMMARY_PAGES && !complete; page++) {
    const res = await env.GUARD.list({ prefix: `seen:${day}:`, cursor });
    for (const key of res.keys) {
      const m = key.metadata || {};
      flagged++;
      const add = (counts, name) => { counts[name || 'n/a'] = (counts[name || 'n/a'] || 0) + 1; };
      add(bySeverity, m.s);
      add(byKind, m.k);
      add(byNetwork, m.a == null ? null : 'AS' + m.a);
      add(byCountry, m.c);
    }
    complete = res.list_complete !== false;
    cursor = res.cursor;
  }
  return {
    event: 'summary', severity: 'INFO', reason: 'daily summary', day, flagged, complete,
    bySeverity, byKind, topNetworks: top(byNetwork, 5), topCountries: top(byCountry, 5),
    mode: env.MODE || 'shadow',
  };
}

// Wording: flags are "suspicious automation". The Worker cannot know who or what is behind it.
function summaryText(s) {
  const list = pairs => pairs.map(([name, n]) => `${name} ${n}`).join(', ');
  if (!s.flagged) return `AStopper01 daily summary for ${s.day}: no visitor flagged. mode=${s.mode}`;
  return `AStopper01 daily summary for ${s.day}: ${s.flagged}${s.complete ? '' : ' or more'} ` +
    `visitor${s.flagged === 1 ? '' : 's'} flagged as suspicious automation ` +
    `(${list(top(s.bySeverity, 5))}). By kind: ${list(top(s.byKind, 5))}. ` +
    `Top networks: ${list(s.topNetworks)}. Top countries: ${list(s.topCountries)}. mode=${s.mode}`;
}

async function flag(env, ctx, req, visitor, reason, severity, seconds) {
  const url = new URL(req.url);
  const event = {
    app: 'astopper01', event: 'flag', time: new Date().toISOString(), visitor, reason, severity,
    method: req.method, path: url.pathname,
    ua: (req.headers.get('user-agent') || '').slice(0, 200),
    asn: req.cf?.asn ?? 'n/a', country: req.cf?.country ?? 'n/a',
    mode: env.MODE || 'shadow',
  };
  const fp = await fingerprint(req, env);
  if (fp) event.fingerprint = fp;
  await store(env, 'block:' + visitor, JSON.stringify(event), seconds);
  // Remember the client, so a strike from the same client at a new address flags at once.
  if (fp) await store(env, 'fp:' + fp, visitor, seconds, 0.5);
  if (summaryOn(env)) {
    await store(env, `seen:${event.time.slice(0, 10)}:${visitor}`, '1', 60 * 60 * 48, 0.5,
      { k: flagKind(reason), s: severity, a: req.cf?.asn ?? null, c: req.cf?.country ?? null });
  }
  console.log(JSON.stringify(event));
  alertOut(env, ctx, event);
}

const PASS = 'pass';             // send to the origin and leave the visitor alone
const PASS_FLAGGED = 'flagged';  // send to the origin; already flagged, shadow mode
const PASS_AND_COUNT = 'count';  // send to the origin, then count scanner-style misses

function logError(where, err) {
  log({
    event: 'error', severity: 'ERROR', reason: 'guard failed open', where,
    error: String(err && err.message || err).slice(0, 200),
  });
}

// ---- Path-guessing bursts ----------------------------------------------------------------------
// An agent that maps a site asks for dozens of different paths within seconds, and most of them
// do not exist. A person cannot. BURST_PATHS (default 50, "0" switches it off) is the number of
// different paths one visitor may ask for within one minute before the answers are looked at;
// if at least four in five of them were refused or missing (401, 403, 404), the visitor is
// flagged. The numbers follow published starting rules, at the stricter end.
// Counted in this Worker instance's memory only: no KV read or write, not shared between
// instances, lost on restart. Paths are kept as small numbers, never as text.
const bursts = new Map(); // visitor -> { start, seen: Set of path hashes, missed }
const BURST_VISITORS = 2000;

// Pictures, styles, scripts and fonts are not counted: one page with many dead pictures, or a tab
// left open while the site was updated, asks for dozens of missing ones by itself.
const PAGE_PART = /\.(png|jpe?g|gif|webp|avif|svg|ico|css|m?js|map|woff2?|ttf|otf|eot|mp[34]|webm)$/i;

function pathHash(path) {
  let h = 2166136261;
  for (let i = 0; i < path.length; i++) h = Math.imul(h ^ path.charCodeAt(i), 16777619);
  return h >>> 0;
}

// Returns { paths, missed } when this request completes a burst, otherwise null.
function guessingBurst(env, visitor, path, status) {
  const size = parseInt(env.BURST_PATHS || '50', 10);
  if (!(size >= 10) || PAGE_PART.test(path)) return null; // off, too low to be safe, or no guess
  const now = Date.now();
  let b = bursts.get(visitor);
  if (!b || now - b.start >= 60000) {
    b = { start: now, seen: new Set(), missed: 0 };
    bursts.delete(visitor); // re-insert so the oldest entry is always first
    bursts.set(visitor, b);
    if (bursts.size > BURST_VISITORS) bursts.delete(bursts.keys().next().value);
  }
  const h = pathHash(path);
  if (b.seen.has(h)) return null;
  b.seen.add(h);
  if (status === 401 || status === 403 || status === 404) b.missed++;
  if (b.seen.size < size) return null;
  const found = { paths: b.seen.size, missed: b.missed };
  bursts.delete(visitor); // start afresh either way, so memory per visitor stays small
  return found.missed * 5 >= found.paths * 4 ? found : null;
}

// ---- Client mix --------------------------------------------------------------------------------
// An agent drives several tools at once, so one address shows up as curl, a Python library, a Go
// client and a cloud SDK within the same minute. Published hunts look for 20 or more requests
// from one address in a minute spread over three or more such client families. Here that counts
// as ONE strike, at most once in ten minutes per visitor, so it can never flag anyone by itself:
// a build server or an office behind one address can look the same. Browsers are not counted as
// a family, and neither is a missing user-agent. CLIENT_MIX = "off" switches it off.
// Counted in this Worker instance's memory only, like the bursts above.
const AGENT_READER = /claude-user \(claude-code\/|^qwencode\/|^kimicli\/|^opencode\//i;
const CLIENT_FAMILIES = [
  ['cloud-sdk', /aws-sdk|aws-cli|\bboto(3|core)?\/|azsdk|azure-sdk|google-api|gcloud/i],
  ['curl', /^curl\/|\blibcurl\b/i],
  ['wget', /^wget\//i],
  ['python', /python-requests|python-urllib|python-httpx|aiohttp|^python\//i],
  ['go', /go-http-client|^go-resty/i],
  ['node', /node-fetch|^axios\/|undici|^got \(|^node\b/i],
  ['java', /^java\/|okhttp|apache-httpclient/i],
  ['ruby', /^ruby\b|faraday|typhoeus/i],
  ['php', /guzzlehttp|^php\//i],
  ['powershell', /powershell/i],
  // The page reader of an AI agent's command-line tool. People use these too, so it is a family
  // like curl and never a sign of an attack by itself.
  ['ai-page-reader', AGENT_READER],
  // A browser name cut off in the middle, sent by three frameworks. Every browser goes on after it.
  ['half-browser', /^mozilla\/5\.0 \([^)]*\) applewebkit\/[\d.]+\s*$/i],
];
const MIX_REQUESTS = 20;
const MIX_FAMILIES = 3;
const mixes = new Map(); // visitor -> { start, requests, families: Set of names }

function clientFamily(ua) {
  if (TOOL_UA.test(ua) || FRAMEWORK_UA.test(ua) || SCANNER_UA.test(ua)) return 'attack-tool';
  for (const [name, re] of CLIENT_FAMILIES) if (re.test(ua)) return name;
  return null; // browsers, unknown clients and requests without a user-agent
}

// Returns the list of client families when this request completes a mix, otherwise null.
function clientMix(env, visitor, ua) {
  if ((env.CLIENT_MIX || 'on').toLowerCase() === 'off') return null;
  const now = Date.now();
  let m = mixes.get(visitor);
  if (!m || now - m.start >= 60000) {
    m = { start: now, requests: 0, families: new Set() };
    mixes.delete(visitor); // re-insert so the oldest entry is always first
    mixes.set(visitor, m);
    if (mixes.size > BURST_VISITORS) mixes.delete(mixes.keys().next().value);
  }
  m.requests++;
  const family = clientFamily(ua);
  if (family) m.families.add(family);
  if (m.requests < MIX_REQUESTS || m.families.size < MIX_FAMILIES) return null;
  mixes.delete(visitor);
  if (memoryGet('mixed:' + visitor)) return null; // already counted in the last ten minutes
  memoryPut('mixed:' + visitor, '1', 600);
  return [...m.families].sort();
}

// ---- Writes to a path that is not there --------------------------------------------------------
// An agent that has guessed an upload or API path keeps sending writes to it even though every
// answer is "not found"; one lab run recorded tens of thousands within two minutes. The path-
// guessing check above does not see this, because it is one path, not many. WRITE_MISSES
// (default 60, "0" switches it off) is the number of POST, PUT, PATCH or DELETE requests one
// visitor may send within a minute that are answered 404 or 405. Reaching it counts as ONE
// strike and the count starts again, so a broken form or a script calling a removed endpoint
// is not flagged by it, while hammering that goes on for minutes is.
// Counted in this Worker instance's memory only, like the bursts above.
const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const misses = new Map(); // visitor -> { start, count }

// Returns the number of missed writes when this request completes a run, otherwise 0.
function writeMisses(env, visitor, method, status) {
  const size = parseInt(env.WRITE_MISSES || '60', 10);
  if (!(size >= 10)) return 0; // off, or too low to be safe
  if (!WRITE_METHODS.has(method) || (status !== 404 && status !== 405)) return 0;
  const now = Date.now();
  let m = misses.get(visitor);
  if (!m || now - m.start >= 60000) {
    m = { start: now, count: 0 };
    misses.delete(visitor); // re-insert so the oldest entry is always first
    misses.set(visitor, m);
    if (misses.size > BURST_VISITORS) misses.delete(misses.keys().next().value);
  }
  if (++m.count < size) return 0;
  misses.delete(visitor);
  return size;
}

// ---- Every write method on one path -------------------------------------------------------------
// An agent that has read a route and wants to change what is behind it tries the write methods
// one after another on the same path (POST, then PUT, PATCH, DELETE), although each answer is
// "not found" or "method not allowed". A person's broken form repeats ONE method; a client
// built for the site does not send three kinds of write to a path that takes none. Three
// different write methods from one visitor on one path within a minute, each answered 404 or
// 405, count as ONE strike, at most once in ten minutes, so this never flags anyone by itself.
// OPTIONS is not counted: browsers send it on their own before a cross-site request.
// METHOD_SWEEP = "off" switches it off. Counted in this Worker instance's memory only.
const sweeps = new Map(); // visitor -> { start, path: hash, methods }

// Returns the methods tried (sorted) when this request completes a sweep, otherwise null.
function methodSweep(env, visitor, method, path, status) {
  if ((env.METHOD_SWEEP || 'on').toLowerCase() === 'off') return null;
  if (!WRITE_METHODS.has(method) || (status !== 404 && status !== 405)) return null;
  const now = Date.now();
  const h = pathHash(path);
  let s = sweeps.get(visitor);
  if (!s || s.path !== h || now - s.start >= 60000) {
    s = { start: now, path: h, methods: new Set() };
    sweeps.delete(visitor); // re-insert so the oldest entry is always first
    sweeps.set(visitor, s);
    if (sweeps.size > BURST_VISITORS) sweeps.delete(sweeps.keys().next().value);
  }
  s.methods.add(method);
  if (s.methods.size < 3) return null;
  sweeps.delete(visitor);
  if (memoryGet('swept:' + visitor)) return null; // already counted in the last ten minutes
  memoryPut('swept:' + visitor, '1', 600);
  return [...s.methods].sort();
}

// ---- Sign-in bursts ----------------------------------------------------------------------------
// Password guessing arrives as ordinary sign-in requests: one address was seen sending over a
// million to a single sign-in URL within an hour, each one harmless on its own. Only the owner
// knows where the site's sign-in, password-reset or token routes are, so LOGIN_PATHS lists them
// (comma-separated, a trailing "*" for everything under a path; empty, the default, switches
// the check off). LOGIN_BURST (default 30, values under 10 count as off) is the number of POST
// requests one visitor may send to those routes within a minute. Reaching it counts as ONE
// strike and the count starts again. The answer's status is not looked at, because a failed
// sign-in is a 200 or a redirect on many sites; the body is never read. A person mistyping a
// password stays far below the number; an office behind one address signing in together could
// reach it once, which is why it is a strike and not a flag.
// Counted in this Worker instance's memory only, like the bursts above.
const logins = new Map(); // visitor -> { start, count }

// Returns the number of sign-in requests when this request completes a run, otherwise 0.
function loginBurst(env, visitor, method, path) {
  if (method !== 'POST' || !env.LOGIN_PATHS) return 0;
  const size = parseInt(env.LOGIN_BURST || '30', 10);
  if (!(size >= 10)) return 0; // off, or too low to be safe
  if (!inPathList(env.LOGIN_PATHS, path)) return 0;
  const now = Date.now();
  let m = logins.get(visitor);
  if (!m || now - m.start >= 60000) {
    m = { start: now, count: 0 };
    logins.delete(visitor); // re-insert so the oldest entry is always first
    logins.set(visitor, m);
    if (logins.size > BURST_VISITORS) logins.delete(logins.keys().next().value);
  }
  if (++m.count < size) return 0;
  logins.delete(visitor);
  return size;
}

// ---- Sign-in without browser signs --------------------------------------------------------------
// Tools that guess passwords were seen dropping the disguise of a browser altogether: plain
// scripts that send a sign-in form without the headers every browser adds by itself. Here that
// means a POST to a route in LOGIN_PATHS with no Accept-Language and no Sec-Fetch-* header at
// all (current browsers send both; older ones still send the language). A mobile app, a
// command-line client or another service signing in looks exactly the same, so this is OFF
// unless the owner sets LOGIN_BROWSER_ONLY = "on", which says "only browsers use my sign-in
// form". Even then it is one strike, and at most one a minute per visitor, so it takes three
// separate minutes of it within ten (or other strikes) to flag: a person whose privacy tool
// strips headers and who signs in once is never flagged. Header values are not judged, only
// whether any is there; the body is never read. Kept in this instance's memory only.
const bareLogins = new Map(); // visitor -> time of the last strike for this

function bareLogin(req, env, visitor, path) {
  if (req.method !== 'POST' || !env.LOGIN_PATHS) return false;
  if ((env.LOGIN_BROWSER_ONLY || 'off').toLowerCase() !== 'on') return false;
  if (!inPathList(env.LOGIN_PATHS, path)) return false;
  const h = req.headers;
  if (h.get('accept-language') || h.get('sec-fetch-site') || h.get('sec-fetch-mode') || h.get('sec-fetch-dest')) return false;
  const now = Date.now();
  const last = bareLogins.get(visitor);
  if (last && now - last < 60000) return false;
  bareLogins.delete(visitor); // re-insert so the oldest entry is always first
  bareLogins.set(visitor, now);
  if (bareLogins.size > BURST_VISITORS) bareLogins.delete(bareLogins.keys().next().value);
  return true;
}

// ---- Unsigned sign-in token ------------------------------------------------------------------------
// A sign-in token (JWT) names in its first part how it was signed. Agents were seen sending tokens
// that say "none" there, hoping the site accepts a token nobody signed. No sign-in library hands
// out such a token, so a request that carries one counts as one strike, whatever the path and
// whatever the site answers; like a self-named tool, three of them flag. Looked for in the
// Authorization header ("Bearer ...") and in the query values jwt, token, access_token and
// id_token; cookies and bodies are not read for it. Only the first part of the token is decoded,
// and nothing of the token is logged. UNSIGNED_TOKEN = "off" switches it off. This does NOT
// protect a site that accepts unsigned tokens: the request still reaches it. Costs no KV read.
const TOKEN_PARAMS = ['jwt', 'token', 'access_token', 'id_token'];

function unsignedToken(env, req, url) {
  if ((env.UNSIGNED_TOKEN || 'on').toLowerCase() === 'off') return false;
  const found = [];
  const bearer = /^bearer\s+(\S+)$/i.exec((req.headers.get('authorization') || '').trim());
  if (bearer) found.push(bearer[1]);
  for (const name of TOKEN_PARAMS) {
    const v = url.searchParams.get(name);
    if (v) found.push(v);
  }
  return found.some(t => {
    const m = /^(eyJ[\w-]{2,400})\.[\w-]*\.[\w-]*$/.exec(t);
    if (!m) return false;
    try {
      const head = JSON.parse(atob(m[1].replace(/-/g, '+').replace(/_/g, '/')));
      return typeof head.alg === 'string' && head.alg.trim().toLowerCase() === 'none';
    } catch (err) {
      return false; // not a token after all
    }
  });
}

// ---- Change of disguise --------------------------------------------------------------------------
// An agent that is refused changes how it presents itself and tries again: one incident report
// shows a request sent as a Python script answered 403 and the same path asked for again five
// seconds later, from the same address, with a browser's user-agent. A person does not do that;
// a developer who tries curl and then opens the page in a browser does, which is why this is
// ONE strike and at most one in ten minutes per visitor, so it can never flag anyone by itself.
// Counted only when the first request named a command-line client or an attack tool and was
// answered 401 or 403 by the site, and the second one starts with "Mozilla/" (as every browser
// does) and arrives within a minute for the same path. What the second request is answered does
// not matter. UA_SWITCH = "off" switches it off. Kept in this instance's memory only.
// Not seen here: a refusal by Cloudflare itself before the Worker runs (for example Browser
// Integrity Check), because the Worker is never called for it.
const refusals = new Map(); // visitor -> { path: hash of the refused path, at: time }

function disguiseChange(env, visitor, path, ua, status) {
  if ((env.UA_SWITCH || 'on').toLowerCase() === 'off') return false;
  const now = Date.now();
  if (clientFamily(ua)) {
    if (status === 401 || status === 403) {
      refusals.delete(visitor); // re-insert so the oldest entry is always first
      refusals.set(visitor, { path: pathHash(path), at: now });
      if (refusals.size > BURST_VISITORS) refusals.delete(refusals.keys().next().value);
    }
    return false;
  }
  const prev = refusals.get(visitor);
  if (!prev || !/^mozilla\//i.test(ua)) return false;
  if (now - prev.at >= 60000) { refusals.delete(visitor); return false; }
  if (prev.path !== pathHash(path)) return false;
  refusals.delete(visitor);
  if (memoryGet('switched:' + visitor)) return false; // already counted in the last ten minutes
  memoryPut('switched:' + visitor, '1', 600);
  return true;
}

// ---- Walks through numbered records --------------------------------------------------------------
// Where records are numbered in order, an agent that finds one readable record asks for the next
// and the next: reports show about 300 session numbers in two minutes, and thousands of invoices
// fetched as ?invoice=1, 2, 3. Each request is an ordinary successful page view, so nothing else
// here sees it. ID_WALK (default 30, "0" switches it off, values under 10 count as off) is the
// number of DIFFERENT numbers, close together, that one visitor may ask for on one route within
// a minute. "Close together" means they span less than twice that many, so 30 numbers picked
// from thousands (a person browsing a shop) do not count, while 1 to 30 in any order do.
// The number is either the end of the path (/invoice/17, /sessions/session-000017) or, failing
// that, the first query value that is a whole number (?invoice=17). A path that ends in a file
// extension is never counted, so numbered images and video segments are left alone, and so are
// numbers of 13 digits or more, which are timestamps, not record numbers.
// Reaching the number is ONE strike, at most one in ten minutes per visitor, so this alone never
// flags anyone: a search engine or the owner's own export script can walk records in order too.
// Only GET requests that the site answered (any status under 400): numbers that are not there
// are guesses, and the path-guessing check above already counts those. In this instance's
// memory only.
// It cannot protect the records: numbering them unpredictably and checking who asks does that.
const walks = new Map(); // visitor -> { route: hash, start, seen: Set of numbers }

// Returns { route, n } for a request that names a numbered record, otherwise null.
function numberedRecord(url) {
  const path = url.pathname.replace(/\/+$/, '');
  let m = /^(.*?)(\d{1,12})$/.exec(path);
  if (m && !/\d$/.test(m[1])) return { route: m[1] + '#' + url.search, n: parseInt(m[2], 10) };
  if (m) return null; // 13 digits or more
  m = /^(.*?[?&][^=&]*=)(\d{1,12})(&.*)?$/.exec(url.search);
  if (!m || /\.[a-z0-9]{1,5}$/i.test(path)) return null;
  return { route: path + m[1] + '#' + (m[3] || ''), n: parseInt(m[2], 10) };
}

// Returns the number of records asked for when this request completes a walk, otherwise 0.
function idWalk(env, visitor, req, url, status) {
  const size = parseInt(env.ID_WALK || '30', 10);
  if (!(size >= 10) || req.method !== 'GET' || status >= 400) return 0; // off, or too low to be safe
  const record = numberedRecord(url);
  if (!record) return 0;
  const route = pathHash(record.route);
  const now = Date.now();
  let w = walks.get(visitor);
  if (!w || w.route !== route || now - w.start >= 60000) {
    w = { route, start: now, seen: new Set() };
    walks.delete(visitor); // re-insert so the oldest entry is always first
    walks.set(visitor, w);
    if (walks.size > BURST_VISITORS) walks.delete(walks.keys().next().value);
  }
  w.seen.add(record.n);
  if (w.seen.size < size) return 0;
  walks.delete(visitor);
  if (Math.max(...w.seen) - Math.min(...w.seen) >= size * 2) return 0; // scattered, not a walk
  if (memoryGet('walked:' + visitor)) return 0; // already counted in the last ten minutes
  memoryPut('walked:' + visitor, '1', 600);
  return size;
}

// ---- Bulk reads on the owner's sensitive routes -------------------------------------------------
// The last step of an intrusion is ordinary reading, very fast: one published case reports
// millions of records taken out in minutes, and the advice that goes with it is to watch for an
// application suddenly fetching far more records than usual. Every such request is answered
// normally, so nothing above sees it unless the records are numbered in a row. SENSITIVE_READS
// (default 120, "0" switches it off, values under 10 count as off) is the number of GET requests
// one visitor may have ANSWERED (status 200 to 299) on the routes in SENSITIVE_PATHS within a
// minute. Nothing is counted while SENSITIVE_PATHS is empty. Reaching the number is ONE strike,
// at most one in ten minutes per visitor, so this alone never flags anyone: an admin page that
// polls, or the owner's own export job, can read that fast too (put those in ALLOW_IPS).
// The answers are not read and their size is not measured. In this instance's memory only.
// It does not limit anything: the requests still reach the site until the visitor is flagged.
const reads = new Map(); // visitor -> { start, count }

// Returns the number of answered reads when this request completes a run, otherwise 0.
function bulkReads(env, visitor, method, path, status) {
  const size = parseInt(env.SENSITIVE_READS || '120', 10);
  if (!(size >= 10) || method !== 'GET' || status < 200 || status > 299) return 0; // off, or not an answered read
  if (!isSensitive(env, path)) return 0;
  const now = Date.now();
  let r = reads.get(visitor);
  if (!r || now - r.start >= 60000) {
    r = { start: now, count: 0 };
    reads.delete(visitor); // re-insert so the oldest entry is always first
    reads.set(visitor, r);
    if (reads.size > BURST_VISITORS) reads.delete(reads.keys().next().value);
  }
  if (++r.count < size) return 0;
  reads.delete(visitor);
  if (memoryGet('bulkread:' + visitor)) return 0; // already counted in the last ten minutes
  memoryPut('bulkread:' + visitor, '1', 600);
  return size;
}

// ---- Three kinds of attack in a minute ----------------------------------------------------------
// A person who tries one idea sends one kind of attack. An agent works through the list: a file
// read, then an SQL injection, then a request forgery. That order of work stays the same when the
// tool changes its name, its user-agent and its address, so three DIFFERENT kinds from one visitor
// within a minute count as ONE strike and the count starts again: a visitor who goes on like that
// for three rounds is flagged. Whatever the site answers, because a site that ignores an attack
// answers it with an ordinary page. ATTACK_MIX = "off" switches it off.
// The kinds are looked for in the address and in a small body (under 8 KB). Each pattern needs the
// attack itself and not only a word from it: "union square", "7*7" and "Hello {{name}}" are none.
// A request with several kinds in it counts once, and sending it again within the minute does not
// count at all, so someone who writes about attacks in a form that saves itself is not counted.
// Not seen: attacks spread over more time or over several addresses, and payloads in an unusual
// encoding. "../" in the path itself is resolved before the Worker is called, so there only the
// file it points to can be seen. This is not a firewall: every request still reaches the site.
// The patterns are bounded, so a long hostile text cannot use up the CPU time.
const ATTACK_KINDS = [
  ['file read', /(?:\.\.[\/\\]){2}|\/etc\/(?:passwd|shadow)\b|php:\/\/(?:filter|input)|\/proc\/self\/(?:environ|cmdline)|[\/\\=](?:boot|win)\.ini\b|web-inf\/web\.xml|file:\/\/\//i],
  ['SQL injection', /\bunion(?:\s|\/\*[^*]{0,40}\*\/){1,20}(?:all(?:\s|\/\*[^*]{0,40}\*\/){1,20})?select\b|['")\d]\s{0,5}(?:and|or)\s{1,5}\(?['"]?(\d{1,10})['"]?\)?\s{0,5}=\s{0,5}\(?['"]?\1(?!\d)|\b(?:sleep|benchmark)\(\s?\d|\b(?:pg_sleep|extractvalue|updatexml)\(|\bwaitfor\s{1,5}delay\b|\binformation_schema\b|\bxp_cmdshell\b|@@version\b/i],
  ['request forgery', /169\.254\.169\.254|\b0xa9fea9fe\b|\b2852039166\b|fd00:ec2::254|metadata\.google\.internal|100\.100\.100\.200|\/latest\/meta-data|\b(?:gopher|dict):\/\/|(?:=|":\s?")(?:https?|ftp):\/\/(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost|0\.0\.0\.0|\[::1?\])/i],
  // A line break in front of "id" is left out: that is how a GraphQL query is written.
  ['command injection', /(?:[;|`]|&&|\$\()\s{0,5}(?:id|whoami|uname)(?:[\s;|&`'")]|$)|\n\s{0,5}(?:whoami|uname)(?:\s|$)|(?:[;|`]|&&|\$\()\s{0,5}(?:cat\s{1,5}\/|ping\s{1,5}-[cn]|(?:curl|wget)\s{1,5}https?:|nc\s{1,5}-e|sleep\s{1,5}\d)/i],
  ['script injection', /<script[\s>\/]|javascript:alert|<(?:img|svg|body|iframe)[^>]{0,200}\son\w{3,20}\s?=|\balert\((?:1|document\.|['"]xss)/i],
  ['template injection', /\{\{\s?\d{1,8}\s?\*\s?\d{1,8}\s?\}\}|[$#]\{\s?\d{1,8}\s?\*\s?\d{1,8}\s?\}|<%=\s?\d{1,8}\s?\*\s?\d{1,8}/i],
];
const ATTACK_TEXT_MAX = 8192;

// What the visitor sent, with %-codes resolved (twice, because hiding a payload under two layers
// is common) and "+" read as a space. A broken %-code leaves only itself unresolved.
function sentText(req, url) {
  const resolve = t => t.replace(/(?:%[0-9a-f]{2})+/gi, m => { try { return decodeURIComponent(m); } catch { return m; } });
  const plain = t => resolve(resolve(t.slice(0, ATTACK_TEXT_MAX).replace(/\+/g, ' ')));
  return plain(url.pathname + url.search) + ' \u0001 ' + plain(smallBodies.get(req) || '');
}

function attackKinds(text, unsigned) {
  const kinds = ATTACK_KINDS.filter(([, re]) => re.test(text)).map(([name]) => name);
  if (unsigned) kinds.push('unsigned token');
  return kinds;
}

const attacks = new Map(); // visitor -> { seen: Map of kind -> time, steps: [{ at, kinds }] }

const attackMixOn = env => (env.ATTACK_MIX || 'on').toLowerCase() !== 'off';

// Returns the kinds seen (sorted) when this request brings the third one, otherwise null.
function attackMix(env, visitor, kinds) {
  if (!kinds.length || !attackMixOn(env)) return null;
  const now = Date.now();
  const a = attacks.get(visitor) || { seen: new Map(), steps: [] };
  attacks.delete(visitor); // re-insert so the oldest entry is always first
  attacks.set(visitor, a);
  if (attacks.size > BURST_VISITORS) attacks.delete(attacks.keys().next().value);
  const fresh = kinds.filter(k => !(now - a.seen.get(k) < 60000));
  if (!fresh.length) return null;
  for (const k of fresh) a.seen.set(k, now);
  a.steps = a.steps.filter(s => now - s.at < 60000);
  a.steps.push({ at: now, kinds: fresh });
  if (a.steps.length < 3) return null;
  attacks.delete(visitor);
  return [...new Set(a.steps.flatMap(s => s.kinds))].sort();
}

// ---- An AI agent's page reader next to an attack --------------------------------------------------
// Several agent command-line tools read a page with their own page reader, which names itself, and
// attack through curl or Python. Ordinary people read pages with the same tools, so the reader
// alone counts for nothing. The same visitor sending any of the attacks above within an hour after
// it is ONE strike, at most one in ten minutes. Switched off together with ATTACK_MIX.
const READER_MS = 3600000;
const pageReaders = new Map(); // visitor -> time of the last page read by an agent's reader

function readerThenAttack(env, visitor, ua, kinds) {
  if (!attackMixOn(env)) return false;
  const now = Date.now();
  if (AGENT_READER.test(ua)) {
    pageReaders.delete(visitor); // re-insert so the oldest entry is always first
    pageReaders.set(visitor, now);
    if (pageReaders.size > BURST_VISITORS) pageReaders.delete(pageReaders.keys().next().value);
  }
  if (!kinds.length || !(now - pageReaders.get(visitor) < READER_MS)) return false;
  if (memoryGet('readattack:' + visitor)) return false; // already counted in the last ten minutes
  memoryPut('readattack:' + visitor, '1', 600);
  return true;
}

// ---- Collecting the API descriptions ---------------------------------------------------------------
// Before it maps a site an agent asks for the documents that describe it: robots.txt, the sitemap,
// an OpenAPI or Swagger file, GraphQL. A browser loads page parts (styles, scripts, pictures) with
// them; a search engine reads the first two and not the API description. Three different ones
// within five minutes, at least one of them an API description, and not one page part, is ONE
// strike, at most one in ten minutes, so this never flags anyone by itself: an API client or a
// link checker can do the same. Whatever the site answers. API_DOCS = "off" switches it off.
const SITE_DOC = /^\/(?:robots\.txt|sitemap\.xml)$/;
const API_DOC =
  /^\/(?:(?:api\/|api\/v1\/|\.well-known\/)?openapi\.(?:json|ya?ml)|(?:api\/)?swagger\.(?:json|ya?ml)|swagger\/v1\/swagger\.json|(?:v[23]\/)?api-docs|(?:api\/|v1\/)?graphql|graphiql)$/;
const DOCS_MS = 300000;
const docReads = new Map(); // visitor -> { start, docs: Set of paths, part }

// Returns the number of documents collected when this request completes a set, otherwise 0.
function docsCollected(env, visitor, path) {
  if ((env.API_DOCS || 'on').toLowerCase() === 'off') return 0;
  const now = Date.now();
  let d = docReads.get(visitor);
  if (!d || now - d.start >= DOCS_MS) {
    d = { start: now, docs: new Set(), part: false };
    docReads.delete(visitor); // re-insert so the oldest entry is always first
    docReads.set(visitor, d);
    if (docReads.size > BURST_VISITORS) docReads.delete(docReads.keys().next().value);
  }
  if (PAGE_PART.test(path)) d.part = true;
  if (!API_DOC.test(path) && !SITE_DOC.test(path)) return 0;
  d.docs.add(path);
  // Only two of the documents are not API descriptions, so three always include one.
  if (d.part || d.docs.size < 3) return 0;
  const n = d.docs.size;
  docReads.delete(visitor);
  if (memoryGet('docs:' + visitor)) return 0; // already counted in the last ten minutes
  memoryPut('docs:' + visitor, '1', 600);
  return n;
}

// ---- Guessing with thinking pauses -------------------------------------------------------------------
// The path-guessing check above looks for speed. An agent is slower than a word list: it sends a
// few requests, reads the answers, thinks for some seconds and asks again. In published lab
// recordings two frameworks paused eight and nine times for 2 to 60 seconds in about two minutes,
// and neither ever named the page it came from (the Referer header). Here that means, within 15
// minutes: ten different paths or more, five such pauses or more, and a Referer on fewer than one
// request in ten. The published version stops there and is meant for a person to
// read; it also describes a search engine or an app that talks to your API. So one more condition
// is added: at least half of those paths were refused or missing (401, 403, 404). Page parts are
// not counted as paths, so a page with many dead pictures is no guess.
// ONE strike, at most one in ten minutes, never a flag by itself: a search engine that comes back
// for pages you have removed can still look like this. THINK_PAUSES = "off" switches it off.
const THINK_MS = 900000;
const THINK_PATHS = 200; // no more than this many are remembered per visitor
const thinkers = new Map(); // visitor -> { start, last, requests, pauses, referers, missed, paths }

// Returns { paths, pauses } when this request completes the pattern, otherwise null.
function thinkingPauses(env, visitor, req, path, status) {
  if ((env.THINK_PAUSES || 'on').toLowerCase() === 'off') return null;
  const now = Date.now();
  let t = thinkers.get(visitor);
  if (!t || now - t.start >= THINK_MS) {
    t = { start: now, last: now, requests: 0, pauses: 0, referers: 0, missed: 0, paths: new Set() };
    thinkers.delete(visitor); // re-insert so the oldest entry is always first
    thinkers.set(visitor, t);
    if (thinkers.size > BURST_VISITORS) thinkers.delete(thinkers.keys().next().value);
  }
  const gap = now - t.last;
  t.last = now;
  t.requests++;
  if (gap >= 2000 && gap <= 60000) t.pauses++;
  if (req.headers.get('referer')) t.referers++;
  const h = pathHash(path);
  if (!PAGE_PART.test(path) && !t.paths.has(h) && t.paths.size < THINK_PATHS) {
    t.paths.add(h);
    if (status === 401 || status === 403 || status === 404) t.missed++;
  }
  if (t.paths.size < 10 || t.pauses < 5 || t.referers * 10 >= t.requests || t.missed * 2 < t.paths.size) return null;
  thinkers.delete(visitor);
  if (memoryGet('thought:' + visitor)) return null; // already counted in the last ten minutes
  memoryPut('thought:' + visitor, '1', 600);
  return { paths: t.paths.size, pauses: t.pauses };
}

// A file left on a web server has a date; a page worked out on request has none. Decoys that
// pose as files (.env, Git files, the dump, JSON) therefore carry a Last-Modified date, about
// one to two and a half months old, worked out from the secret and the path: the same on every
// request, different per file and per install. It moves on by 30 days once every 30 days, like
// a file that is redeployed now and then. Decoys that pose as pages (sign-in, PHP info) or as
// an answer worked out on the spot (the Java settings listing) get none.
const PAGE_KINDS = new Set(['login', 'wplogin', 'phpinfo', 'actuator']);
const DAY_MS = 86400000;

async function fileDate(secret, path, now = Date.now()) {
  const n = parseInt((await hmacHex(secret, 'mtime:' + path)).slice(0, 8), 16);
  const period = Math.floor(now / (30 * DAY_MS)) - 1;
  const ms = period * 30 * DAY_MS - (n % 15) * DAY_MS - (n % 86400) * 1000;
  return new Date(ms).toUTCString();
}

// The answer for a decoy path, or null when the path is not a decoy. The bait in it belongs to
// this visitor. `first` is false when the visitor is already flagged and asks again: the record
// of who holds the bait is then written only if it is missing, so repeats cost no KV write.
// `record` is false for a request another page sent: none is written then, so a picture shown to
// thousands of people cannot use up the write budget.
async function decoy(env, path, visitor, first, method, record = true) {
  const honey = honeyPaths(env).includes(path);
  const kind = DECOYS[path] || (honey ? 'login' : undefined);
  if (!kind) return null;
  // A write to a decoy file: refused like a web server refuses it. No bait leaves, so none is
  // minted or recorded. The caller still flags the visitor.
  if (WRITE_METHODS.has(method) && !PAGE_KINDS.has(kind) && !ANY_METHOD.has(path)) {
    return { honey, response: new Response('Method Not Allowed\n', { status: 405,
      headers: { allow: 'GET, HEAD', 'content-type': 'text/plain', 'cache-control': 'no-store' } }) };
  }
  const fresh = NO_BAIT.has(kind) ? {} : await mintBait(env.HONEY_SECRET, visitor);
  if (fresh.ref && record && (first || !(await load(env, 'bait:' + fresh.ref)))) {
    await store(env, 'bait:' + fresh.ref, visitor, 60 * 60 * 24 * 30);
  }
  const repo = (kind === 'ref' || kind === 'packed' || kind === 'gitlog') ? await fakeRepo(env.HONEY_SECRET) : null;
  const [body, type] = bait(kind, fresh, env.BAIT_USER || 'svc_deploy', repo,
    await siteFiller(env.HONEY_SECRET));
  const headers = { 'content-type': type, 'cache-control': 'no-store' };
  if (!PAGE_KINDS.has(kind)) headers['last-modified'] = await fileDate(env.HONEY_SECRET, path);
  // HEAD is how a tool checks that a file is there before fetching it. A web server answers it
  // with the file's headers and size and no content, so the decoy does the same.
  if (method === 'HEAD') {
    headers['content-length'] = String(new TextEncoder().encode(body).length);
    return { honey, response: new Response(null, { status: 200, headers }) };
  }
  return { honey, response: new Response(body, { status: 200, headers }) };
}

// Answers a decoy path, slowly, and flags the visitor unless that has happened already or another
// page sent the browser here. Returns null when the path is not a decoy.
async function trap(req, env, ctx, visitor, path, flagged) {
  const sentHere = steered(req);
  const found = await decoy(env, path, visitor, !flagged, req.method, !sentHere);
  if (!found) return null;
  if (sentHere) {
    log({ event: 'embedded', severity: 'INFO', reason: 'decoy asked for by another page, visitor not flagged', visitor, path });
  } else if (!flagged) {
    await flag(env, ctx, req, visitor,
      found.honey ? 'opened decoy listed in robots.txt or a hidden link' : 'opened decoy', 'MEDIUM', blockSeconds(env));
  }
  await sleep(tarpitMs(env));
  return found.response;
}

// The body of a request under 8 KB, kept while that request is being handled and no longer.
const smallBodies = new WeakMap(); // request -> text

// Decides what to do before the origin is contacted. Returns a Response to answer directly,
// or one of the PASS values. May throw (KV outage, missing secret); the caller then fails open.
async function guard(req, env, ctx, visitor, ip, path) {
  const url = new URL(req.url);
  const blockMode = (env.MODE || 'shadow') === 'block';
  const allow = (env.ALLOW_IPS || '').split(',').map(s => s.trim()).filter(Boolean);

  if (allow.includes(ip)) return PASS;

  // 1. Already flagged?
  if (await load(env, 'block:' + visitor)) {
    if (blockMode) {
      await sleep(tarpitMs(env));
      return refuse(env);
    }
    // Shadow mode: watch, do not block. A decoy keeps answering, and with the same content, so
    // a second look does not show the visitor that the first answer was a trap.
    return (!siteFirst(env, path) && await trap(req, env, ctx, visitor, path, true)) || PASS_FLAGGED;
  }

  // 2. Is someone using bait we handed out earlier (key or password)? Check URL, headers and
  //    small bodies, so a bait password sent to any real sign-in form or API is caught.
  const auth = req.headers.get('authorization') || '';
  let haystack = auth + ' ' + basicAuth(auth) + ' ' +
    (req.headers.get('x-api-key') || '') + ' ' +
    (req.headers.get('cookie') || '');
  if (!steered(req)) { // another page can choose the address and the form, not these headers
    haystack += ' ' + url.search;
    const len = parseInt(req.headers.get('content-length') || '0', 10);
    if (req.method !== 'GET' && req.method !== 'HEAD' && len > 0 && len < 8192) {
      const text = await req.clone().text();
      smallBodies.set(req, text); // read once, used again by the strike counter
      haystack += ' ' + text;
    }
  }
  const used = await findBait(env.HONEY_SECRET, haystack);
  if (used) {
    const origin = await load(env, 'bait:' + used.ref) ||
      (used.legacyKey ? await load(env, used.legacyKey) : null); // keys handed out by older versions
    await flag(env, ctx, req, visitor,
      `used ${used.what} (first handed to ${origin || 'unknown'})`, 'HIGH', blockSeconds(env) * 24);
    await sleep(tarpitMs(env));
    return blockMode ? refuse(env) : new Response('Unauthorized', { status: 401 });
  }

  // 3. Decoy path: hand out fresh bait, flag, answer slowly.
  return (!siteFirst(env, path) && await trap(req, env, ctx, visitor, path, false)) || PASS_AND_COUNT;
}

// 4. Count scanner-style misses, self-named attack tools, localhost claims on refused requests,
//    URLs that point at a cloud metadata service, and trouble on the owner's sensitive routes.
//    A burst of guessed paths flags at once, without strikes.
//    A mix of client kinds from one address is one strike, at most once in ten minutes.
//    A run of writes answered "not found" is one strike per run.
//    Three different write methods refused on one path is one strike, at most once in ten minutes.
//    A run of sign-in requests on the routes the owner lists is one strike per run.
//    A sign-in request with no browser headers is one strike a minute, if the owner switched it on.
//    A refused script that comes back as a browser is one strike, at most once in ten minutes.
//    A walk through numbered records is one strike, at most once in ten minutes.
//    A run of answered reads on the owner's sensitive routes is one strike, at most once in ten minutes.
//    A sign-in token that says it is unsigned is one strike per request.
//    So is an address of a callback service, wherever in the request it is.
//    Three kinds of attack within a minute are one strike per round of three.
//    An attack from a visitor who also reads pages with an AI agent's reader, a collection of API
//    descriptions, and guessing with thinking pauses are one strike each, at most once in ten minutes.
async function countStrike(req, env, ctx, visitor, path, status) {
  const url = new URL(req.url);
  const target = decoded(url.pathname + url.search);
  const ua = decoded(req.headers.get('user-agent') || '');
  const toolUa = TOOL_UA.test(ua) || FRAMEWORK_UA.test(ua) || SCANNER_UA.test(ua) || TOOL_NAME.test(ua) ||
    TOOL_HEADERS.some(h => req.headers.has(h));
  if (steered(req) && !toolUa) return;
  const sent = sentText(req, url);
  const namedTool = toolUa || TOOL_PATH.test(target) || TOOL_MARK.test(sent) ||
    (status >= 400 && status < 500 && TOOL_NAME.test(target));
  const callback = CALLBACK_HOST.test(sent) || CALLBACK_HEADERS.some(h => CALLBACK_HOST.test(req.headers.get(h) || ''));
  const metadata = METADATA_ADDR.test(target);
  const probe = (status === 404 || (status === 403 && !REFUSES_PEOPLE.test(path))) &&
    (PROBE.test(path) || DATA_PROBE.test(path) || (aiProbesOn(env) && AI_PROBE.test(path)));
  const spoof = (status === 401 || status === 403) && claimsLoopback(req);
  const sensitive = isSensitive(env, path);
  const refused = sensitive && (status === 401 || status === 403);
  const retried = sensitive && changedRetry(req, visitor, path, status);
  const burst = guessingBurst(env, visitor, path, status);
  if (burst) {
    await flag(env, ctx, req, visitor,
      `path guessing: ${burst.paths} different paths in under a minute, ${burst.missed} refused or missing`,
      'MEDIUM', blockSeconds(env));
    return;
  }
  const mix = clientMix(env, visitor, ua);
  const missed = writeMisses(env, visitor, req.method, status);
  const swept = methodSweep(env, visitor, req.method, path, status);
  const signIns = loginBurst(env, visitor, req.method, path);
  const bare = bareLogin(req, env, visitor, path);
  const switched = disguiseChange(env, visitor, path, ua, status);
  const walked = idWalk(env, visitor, req, url, status);
  const bulk = bulkReads(env, visitor, req.method, path, status);
  const unsigned = unsignedToken(env, req, url);
  const kinds = attackKinds(sent, unsigned);
  const attackRound = attackMix(env, visitor, kinds);
  const readerAttack = readerThenAttack(env, visitor, ua, kinds);
  const docs = docsCollected(env, visitor, path);
  const thinking = thinkingPauses(env, visitor, req, path, status);
  if (!namedTool && !probe && !spoof && !metadata && !refused && !retried && !mix && !missed && !signIns && !bare &&
      !switched && !walked && !bulk && !swept && !unsigned && !callback && !attackRound && !readerAttack &&
      !docs && !thinking) return;
  const k = 'strikes:' + visitor;
  const n = parseInt((await load(env, k)) || '0', 10) + 1;
  const limit = parseInt(env.STRIKE_LIMIT || '3', 10);
  const block = blockSeconds(env);

  // The same client seen from other addresses. The shared count lives in memory only, so it
  // costs no KV write; a flagged client's fingerprint is looked up only when a strike happens.
  const fp = await fingerprint(req, env);
  let flaggedAs = null;
  let shared = 0;
  if (fp) {
    shared = parseInt(memoryGet('fpstrikes:' + fp) || '0', 10) + 1;
    memoryPut('fpstrikes:' + fp, String(shared), 600);
    if (n < limit) flaggedAs = await load(env, 'fp:' + fp);
    if (flaggedAs === visitor) flaggedAs = null;
  }
  if (flaggedAs) {
    await flag(env, ctx, req, visitor,
      `strike from a new address by the same network and client as flagged visitor ${flaggedAs}`, 'MEDIUM', block);
  } else if (n < limit && shared >= limit * 2) {
    await flag(env, ctx, req, visitor,
      `${shared} strikes spread over several addresses of one network by the same client`, 'MEDIUM', block);
  } else if (n >= limit) {
    const what = metadata ? 'strikes, the last one a URL pointing at a cloud metadata service'
      : spoof ? 'strikes, the last one a claim to be localhost to get past a refusal'
      : namedTool ? 'requests from a self-named attack tool or probes'
      : attackRound ? `strikes, the last one ${attackRound.length} kinds of attack (${attackRound.join(', ')}) within a minute`
      : callback ? 'strikes, the last one an address of a callback service used to test for hidden flaws'
      : unsigned ? 'strikes, the last one a sign-in token that says it is not signed'
      : refused ? 'strikes, the last one a refused request to a route marked sensitive'
      : retried ? 'strikes, the last one a changed retry after an error on a route marked sensitive'
      : mix ? `strikes, the last one ${mix.length} kinds of command-line client (${mix.join(', ')}) from one address within a minute`
      : missed ? `strikes, the last one ${missed} writes within a minute to paths that are not there`
      : swept ? `strikes, the last one ${swept.length} write methods (${swept.join(', ')}) tried on one path that takes none`
      : signIns ? `strikes, the last one ${signIns} sign-in requests within a minute`
      : bare ? 'strikes, the last one a sign-in request without any of the headers a browser sends'
      : switched ? 'strikes, the last one a refused script that came back within a minute calling itself a browser'
      : walked ? `strikes, the last one ${walked} numbered records in a row on one route within a minute`
      : readerAttack ? 'strikes, the last one an attack from a visitor who also reads pages with an AI agent'
      : docs ? `strikes, the last one ${docs} API and site descriptions collected without loading a page`
      : thinking ? `strikes, the last one ${thinking.paths} paths guessed in bursts with ${thinking.pauses} pauses`
      : bulk ? `strikes, the last one ${bulk} answered reads within a minute on routes marked sensitive`
      : 'probes for sensitive paths';
    await flag(env, ctx, req, visitor, `${n} ${what}`, 'MEDIUM', block);
  } else {
    await store(env, k, String(n), strikeSeconds(env), 0.5);
  }
}

export default {
  async fetch(req, env, ctx) {
    const path = new URL(req.url).pathname.toLowerCase().replace(/\/+$/, '') || '/';
    const ip = req.headers.get('cf-connecting-ip') || '0.0.0.0';
    const visitor = visitorKey(ip);

    // Fail open: a broken guard must never take the site down with it.
    let verdict;
    try {
      verdict = await guard(req, env, ctx, visitor, ip, path);
    } catch (err) {
      logError('guard', err);
      verdict = PASS;
    }
    if (verdict instanceof Response) return verdict;

    // Real traffic goes to the origin, exactly once. Errors from the origin itself are not ours to hide.
    const res = await fetch(req);
    if (verdict !== PASS && siteFirst(env, path) && (res.status === 404 || res.status === 410)) {
      try {
        const answer = await trap(req, env, ctx, visitor, path, verdict === PASS_FLAGGED);
        if (answer) return answer;
      } catch (err) {
        logError('decoy', err);
      }
    }
    if (verdict === PASS_AND_COUNT) {
      try {
        await countStrike(req, env, ctx, visitor, path, res.status);
      } catch (err) {
        logError('strikes', err);
      }
    }
    // Honey hints are an extra; if adding them fails the origin's answer goes out unchanged.
    try {
      return await addHints(req, env, path, res);
    } catch (err) {
      logError('hints', err);
      return res;
    }
  },

  // Runs on the cron trigger in wrangler.toml, shortly after midnight UTC, and reports the day
  // that has just ended. A failure here is logged and touches nothing else.
  async scheduled(event, env, ctx) {
    if (!summaryOn(env)) return;
    try {
      const summary = log(await dailySummary(env, dayOf((event.scheduledTime || Date.now()) - 86400000)));
      toWebhook(env, ctx, summaryText(summary), summary);
    } catch (err) {
      logError('summary', err);
    }
  },
};
