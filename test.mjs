import worker from './worker.js';

const mk = (mode) => {
  const store = new Map();
  return {
    MODE: mode, HONEY_SECRET: 'test-secret', TARPIT_MS: '0', BLOCK_SECONDS: '3600', STRIKE_LIMIT: '3',
    ALLOW_IPS: '9.9.9.9',
    GUARD: { get: async k => store.get(k) ?? null, put: async (k, v) => void store.set(k, v) },
    store,
  };
};
const ctx = { waitUntil() {} };
let originCalls = 0;
globalThis.fetch = async (req) => {
  originCalls++;
  const p = new URL(req.url).pathname;
  return new Response(p === '/' || p === '/pricing' ? 'ok' : 'nope', { status: p === '/' || p === '/pricing' ? 200 : 404 });
};
const call = (env, path, ip, init = {}) => worker.fetch(
  new Request('https://site.test' + path, { ...init, headers: { 'cf-connecting-ip': ip, ...(init.headers || {}) } }), env, ctx);

let fail = 0;
const ok = (name, cond) => { console.log((cond ? 'PASS ' : 'FAIL ') + name); if (!cond) fail++; };
console.log = ((orig) => (...a) => { if (!String(a[0]).startsWith('{')) orig(...a); })(console.log);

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

process.exit(fail ? 1 : 0);
