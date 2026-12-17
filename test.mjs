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
globalThis.fetch = async (req) => {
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

process.exit(fail ? 1 : 0);
