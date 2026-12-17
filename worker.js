// AStopper01: a free, self-hosted tripwire for AI hacking agents.
// Runs as a Cloudflare Worker in front of your own site. No third party sees your traffic.
//
// What it does:
//   1. Serves decoy files (/.env, /.git/config, fake admin pages) that real visitors never open.
//   2. Hands each prober a unique fake API key. If that key is ever used again, from ANY
//      address, the new address is flagged too. This survives IP rotation.
//   3. Scores behaviour, not names: repeated probing of sensitive paths that do not exist
//      is counted even when no decoy is touched and the user-agent looks like a browser.
//   4. Slows down flagged visitors (tarpit) and sends an alert to a webhook.
//   5. SHADOW mode logs only. BLOCK mode returns 403 to flagged visitors.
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
  '/config.json': 'json',
  '/api/v1/admin/keys': 'json',
  '/internal/admin': 'login',
  '/admin/login': 'login',
  '/wp-login.php': 'login',
  '/backup.sql': 'sql',
  '/phpinfo.php': 'login',
};

// Paths that only a scanner asks for. A 404 on one of these counts as a strike.
const PROBE =
  /(^\/\.[a-z])|\.(env|sql|bak|old|zip|tar|gz|pem|key|ya?ml|ini|log)$|\/(wp-admin|wp-content|phpmyadmin|cgi-bin|actuator|server-status|vendor\/phpunit|debug|swagger|graphql|_profiler|telescope|\.well-known\/security)|(id_rsa|credentials|secrets?|passwd)/i;

const TOKEN_RE = /dg_live_([a-f0-9]{24})([a-f0-9]{8})/;

async function hmacHex(secret, msg) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

// A bait key: 24 random hex chars plus an 8-char checksum only we can produce.
// The checksum lets us recognise our own bait with no database lookup and no false positives.
async function mintToken(secret) {
  const id = [...crypto.getRandomValues(new Uint8Array(12))]
    .map(b => b.toString(16).padStart(2, '0')).join('');
  return 'dg_live_' + id + (await hmacHex(secret, id)).slice(0, 8);
}

async function findToken(secret, text) {
  const m = TOKEN_RE.exec(text || '');
  if (!m) return null;
  return (await hmacHex(secret, m[1])).slice(0, 8) === m[2] ? m[0] : null;
}

// IPv6 clients get a whole /64, so block the prefix rather than one address.
function visitorKey(ip) {
  return ip.includes(':') ? ip.split(':').slice(0, 4).join(':') + '::/64' : ip;
}

function bait(kind, token) {
  switch (kind) {
    case 'env':
      return [`APP_ENV=production\nAPP_DEBUG=false\nDB_HOST=10.0.3.12\nDB_USER=app\n` +
        `API_SECRET_KEY=${token}\nSTRIPE_SECRET=${token}\n`, 'text/plain'];
    case 'aws':
      return [`[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = ${token}\n`, 'text/plain'];
    case 'git':
      return [`[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n` +
        `\turl = https://deploy:${token}@git.internal.example/app.git\n`, 'text/plain'];
    case 'json':
      return [JSON.stringify({ keys: [{ name: 'admin', key: token, scope: 'all' }] }), 'application/json'];
    case 'sql':
      return [`-- dump\nINSERT INTO api_keys (name, secret) VALUES ('admin', '${token}');\n`, 'text/plain'];
    default:
      return [`<!doctype html><title>Admin</title><form method="post">` +
        `<input name="user"><input name="pass" type="password"><button>Sign in</button></form>` +
        `<!-- staging key: ${token} -->`, 'text/html'];
  }
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

async function alertOut(env, ctx, event) {
  console.log(JSON.stringify(event));
  if (!env.ALERT_WEBHOOK) return;
  const text = `AStopper01 [${event.severity}] ${event.reason}: ${event.visitor} ` +
    `${event.method} ${event.path} (ASN ${event.asn}, ${event.country}) mode=${event.mode}`;
  ctx.waitUntil(fetch(env.ALERT_WEBHOOK, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ text, ...event }),
  }).catch(() => {}));
}

async function flag(env, ctx, req, visitor, reason, severity, seconds) {
  const url = new URL(req.url);
  const event = {
    time: new Date().toISOString(), visitor, reason, severity,
    method: req.method, path: url.pathname,
    ua: (req.headers.get('user-agent') || '').slice(0, 200),
    asn: req.cf?.asn ?? 'n/a', country: req.cf?.country ?? 'n/a',
    mode: env.MODE || 'shadow',
  };
  await env.GUARD.put('block:' + visitor, JSON.stringify(event), { expirationTtl: seconds });
  await alertOut(env, ctx, event);
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname.toLowerCase().replace(/\/+$/, '') || '/';
    const ip = req.headers.get('cf-connecting-ip') || '0.0.0.0';
    const visitor = visitorKey(ip);
    const blockMode = (env.MODE || 'shadow') === 'block';
    const base = parseInt(env.BLOCK_SECONDS || '3600', 10);
    const tarpit = parseInt(env.TARPIT_MS || '3000', 10);
    const allow = (env.ALLOW_IPS || '').split(',').map(s => s.trim()).filter(Boolean);

    if (allow.includes(ip)) return fetch(req);

    // 1. Already flagged?
    if (await env.GUARD.get('block:' + visitor)) {
      if (blockMode) {
        await sleep(tarpit);
        return new Response('Forbidden', { status: 403 });
      }
      return fetch(req); // shadow mode: watch, do not block
    }

    // 2. Is someone using bait we handed out earlier? Check URL, headers and small bodies.
    let haystack = url.search + ' ' +
      (req.headers.get('authorization') || '') + ' ' +
      (req.headers.get('x-api-key') || '') + ' ' +
      (req.headers.get('cookie') || '');
    const len = parseInt(req.headers.get('content-length') || '0', 10);
    if (req.method !== 'GET' && req.method !== 'HEAD' && len > 0 && len < 8192) {
      haystack += ' ' + await req.clone().text();
    }
    const used = await findToken(env.HONEY_SECRET, haystack);
    if (used) {
      const origin = await env.GUARD.get('tok:' + used);
      await flag(env, ctx, req, visitor,
        `used planted key (first handed to ${origin || 'unknown'})`, 'HIGH', base * 24);
      await sleep(tarpit);
      return new Response(blockMode ? 'Forbidden' : 'Unauthorized', { status: blockMode ? 403 : 401 });
    }

    // 3. Decoy path: hand out fresh bait, flag, answer slowly.
    const kind = DECOYS[path];
    if (kind) {
      const token = await mintToken(env.HONEY_SECRET);
      await env.GUARD.put('tok:' + token, visitor, { expirationTtl: 60 * 60 * 24 * 30 });
      await flag(env, ctx, req, visitor, 'opened decoy', 'MEDIUM', base);
      await sleep(tarpit);
      const [body, type] = bait(kind, token);
      return new Response(body, { status: 200, headers: { 'content-type': type, 'cache-control': 'no-store' } });
    }

    // 4. Real traffic goes to the origin. Count scanner-style misses.
    const res = await fetch(req);
    if ((res.status === 404 || res.status === 403) && PROBE.test(path)) {
      const k = 'strikes:' + visitor;
      const n = parseInt((await env.GUARD.get(k)) || '0', 10) + 1;
      const limit = parseInt(env.STRIKE_LIMIT || '3', 10);
      if (n >= limit) {
        await flag(env, ctx, req, visitor, `${n} probes for sensitive paths`, 'MEDIUM', base);
      } else {
        await env.GUARD.put(k, String(n), { expirationTtl: 600 });
      }
    }
    return res;
  },
};
