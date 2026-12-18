# AStopper01

A free, self-hosted tripwire for AI hacking agents (ARTEX, Cairn, HexStrike and their forks). One Cloudflare Worker in front of your own site. No vendor in the loop.

## What it does

- Serves decoy files (`/.env`, `/.git/config`, fake admin pages) that real visitors never open.
- Gives every prober a unique fake API key. If that key is used again from any address, the new address is flagged and tied back to the original one.
- Scores behaviour, not names: 3 scanner-style misses in 10 minutes flag a visitor even with no decoy hit.
- Counts clients that name themselves as an attack tool (for example `artex-verify/1.0`) and the made-up "does this 404?" paths agents send before mapping a site.
- Fails open: if Workers KV or the guard itself breaks, requests go to your site untouched.
- Slows flagged visitors down and sends an alert to a Slack or Teams webhook.
- `shadow` mode logs only. `block` mode returns 403.

## What it cannot do

- Stop the very first request.
- Stop an attacker who signs in with a real stolen password and never probes.
- Block instantly worldwide: Workers KV can take up to about a minute to sync.

## Deploy

Use a domain you own that is proxied through Cloudflare.

```sh
npx wrangler kv namespace create GUARD     # paste the id into wrangler.toml
npx wrangler secret put HONEY_SECRET       # any long random string, hidden input
# set your domain under routes in wrangler.toml
npx wrangler deploy
```

Run in `shadow` for a week, review the logs, then set `MODE = "block"`.

## Test

```sh
node test.mjs
```

Status: passes its local simulation. Not yet proven on a live site.
