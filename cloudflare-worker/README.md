# HelixMCP Cloud Relay (Cloudflare Worker)

Zero-storage **Cloudflare Worker + SQLite Durable Object WebSocket Hibernation Relay** for **HelixMCP**.

- **100% Free Plan Compatible:** Uses `new_sqlite_classes = ["TunnelHub"]` in `wrangler.toml` and Cloudflare's WebSocket Hibernation API (`this.ctx.acceptWebSocket(server)`) so idle laptop connections consume **0 ms** of Worker CPU quota.
- **Zero Cloud Storage:** Only stores a SHA-256 hash of each handle's relay secret in Durable Object SQLite (`owner` table) to prevent handle hijacking. Workspace files, edits, and `hx_...` tokens never touch Cloudflare storage.
- **Strict Public Surface:** Only forwards `/mcp`, `/p/*`, `/oauth/*`, `/.well-known/*`, and `/healthz`. Local dashboard (`/`) and `/api/ui/*` are hard-blocked (`404`) on the public relay.

---

## Option A: 1-Click Cloudflare GitHub Deploy (No Terminal Needed)

1. Fork or push this repository to your GitHub account.
2. Open the [Cloudflare Dashboard](https://dash.cloudflare.com/) -> **Workers & Pages** -> **Create** -> **Workers** -> **Import a repository** (Connect GitHub).
3. Select your `HelixMCP` repository and configure:
   - **Project name:** `helixmcp-relay` (or any name you prefer)
   - **Root directory:** `cloudflare-worker`
   - **Build command:** *(leave empty or `npm run typecheck`)*
   - **Deploy command:** `npx wrangler deploy`
4. Click **Save and Deploy**.
5. Copy your new Worker URL (e.g. `https://helixmcp-relay.<your-subdomain>.workers.dev`) and paste it into the HelixMCP local dashboard under **Mode 2: Self-Hosted Worker**.

---

## Option B: Deploy from Terminal with Wrangler CLI

```bash
cd cloudflare-worker
npm install
npx wrangler login
npm run deploy
```

To verify TypeScript types locally before deploying:

```bash
npm run typecheck
```

---

## Verify Relay Health

Once deployed, open:

```text
https://<your-worker>.workers.dev/healthz
```

Expected response:

```json
{"ok":true,"service":"HelixMCP Cloud Relay","mode":"zero-storage-websocket-bridge"}
```
