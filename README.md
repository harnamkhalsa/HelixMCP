# HelixMCP v2.0

**Self-owned, zero-dependency Pure Go Universal MCP bridge** connecting local codebases to **Claude**, **ChatGPT**, **Google Gemini**, **Cursor**, **VS Code**, and **CLI AI agents** in 10 seconds — with ~11 MB RAM usage, automatic VS Code active tab sync, a hard `.env`/keystore firewall, 30-step undo snapshots, and 5 free tunnel modes.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/harnamkhalsa/HelixMCP/tree/main/cloudflare-worker)

---

## Why HelixMCP?

| Feature | HelixMCP v2.0 | Typical IDE Extensions / Node Bridges |
| :--- | :--- | :--- |
| **Dependencies** | **0 npm / 0 third-party Go packages** (Pure Go 1.27 stdlib) | Hundreds of transitive npm packages |
| **Memory Footprint** | **~11 MB RAM** single static binary | 250–600 MB Node/Electron overhead |
| **IDE Independence** | **Works without any VS Code extension** | Requires IDE plugin installation |
| **Active Editor Sync** | **Auto-detects VS Code / Antigravity active folder & open tabs** | Locked to a single IDE window |
| **Secret Firewall** | **Hard symlink-safe jail** blocking `.env`, keys, SSH, keystores | Prompt-level rules only |
| **Undo Safety** | **30-step atomic pre-edit backup stack** (`undo_last_edit`) | Manual git recovery |
| **Connectivity** | **5 free tunnel modes** (Cloud Relay, Self-Hosted Worker, Dev Tunnels, Quick Tunnel, Custom Domain) | Local stdio only or paid relays |
| **Private Cloud Relay** | **1-click Cloudflare Worker** (SQLite Durable Object + WebSocket Hibernation) | Not included |

---

## 5 Free Connection Modes

| Mode | Login Required? | Example Endpoint | Survives Reboot? | Cost |
| :--- | :--- | :--- | :--- | :--- |
| **1. Helix Cloud Relay (Default)** | No (pick any handle) | `https://helixmcp-relay.harnamkhalsa.workers.dev/u/yourname/mcp` | **Yes (Secret-Locked)** | Free |
| **2. Self-Hosted Worker** | Free Cloudflare account | `https://helixmcp-relay.yourname.workers.dev/u/yourname/mcp` | **Yes (100% Private)** | Free |
| **3. GitHub Dev Tunnels** | Free GitHub account | `https://xxxx-39400.inc1.devtunnels.ms/mcp` | **Yes (Permanent)** | Free |
| **4. Cloudflare Quick Tunnel** | No (auto-downloads `cloudflared`) | `https://random-words.trycloudflare.com/mcp` | Changes on restart | Free |
| **5. Custom Cloudflare Domain** | Your Cloudflare domain | `https://mcp.yourdomain.com/mcp` | **Yes (Permanent)** | Free |

---

## Quickstart (Windows, macOS & Linux)

Download the static binary for your platform from **GitHub Releases** (`SHA256SUMS.txt` included):

- **Windows x64:** `helix-mcp-windows-amd64.exe`
- **macOS Apple Silicon (M1–M4):** `helix-mcp-darwin-arm64`
- **macOS Intel:** `helix-mcp-darwin-amd64`
- **Linux x64:** `helix-mcp-linux-amd64`
- **Linux ARM64:** `helix-mcp-linux-arm64`

### Windows (PowerShell)

```powershell
.\helix-mcp-windows-amd64.exe init --allow C:\path\to\your-project
.\helix-mcp-windows-amd64.exe serve
```

### macOS & Linux

```bash
chmod +x helix-mcp-darwin-arm64   # or helix-mcp-linux-amd64
./helix-mcp-darwin-arm64 init --allow /path/to/your-project
./helix-mcp-darwin-arm64 serve
```

1. Open the local dashboard at `http://127.0.0.1:39400` (loopback-only, unreachable from the internet).
2. Choose your handle or tunnel mode, then copy your **MCP Endpoint URL** and **`hx_...` Master Token**.
3. Paste them into **Google Gemini Developer Mode** (`gemini.google.com/devmode`), **Claude**, or **ChatGPT** (OAuth 2.1 + PKCE `S256` auto-discovery is built in).

### Common CLI Commands

```text
helix-mcp init [--allow <path>]...
helix-mcp allow <path>
helix-mcp disallow <path-or-slug>
helix-mcp projects
helix-mcp token [--rotate]
helix-mcp revoke-all
helix-mcp serve [--port 39400] [--tunnel relay|custom-worker|devtunnel|quick|named|off] [--cmd-mode safe|dev|off]
helix-mcp setup-domain <hostname> [tunnel-name]
helix-mcp status
helix-mcp version
```

---

## 14 MCP Tools Reference

All schemas are strictly typed for Google Gemini Developer Mode, Claude, and ChatGPT (no `anyOf`/`oneOf` schema ambiguity):

| Tool | Description |
| :--- | :--- |
| `list_projects` | Lists all whitelisted project directories and currently open VS Code workspace info. |
| `get_active_editor` | Inspects local VS Code / Antigravity workspace state to detect the active folder & open tabs (read-only, zero extension). |
| `get_workspace_info` | Returns project metadata, git repository status, command mode, and top-level directory entries. |
| `list_directory` | Lists files and subdirectories inside a whitelisted project (hidden/sensitive files excluded). |
| `search_files` | Searches project files by text or regex while skipping `.git`, `node_modules`, build artifacts, and secrets. |
| `read_file` | Reads UTF-8 project files (up to 1 MB) with optional `start_line` / `end_line` slicing. |
| `write_file` | Creates or overwrites a jailed file (up to 4 MB) after saving an atomic undo backup. |
| `edit_file` | Performs exact search-and-replace edits on a jailed file with automatic pre-edit backup. |
| `delete_file` | Deletes a jailed file safely after recording an undo snapshot. |
| `undo_last_edit` | Restores a modified or deleted file from the 30-step atomic backup stack. |
| `git_status` | Returns clean branch and working-tree status inside a whitelisted project. |
| `git_diff` | Shows staged or unstaged diffs with automatic secret redaction. |
| `git_log` | Displays recent commit history without exposing shell execution. |
| `run_command` | Runs allowlisted build/test commands with timeouts and secret redaction (`safe`, `dev`, or `off`). |

---

## Security Model

1. **Symlink-Safe Realpath Jail:** Every file path is resolved via `filepath.EvalSymlinks` and verified to stay strictly inside a whitelisted project root.
2. **Hard Sensitive-File Firewall:** `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.jks`, `*.keystore`, `~/.ssh/*`, `.git/config`, and credential files are blocked from reads, writes, searches, and listings.
3. **Secret Redaction & No Query Tokens:** Command output and errors scrub leaked Bearer tokens, AWS keys, and private keys; tokens in URL query parameters are rejected (`Authorization: Bearer` header only).
4. **30-Step Atomic Undo Backup:** Every `write_file`, `edit_file`, and `delete_file` operation captures a snapshot under `~/.helix-mcp/backups/` (or `%USERPROFILE%\.helix-mcp\backups\`) before touching disk.
5. **OAuth 2.1 + PKCE (`S256`):** Supports RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, Dynamic Client Registration, and prefix-aware relay paths (`/u/<handle>/...`).
6. **Loopback-Only Dashboard Firewall:** The local Web UI (`127.0.0.1`) rejects any request arriving with `Cf-Ray`, `X-Forwarded-For`, or `X-Helix-Relay` headers, and enforces per-boot CSRF tokens + `Sec-Fetch-Site: same-origin`.
7. **Zero-Storage Cloud Relay:** The Cloudflare Worker relay never stores user source code, file contents, or `hx_...` Master Tokens — only a SHA-256 hash of each handle's relay secret in Durable Object SQLite (`owner` table) to prevent handle hijacking.

---

## Self-Hosting the Cloudflare Worker Relay

Deploy your own private relay on Cloudflare's **Free Plan** in under 60 seconds:

### Option 1: 1-Click GitHub Integration
1. Click **Deploy to Cloudflare** at the top of this README, or open **Cloudflare Dashboard -> Workers & Pages -> Create -> Workers -> Import a repository**.
2. Set **Root directory** to `cloudflare-worker`.
3. Deploy (`wrangler.toml` uses `new_sqlite_classes = ["TunnelHub"]`, which is 100% compatible with the Cloudflare Workers Free Plan and WebSocket Hibernation API).

### Option 2: Wrangler CLI
```bash
cd cloudflare-worker
npm install
npx wrangler login
npm run deploy
```

See [cloudflare-worker/README.md](cloudflare-worker/README.md) for detailed instructions and health verification.

---

## Building from Source & Running Tests

Requires **Go 1.27+**:

```bash
go vet ./...
go test -race -v ./...

# Cross-compile static binaries (0 CGO)
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags="-s -w" -trimpath -o bin/helix-mcp-linux-amd64 ./cmd/helix-mcp
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -ldflags="-s -w" -trimpath -o bin/helix-mcp-linux-arm64 ./cmd/helix-mcp
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -trimpath -o bin/helix-mcp-windows-amd64.exe ./cmd/helix-mcp
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="-s -w" -trimpath -o bin/helix-mcp-darwin-arm64 ./cmd/helix-mcp
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags="-s -w" -trimpath -o bin/helix-mcp-darwin-amd64 ./cmd/helix-mcp
```

---

## License & Attribution

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE).

Developed by **HelixMCP Contributors**.
