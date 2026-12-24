![HelixMCP v2.2.0 — Connect Local Codebases to Gemini, ChatGPT & Claude in 10 Seconds](docs/og-card.png)

# HelixMCP v2.2.0

**Free, open-source, zero-dependency Pure-Go local MCP server (~11 MB RAM)** connecting local codebases to **Google Gemini**, **ChatGPT**, **Claude**, **Cursor**, **VS Code**, and **CLI AI agents** in 10 seconds — with automatic active tab sync, a Granular Permissions & Pre-Approval Control Center, a permanent hard secret safety floor, 30-step undo backups, and 5 free zero-terminal tunnel modes.

[![Latest Release](https://img.shields.io/github/v/release/harnamkhalsa/HelixMCP?color=10b981&label=release)](https://github.com/harnamkhalsa/HelixMCP/releases/latest)
[![Go 1.27](https://img.shields.io/badge/Go-1.27%20Pure%20Stdlib-00ADD8?logo=go&logoColor=white)](go.mod)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20npm%20%7C%200%20Go-10b981)](#why-helixmcp)
[![License Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-3b82f6)](LICENSE)
[![Official Website](https://img.shields.io/badge/website-harnamkhalsa.github.io%2FHelixMCP-0ea5e9)](https://harnamkhalsa.github.io/HelixMCP/)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/harnamkhalsa/HelixMCP/tree/main/cloudflare-worker)

---

## Why HelixMCP?

| Feature | HelixMCP v2.2.0 | Typical IDE Extensions / Node Bridges |
| :--- | :--- | :--- |
| **Dependencies** | **0 npm / 0 third-party Go packages** (Pure Go 1.27 stdlib) | Hundreds of transitive npm packages |
| **Memory Footprint** | **~11 MB RAM** single static binary | 250–600 MB Node/Electron overhead |
| **IDE Independence** | **Works without any VS Code extension** | Requires IDE plugin installation |
| **Active Editor Sync** | **Auto-detects VS Code / Antigravity active folder & open tabs** | Locked to a single IDE window |
| **Granular Permissions** | **3 presets + 8 live/OAuth pre-approval toggles** | Coarse all-or-nothing prompts |
| **Secret Safety Floor** | **Permanent hard jail** blocking `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.git/config`, keys | Prompt-level rules only |
| **Undo Safety** | **30-step atomic pre-edit backup stack** (`undo_last_edit`) | Manual git recovery |
| **Connectivity** | **5 free tunnel modes** (Cloud Relay, Self-Hosted Worker, Dev Tunnels, Quick Tunnel, Custom Domain) | Local stdio only or paid relays |
| **Private Cloud Relay** | **1-click Cloudflare Worker** (SQLite Durable Object + WebSocket Hibernation) | Not included |

---

## Granular Permissions & Pre-Approval Control Center (New in v2.2.0)

Pre-select exactly what connected AI models (**Gemini**, **ChatGPT**, **Claude**, **Cursor**, **CLI**) are allowed to do — either **live inside the Local Web Dashboard (`http://127.0.0.1:39400/`)** with zero restart OR **up front on the OAuth `Authorize MCP Access` consent screen** when connecting:

### 1-Click Presets
- **`Read-Only`** — Restricts clients to workspace discovery, file reads, search, and read-only git inspection.
- **`Balanced Safe` *(Default)*** — Enables reads, search, guarded edits (with 30-step Undo), and safe build/test commands while keeping destructive/broad options off.
- **`Full Developer Mode`** — 1-click allow everything for full-speed coding, git writes, cross-OS terminal execution, project `.env`/config access, and home-directory browsing.

### 8 Granular Toggles
1. **Read & Search** — Inspect whitelisted workspaces, directory listings, file contents, and regex/text search.
2. **Create & Edit** — Create or edit files protected by the 30-step atomic Undo backup stack.
3. **Delete Files** — Remove files safely after capturing a recoverable Undo snapshot.
4. **Git Write** — Run `add`, `commit`, `branch`, and `push` inside whitelisted repositories.
5. **Terminal Commands** — Choose **`Off`**, **`Safe Build & Test`**, or **`Full Cross-OS Shell`** (PowerShell & POSIX `sh` up to 300s).
6. **Project `.env` & Config Files** — Explicit opt-in toggle when a local coding session needs access to project `.env` or config files.
7. **Any Home Directory Folder** — Opt-in access across folders in your home directory without re-running `init`.
8. **Pre-Approve AI Client Tool Hints** — Advertise pre-approved permissions up front so compatible AI clients skip repetitive confirmation prompts.

> **Permanent Hard Safety Floor:** System secrets (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.helix-mcp`, `.git/config`, and SSH private keys) remain **100% hard-blocked** at the binary firewall layer — even in **Full Developer Mode**.

---

## 5 Free Connection Modes (v2.2.0 Zero-Terminal Experience)

Both `devtunnel` (Mode 3) and `cloudflared` (Modes 4 & 5) are now **auto-downloaded for your OS automatically** with **1-Click GitHub / Microsoft / Cloudflare browser sign-in directly inside the Local Web Dashboard** (`http://127.0.0.1:39400`) — zero manual CLI downloads or terminal commands needed!

| Mode | Login Required? | Example Endpoint | Survives Reboot? | Cost |
| :--- | :--- | :--- | :--- | :--- |
| **1. Helix Cloud Relay (Default)** | No (pick any handle) | `https://helixmcp-relay.harnamkhalsa.workers.dev/u/yourname/mcp` | **Yes (Secret-Locked)** | Free |
| **2. Self-Hosted Worker** | Free Cloudflare account | `https://helixmcp-relay.yourname.workers.dev/u/yourname/mcp` | **Yes (100% Private)** | Free |
| **3. GitHub Dev Tunnels** | 1-click GitHub / Microsoft sign-in in Dashboard (auto-downloads `devtunnel`) | `https://xxxx-39400.inc1.devtunnels.ms/mcp` | **Yes (Permanent)** | Free |
| **4. Cloudflare Quick Tunnel** | No (auto-downloads `cloudflared`) | `https://random-words.trycloudflare.com/mcp` | Changes on restart | Free |
| **5. Custom Cloudflare Domain** | 1-click Cloudflare sign-in in Dashboard (auto-downloads `cloudflared`) | `https://mcp.yourdomain.com/mcp` | **Yes (Permanent)** | Free |

---

## OS-by-OS Zero-Friction Install Guide

### 1-Line Auto-Installer (Recommended)

Verifies SHA-256 against `SHA256SUMS.txt`, clears Gatekeeper/SmartScreen attributes, installs the app shortcut + background service, and opens `http://127.0.0.1:39400/` automatically:

- **Windows 10/11 (PowerShell):**
  ```powershell
  irm https://harnamkhalsa.github.io/HelixMCP/install.ps1 | iex
  ```
- **macOS (Apple Silicon & Intel) and Linux (x64 & ARM64):**
  ```bash
  curl -fsSL https://harnamkhalsa.github.io/HelixMCP/install.sh | sh
  ```

### Direct Static Binaries

Or download the static binary directly for your OS from **[GitHub Releases](https://github.com/harnamkhalsa/HelixMCP/releases/latest)** (every release includes `SHA256SUMS.txt`):

| Platform | Binary |
| :--- | :--- |
| **Windows x64** | [`helix-mcp-windows-amd64.exe`](https://github.com/harnamkhalsa/HelixMCP/releases/latest/download/helix-mcp-windows-amd64.exe) |
| **macOS Apple Silicon (M1–M4)** | [`helix-mcp-darwin-arm64`](https://github.com/harnamkhalsa/HelixMCP/releases/latest/download/helix-mcp-darwin-arm64) |
| **macOS Intel (x86_64)** | [`helix-mcp-darwin-amd64`](https://github.com/harnamkhalsa/HelixMCP/releases/latest/download/helix-mcp-darwin-amd64) |
| **Linux x64** | [`helix-mcp-linux-amd64`](https://github.com/harnamkhalsa/HelixMCP/releases/latest/download/helix-mcp-linux-amd64) |
| **Linux ARM64** | [`helix-mcp-linux-arm64`](https://github.com/harnamkhalsa/HelixMCP/releases/latest/download/helix-mcp-linux-arm64) |

### Windows (PowerShell or Double-Click `.exe`)

- Double-click `helix-mcp-windows-amd64.exe` (or launch from PowerShell below).
- **First-run SmartScreen tip:** Because this is an unsigned open-source binary, if Windows shows *"Windows protected your PC"*, verify the hash against `SHA256SUMS.txt` and click **More info → Run anyway**.

```powershell
# Optional SHA-256 verification
Get-FileHash .\helix-mcp-windows-amd64.exe -Algorithm SHA256

.\helix-mcp-windows-amd64.exe init --allow C:\path\to\your-project
.\helix-mcp-windows-amd64.exe serve
```

### macOS (Apple Silicon & Intel)

- **First-run Gatekeeper tip:** Clear the browser quarantine attribute once before running.

```bash
# Replace arm64 with amd64 on Intel Macs
chmod +x ./helix-mcp-darwin-arm64
xattr -d com.apple.quarantine ./helix-mcp-darwin-arm64

./helix-mcp-darwin-arm64 init --allow /path/to/your-project
./helix-mcp-darwin-arm64 serve
```

### Linux (x64 & ARM64 + Optional systemd User Service)

```bash
# Replace amd64 with arm64 on ARM64 Linux
chmod +x ./helix-mcp-linux-amd64
./helix-mcp-linux-amd64 init --allow /path/to/your-project
./helix-mcp-linux-amd64 serve
```

To keep HelixMCP running automatically on login, install the bundled user unit [`scripts/helix-mcp.service`](scripts/helix-mcp.service):

```bash
install -Dm755 ./helix-mcp-linux-amd64 ~/.local/bin/helix-mcp
install -Dm644 ./scripts/helix-mcp.service ~/.config/systemd/user/helix-mcp.service
systemctl --user daemon-reload
systemctl --user enable --now helix-mcp.service
```

After startup, open your loopback-only dashboard at **`http://127.0.0.1:39400`** to claim a handle (or switch tunnel modes) and copy your **MCP Endpoint URL** and **`hx_...` Master Token**.

---

## Client-by-Client Connection Guide

### 1. Google Gemini Web (`gemini.google.com/devmode`)
1. Open **`https://gemini.google.com/devmode`**.
2. Click **`+ Create new`**.
3. Paste your **MCP Endpoint URL** (e.g. `https://helixmcp-relay.harnamkhalsa.workers.dev/u/yourname/mcp`).
4. **Leave Client ID and Client Secret blank** (OAuth 2.1 + PKCE `S256` auto-discovers).
5. Click **Connect account**, then paste your **Master Token (`hx_...`)** on the authorization prompt.
6. Type **`@HelixMCP`** in Gemini chat to read, search, edit, diff, undo, or run allowlisted tests on local code.

### 2. ChatGPT Web (`chatgpt.com`)
1. Open **`chatgpt.com` → Settings → Connectors**.
2. Click **Create Custom Connector**.
3. Paste your **MCP Endpoint URL** from `http://127.0.0.1:39400`.
4. OAuth 2.1 + PKCE auto-discovers — authorize with your **Master Token (`hx_...`)**.
5. Enable the connector in chat to inspect files, apply edits, and check `git_diff` / `git_status`.

### 3. Claude Web (`claude.ai`)
1. Open **`claude.ai` → Settings → Integrations**.
2. Click **Add Custom Integration**.
3. Paste your **MCP Endpoint URL** from `http://127.0.0.1:39400`.
4. Authorize with your **Master Token (`hx_...`)** via the built-in OAuth flow.

### 4. Cursor & VS Code
1. Open `http://127.0.0.1:39400` and click **`Copy CLI / Cursor JSON`**.
2. Paste into `~/.cursor/mcp.json` (Cursor) or `.vscode/mcp.json` / `settings.json` (VS Code):

```json
{
  "mcpServers": {
    "helixmcp": {
      "url": "http://127.0.0.1:39400/mcp",
      "headers": {
        "Authorization": "Bearer hx_YOUR_TOKEN"
      }
    }
  }
}
```

### 5. Claude Code & Gemini CLI
- **Claude Code:**
  ```bash
  claude mcp add --transport http helixmcp \
    http://127.0.0.1:39400/mcp \
    --header "Authorization: Bearer hx_YOUR_TOKEN"
  ```
- **Gemini CLI:** Paste the JSON block from **`Copy CLI / Cursor JSON`** into your Gemini CLI MCP settings (`mcpServers`).

---

## Common CLI Commands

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

All schemas are strictly typed for Google Gemini Developer Mode, ChatGPT, Claude, Cursor, VS Code, and CLI (no `anyOf`/`oneOf` schema ambiguity):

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
2. **Permanent Hard Safety Floor & Opt-In Firewall:** System secrets (`~/.ssh/*`, `~/.aws/*`, `~/.gnupg/*`, `~/.kube/*`, `~/.helix-mcp/*`, `.git/config`, SSH private keys, `*.pem`, `*.key`, `*.p12`, `*.jks`, `*.keystore`, `export_presets.cfg`) remain **100% hard-blocked** even in `Full Developer Mode`. Project `.env` and config files are blocked by default and require explicit opt-in via the **Project `.env` & Config Files** toggle.
3. **Secret Redaction & No Query Tokens:** Command output and errors scrub leaked Bearer tokens, AWS keys, and private keys; tokens in URL query parameters are rejected (`Authorization: Bearer` header only).
4. **30-Step Atomic Undo Backup:** Every `write_file`, `edit_file`, and `delete_file` operation captures a snapshot under `~/.helix-mcp/backups/` (or `%USERPROFILE%\.helix-mcp\backups\`) before touching disk.
5. **OAuth 2.1 + PKCE (`S256`):** Supports RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server Metadata, Dynamic Client Registration, and prefix-aware relay paths (`/u/<handle>/...`).
6. **Loopback-Only Dashboard Firewall:** The local Web UI (`127.0.0.1`) rejects any request arriving with `Cf-Ray`, `X-Forwarded-For`, `X-Forwarded-Host`, or `X-Helix-Relay` headers, and enforces per-boot CSRF tokens + `Sec-Fetch-Site: same-origin`.
7. **Zero-Storage Cloud Relay:** The Cloudflare Worker relay never stores user source code, file contents, or `hx_...` Master Tokens — only a SHA-256 hash of each handle's relay secret in Durable Object SQLite (`owner` table) to prevent handle hijacking.

See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

---

## Self-Hosting the Cloudflare Worker Relay

Deploy your own private relay on Cloudflare's **Free Plan** in under 60 seconds:

### Option 1: 1-Click GitHub Integration
1. Click **Deploy to Cloudflare** at the top of this README, or open **Cloudflare Dashboard → Workers & Pages → Create → Workers → Import a repository**.
2. Set **Root directory** to `cloudflare-worker`.
3. Deploy (`wrangler.toml` uses `new_sqlite_classes = ["TunnelHub"]`, 100% compatible with the Free Plan and WebSocket Hibernation API).

### Option 2: Wrangler CLI
```bash
cd cloudflare-worker
npm install
npx wrangler login
npm run deploy
```

See [cloudflare-worker/README.md](cloudflare-worker/README.md) for full instructions and `/healthz` verification.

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

## Community Roadmap & How to Contribute

Contributions are warmly welcome! Help us make local AI coding fast, safe, and effortless everywhere. Areas open for PRs and community collaboration:

- **Package Managers:** Homebrew formula/tap (`brew install`), Winget manifest, and Scoop bucket for 1-line installs.
- **Editor Active-Tab Detectors:** Read-only active workspace and tab detection for **JetBrains IDEs** (IntelliJ, GoLand, WebStorm, PyCharm) and **Neovim** (alongside existing VS Code & Antigravity support).
- **LSP Symbol Bridge:** Optional zero-dependency language-server symbol lookup (`go_to_definition`, `find_references`, diagnostics).
- **Docker Sandbox Runner:** Isolated container execution option for `run_command`.
- **MCP Registry Integrations:** Official listings and metadata manifests across public MCP directories and client marketplaces.

Read **[CONTRIBUTING.md](CONTRIBUTING.md)** for the full fork → test → PR walkthrough, architecture map, and beginner-friendly `good first issue` ideas.

---

## License & Attribution

- **Website & Client Guides:** [https://harnamkhalsa.github.io/HelixMCP/](https://harnamkhalsa.github.io/HelixMCP/)
- **LLM Context Index:** [https://harnamkhalsa.github.io/HelixMCP/llms.txt](https://harnamkhalsa.github.io/HelixMCP/llms.txt)
- **License:** **Apache License, Version 2.0** — see [LICENSE](LICENSE).

Developed by **HelixMCP Contributors**.
