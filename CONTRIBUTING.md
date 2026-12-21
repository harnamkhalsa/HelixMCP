# Contributing to HelixMCP

Thank you for contributing to **HelixMCP** — the free, open-source, zero-dependency Pure-Go Universal MCP Bridge for **Google Gemini, ChatGPT, Claude, Cursor, VS Code, and CLI AI agents**!

---

## Quick Fork-to-PR Workflow

1. **Fork & Clone**
   ```bash
   git clone https://github.com/<your-username>/HelixMCP.git
   cd HelixMCP
   ```
2. **Create a Focused Branch**
   ```bash
   git checkout -b feat/short-description
   ```
3. **Make Your Change** (keeping the core Go binary zero-dependency — see rules below) and add unit tests covering both normal and edge cases.
4. **Run Verification Checks**
   ```bash
   go vet ./...
   go test -race -v ./...
   ```
   If you edited `cloudflare-worker/`:
   ```bash
   cd cloudflare-worker && npm run typecheck
   ```
   If you edited `docs/index.html`, verify there are no console errors, broken links, invalid JSON-LD, or mobile overflow at `390x844` and `1440x900`.
5. **Cross-Compile Check** (when modifying Go code or OS-specific files)
   ```bash
   CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./cmd/helix-mcp
   CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/helix-mcp
   CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build ./cmd/helix-mcp
   ```
6. **Open a Pull Request** using `.github/PULL_REQUEST_TEMPLATE.md` explaining what changed, why, and pasting your `go test -race` output.

---

## Repository Architecture Map

```text
HelixMCP/
├── cmd/helix-mcp/          # CLI entrypoint (init, allow, disallow, projects, token, revoke-all, serve, setup-domain, status)
├── internal/
│   ├── config/             # Local config store, whitelisted project roots & VS Code/Antigravity active-tab detection
│   ├── mcp/                # MCP JSON-RPC server, strictly typed schemas & all 14 filesystem/git/exec tools
│   ├── oauth/              # OAuth 2.1 + PKCE (S256), RFC 9728/8414 metadata & dynamic client registration
│   ├── relay/              # Pure-Go WebSocket client connecting to the Cloudflare Worker relay
│   ├── security/           # Symlink-safe realpath jail, .env/SSH/keystore firewall, redaction, 30-step undo & rate limiter
│   ├── tunnel/             # Dev Tunnels, Quick Tunnel (auto-verified cloudflared) & Named Custom Domain orchestration
│   └── ui/                 # Loopback-only (127.0.0.1:39400) dashboard UI, CSRF & proxy-header rejection
├── cloudflare-worker/      # Optional 1-click Free-Plan Cloudflare Worker relay (SQLite Durable Object + WebSocket Hibernation)
├── scripts/                # Linux systemd user unit (helix-mcp.service)
└── docs/                   # GitHub Pages site, Client Setup Guides, FAQ, robots.txt, sitemap.xml, llms.txt & og-card.png
```

---

## Core Engineering Rules

1. **Zero External Go Dependencies (`go.mod`):**
   - The core Go binary (`cmd/` and `internal/`) uses **100% Go 1.27 standard library only** (`CGO_ENABLED=0`). Do not add third-party Go modules to `go.mod`. This eliminates npm/Go supply-chain risk and keeps the static binary ~11 MB across Windows, macOS, and Linux.
2. **Cross-Platform Compatibility:**
   - Every change must compile cleanly across all 5 supported targets:
     - `GOOS=windows GOARCH=amd64`
     - `GOOS=darwin GOARCH=arm64`
     - `GOOS=darwin GOARCH=amd64`
     - `GOOS=linux GOARCH=amd64`
     - `GOOS=linux GOARCH=arm64`
3. **Non-Negotiable Security Invariants:**
   - Never weaken `internal/security/jail.go` realpath/symlink workspace confinement or sensitive-file blocklists (`.env`, SSH keys, keystores, `export_presets.cfg`, `.git/config`, credentials).
   - Never expose the local dashboard (`internal/ui/dashboard.go`) beyond local loopback (`127.0.0.1` / `::1`), and always reject proxied/relayed requests carrying `X-Helix-Relay`, `Cf-Ray`, `X-Forwarded-For`, or `X-Forwarded-Host`.
   - Store all tokens (`MasterToken`, OAuth grants, relay ownership secrets) as SHA-256 hashes with constant-time verification.
   - Keep MCP tool JSON Schemas flat and strictly typed (avoid `anyOf`/`oneOf`) so Gemini, ChatGPT, Claude, Cursor, VS Code, and CLI clients parse them reliably.

---

## Beginner-Friendly `good first issue` Ideas

Looking for a clean first contribution? Pick one of these high-impact areas:

- **Packaging & Installers:** Add automated Homebrew tap/formula, Windows Winget manifest, or Scoop bucket templates.
- **Editor Active-Tab Detectors:** Contribute read-only workspace/tab detection helpers in `internal/config/` for **JetBrains IDEs** (IntelliJ, GoLand, PyCharm, WebStorm) or **Neovim**.
- **Client Guide Improvements:** Add setup cards, CLI snippets, or troubleshooting notes in `docs/index.html` and `README.md` for newly supported MCP clients.
- **MCP Registry Metadata:** Draft clean `server.json` / directory submission manifests pointing to official GitHub Releases and `SHA256SUMS.txt`.
- **Docker Sandbox Runner Docs / Prototype:** Provide safe, opt-in container isolation guides for teams running `run_command` in `dev` mode.
- **LSP Symbol Bridge Design:** Open an RFC issue proposing a lightweight, zero-dependency LSP query tool (`definition`, `references`, `diagnostics`).
- **Additional Unit Tests:** Expand edge-case coverage for Windows path escaping, symlink attacks, or OAuth PKCE error paths.

---

## Security Reports

Please do **not** report vulnerabilities via public issues. Follow [SECURITY.md](SECURITY.md) to submit a private vulnerability report.
