# Contributing to HelixMCP

Thank you for contributing to **HelixMCP** — the zero-dependency Pure-Go Universal MCP Bridge for **Claude, ChatGPT, Google Gemini, Cursor, VS Code, and CLI AI agents**!

## Core Engineering Rules

1. **Zero External Go Dependencies (`go.mod`):**
   - The core Go binary (`cmd/` and `internal/`) uses **100% Go standard library only** (`CGO_ENABLED=0`). Do not introduce third-party Go modules into `go.mod`. This eliminates npm/Go supply-chain attacks and keeps the static binary ~10–15 MB across Windows, macOS, and Linux.
2. **Cross-Platform Compatibility:**
   - Every change must compile cleanly across all 5 supported targets:
     - `GOOS=windows GOARCH=amd64`
     - `GOOS=darwin GOARCH=arm64`
     - `GOOS=darwin GOARCH=amd64`
     - `GOOS=linux GOARCH=amd64`
     - `GOOS=linux GOARCH=arm64`
3. **Non-Negotiable Security Invariants:**
   - Never weaken `internal/security/jail.go` realpath/symlink workspace confinement or sensitive-file blocklists (`.env`, SSH keys, keystores, `.git/config`, credentials).
   - Never expose the local dashboard (`internal/ui/dashboard.go`) beyond local loopback (`127.0.0.1` / `::1`), and always reject proxied/relayed requests carrying `X-Helix-Relay`, `Cf-Ray`, `X-Forwarded-For`, or `X-Forwarded-Host`.
   - Store all tokens (`MasterToken`, OAuth grants, relay ownership secrets) as SHA-256 hashes with constant-time verification.

## Running Tests Locally

```bash
go vet ./...
go test -race -v ./...
```

All pull requests must include unit tests and pass `go vet` and `go test -race` on CI.
