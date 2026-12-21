# Security Policy

## Security Model Overview

HelixMCP is designed from day one to eliminate third-party IDE extension supply-chain risks:
- **Zero External Go Dependencies:** Pure Go standard library static binary (`CGO_ENABLED=0`).
- **Strict Realpath Directory Jail:** All file operations verify `filepath.EvalSymlinks` confinement inside explicitly allowed workspace directories.
- **Hard Secret Firewall:** `.env*`, `*.pem`, `*.key`, `*.jks`, `*.keystore`, `export_presets.cfg`, `.ssh/`, `.aws/`, `.git/config`, and credential files are blocked at the binary layer.
- **Loopback-Only Dashboard:** The local control panel (`127.0.0.1:39400`) rejects any tunneled or relayed HTTP request (`403 LOOPBACK_ONLY`) and enforces per-boot CSRF protection.
- **Zero-Storage Relay Worker:** The optional Cloudflare Worker Durable Object relay forwards encrypted MCP JSON-RPC frames over hibernated WebSockets without storing workspace files or Master Tokens.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the **Security** tab of this repository) so we can verify, patch, and credit you responsibly before public disclosure.
