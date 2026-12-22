#!/bin/sh
set -eu

# HelixMCP v2.1.0 Official Cross-OS Installer (Linux & macOS)
# Usage: curl -fsSL https://harnamkhalsa.github.io/HelixMCP/install.sh | sh

RELEASE_BASE="https://github.com/harnamkhalsa/HelixMCP/releases/latest/download"
DASHBOARD_URL="http://127.0.0.1:39400/"
INSTALL_DIR="$HOME/.local/bin"
INSTALL_BIN="$INSTALL_DIR/helix-mcp"
DATA_DIR="$HOME/.helix-mcp"

log_step() {
  printf '\033[1;32m==>\033[0m %s\n' "$1"
}

log_info() {
  printf '    %s\n' "$1"
}

log_err() {
  printf '\033[1;31mError:\033[0m %s\n' "$1" >&2
}

fetch_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    if ! curl -fsSL --retry 2 --connect-timeout 12 -o "$dest" "$url"; then
      curl -fsSL --doh-url https://1.1.1.1/dns-query --retry 2 --connect-timeout 15 -o "$dest" "$url"
    fi
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$dest" "$url"
  else
    log_err "Neither curl nor wget is installed. Please install curl and re-run."
    exit 1
  fi
}

compute_sha256() {
  file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print $1}' | tr 'A-F' 'a-f'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print $1}' | tr 'A-F' 'a-f'
  else
    log_err "No SHA-256 verification tool found (need sha256sum or shasum)."
    exit 1
  fi
}

log_step "Detecting operating system and CPU architecture..."
RAW_OS="$(uname -s)"
RAW_ARCH="$(uname -m)"

case "$RAW_OS" in
  Linux)
    OS="linux"
    ;;
  Darwin)
    OS="darwin"
    ;;
  *)
    log_err "Unsupported OS: $RAW_OS. This installer supports Linux and macOS."
    exit 1
    ;;
esac

case "$RAW_ARCH" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    log_err "Unsupported CPU architecture: $RAW_ARCH (supported: amd64, arm64)."
    exit 1
    ;;
esac

ASSET_NAME="helix-mcp-${OS}-${ARCH}"
ASSET_URL="${RELEASE_BASE}/${ASSET_NAME}"
CHECKSUMS_URL="${RELEASE_BASE}/SHA256SUMS.txt"

log_info "Detected platform: ${OS}/${ARCH}"
log_info "Target binary: ${ASSET_NAME}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/helixmcp-install.XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM HUP

TMP_BIN="$TMP_DIR/$ASSET_NAME"
TMP_SUMS="$TMP_DIR/SHA256SUMS.txt"

log_step "Downloading ${ASSET_NAME} and SHA256SUMS.txt..."
fetch_file "$ASSET_URL" "$TMP_BIN"
fetch_file "$CHECKSUMS_URL" "$TMP_SUMS"

log_step "Verifying SHA-256 cryptographic checksum..."
EXPECTED_HASH="$(awk -v target="$ASSET_NAME" '
  {
    name = $2
    sub(/^\*/, "", name)
    sub(/^\.\//, "", name)
    if (name == target) {
      print tolower($1)
      exit
    }
  }
' "$TMP_SUMS")"

if [ -z "$EXPECTED_HASH" ]; then
  log_err "Could not find checksum entry for ${ASSET_NAME} in SHA256SUMS.txt. Aborting."
  exit 1
fi

ACTUAL_HASH="$(compute_sha256 "$TMP_BIN")"
if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
  log_err "SHA-256 checksum mismatch for ${ASSET_NAME}!"
  log_err "Expected: $EXPECTED_HASH"
  log_err "Actual:   $ACTUAL_HASH"
  exit 1
fi

log_info "Checksum verified: $ACTUAL_HASH"

log_step "Installing binary to ${INSTALL_BIN}..."
mkdir -p "$INSTALL_DIR" "$DATA_DIR"
TMP_STAGE="$INSTALL_BIN.tmp.$$"
cp "$TMP_BIN" "$TMP_STAGE"
chmod 0755 "$TMP_STAGE"

if [ "$OS" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$TMP_STAGE" >/dev/null 2>&1 || true
fi

mv -f "$TMP_STAGE" "$INSTALL_BIN"

if [ "$OS" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$INSTALL_BIN" >/dev/null 2>&1 || true
fi

if [ "$OS" = "darwin" ]; then
  PLIST_DIR="$HOME/Library/LaunchAgents"
  PLIST_PATH="$PLIST_DIR/io.github.harnamkhalsa.helix-mcp.plist"
  LOG_PATH="$DATA_DIR/helix-mcp.log"

  log_step "Configuring macOS LaunchAgent (${PLIST_PATH})..."
  mkdir -p "$PLIST_DIR"
  cat >"$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.github.harnamkhalsa.helix-mcp</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_BIN}</string>
    <string>serve</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_PATH}</string>
  <key>StandardErrorPath</key>
  <string>${LOG_PATH}</string>
</dict>
</plist>
EOF

  USER_UID="$(id -u)"
  launchctl bootout "gui/${USER_UID}" "$PLIST_PATH" >/dev/null 2>&1 || launchctl unload "$PLIST_PATH" >/dev/null 2>&1 || true
  if ! launchctl bootstrap "gui/${USER_UID}" "$PLIST_PATH" >/dev/null 2>&1; then
    launchctl load -w "$PLIST_PATH"
  fi

  log_step "Opening Local Dashboard (${DASHBOARD_URL})..."
  sleep 1
  if command -v open >/dev/null 2>&1; then
    open "$DASHBOARD_URL" >/dev/null 2>&1 || true
  fi
else
  ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"
  ICON_PATH="$ICON_DIR/helix-mcp.svg"
  APP_DIR="$HOME/.local/share/applications"
  DESKTOP_PATH="$APP_DIR/helix-mcp.desktop"

  log_step "Installing desktop icon and Applications menu entry..."
  mkdir -p "$ICON_DIR" "$APP_DIR"

  cat >"$ICON_PATH" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="helixGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="100%" stop-color="#3b82f6"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="16" fill="url(#helixGrad)"/>
  <path d="M32 14l16 9.2v18.4L32 50.8 16 41.6V23.2L32 14zm0 18v18.8m16-27.6L32 32l-16-8.8" fill="none" stroke="#ffffff" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
EOF

  cat >"$DESKTOP_PATH" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=HelixMCP
GenericName=Local MCP Bridge
Comment=Pure-Go local MCP server and loopback dashboard
Exec=${INSTALL_BIN} ui
Icon=helix-mcp
Terminal=false
Categories=Development;Utility;
StartupNotify=true
EOF
  chmod 0644 "$ICON_PATH" "$DESKTOP_PATH"

  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
  fi

  if command -v systemctl >/dev/null 2>&1 && systemctl --user list-units >/dev/null 2>&1; then
    SYSTEMD_DIR="$HOME/.config/systemd/user"
    SERVICE_PATH="$SYSTEMD_DIR/helix-mcp.service"
    log_step "Configuring and starting systemd user service (${SERVICE_PATH})..."
    mkdir -p "$SYSTEMD_DIR"
    cat >"$SERVICE_PATH" <<'EOF'
[Unit]
Description=HelixMCP Pure-Go Local MCP Bridge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.local/bin/helix-mcp serve
Restart=on-failure
RestartSec=3
Environment=GOMEMLIMIT=68MiB
Environment=GOGC=45
MemoryHigh=88M
MemoryMax=100M
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now helix-mcp.service
    systemctl --user restart helix-mcp.service
  else
    log_step "Starting HelixMCP background server..."
    LOG_PATH="$DATA_DIR/helix-mcp.log"
    if command -v pkill >/dev/null 2>&1; then
      pkill -x helix-mcp >/dev/null 2>&1 || true
      sleep 1
    fi
    nohup "$INSTALL_BIN" serve >"$LOG_PATH" 2>&1 </dev/null &
  fi

  if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    log_step "Opening Local Dashboard (${DASHBOARD_URL})..."
    sleep 1
    if command -v xdg-open >/dev/null 2>&1; then
      xdg-open "$DASHBOARD_URL" >/dev/null 2>&1 || true
    fi
  fi
fi

log_step "HelixMCP installed successfully!"
log_info "Binary:    ${INSTALL_BIN}"
log_info "Dashboard: ${DASHBOARD_URL}"
case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    log_info "Note: Add ${INSTALL_DIR} to your PATH to run 'helix-mcp' from any shell:"
    log_info "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
