package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"helixmcp/internal/config"
	"helixmcp/internal/mcp"
	"helixmcp/internal/security"
	"helixmcp/internal/tunnel"
	"helixmcp/internal/ui"
)

func main() {
	store, err := config.NewStore(config.DefaultStateDir())
	if err != nil {
		fatalf("init state dir: %v", err)
	}

	// No arguments (e.g. double-clicking helix-mcp.exe): auto-init, open browser, and serve.
	if len(os.Args) < 2 {
		if !store.IsInitialized() {
			if _, _, ierr := store.Init(nil); ierr != nil {
				fatalf("auto-init: %v", ierr)
			}
			_, _ = store.EnsureRelayCreds()
		}
		if err := cmdServe(store, []string{"--open"}); err != nil {
			fatalf("%v", err)
		}
		return
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "init":
		err = cmdInit(store, args)
	case "allow":
		err = cmdAllow(store, args)
	case "disallow":
		err = cmdDisallow(store, args)
	case "projects":
		err = cmdProjects(store)
	case "token":
		err = cmdToken(store, args)
	case "revoke-all":
		err = cmdRevokeAll(store)
	case "serve":
		err = cmdServe(store, args)
	case "ui":
		err = cmdUI(store, args)
	case "setup-domain":
		err = cmdSetupDomain(store, args)
	case "status":
		err = cmdStatus(store)
	case "version", "--version", "-v":
		fmt.Printf("HelixMCP v%s\n", config.Version)
	case "help", "--help", "-h":
		printUsage()
	default:
		printUsage()
		fatalf("unknown command: %s", cmd)
	}

	if err != nil {
		fatalf("%v", err)
	}
}

func printUsage() {
	fmt.Print(`HelixMCP v2.0 — Self-Owned Pure-Go MCP Bridge for Google Gemini Developer Mode

Usage:
  helix-mcp                      Auto-init, launch server, and open Local Web Dashboard
  helix-mcp ui                   Open Local Web Dashboard (starts server if stopped)
  helix-mcp init [--allow <path>]... [--tunnel relay|custom-worker|devtunnel|quick|named|off] [--relay-url <url>] [--handle <name>]
  helix-mcp allow <path>
  helix-mcp disallow <path-or-slug>
  helix-mcp projects
  helix-mcp token [--rotate]
  helix-mcp revoke-all
  helix-mcp serve [--port 39400] [--tunnel relay|custom-worker|devtunnel|quick|named|off] [--relay-url <url>] [--handle <name>] [--hostname mcp.example.com] [--tunnel-name helix-mcp] [--cmd-mode safe|dev|off] [--open]
  helix-mcp setup-domain <hostname> [tunnel-name]
  helix-mcp status
  helix-mcp version
`)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func openBrowser(rawURL string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	default:
		cmd = exec.Command("xdg-open", rawURL)
	}
	_ = cmd.Start()
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func isServerHealthy(port int) bool {
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get(healthURL)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	var payload struct {
		OK bool `json:"ok"`
	}
	return json.NewDecoder(resp.Body).Decode(&payload) == nil && payload.OK
}

func cmdUI(store *config.Store, args []string) error {
	if !store.IsInitialized() {
		if _, _, err := store.Init(nil); err != nil {
			return err
		}
		_, _ = store.EnsureRelayCreds()
	}
	cfg, err := store.LoadRawConfig()
	if err != nil {
		return err
	}
	port := cfg.Port
	if st, serr := store.ReadStatus(); serr == nil && st.Port > 0 {
		port = st.Port
	}
	if port <= 0 {
		port = config.DefaultPort
	}
	if isServerHealthy(port) {
		dashURL := fmt.Sprintf("http://127.0.0.1:%d/", port)
		fmt.Printf("Opening HelixMCP Dashboard: %s\n", dashURL)
		openBrowser(dashURL)
		return nil
	}
	return cmdServe(store, append([]string{"--open"}, args...))
}

func cmdInit(store *config.Store, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	var allows multiFlag
	fs.Var(&allows, "allow", "Project directory to whitelist (repeatable)")
	tunnelMode := fs.String("tunnel", "", "Initial tunnel mode: relay|custom-worker|devtunnel|quick|named|off")
	relayURL := fs.String("relay-url", "", "Relay worker base URL")
	handle := fs.String("handle", "", "Preferred relay handle (e.g. my-dev)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	tok, created, err := store.Init(allows)
	if err != nil {
		return err
	}

	cfg, err := store.LoadRawConfig()
	if err != nil {
		return err
	}
	changed := false
	if *tunnelMode != "" {
		if err := config.ValidateTunnelMode(*tunnelMode); err != nil {
			return err
		}
		cfg.TunnelMode = *tunnelMode
		changed = true
	}
	if *relayURL != "" {
		if !config.ValidateRelayURL(*relayURL) {
			return fmt.Errorf("%w: %q", config.ErrInvalidRelayURL, *relayURL)
		}
		cfg.RelayURL = strings.TrimRight(strings.TrimSpace(*relayURL), "/")
		changed = true
	}
	if *handle != "" {
		if !config.ValidateRelayHandle(*handle) {
			return fmt.Errorf("%w: %q", config.ErrInvalidRelayHandle, *handle)
		}
		cfg.RelayHandle = strings.TrimSpace(*handle)
		changed = true
	}
	if changed {
		if err := store.SaveConfig(cfg); err != nil {
			return err
		}
	}
	if cfg.TunnelMode == "relay" || cfg.TunnelMode == "custom-worker" {
		cfg, err = store.EnsureRelayCreds()
		if err != nil {
			return err
		}
	}

	fmt.Printf("HelixMCP v%s initialized at %s\n", config.Version, store.Dir())
	if created {
		fmt.Printf("Master Token (save securely): %s\n", tok)
	} else {
		fmt.Printf("Master Token unchanged (run 'helix-mcp token' to view or '--rotate' to replace)\n")
	}
	fmt.Printf("Tunnel Mode: %s\n", cfg.TunnelMode)
	fmt.Printf("Whitelisted projects (%d):\n", len(cfg.AllowedProjects))
	for _, p := range cfg.AllowedProjects {
		fmt.Printf("  - %s -> %s\n", p.Slug, p.Path)
	}
	return nil
}

func cmdAllow(store *config.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: helix-mcp allow <path>")
	}
	p, err := store.AddProject(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("Allowed project: %s -> %s\n", p.Slug, p.Path)
	return nil
}

func cmdDisallow(store *config.Store, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: helix-mcp disallow <path-or-slug>")
	}
	p, err := store.RemoveProject(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("Removed project: %s -> %s\n", p.Slug, p.Path)
	return nil
}

func cmdProjects(store *config.Store) error {
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}
	if len(cfg.AllowedProjects) == 0 {
		fmt.Println("No whitelisted projects. Use 'helix-mcp allow <path>'.")
		return nil
	}
	for _, p := range cfg.AllowedProjects {
		fmt.Printf("%s\t%s\n", p.Slug, p.Path)
	}
	return nil
}

func cmdToken(store *config.Store, args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	rotate := fs.Bool("rotate", false, "Rotate Master Token and revoke all OAuth grants")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rotate {
		tok, revoked, err := store.RotateMasterToken()
		if err != nil {
			return err
		}
		fmt.Printf("Rotated Master Token (revoked %d active OAuth grant(s)):\n%s\n", revoked, tok)
		return nil
	}
	tok, err := store.ReadMasterToken()
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func cmdRevokeAll(store *config.Store) error {
	count, err := store.RevokeAllGrants()
	if err != nil {
		return err
	}
	fmt.Printf("Revoked %d active OAuth grant(s).\n", count)
	return nil
}

func cmdSetupDomain(store *config.Store, args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: helix-mcp setup-domain <hostname> [tunnel-name]")
	}
	hostname := args[0]
	tunnelName := config.DefaultTunnelName
	if len(args) == 2 {
		tunnelName = args[1]
	}
	if err := tunnel.SetupDomain(store, hostname, tunnelName); err != nil {
		return err
	}
	if runtime.GOOS == "linux" {
		_ = exec.Command("systemctl", "--user", "restart", "helix-mcp").Run()
	}
	home, _ := os.UserHomeDir()
	fmt.Printf("Named Cloudflare tunnel configured!\n")
	fmt.Printf("Hostname: https://%s\n", hostname)
	fmt.Printf("MCP Endpoint: https://%s/mcp\n", hostname)
	fmt.Printf("Tunnel config: %s\n", filepath.Join(home, ".cloudflared", "helix-mcp.yml"))
	return nil
}

func cmdServe(store *config.Store, args []string) error {
	cfg, err := store.LoadRawConfig()
	if err != nil {
		return err
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", 0, "Local loopback port (default from config.json or 39400)")
	tunnelMode := fs.String("tunnel", "", "Tunnel mode: relay|custom-worker|devtunnel|quick|named|off")
	relayURL := fs.String("relay-url", "", "Relay worker base URL")
	handle := fs.String("handle", "", "Relay handle")
	hostname := fs.String("hostname", "", "Public hostname for named Cloudflare tunnel")
	tunnelName := fs.String("tunnel-name", "", "Cloudflare named tunnel name")
	cmdMode := fs.String("cmd-mode", "", "run_command mode: safe|dev|off")
	openUI := fs.Bool("open", false, "Open the local dashboard UI in the default browser")
	if err := fs.Parse(args); err != nil {
		return err
	}

	effPort := cfg.Port
	if effPort <= 0 {
		effPort = config.DefaultPort
	}
	if *port > 0 {
		effPort = *port
	}

	effHostname := cfg.CloudflareHostname
	if *hostname != "" {
		if !config.ValidateHostname(*hostname) {
			return fmt.Errorf("%w: %q", config.ErrInvalidHostname, *hostname)
		}
		effHostname = *hostname
	}

	effTunnelName := cfg.TunnelName
	if effTunnelName == "" {
		effTunnelName = config.DefaultTunnelName
	}
	if *tunnelName != "" {
		effTunnelName = *tunnelName
	}

	effTunnelMode := cfg.TunnelMode
	if *tunnelMode != "" {
		effTunnelMode = *tunnelMode
	} else if effHostname != "" && effTunnelMode == "" {
		effTunnelMode = "named"
	} else if effTunnelMode == "" {
		effTunnelMode = config.DefaultTunnelMode
	}
	if err := config.ValidateTunnelMode(effTunnelMode); err != nil {
		return err
	}
	if effTunnelMode == "named" && effHostname == "" {
		return errors.New("tunnel mode 'named' requires --hostname or cloudflare_hostname in config.json")
	}

	effRelayURL := cfg.RelayURL
	if *relayURL != "" {
		if !config.ValidateRelayURL(*relayURL) {
			return fmt.Errorf("%w: %q", config.ErrInvalidRelayURL, *relayURL)
		}
		effRelayURL = strings.TrimRight(strings.TrimSpace(*relayURL), "/")
	}
	effHandle := cfg.RelayHandle
	if *handle != "" {
		if !config.ValidateRelayHandle(*handle) {
			return fmt.Errorf("%w: %q", config.ErrInvalidRelayHandle, *handle)
		}
		effHandle = strings.TrimSpace(*handle)
	}
	effSecret := cfg.RelaySecret
	if effTunnelMode == "relay" || effTunnelMode == "custom-worker" {
		if effRelayURL == "" && effTunnelMode == "relay" {
			effRelayURL = config.DefaultRelayURL
		}
		if effHandle == "" || effSecret == "" {
			ensured, eerr := store.EnsureRelayCreds()
			if eerr != nil {
				return eerr
			}
			if effHandle == "" {
				effHandle = ensured.RelayHandle
			}
			if effSecret == "" {
				effSecret = ensured.RelaySecret
			}
			if effRelayURL == "" {
				effRelayURL = ensured.RelayURL
			}
		}
	}

	effCmdMode := cfg.CmdMode
	cmdModeOverride := ""
	if *cmdMode != "" {
		if err := config.ValidateCmdMode(*cmdMode); err != nil {
			return err
		}
		effCmdMode = *cmdMode
		cmdModeOverride = *cmdMode
	}

	backups, err := security.NewBackupManager(store.BackupsDir(), config.MaxBackups)
	if err != nil {
		return err
	}
	audit := security.NewAuditLogger(store.AuditPath())

	startedAt := time.Now().UTC()
	var statusMu sync.Mutex
	writeStatus := func(snap tunnel.Snapshot) {
		statusMu.Lock()
		defer statusMu.Unlock()
		mcpEP := fmt.Sprintf("http://127.0.0.1:%d/mcp", effPort)
		if snap.PublicURL != "" {
			mcpEP = strings.TrimRight(snap.PublicURL, "/") + "/mcp"
		}
		_ = store.WriteStatus(config.RuntimeStatus{
			PID:         os.Getpid(),
			Port:        effPort,
			PublicURL:   snap.PublicURL,
			MCPEndpoint: mcpEP,
			StartedAt:   startedAt,
			TunnelMode:  snap.Mode,
			TunnelState: snap.State,
			LastError:   snap.LastError,
			RelayHandle: snap.Handle,
			CmdMode:     effCmdMode,
			Version:     config.Version,
		})
	}

	supOpts := tunnel.Options{
		Mode:       effTunnelMode,
		Port:       effPort,
		TunnelName: effTunnelName,
		Hostname:   effHostname,
		RelayURL:   effRelayURL,
		Handle:     effHandle,
		Secret:     effSecret,
		Store:      store,
	}
	sup := tunnel.NewSupervisor(supOpts, writeStatus)
	writeStatus(sup.Snapshot())

	mcpSrv := mcp.NewServer(store, backups, audit, effPort, cmdModeOverride, sup.PublicURL)
	dash, err := ui.NewDashboard(store, sup, effPort)
	if err != nil {
		return err
	}

	rootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ui.CanHandle(r.URL.Path) {
			dash.ServeHTTP(w, r)
			return
		}
		mcpSrv.ServeHTTP(w, r)
	})
	sup.SetHandler(rootHandler)
	dash.SetRootHandler(rootHandler)

	addr := fmt.Sprintf("127.0.0.1:%d", effPort)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           rootHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      75 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16, // 64KB
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sup.Start(ctx)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[helix-mcp] v%s listening on http://%s (tunnel=%s, cmd_mode=%s)", config.Version, addr, effTunnelMode, effCmdMode)
		if lerr := httpSrv.ListenAndServe(); lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
			errCh <- lerr
		}
		close(errCh)
	}()

	if *openUI {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(fmt.Sprintf("http://127.0.0.1:%d/", effPort))
		}()
	}

	select {
	case <-ctx.Done():
		log.Printf("[helix-mcp] shutting down...")
	case lerr := <-errCh:
		sup.Stop()
		return lerr
	}

	sup.Stop()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	return nil
}

func cmdStatus(store *config.Store) error {
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}
	auth, err := store.LoadAuth()
	if err != nil {
		return err
	}
	oauthSt, _ := store.LoadOAuth()

	activeGrants := 0
	for _, g := range auth.Grants {
		if !g.Revoked {
			activeGrants++
		}
	}

	st, stErr := store.ReadStatus()
	port := cfg.Port
	if stErr == nil && st.Port > 0 {
		port = st.Port
	}
	if port <= 0 {
		port = config.DefaultPort
	}

	live := isServerHealthy(port)
	if live {
		fmt.Printf("Status: RUNNING (PID %d, loopback http://127.0.0.1:%d)\n", st.PID, port)
		fmt.Printf("Local Dashboard: http://127.0.0.1:%d/\n", port)
	} else {
		fmt.Printf("Status: STOPPED (last recorded PID %d, port %d)\n", st.PID, port)
	}
	fmt.Printf("Version: %s\n", fallbackStr(st.Version, config.Version))
	fmt.Printf("Tunnel Mode: %s (%s)\n", fallbackStr(st.TunnelMode, cfg.TunnelMode), fallbackStr(st.TunnelState, "UNKNOWN"))
	if st.LastError != "" {
		fmt.Printf("Last Error: %s\n", st.LastError)
	}
	fmt.Printf("Command Mode: %s\n", fallbackStr(st.CmdMode, cfg.CmdMode))
	if st.MCPEndpoint != "" {
		fmt.Printf("Universal MCP Endpoint (Claude/ChatGPT/Gemini/Cursor): %s\n", st.MCPEndpoint)
	} else {
		fmt.Printf("Universal MCP Endpoint: (tunnel not active)\n")
	}
	if !st.StartedAt.IsZero() {
		fmt.Printf("Started At: %s\n", st.StartedAt.Format(time.RFC3339))
	}
	fmt.Printf("OAuth Clients: %d | Active Grants: %d\n", len(oauthSt.Clients), activeGrants)
	fmt.Printf("Exposed Projects (%d):\n", len(cfg.AllowedProjects))
	for _, p := range cfg.AllowedProjects {
		fmt.Printf("  - %s -> %s\n", p.Slug, p.Path)
	}
	return nil
}

func fallbackStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
