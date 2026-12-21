package relay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"helixmcp/internal/config"
)

const (
	wsGUID             = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSMessageBytes  = 8 * 1024 * 1024 // 8MB
	maxConcurrentReqs  = 16
	keepaliveInterval  = 25 * time.Second
	maxHandshakeBody   = 4096
	defaultDialTimeout = 15 * time.Second
	writeTimeout       = 15 * time.Second
)

// HandshakeError is returned when the relay server rejects the WebSocket upgrade.
type HandshakeError struct {
	Status      int
	Body        string
	HandleTaken bool
}

func (e *HandshakeError) Error() string {
	if e.HandleTaken {
		msg := strings.TrimSpace(e.Body)
		if msg == "" {
			msg = "handle already claimed by another secret"
		}
		return fmt.Sprintf("HANDLE_TAKEN (HTTP %d): %s", e.Status, msg)
	}
	return fmt.Sprintf("relay handshake failed (HTTP %d): %s", e.Status, strings.TrimSpace(e.Body))
}

type relayMessage struct {
	Type     string            `json:"type"`
	ID       string            `json:"id,omitempty"`
	TS       int64             `json:"ts,omitempty"`
	Method   string            `json:"method,omitempty"`
	Path     string            `json:"path,omitempty"`
	RawQuery string            `json:"raw_query,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	BodyB64  string            `json:"body_b64,omitempty"`
	Status   int               `json:"status,omitempty"`
}

// Options configures a pure-Go RFC 6455 WebSocket relay client.
type Options struct {
	RelayURL string
	Handle   string
	Secret   string
	Handler  http.Handler
	OnState  func(state, publicURL, lastErr string)
}

// Client multiplexes HTTP requests received over a single outbound WebSocket
// connection against a local http.Handler.
type Client struct {
	opts Options
}

// NewClient constructs a relay WebSocket client.
func NewClient(opts Options) *Client {
	return &Client{opts: opts}
}

func (c *Client) emit(state, pubURL, lastErr string) {
	if c.opts.OnState != nil {
		c.opts.OnState(state, pubURL, lastErr)
	}
}

// BuildEndpoints computes the HTTP public base URL and WS connect URL from RelayURL & Handle.
func BuildEndpoints(relayURL, handle string) (publicURL, wsConnectURL, proto, hostHeader string, err error) {
	handle = strings.TrimSpace(handle)
	if !config.ValidateRelayHandle(handle) {
		return "", "", "", "", fmt.Errorf("%w: %q", config.ErrInvalidRelayHandle, handle)
	}
	raw := strings.TrimRight(strings.TrimSpace(relayURL), "/")
	if raw == "" {
		raw = config.DefaultRelayURL
	}
	u, perr := url.Parse(raw)
	if perr != nil || u.Host == "" {
		return "", "", "", "", fmt.Errorf("%w: %q", config.ErrInvalidRelayURL, relayURL)
	}

	var httpScheme, wsScheme string
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		httpScheme = "https"
		wsScheme = "wss"
	case "http", "ws":
		hn := strings.ToLower(u.Hostname())
		if hn != "127.0.0.1" && hn != "localhost" && hn != "::1" {
			return "", "", "", "", fmt.Errorf("%w: non-loopback plain HTTP/WS is forbidden", config.ErrInvalidRelayURL)
		}
		httpScheme = "http"
		wsScheme = "ws"
	default:
		return "", "", "", "", fmt.Errorf("%w: unsupported scheme %q", config.ErrInvalidRelayURL, u.Scheme)
	}

	basePath := strings.TrimRight(u.Path, "/")
	publicURL = fmt.Sprintf("%s://%s%s/u/%s", httpScheme, u.Host, basePath, handle)
	wsConnectURL = fmt.Sprintf("%s://%s%s/u/%s/connect", wsScheme, u.Host, basePath, handle)
	return publicURL, wsConnectURL, httpScheme, u.Host, nil
}

// Run maintains the relay connection until ctx is canceled.
// If the server responds 403 (HANDLE_TAKEN), it reports HANDLE_TAKEN and waits
// for ctx cancellation instead of tight-looping.
func (c *Client) Run(ctx context.Context) error {
	if c.opts.Handler == nil {
		return errors.New("relay client requires non-nil http.Handler")
	}
	if strings.TrimSpace(c.opts.Secret) == "" {
		return errors.New("relay client requires non-empty relay secret")
	}
	pubURL, wsURL, proto, hostHeader, err := BuildEndpoints(c.opts.RelayURL, c.opts.Handle)
	if err != nil {
		c.emit("ERROR", "", err.Error())
		return err
	}

	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		c.emit("CONNECTING", pubURL, "")
		connectedAt, connErr := c.runSession(ctx, wsURL, proto, hostHeader, pubURL)
		if ctx.Err() != nil {
			return nil
		}

		var hsErr *HandshakeError
		if errors.As(connErr, &hsErr) && hsErr.HandleTaken {
			log.Printf("[relay] %v", hsErr)
			c.emit("HANDLE_TAKEN", "", hsErr.Error())
			<-ctx.Done()
			return hsErr
		}

		if !connectedAt.IsZero() && time.Since(connectedAt) >= 5*time.Second {
			backoff = 2 * time.Second
		}

		errText := ""
		if connErr != nil {
			errText = connErr.Error()
		}
		c.emit("RECONNECTING", pubURL, errText)
		log.Printf("[relay] disconnected (%s); reconnecting in %s", errText, backoff)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func computeAcceptKey(clientKey string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(clientKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func resolveDoHIP(ctx context.Context, host string) (string, error) {
	if net.ParseIP(host) != nil {
		return host, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hc := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: "cloudflare-dns.com",
				MinVersion: tls.VersionTLS12,
			},
		},
	}
	qURL := "https://1.1.1.1/dns-query?name=" + url.QueryEscape(host) + "&type=A"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, qURL, nil)
	if err != nil {
		return "", err
	}
	req.Host = "cloudflare-dns.com"
	req.Header.Set("Accept", "application/dns-json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&doc); err != nil {
		return "", err
	}
	for _, a := range doc.Answer {
		if a.Type == 1 && net.ParseIP(strings.TrimSpace(a.Data)) != nil {
			return strings.TrimSpace(a.Data), nil
		}
	}
	return "", fmt.Errorf("DoH returned no A record for %s", host)
}

func dialWebSocket(ctx context.Context, wsURL, secret string) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "wss") {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{Timeout: defaultDialTimeout}
	var conn net.Conn
	if strings.EqualFold(u.Scheme, "wss") {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config: &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			// Fallback to DNS-over-HTTPS (1.1.1.1) for ISPs whose router DNS blocks *.workers.dev.
			if dohIP, derr := resolveDoHIP(ctx, host); derr == nil && dohIP != "" {
				conn, err = tlsDialer.DialContext(ctx, "tcp", net.JoinHostPort(dohIP, port))
			}
		}
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, nil, err
	}

	_ = conn.SetDeadline(time.Now().Add(defaultDialTimeout))

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	reqURI := u.RequestURI()
	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	fmt.Fprintf(&reqBuf, "Authorization: Bearer %s\r\n", secret)
	fmt.Fprintf(&reqBuf, "X-Helix-Relay-Secret: %s\r\n", secret)
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReaderSize(conn, 16*1024)
	dummyReq, _ := http.NewRequest(http.MethodGet, wsURL, nil)
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("read handshake response: %w", err)
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxHandshakeBody))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, nil, &HandshakeError{
			Status:      resp.StatusCode,
			Body:        string(bodyBytes),
			HandleTaken: resp.StatusCode == http.StatusForbidden,
		}
	}
	_ = resp.Body.Close()

	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		_ = conn.Close()
		return nil, nil, errors.New("relay handshake missing Upgrade: websocket")
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Connection")), "upgrade") {
		_ = conn.Close()
		return nil, nil, errors.New("relay handshake missing Connection: Upgrade")
	}
	wantAccept := computeAcceptKey(wsKey)
	if gotAccept := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); gotAccept != wantAccept {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("invalid Sec-WebSocket-Accept header")
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

type wsConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	if err := w.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}

	var maskKey [4]byte
	if _, err := rand.Read(maskKey[:]); err != nil {
		return err
	}

	header := make([]byte, 0, 14)
	header = append(header, 0x80|(opcode&0x0F)) // FIN=1

	plen := len(payload)
	switch {
	case plen < 126:
		header = append(header, 0x80|byte(plen))
	case plen <= 0xFFFF:
		header = append(header, 0x80|126, byte(plen>>8), byte(plen))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(plen))
		header = append(header, 0x80|127)
		header = append(header, ext[:]...)
	}
	header = append(header, maskKey[:]...)

	masked := make([]byte, plen)
	for i := 0; i < plen; i++ {
		masked[i] = payload[i] ^ maskKey[i&3]
	}

	if _, err := w.conn.Write(header); err != nil {
		return err
	}
	if plen > 0 {
		if _, err := w.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (w *wsConn) writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.writeFrame(0x1, b)
}

func (w *wsConn) readRawFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(w.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	plen := uint64(hdr[1] & 0x7F)

	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	if plen > maxWSMessageBytes {
		return false, 0, nil, fmt.Errorf("websocket frame too large: %d bytes", plen)
	}

	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(w.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	payload = make([]byte, int(plen))
	if plen > 0 {
		if _, err = io.ReadFull(w.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}
	return fin, opcode, payload, nil
}

func (w *wsConn) readMessage() (byte, []byte, error) {
	var fragOpcode byte
	var fragBuf bytes.Buffer
	inFrag := false

	for {
		fin, opcode, payload, err := w.readRawFrame()
		if err != nil {
			return 0, nil, err
		}

		// Control frames may be interleaved inside fragmented messages (RFC 6455 §5.5).
		switch opcode {
		case 0x8: // close
			_ = w.writeFrame(0x8, nil)
			return 0x8, payload, io.EOF
		case 0x9: // ping -> pong
			pongPayload := payload
			if len(pongPayload) > 125 {
				pongPayload = pongPayload[:125]
			}
			_ = w.writeFrame(0xA, pongPayload)
			continue
		case 0xA: // pong
			continue
		}

		if opcode == 0x0 {
			if !inFrag {
				return 0, nil, errors.New("unexpected websocket continuation frame")
			}
			if fragBuf.Len()+len(payload) > maxWSMessageBytes {
				return 0, nil, errors.New("fragmented websocket message exceeds 8MB limit")
			}
			_, _ = fragBuf.Write(payload)
			if fin {
				return fragOpcode, fragBuf.Bytes(), nil
			}
			continue
		}

		if fin {
			if inFrag {
				return 0, nil, errors.New("unexpected data frame during fragmented message")
			}
			return opcode, payload, nil
		}

		inFrag = true
		fragOpcode = opcode
		fragBuf.Reset()
		_, _ = fragBuf.Write(payload)
	}
}

func (c *Client) runSession(ctx context.Context, wsURL, proto, hostHeader, pubURL string) (time.Time, error) {
	rawConn, br, err := dialWebSocket(ctx, wsURL, c.opts.Secret)
	if err != nil {
		return time.Time{}, err
	}
	wc := &wsConn{conn: rawConn, br: br}
	connectedAt := time.Now()
	c.emit("CONNECTED", pubURL, "")
	log.Printf("[relay] connected: %s/mcp", pubURL)

	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Close socket promptly when context is canceled.
	go func() {
		<-sessionCtx.Done()
		_ = wc.writeFrame(0x8, nil)
		_ = rawConn.Close()
	}()

	// Periodic JSON keepalive.
	go func() {
		t := time.NewTicker(keepaliveInterval)
		defer t.Stop()
		for {
			select {
			case <-sessionCtx.Done():
				return
			case now := <-t.C:
				if err := wc.writeJSON(relayMessage{Type: "ping", TS: now.UnixMilli()}); err != nil {
					cancel()
					return
				}
			}
		}
	}()

	sem := make(chan struct{}, maxConcurrentReqs)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		_ = rawConn.Close()
		wg.Wait()
	}()

	for {
		opcode, data, err := wc.readMessage()
		if err != nil {
			return connectedAt, err
		}
		if opcode != 0x1 {
			continue
		}

		var msg relayMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}

		switch msg.Type {
		case "ping":
			_ = wc.writeJSON(relayMessage{Type: "pong", TS: msg.TS})
		case "pong", "connected", "ack":
			// ignore keepalive acknowledgments
		case "http_req":
			if msg.ID == "" {
				continue
			}
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				go func(m relayMessage) {
					defer wg.Done()
					defer func() { <-sem }()
					res := c.dispatchHTTPReq(sessionCtx, m, proto, hostHeader)
					if werr := wc.writeJSON(res); werr != nil {
						cancel()
					}
				}(msg)
			default:
				_ = wc.writeJSON(relayMessage{
					Type:    "http_res",
					ID:      msg.ID,
					Status:  http.StatusServiceUnavailable,
					Headers: map[string]string{"content-type": "application/json; charset=utf-8"},
					BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"error":"relay_overloaded"}`)),
				})
			}
		}
	}
}

type memResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func newMemResponseWriter() *memResponseWriter {
	return &memResponseWriter{
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (m *memResponseWriter) Header() http.Header { return m.header }
func (m *memResponseWriter) WriteHeader(code int) {
	if code > 0 {
		m.status = code
	}
}
func (m *memResponseWriter) Write(p []byte) (int, error) {
	if m.body.Len()+len(p) > maxWSMessageBytes {
		return 0, errors.New("response body exceeds 8MB relay limit")
	}
	return m.body.Write(p)
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailers", "transfer-encoding", "upgrade", "content-length":
		return true
	default:
		return false
	}
}

func (c *Client) dispatchHTTPReq(ctx context.Context, msg relayMessage, proto, hostHeader string) relayMessage {
	method := strings.ToUpper(strings.TrimSpace(msg.Method))
	if method == "" {
		method = http.MethodGet
	}
	p := msg.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	target := p
	if msg.RawQuery != "" {
		target += "?" + msg.RawQuery
	}

	var bodyBytes []byte
	if msg.BodyB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(msg.BodyB64)
		if err != nil {
			return relayMessage{
				Type:    "http_res",
				ID:      msg.ID,
				Status:  http.StatusBadRequest,
				Headers: map[string]string{"content-type": "application/json; charset=utf-8"},
				BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"error":"invalid_body_b64"}`)),
			}
		}
		if len(decoded) > maxWSMessageBytes {
			return relayMessage{
				Type:    "http_res",
				ID:      msg.ID,
				Status:  http.StatusRequestEntityTooLarge,
				Headers: map[string]string{"content-type": "application/json; charset=utf-8"},
				BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"error":"request_too_large"}`)),
			}
		}
		bodyBytes = decoded
	}

	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		return relayMessage{
			Type:    "http_res",
			ID:      msg.ID,
			Status:  http.StatusBadRequest,
			Headers: map[string]string{"content-type": "application/json; charset=utf-8"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"error":"invalid_request"}`)),
		}
	}

	for k, v := range msg.Headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || isHopByHopHeader(lk) || lk == "x-helix-relay" || lk == "x-helix-base-path" {
			continue
		}
		if lk == "host" {
			if config.ValidateHostHeader(v) {
				req.Host = strings.TrimSpace(v)
			}
			continue
		}
		req.Header.Set(k, v)
	}

	if req.Host == "" {
		req.Host = hostHeader
	}
	if req.Header.Get("X-Forwarded-Proto") == "" && proto != "" {
		req.Header.Set("X-Forwarded-Proto", proto)
	}
	if req.Header.Get("X-Forwarded-Host") == "" && req.Host != "" {
		req.Header.Set("X-Forwarded-Host", req.Host)
	}

	// Enforce relay firewall & authoritative prefix.
	req.RemoteAddr = "127.0.0.1:0"
	req.Header.Set("X-Helix-Relay", "1")
	req.Header.Set("X-Helix-Base-Path", "/u/"+strings.TrimSpace(c.opts.Handle))

	rw := newMemResponseWriter()
	c.opts.Handler.ServeHTTP(rw, req)

	respHeaders := make(map[string]string, len(rw.header))
	for k, vals := range rw.header {
		if isHopByHopHeader(k) || len(vals) == 0 {
			continue
		}
		respHeaders[k] = strings.Join(vals, ", ")
	}

	return relayMessage{
		Type:    "http_res",
		ID:      msg.ID,
		Status:  rw.status,
		Headers: respHeaders,
		BodyB64: base64.StdEncoding.EncodeToString(rw.body.Bytes()),
	}
}
