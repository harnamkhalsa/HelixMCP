package relay

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeServerFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	hdr := []byte{b0}
	plen := len(payload)
	switch {
	case plen < 126:
		hdr = append(hdr, byte(plen))
	case plen <= 0xFFFF:
		hdr = append(hdr, 126, byte(plen>>8), byte(plen))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(plen))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readClientFrame(br *bufio.Reader) (byte, []byte, bool, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, nil, false, err
	}
	opcode := hdr[0] & 0x0F
	masked := hdr[1]&0x80 != 0
	plen := uint64(hdr[1] & 0x7F)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, false, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return 0, nil, false, err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return 0, nil, false, err
		}
	}
	payload := make([]byte, int(plen))
	if plen > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return 0, nil, false, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
	}
	return opcode, payload, masked, nil
}

func TestWSClientMultiplexingAndFragmentation(t *testing.T) {
	const wantHandle = "jasveer"
	const wantSecret = "secret_0123456789abcdef0123456789abcdef"

	var sawMasked atomic.Bool
	var sawPong atomic.Bool
	resCh := make(chan relayMessage, 4)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/u/"+wantHandle+"/connect" {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+wantSecret || r.Header.Get("X-Helix-Relay-Secret") != wantSecret {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		accept := computeAcceptKey(key)

		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = rw.Flush()

		// Send WS ping control frame.
		_ = writeServerFrame(conn, true, 0x9, []byte("hb"))

		// Send fragmented http_req frame (with interleaved ping!).
		reqPayload, _ := json.Marshal(relayMessage{
			Type:    "http_req",
			ID:      "req-1",
			Method:  http.MethodPost,
			Path:    "/mcp",
			Headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer hx_test"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"hello":"world"}`)),
		})
		mid := len(reqPayload) / 2
		_ = writeServerFrame(conn, false, 0x1, reqPayload[:mid])
		_ = writeServerFrame(conn, true, 0x9, []byte("mid"))
		_ = writeServerFrame(conn, true, 0x0, reqPayload[mid:])

		// Also try hitting dashboard "/" over relay — local handler must see X-Helix-Relay: 1.
		dashReq, _ := json.Marshal(relayMessage{
			Type:   "http_req",
			ID:     "req-dash",
			Method: http.MethodGet,
			Path:   "/",
		})
		_ = writeServerFrame(conn, true, 0x1, dashReq)

		deadline := time.Now().Add(4 * time.Second)
		_ = conn.SetReadDeadline(deadline)
		for len(resCh) < 2 || !sawPong.Load() {
			op, data, masked, rerr := readClientFrame(rw.Reader)
			if rerr != nil {
				return
			}
			if masked {
				sawMasked.Store(true)
			}
			switch op {
			case 0xA:
				sawPong.Store(true)
			case 0x1:
				var m relayMessage
				if json.Unmarshal(data, &m) == nil && m.Type == "http_res" {
					resCh <- m
				}
			}
		}
	}))
	defer ts.Close()

	localHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if r.Header.Get("X-Helix-Relay") != "1" || r.Header.Get("X-Helix-Base-Path") != "/u/"+wantHandle {
				t.Errorf("missing relay headers on /: relay=%q bp=%q", r.Header.Get("X-Helix-Relay"), r.Header.Get("X-Helix-Base-Path"))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"LOOPBACK_ONLY"}`))
			return
		}
		if r.URL.Path == "/mcp" {
			if r.RemoteAddr != "127.0.0.1:0" {
				t.Errorf("expected RemoteAddr 127.0.0.1:0, got %s", r.RemoteAddr)
			}
			if r.Header.Get("X-Helix-Base-Path") != "/u/"+wantHandle {
				t.Errorf("missing X-Helix-Base-Path: %s", r.Header.Get("X-Helix-Base-Path"))
			}
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"echo":` + string(b) + `}`))
		}
	})

	var states []string
	var stMu sync.Mutex
	client := NewClient(Options{
		RelayURL: ts.URL,
		Handle:   wantHandle,
		Secret:   wantSecret,
		Handler:  localHandler,
		OnState: func(state, pubURL, lastErr string) {
			stMu.Lock()
			states = append(states, state)
			stMu.Unlock()
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = client.Run(ctx)
	}()

	got := make(map[string]relayMessage)
	for len(got) < 2 {
		select {
		case m := <-resCh:
			got[m.ID] = m
		case <-ctx.Done():
			t.Fatalf("timed out waiting for http_res, got=%v", got)
		}
	}
	cancel()
	<-done

	if !sawMasked.Load() {
		t.Fatalf("outbound client frames MUST be masked per RFC 6455")
	}
	if !sawPong.Load() {
		t.Fatalf("client did not reply Pong to server Ping")
	}

	m1 := got["req-1"]
	if m1.Status != http.StatusOK {
		t.Fatalf("req-1 status=%d", m1.Status)
	}
	b1, _ := base64.StdEncoding.DecodeString(m1.BodyB64)
	if !strings.Contains(string(b1), `"hello":"world"`) {
		t.Fatalf("unexpected req-1 body: %s", string(b1))
	}

	md := got["req-dash"]
	if md.Status != http.StatusForbidden {
		t.Fatalf("expected 403 on relayed dashboard, got %d", md.Status)
	}
}

func TestWSClientHandleTakenNoTightLoop(t *testing.T) {
	var attempts atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Error(w, "handle already claimed", http.StatusForbidden)
	}))
	defer ts.Close()

	stateCh := make(chan string, 5)
	errCh := make(chan string, 5)
	client := NewClient(Options{
		RelayURL: ts.URL,
		Handle:   "taken-handle",
		Secret:   "wrong-secret",
		Handler:  http.NotFoundHandler(),
		OnState: func(state, pubURL, lastErr string) {
			if state == "HANDLE_TAKEN" {
				stateCh <- state
				errCh <- lastErr
			}
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- client.Run(ctx)
	}()

	select {
	case st := <-stateCh:
		if st != "HANDLE_TAKEN" {
			t.Fatalf("expected HANDLE_TAKEN, got %s", st)
		}
		errMsg := <-errCh
		if !strings.Contains(errMsg, "403") {
			t.Fatalf("expected 403 in LastError, got %q", errMsg)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for HANDLE_TAKEN state")
	}

	// Wait briefly to confirm it does NOT tight-loop retries.
	time.Sleep(250 * time.Millisecond)
	cancel()
	<-done

	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected exactly 1 handshake attempt on 403 HANDLE_TAKEN, got %d", got)
	}
}
