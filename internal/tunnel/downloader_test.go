package tunnel

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDevTunnelAssetMatrix(t *testing.T) {
	cases := []struct {
		goos, goarch string
		wantURL      string
		wantFmt      string
	}{
		{"linux", "amd64", "https://aka.ms/TunnelsCliDownload/linux-x64", "raw"},
		{"linux", "arm64", "https://aka.ms/TunnelsCliDownload/linux-arm64", "raw"},
		{"windows", "amd64", "https://aka.ms/TunnelsCliDownload/win-x64", "raw"},
		{"windows", "arm64", "https://aka.ms/TunnelsCliDownload/win-x64", "raw"},
		{"darwin", "arm64", "https://aka.ms/TunnelsCliDownload/osx-arm64-zip", "zip"},
		{"darwin", "amd64", "https://aka.ms/TunnelsCliDownload/osx-x64-zip", "zip"},
	}
	for _, tc := range cases {
		gotURL, gotFmt, err := devTunnelAsset(tc.goos, tc.goarch)
		if err != nil {
			t.Fatalf("%s/%s unexpected err: %v", tc.goos, tc.goarch, err)
		}
		if gotURL != tc.wantURL || gotFmt != tc.wantFmt {
			t.Fatalf("%s/%s got (%q, %q), want (%q, %q)", tc.goos, tc.goarch, gotURL, gotFmt, tc.wantURL, tc.wantFmt)
		}
	}
	if _, _, err := devTunnelAsset("freebsd", "amd64"); err == nil {
		t.Fatalf("expected error for unsupported OS")
	}
}

func TestCloudflaredAssetMatrix(t *testing.T) {
	cases := []struct {
		goos, goarch string
		wantAsset    string
		wantTGZ      bool
	}{
		{"linux", "amd64", "cloudflared-linux-amd64", false},
		{"linux", "arm64", "cloudflared-linux-arm64", false},
		{"windows", "amd64", "cloudflared-windows-amd64.exe", false},
		{"windows", "arm64", "cloudflared-windows-amd64.exe", false},
		{"darwin", "arm64", "cloudflared-darwin-arm64.tgz", true},
		{"darwin", "amd64", "cloudflared-darwin-amd64.tgz", true},
	}
	for _, tc := range cases {
		gotAsset, gotTGZ, err := cloudflaredAsset(tc.goos, tc.goarch)
		if err != nil {
			t.Fatalf("%s/%s unexpected err: %v", tc.goos, tc.goarch, err)
		}
		if gotAsset != tc.wantAsset || gotTGZ != tc.wantTGZ {
			t.Fatalf("%s/%s got (%q, %v), want (%q, %v)", tc.goos, tc.goarch, gotAsset, gotTGZ, tc.wantAsset, tc.wantTGZ)
		}
	}
	if _, _, err := cloudflaredAsset("plan9", "amd64"); err == nil {
		t.Fatalf("expected error for unsupported OS")
	}
}

func writeTestZip(t *testing.T, entries map[string]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExtractZipBinaryValidAndTraversal(t *testing.T) {
	payload := strings.Repeat("BIN", 500)
	goodZip := writeTestZip(t, map[string]string{
		"pkg/README.txt": "hello",
		"pkg/devtunnel":  payload,
	})
	var out bytes.Buffer
	n, err := extractZipBinary(goodZip, &out, "devtunnel", "devtunnel.exe")
	if err != nil {
		t.Fatalf("valid zip failed: %v", err)
	}
	if n != int64(len(payload)) || out.String() != payload {
		t.Fatalf("unexpected extracted payload: n=%d want=%d", n, len(payload))
	}

	evilZip := writeTestZip(t, map[string]string{
		"../evil":   "pwned",
		"devtunnel": payload,
	})
	out.Reset()
	if _, err := extractZipBinary(evilZip, &out, "devtunnel", "devtunnel.exe"); err == nil {
		t.Fatalf("expected error for zip traversal entry '../evil'")
	}

	evilWinZip := writeTestZip(t, map[string]string{
		`..\evil`: "pwned",
	})
	out.Reset()
	if _, err := extractZipBinary(evilWinZip, &out, "devtunnel", "devtunnel.exe"); err == nil {
		t.Fatalf("expected error for zip traversal entry '..\\evil'")
	}
}

func TestParseDevTunnelDeviceLogin(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		wantURL  string
		wantCode string
	}{
		{
			name:     "github_verbatim",
			line:     "Browse to https://github.com/login/device and enter the code: AD5A-BEF9",
			wantURL:  "https://github.com/login/device",
			wantCode: "AD5A-BEF9",
		},
		{
			name:     "microsoft_verbatim",
			line:     "To sign in, use a web browser to open the page https://login.microsoft.com/device and enter the code IJB2EBCBF to authenticate.",
			wantURL:  "https://login.microsoft.com/device",
			wantCode: "IJB2EBCBF",
		},
		{
			name:     "unrelated_line",
			line:     "Waiting for authentication...",
			wantURL:  "",
			wantCode: "",
		},
	}
	for _, tc := range cases {
		gotURL, gotCode := ParseDevTunnelDeviceLogin(tc.line)
		if gotURL != tc.wantURL || gotCode != tc.wantCode {
			t.Fatalf("%s: got (%q, %q), want (%q, %q)", tc.name, gotURL, gotCode, tc.wantURL, tc.wantCode)
		}
	}
}

func TestParseDoHResponse(t *testing.T) {
	raw := `{"Status":0,"Answer":[{"name":"example.com","type":5,"data":"alias.example.net."},{"name":"alias.example.net","type":1,"data":"203.0.113.42"}]}`
	ips, err := parseDoHResponse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("parseDoHResponse failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != "203.0.113.42" {
		t.Fatalf("unexpected ips: %v", ips)
	}
	if _, err := parseDoHResponse(strings.NewReader(`{"Status":3,"Answer":[]}`)); err == nil {
		t.Fatalf("expected error for NXDOMAIN status")
	}
}

func TestParseDevTunnelURLIgnoresInspectorURL(t *testing.T) {
	if got := ParseDevTunnelURL("Connect via browser: https://c4qx9dgs-39400.inc1.devtunnels.ms, https://c4qx9dgs.inc1.devtunnels.ms:39400"); got != "https://c4qx9dgs-39400.inc1.devtunnels.ms" {
		t.Fatalf("unexpected connect URL: %q", got)
	}
	if got := ParseDevTunnelURL("Inspect network activity: https://c4qx9dgs-39400-inspect.inc1.devtunnels.ms"); got != "" {
		t.Fatalf("expected empty string for -inspect URL, got %q", got)
	}
	if got := ParseDevTunnelURL("https://c4qx9dgs-39400-inspect.inc1.devtunnels.ms"); got != "" {
		t.Fatalf("expected empty string for standalone -inspect URL, got %q", got)
	}
}
