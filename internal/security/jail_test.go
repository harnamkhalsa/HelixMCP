package security

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsSensitivePath(t *testing.T) {
	blocked := []string{
		".env",
		".env.local",
		".env.production",
		"sub/.env",
		"certs/server.pem",
		"priv.key",
		"bundle.p12",
		"cert.pfx",
		"keystores/release.jks",
		"debug.keystore",
		"infra/terraform.tfstate",
		"infra/terraform.tfstate.backup",
		"id_rsa",
		"id_rsa.pub",
		"id_ed25519",
		"client_secret.json",
		"my_secrets_prod.json",
		"credentials.json",
		"aws_credentials",
		"service-account-prod.json",
		"service_account.json",
		".git/config",
		"nested/.git/config",
		".npmrc",
		".pypirc",
		".netrc",
		".ssh/id_ed25519",
		".aws/credentials",
		".helix-mcp/auth.json",
	}
	for _, p := range blocked {
		if !IsSensitivePath(p) {
			t.Errorf("expected sensitive path to be blocked: %s", p)
		}
	}

	allowed := []string{
		".env.example",
		".env.sample",
		".env.template",
		"scripts/main.gd",
		"README.md",
		"internal/config/config.go",
		"config/settings.json",
		"credentials.go",
		"src/user_credentials.ts",
		"app/Http/Controllers/CredentialController.php",
		"pkg/auth/credentials_helper.py",
		"lib/credentials.dart",
		"src/secrets.go",
	}
	for _, p := range allowed {
		if IsSensitivePath(p) {
			t.Errorf("expected non-sensitive path to be allowed: %s", p)
		}
	}
}

func TestTwoTierSensitivePaths(t *testing.T) {
	// Permanent critical system paths MUST stay blocked even when allowEnvFiles=true.
	critical := []string{
		".ssh/id_ed25519",
		".ssh/config",
		".aws/credentials",
		".helix-mcp/auth.json",
		".helix-mcp/master.token",
		".gnupg/secring.gpg",
		".kube/config",
		".ideconnect/token",
		".git/config",
		"sub/.git/credentials",
		"id_rsa",
		"id_rsa.pub",
		"id_ed25519",
		"id_ecdsa",
		"id_dsa",
	}
	for _, p := range critical {
		if !IsCriticalSystemPath(p) {
			t.Errorf("expected IsCriticalSystemPath(%q)=true", p)
		}
		if !IsSensitivePathWithOptions(p, false) {
			t.Errorf("expected %q blocked when allowEnvFiles=false", p)
		}
		if !IsSensitivePathWithOptions(p, true) {
			t.Errorf("expected %q permanently blocked even when allowEnvFiles=true", p)
		}
	}

	// Project env & config secrets are blocked by default, unlocked when allowEnvFiles=true.
	projectSecrets := []string{
		".env",
		".env.local",
		".env.production",
		".npmrc",
		".pypirc",
		".netrc",
		".htpasswd",
		"export_presets.cfg",
		"keystores/release.jks",
		"certs/server.pem",
		"priv.key",
		"bundle.p12",
		"cert.pfx",
		"debug.keystore",
		"infra/terraform.tfstate",
		"infra/terraform.tfstate.backup",
		"service-account-prod.json",
		"service_account.json",
		"client_secret.json",
		"credentials",
		"credentials.json",
		"aws_credentials",
		".credentials",
		"client_credentials.txt",
	}
	for _, p := range projectSecrets {
		if IsCriticalSystemPath(p) {
			t.Errorf("expected project secret %q NOT to be critical system path", p)
		}
		if !IsSensitivePathWithOptions(p, false) {
			t.Errorf("expected %q blocked when allowEnvFiles=false", p)
		}
		if IsSensitivePathWithOptions(p, true) {
			t.Errorf("expected %q unlocked when allowEnvFiles=true", p)
		}
	}

	// ResolveSafePathWithOptions unlocks .env when true, still blocks .ssh and .helix-mcp.
	root := t.TempDir()
	for _, rel := range []string{".env", ".helix-mcp/auth.json", ".ssh/id_rsa", "credentials.go"} {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := ResolveSafePathWithOptions(root, ".env", false); !errors.Is(err, ErrSensitivePath) {
		t.Fatalf("expected .env blocked with allowEnvFiles=false, got %v", err)
	}
	if _, _, _, err := ResolveSafePathWithOptions(root, ".env", true); err != nil {
		t.Fatalf("expected .env allowed with allowEnvFiles=true, got %v", err)
	}
	if _, _, _, err := ResolveSafePathWithOptions(root, "credentials.go", false); err != nil {
		t.Fatalf("expected credentials.go allowed even with allowEnvFiles=false, got %v", err)
	}
	for _, crit := range []string{".helix-mcp/auth.json", ".ssh/id_rsa"} {
		if _, _, _, err := ResolveSafePathWithOptions(root, crit, true); !errors.Is(err, ErrSensitivePath) {
			t.Fatalf("expected %s permanently blocked even with allowEnvFiles=true, got %v", crit, err)
		}
	}

	// GitDiffExcludePathspecsWithOptions(true) must NOT exclude .env, but MUST still exclude .ssh/.aws/.helix-mcp/id_rsa*.
	relaxed := strings.Join(GitDiffExcludePathspecsWithOptions(true), "\n")
	if strings.Contains(relaxed, ".env") {
		t.Fatalf("relaxed git diff pathspecs should not exclude .env: %s", relaxed)
	}
	for _, must := range []string{".ssh/**", ".aws/**", ".helix-mcp/**", "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*"} {
		if !strings.Contains(relaxed, must) {
			t.Fatalf("relaxed git diff pathspecs missing critical exclude %q", must)
		}
	}
	strictList := GitDiffExcludePathspecsWithOptions(false)
	for _, spec := range strictList {
		if spec == ":(exclude,glob)**/*credential*" || spec == ":(exclude,glob)*credential*" {
			t.Fatalf("strict git diff pathspecs must not blanket-exclude %q (would hide credentials.go)", spec)
		}
	}
}

func TestResolveSafePathJail(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secretOutside := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretOutside, []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}
	envInside := filepath.Join(root, ".env")
	if err := os.WriteFile(envInside, []byte("API_KEY=123"), 0o600); err != nil {
		t.Fatal(err)
	}
	okFile := filepath.Join(root, "src", "app.go")
	if err := os.MkdirAll(filepath.Dir(okFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(okFile, []byte("package src\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlinks to outside, dangling outside, dir outside, and inside .env.
	if err := os.Symlink(secretOutside, filepath.Join(root, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "nonexistent.txt"), filepath.Join(root, "dangling.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(envInside, filepath.Join(root, "innocent.txt")); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		path    string
		wantErr error
	}{
		{"valid nested file", "src/app.go", nil},
		{"valid new nested file", "newdir/sub/file.txt", nil},
		{"valid env example", ".env.example", nil},
		{"dot dot traversal", "../../etc/passwd", ErrPathEscape},
		{"inner traversal", "src/../../etc/passwd", ErrPathEscape},
		{"absolute outside", "/etc/passwd", ErrPathEscape},
		{"nul byte", "src/\x00app.go", ErrInvalidPath},
		{"symlink escape file", "escape.txt", ErrPathEscape},
		{"dangling symlink escape", "dangling.txt", ErrPathEscape},
		{"new file through escaped symlink dir", "escdir/new.txt", ErrPathEscape},
		{"symlink to .env", "innocent.txt", ErrSensitivePath},
		{"direct .env", ".env", ErrSensitivePath},
		{"git config", ".git/config", ErrSensitivePath},
		{"keystore", "keystores/release.keystore", ErrSensitivePath},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := ResolveSafePath(root, tc.path)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestRedactSecrets(t *testing.T) {
	in := "tok=hx_0123456789abcdef ghp_1234567890abcdefghij sk-abcdefghijklmnop123 AIzaSyA12345678901234567890 Authorization: Bearer mysecretbearertoken123"
	out := RedactSecrets(in)
	for _, leaked := range []string{
		"hx_0123456789abcdef",
		"ghp_1234567890abcdefghij",
		"sk-abcdefghijklmnop123",
		"AIzaSyA12345678901234567890",
		"mysecretbearertoken123",
	} {
		if strings.Contains(out, leaked) {
			t.Errorf("secret leaked in redacted output: %s -> %s", leaked, out)
		}
	}
	if !strings.Contains(out, "Bearer [REDACTED]") {
		t.Errorf("expected Bearer prefix preserved with [REDACTED]: %s", out)
	}
}

func TestBackupUndoLifecycle(t *testing.T) {
	proj := t.TempDir()
	bkDir := t.TempDir()
	bm, err := NewBackupManager(bkDir, 30)
	if err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(proj, "note.txt")
	// 1. write_file creating new file
	if _, err := bm.RecordBeforeEdit("p", proj, "note.txt", target, "write_file"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 2. edit_file modifying file
	if _, err := bm.RecordBeforeEdit("p", proj, "note.txt", target, "edit_file"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 3. delete_file removing file
	if _, err := bm.RecordBeforeEdit("p", proj, "note.txt", target, "delete_file"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}

	// Undo 1: restore v2
	if _, err := bm.UndoLast("p"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "v2" {
		t.Fatalf("after undo 1 got %q, want v2", got)
	}
	// Undo 2: restore v1
	if _, err := bm.UndoLast("p"); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "v1" {
		t.Fatalf("after undo 2 got %q, want v1", got)
	}
	// Undo 3: remove newly created file
	if _, err := bm.UndoLast("p"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected file removed after undo 3, stat err=%v", err)
	}
}
