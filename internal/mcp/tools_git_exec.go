package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"helixmcp/internal/security"
)

const (
	maxCmdOutputBytes = 256 * 1024 // 256KB
	defaultCmdTimeout = 30 * time.Second
	maxSafeCmdTimeout = 60 * time.Second
	maxDevCmdTimeout  = 300 * time.Second
)

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	remain := l.limit - l.buf.Len()
	if remain <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > remain {
		p = p[:remain]
		l.truncated = true
	}
	_, _ = l.buf.Write(p)
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func execWithLimits(ctx context.Context, dir string, args []string, extraEnv []string, timeout time.Duration) (string, string, int, bool, error) {
	if len(args) == 0 {
		return "", "", -1, false, errors.New("empty command")
	}
	if timeout <= 0 || timeout > maxDevCmdTimeout {
		timeout = defaultCmdTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, args[0], args[1:]...)
	cmd.Dir = dir
	cmd.WaitDelay = 3 * time.Second
	configureProcessGroup(cmd)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}

	stdout := &limitedBuffer{limit: maxCmdOutputBytes}
	stderr := &limitedBuffer{limit: maxCmdOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return security.RedactSecrets(stdout.String()), security.RedactSecrets(stderr.String()), -1, stdout.truncated || stderr.truncated, fmt.Errorf("command timed out after %s", timeout)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			err = nil
		} else {
			return security.RedactSecrets(stdout.String()), security.RedactSecrets(stderr.String()), -1, stdout.truncated || stderr.truncated, err
		}
	}
	return security.RedactSecrets(stdout.String()), security.RedactSecrets(stderr.String()), exitCode, stdout.truncated || stderr.truncated, nil
}

func gitEnv() []string {
	return []string{
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
	}
}

func (s *Server) toolGitStatus(ctx context.Context, lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project string `json:"project"`
	}
	_ = json.Unmarshal(args, &in)
	_, perms, _ := s.effectiveAccess()
	if err := s.requireRead(perms); err != nil {
		return nil, "", "", err
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", "", err
	}
	out, errOut, code, trunc, err := execWithLimits(ctx, proj.Path, []string{"git", "status", "--short", "--branch"}, gitEnv(), 15*time.Second)
	if err != nil {
		return nil, proj.Slug, ".", err
	}
	return map[string]any{
		"project":   proj.Slug,
		"exit_code": code,
		"stdout":    out,
		"stderr":    errOut,
		"truncated": trunc,
	}, proj.Slug, ".", nil
}

func filterSensitiveDiffWithOptions(diff string, allowEnvFiles bool) string {
	if !strings.Contains(diff, "diff --git ") {
		return diff
	}
	sections := strings.Split(diff, "diff --git ")
	var kept strings.Builder
	kept.WriteString(sections[0])
	for _, sec := range sections[1:] {
		nl := strings.IndexByte(sec, '\n')
		header := sec
		if nl >= 0 {
			header = sec[:nl]
		}
		fields := strings.Fields(header)
		blocked := false
		for _, f := range fields {
			clean := strings.TrimPrefix(strings.TrimPrefix(f, "a/"), "b/")
			if security.IsSensitivePathWithOptions(clean, allowEnvFiles) {
				blocked = true
				break
			}
		}
		if !blocked {
			kept.WriteString("diff --git ")
			kept.WriteString(sec)
		}
	}
	return kept.String()
}

func (s *Server) toolGitDiff(ctx context.Context, lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project  string `json:"project"`
		Path     string `json:"path"`
		Staged   bool   `json:"staged"`
		MaxBytes int    `json:"max_bytes"`
	}
	_ = json.Unmarshal(args, &in)
	_, perms, _ := s.effectiveAccess()
	if err := s.requireRead(perms); err != nil {
		return nil, "", in.Path, err
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", in.Path, err
	}
	cmdArgs := []string{"git", "diff", "--no-ext-diff", "--no-textconv"}
	if in.Staged {
		cmdArgs = append(cmdArgs, "--cached")
	}
	relPath := "."
	if strings.TrimSpace(in.Path) != "" {
		_, _, relPath, err = security.ResolveSafePathWithOptions(proj.Path, in.Path, perms.AllowEnvFiles)
		if err != nil {
			return nil, proj.Slug, in.Path, decorateSensitiveErr(err, in.Path, perms.AllowEnvFiles)
		}
		cmdArgs = append(cmdArgs, "--", relPath)
	} else {
		cmdArgs = append(cmdArgs, "--", ".")
		cmdArgs = append(cmdArgs, security.GitDiffExcludePathspecsWithOptions(perms.AllowEnvFiles)...)
	}
	out, errOut, code, trunc, err := execWithLimits(ctx, proj.Path, cmdArgs, gitEnv(), 20*time.Second)
	if err != nil {
		return nil, proj.Slug, relPath, err
	}
	out = filterSensitiveDiffWithOptions(out, perms.AllowEnvFiles)
	if in.MaxBytes > 0 && in.MaxBytes < len(out) {
		out = out[:in.MaxBytes]
		trunc = true
	}
	return map[string]any{
		"project":   proj.Slug,
		"path":      relPath,
		"staged":    in.Staged,
		"exit_code": code,
		"diff":      out,
		"stderr":    errOut,
		"truncated": trunc,
	}, proj.Slug, relPath, nil
}

func (s *Server) toolGitLog(ctx context.Context, lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project string `json:"project"`
		Limit   int    `json:"limit"`
		Path    string `json:"path"`
	}
	_ = json.Unmarshal(args, &in)
	_, perms, _ := s.effectiveAccess()
	if err := s.requireRead(perms); err != nil {
		return nil, "", in.Path, err
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", in.Path, err
	}
	if in.Limit <= 0 {
		in.Limit = 10
	}
	if in.Limit > 50 {
		in.Limit = 50
	}
	cmdArgs := []string{"git", "log", fmt.Sprintf("-n%d", in.Limit), "--stat", "--pretty=format:%h %ad %an <%s>", "--date=short"}
	relPath := "."
	if strings.TrimSpace(in.Path) != "" {
		_, _, relPath, err = security.ResolveSafePathWithOptions(proj.Path, in.Path, perms.AllowEnvFiles)
		if err != nil {
			return nil, proj.Slug, in.Path, decorateSensitiveErr(err, in.Path, perms.AllowEnvFiles)
		}
		cmdArgs = append(cmdArgs, "--", relPath)
	}
	out, errOut, code, trunc, err := execWithLimits(ctx, proj.Path, cmdArgs, gitEnv(), 15*time.Second)
	if err != nil {
		return nil, proj.Slug, relPath, err
	}
	return map[string]any{
		"project":   proj.Slug,
		"limit":     in.Limit,
		"exit_code": code,
		"log":       out,
		"stderr":    errOut,
		"truncated": trunc,
	}, proj.Slug, relPath, nil
}

func parseSafeCommandString(s string) ([]string, error) {
	if strings.ContainsAny(s, ";|&`><\r\n") || strings.Contains(s, "$(") {
		return nil, errors.New("shell chaining/redirection metacharacters are forbidden in safe mode; pass args directly")
	}
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if (r == ' ' || r == '\t') && !inSingle && !inDouble {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if inSingle || inDouble || escaped {
		return nil, errors.New("unterminated quote or escape in command string")
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args, nil
}

func buildDevShellArgs(command string) []string {
	return buildDevShellArgsForOS(runtime.GOOS, command, exec.LookPath)
}

func buildDevShellArgsForOS(goos, command string, lookPath func(string) (string, error)) []string {
	if goos == "windows" {
		if lookPath != nil {
			if _, err := lookPath("powershell.exe"); err == nil {
				return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command}
			}
		}
		return []string{"cmd.exe", "/C", command}
	}
	return []string{"sh", "-c", command}
}

func validateSafeArgs(args []string, allowEnvFiles, allowGitWrite bool) error {
	if len(args) == 0 {
		return errors.New("command args cannot be empty")
	}
	bin := filepath.Base(args[0])
	if bin != args[0] {
		return errors.New("explicit executable paths are blocked in safe mode; use bare command name")
	}
	// Block accessing sensitive files via command arguments (including rev:path syntax).
	skipNextValue := false
	for i, a := range args[1:] {
		if skipNextValue {
			skipNextValue = false
			continue
		}
		if bin == "git" && len(args) >= 2 && args[1] == "commit" && i >= 1 && (a == "-m" || a == "--message") {
			skipNextValue = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if security.IsSensitivePathWithOptions(a, allowEnvFiles) {
			return decorateSensitiveErr(security.ErrSensitivePath, a, allowEnvFiles)
		}
		if idx := strings.IndexByte(a, ':'); idx > 0 {
			if security.IsSensitivePathWithOptions(a[idx+1:], allowEnvFiles) {
				return decorateSensitiveErr(security.ErrSensitivePath, a[idx+1:], allowEnvFiles)
			}
		}
	}

	switch bin {
	case "git":
		if len(args) < 2 {
			return errors.New("git requires a subcommand (status, diff, log, branch, show)")
		}
		allowed := map[string]bool{
			"status":    true,
			"diff":      true,
			"log":       true,
			"branch":    true,
			"show":      true,
			"rev-parse": true,
			"ls-files":  true,
		}
		if allowGitWrite {
			for _, sub := range []string{"add", "commit", "branch", "checkout", "switch", "restore", "stash", "pull", "push", "fetch", "merge", "rebase", "tag"} {
				allowed[sub] = true
			}
		}
		if !allowed[args[1]] {
			return fmt.Errorf("git subcommand %q is blocked in safe mode; enable 'Git Commit, Branch & Push' or 'Full Developer Shell' at http://127.0.0.1:39400", args[1])
		}
		for _, a := range args[2:] {
			low := strings.ToLower(a)
			if low == "-c" || strings.HasPrefix(low, "--exec") || strings.HasPrefix(low, "--ext-diff") ||
				strings.HasPrefix(low, "--textconv") || strings.HasPrefix(low, "--upload-pack") ||
				strings.HasPrefix(low, "--no-index") ||
				strings.HasPrefix(low, "--output") || low == "-o" || low == "-D" || low == "-d" || low == "-f" {
				return fmt.Errorf("git flag %q is blocked in safe mode", a)
			}
			if !strings.HasPrefix(a, "-") && (filepath.IsAbs(a) || a == ".." || strings.HasPrefix(a, "../") || strings.Contains(a, "/../") || strings.HasSuffix(a, "/..")) {
				return fmt.Errorf("git path %q is blocked in safe mode", a)
			}
		}
		return nil

	case "go":
		if len(args) < 2 {
			return errors.New("go requires a subcommand (test, build, vet, version, list, mod)")
		}
		allowed := map[string]bool{"test": true, "build": true, "vet": true, "version": true, "list": true, "mod": true}
		if !allowed[args[1]] {
			return fmt.Errorf("go subcommand %q is blocked in safe mode; switch to 'Full Developer Shell' at http://127.0.0.1:39400", args[1])
		}
		if args[1] == "mod" {
			if len(args) < 3 || (args[2] != "tidy" && args[2] != "verify" && args[2] != "download") {
				return errors.New("go mod in safe mode only allows: tidy, verify, download")
			}
		}
		for _, a := range args[2:] {
			if strings.HasPrefix(a, "-exec") || strings.HasPrefix(a, "-toolexec") {
				return fmt.Errorf("go flag %q is blocked in safe mode", a)
			}
		}
		return nil

	case "pytest":
		return nil

	case "python3", "python":
		if len(args) < 3 || args[1] != "-m" {
			return fmt.Errorf("%s in safe mode only allows: %s -m (unittest|pytest|py_compile|mypy|ruff|black|flake8) ...", bin, bin)
		}
		switch args[2] {
		case "unittest", "pytest", "py_compile", "mypy", "ruff", "black", "flake8":
			return nil
		default:
			return fmt.Errorf("%s module %q is blocked in safe mode; switch to 'Full Developer Shell' at http://127.0.0.1:39400", bin, args[2])
		}

	case "npm", "pnpm", "yarn", "bun":
		if len(args) < 2 {
			return fmt.Errorf("%s requires test, lint, check, typecheck, build, or run", bin)
		}
		switch args[1] {
		case "test", "lint", "check", "typecheck", "build":
			return nil
		case "run":
			if len(args) >= 3 {
				return nil
			}
		}
		return fmt.Errorf("%s %s is blocked in safe mode; switch to 'Full Developer Shell' at http://127.0.0.1:39400", bin, strings.Join(args[1:], " "))

	case "npx":
		if len(args) < 2 {
			return errors.New("npx in safe mode requires one of: tsc, eslint, prettier, vitest, jest, playwright")
		}
		toolIdx := 1
		if args[1] == "--no-install" && len(args) >= 3 {
			toolIdx = 2
		}
		switch args[toolIdx] {
		case "tsc", "eslint", "prettier", "vitest", "jest", "playwright":
			return nil
		default:
			return fmt.Errorf("npx %q is blocked in safe mode; switch to 'Full Developer Shell' at http://127.0.0.1:39400", args[toolIdx])
		}

	case "php":
		if len(args) >= 3 && args[1] == "-l" {
			return nil
		}
		if len(args) >= 3 && args[1] == "artisan" && args[2] == "test" {
			return nil
		}
		return errors.New("php in safe mode only allows: php -l <file> or php artisan test")

	case "composer":
		if len(args) >= 2 && (args[1] == "test" || args[1] == "validate") {
			return nil
		}
		return errors.New("composer in safe mode only allows: test, validate")

	case "dotnet":
		if len(args) < 2 {
			return errors.New("dotnet in safe mode requires: build, test, restore, or format")
		}
		switch args[1] {
		case "build", "test", "restore", "format":
			return nil
		default:
			return fmt.Errorf("dotnet subcommand %q is blocked in safe mode", args[1])
		}

	case "cargo":
		if len(args) < 2 {
			return errors.New("cargo in safe mode only allows: check, test, build, clippy")
		}
		switch args[1] {
		case "check", "test", "build", "clippy":
			return nil
		default:
			return errors.New("cargo in safe mode only allows: check, test, build, clippy")
		}

	case "godot":
		for _, a := range args[1:] {
			if a == "--headless" {
				return nil
			}
		}
		return errors.New("godot in safe mode requires --headless")

	case "flutter", "dart":
		if len(args) < 2 {
			return fmt.Errorf("%s in safe mode only allows: analyze, test, pub, build", bin)
		}
		switch args[1] {
		case "analyze", "test", "pub", "build":
			return nil
		default:
			return fmt.Errorf("%s in safe mode only allows: analyze, test, pub, build", bin)
		}

	case "make":
		if len(args) < 2 {
			return errors.New("make in safe mode only allows: test, check, build, lint")
		}
		switch args[1] {
		case "test", "check", "build", "lint":
		default:
			return fmt.Errorf("make target %q is blocked in safe mode", args[1])
		}
		for _, a := range args[2:] {
			low := strings.ToLower(a)
			if low == "-f" || strings.HasPrefix(low, "--file") || strings.HasPrefix(low, "shell=") {
				return fmt.Errorf("make argument %q is blocked in safe mode", a)
			}
		}
		return nil

	default:
		return fmt.Errorf("command %q is blocked in safe mode. Enable 'Full Developer Shell' at http://127.0.0.1:39400 if explicitly needed", bin)
	}
}

func (s *Server) toolRunCommand(ctx context.Context, lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project        string   `json:"project"`
		Args           []string `json:"args"`
		Command        string   `json:"command"`
		TimeoutSeconds int      `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, "", "", err
	}
	cfg, err := s.store.LoadConfig()
	if err != nil {
		return nil, "", "", err
	}
	perms, mode := cfg.EffectivePermissions(s.cmdModeOverride)
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", "", err
	}
	if mode == "off" {
		return nil, proj.Slug, "", permissionError("run_command is disabled (cmd_mode=off). Enable 'Safe Build & Test' or 'Full Developer Shell' at http://127.0.0.1:39400")
	}

	maxTimeout := maxSafeCmdTimeout
	if mode == "dev" {
		maxTimeout = maxDevCmdTimeout
	}
	timeout := defaultCmdTimeout
	if in.TimeoutSeconds > 0 {
		timeout = time.Duration(in.TimeoutSeconds) * time.Second
		if timeout > maxTimeout {
			timeout = maxTimeout
		}
	}

	var execArgs []string
	if mode == "safe" {
		if len(in.Args) > 0 {
			execArgs = in.Args
		} else if strings.TrimSpace(in.Command) != "" {
			parsed, perr := parseSafeCommandString(in.Command)
			if perr != nil {
				return nil, proj.Slug, in.Command, perr
			}
			execArgs = parsed
		} else {
			return nil, proj.Slug, "", errors.New("provide args array (or command string)")
		}
		if err := validateSafeArgs(execArgs, perms.AllowEnvFiles, perms.AllowGitWrite); err != nil {
			return nil, proj.Slug, strings.Join(execArgs, " "), err
		}
		// Never let git diff in run_command expose sensitive files either.
		if filepath.Base(execArgs[0]) == "git" && len(execArgs) >= 2 && execArgs[1] == "diff" {
			hasDashDash := false
			for _, a := range execArgs {
				if a == "--" {
					hasDashDash = true
					break
				}
			}
			if !hasDashDash {
				execArgs = append(execArgs, "--", ".")
				execArgs = append(execArgs, security.GitDiffExcludePathspecsWithOptions(perms.AllowEnvFiles)...)
			}
		}
	} else {
		// dev mode
		if len(in.Args) > 0 {
			execArgs = in.Args
		} else if strings.TrimSpace(in.Command) != "" {
			execArgs = buildDevShellArgs(in.Command)
		} else {
			return nil, proj.Slug, "", errors.New("provide args array or command string")
		}
	}

	var env []string
	if filepath.Base(execArgs[0]) == "git" {
		env = gitEnv()
	}
	out, errOut, code, trunc, runErr := execWithLimits(ctx, proj.Path, execArgs, env, timeout)
	if mode == "safe" && filepath.Base(execArgs[0]) == "git" && len(execArgs) >= 2 && execArgs[1] == "diff" {
		out = filterSensitiveDiffWithOptions(out, perms.AllowEnvFiles)
	}
	if runErr != nil {
		return nil, proj.Slug, execArgs[0], runErr
	}
	return map[string]any{
		"project":   proj.Slug,
		"cmd_mode":  mode,
		"exit_code": code,
		"stdout":    out,
		"stderr":    errOut,
		"truncated": trunc,
	}, proj.Slug, strings.Join(execArgs, " "), nil
}
