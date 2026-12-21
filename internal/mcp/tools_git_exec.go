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
	"strings"
	"time"

	"helixmcp/internal/security"
)

const (
	maxCmdOutputBytes = 256 * 1024 // 256KB
	defaultCmdTimeout = 30 * time.Second
	maxCmdTimeout     = 60 * time.Second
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
	if timeout <= 0 || timeout > maxCmdTimeout {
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
	proj, err := s.resolveProject(lockedSlug, in.Project)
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

func filterSensitiveDiff(diff string) string {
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
			if security.IsSensitivePath(clean) {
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
	proj, err := s.resolveProject(lockedSlug, in.Project)
	if err != nil {
		return nil, "", in.Path, err
	}
	cmdArgs := []string{"git", "diff", "--no-ext-diff", "--no-textconv"}
	if in.Staged {
		cmdArgs = append(cmdArgs, "--cached")
	}
	relPath := "."
	if strings.TrimSpace(in.Path) != "" {
		_, _, relPath, err = security.ResolveSafePath(proj.Path, in.Path)
		if err != nil {
			return nil, proj.Slug, in.Path, err
		}
		cmdArgs = append(cmdArgs, "--", relPath)
	} else {
		cmdArgs = append(cmdArgs, "--", ".")
		cmdArgs = append(cmdArgs, security.GitDiffExcludePathspecs()...)
	}
	out, errOut, code, trunc, err := execWithLimits(ctx, proj.Path, cmdArgs, gitEnv(), 20*time.Second)
	if err != nil {
		return nil, proj.Slug, relPath, err
	}
	out = filterSensitiveDiff(out)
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
	proj, err := s.resolveProject(lockedSlug, in.Project)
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
		_, _, relPath, err = security.ResolveSafePath(proj.Path, in.Path)
		if err != nil {
			return nil, proj.Slug, in.Path, err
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

func validateSafeArgs(args []string) error {
	if len(args) == 0 {
		return errors.New("command args cannot be empty")
	}
	bin := filepath.Base(args[0])
	if bin != args[0] {
		return errors.New("explicit executable paths are blocked in safe mode; use bare command name")
	}
	// Block accessing sensitive files via command arguments (including rev:path syntax).
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if security.IsSensitivePath(a) {
			return security.ErrSensitivePath
		}
		if idx := strings.IndexByte(a, ':'); idx > 0 {
			if security.IsSensitivePath(a[idx+1:]) {
				return security.ErrSensitivePath
			}
		}
	}

	switch bin {
	case "git":
		if len(args) < 2 {
			return errors.New("git requires a read-only subcommand (status, diff, log, branch, show)")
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
		if !allowed[args[1]] {
			return fmt.Errorf("git subcommand %q is blocked in safe mode; run it locally", args[1])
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
			return errors.New("go requires a subcommand (test, build, vet, version)")
		}
		allowed := map[string]bool{"test": true, "build": true, "vet": true, "version": true}
		if !allowed[args[1]] {
			return fmt.Errorf("go subcommand %q is blocked in safe mode; run it locally", args[1])
		}
		for _, a := range args[2:] {
			if strings.HasPrefix(a, "-exec") || strings.HasPrefix(a, "-toolexec") {
				return fmt.Errorf("go flag %q is blocked in safe mode", a)
			}
		}
		return nil

	case "python3":
		if len(args) < 3 || args[1] != "-m" {
			return errors.New("python3 in safe mode only allows: python3 -m (unittest|pytest|py_compile) ...")
		}
		switch args[2] {
		case "unittest", "pytest", "py_compile":
			return nil
		default:
			return fmt.Errorf("python3 module %q is blocked in safe mode; run it locally", args[2])
		}

	case "npm", "pnpm", "yarn":
		if len(args) < 2 {
			return fmt.Errorf("%s requires test or run (lint|typecheck|build)", bin)
		}
		if args[1] == "test" {
			return nil
		}
		if args[1] == "run" && len(args) >= 3 {
			switch args[2] {
			case "lint", "typecheck", "build":
				return nil
			}
		}
		return fmt.Errorf("%s %s is blocked in safe mode; run it locally", bin, strings.Join(args[1:], " "))

	case "cargo":
		if len(args) < 2 || (args[1] != "check" && args[1] != "test") {
			return errors.New("cargo in safe mode only allows: check, test")
		}
		return nil

	case "godot":
		for _, a := range args[1:] {
			if a == "--headless" {
				return nil
			}
		}
		return errors.New("godot in safe mode requires --headless")

	case "flutter":
		if len(args) < 2 || (args[1] != "analyze" && args[1] != "test") {
			return errors.New("flutter in safe mode only allows: analyze, test")
		}
		return nil

	default:
		return fmt.Errorf("command %q is blocked in safe mode. Run destructive or arbitrary commands locally (or restart HelixMCP with --cmd-mode=dev if explicitly needed)", bin)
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
	proj, err := s.resolveProject(lockedSlug, in.Project)
	if err != nil {
		return nil, "", "", err
	}
	cfg, err := s.store.LoadConfig()
	if err != nil {
		return nil, proj.Slug, "", err
	}
	mode := cfg.CmdMode
	if s.cmdModeOverride != "" {
		mode = s.cmdModeOverride
	}
	if mode == "off" {
		return nil, proj.Slug, "", errors.New("run_command is disabled (cmd_mode=off); run commands locally")
	}

	timeout := defaultCmdTimeout
	if in.TimeoutSeconds > 0 {
		timeout = time.Duration(in.TimeoutSeconds) * time.Second
		if timeout > maxCmdTimeout {
			timeout = maxCmdTimeout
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
		if err := validateSafeArgs(execArgs); err != nil {
			return nil, proj.Slug, strings.Join(execArgs, " "), err
		}
		// Never let git diff in run_command expose tracked sensitive files either.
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
				execArgs = append(execArgs, security.GitDiffExcludePathspecs()...)
			}
		}
	} else {
		// dev mode
		if len(in.Args) > 0 {
			execArgs = in.Args
		} else if strings.TrimSpace(in.Command) != "" {
			execArgs = []string{"sh", "-c", in.Command}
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
		out = filterSensitiveDiff(out)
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
