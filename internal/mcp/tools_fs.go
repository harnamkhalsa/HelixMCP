package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"helixmcp/internal/config"
	"helixmcp/internal/security"
)

const (
	maxReadFileBytes  = 1 * 1024 * 1024 // 1MB
	maxWriteFileBytes = 4 * 1024 * 1024 // 4MB
	maxListEntries    = 500
	maxSearchMatches  = 200
)

var skipSearchDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"target":       true,
	"dist":         true,
	"__pycache__":  true,
	".venv":        true,
}

func canonicalHomeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("unable to resolve user home directory")
	}
	return security.ResolveProjectRoot(home)
}

func isTildePath(p string) bool {
	return p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`)
}

func expandTilde(p, homeReal string) string {
	if p == "~" {
		return homeReal
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(homeReal, p[2:])
	}
	return p
}

func decorateSensitiveErr(err error, userPath string, allowEnvFiles bool) error {
	if !errors.Is(err, security.ErrSensitivePath) {
		return err
	}
	if security.IsCriticalSystemPath(userPath) {
		return fmt.Errorf("%w: %s is a permanently protected system secret path", security.ErrSensitivePath, userPath)
	}
	if !allowEnvFiles {
		return fmt.Errorf("%w: %s (enable 'Project .env & Config Files' at http://127.0.0.1:39400 to unlock project env/config files; system secrets like .ssh/.aws/.helix-mcp always stay blocked)", security.ErrSensitivePath, userPath)
	}
	return err
}

func (s *Server) requireRead(perms config.PermissionsConfig) error {
	if !perms.AllowRead {
		return permissionError("Read access is disabled by your HelixMCP permissions. Enable 'Read & Search Code' at http://127.0.0.1:39400")
	}
	return nil
}

func (s *Server) requireWrite(perms config.PermissionsConfig) error {
	if !perms.AllowWrite {
		return permissionError("Write/edit access is disabled by your HelixMCP permissions. Enable 'Create & Edit Files' at http://127.0.0.1:39400")
	}
	return nil
}

func (s *Server) requireDelete(perms config.PermissionsConfig) error {
	if !perms.AllowDelete {
		return permissionError("File deletion is disabled by your HelixMCP permissions. Enable 'Delete Files' at http://127.0.0.1:39400")
	}
	return nil
}

func (s *Server) resolveProject(lockedSlug string, requestedSlug string, perms config.PermissionsConfig) (config.ProjectEntry, error) {
	cfg, err := s.store.LoadConfig()
	if err != nil {
		return config.ProjectEntry{}, err
	}
	target := strings.TrimSpace(requestedSlug)
	if lockedSlug != "" {
		if target != "" && target != lockedSlug {
			return config.ProjectEntry{}, fmt.Errorf("endpoint is locked to project %q", lockedSlug)
		}
		target = lockedSlug
	}
	if target == "" {
		if len(cfg.AllowedProjects) > 0 {
			return cfg.AllowedProjects[0], nil
		}
		if lockedSlug == "" && perms.AllowAllFolders {
			homeReal, herr := canonicalHomeDir()
			if herr != nil {
				return config.ProjectEntry{}, herr
			}
			return config.ProjectEntry{Slug: "home", Path: homeReal}, nil
		}
		return config.ProjectEntry{}, errors.New("no projects are whitelisted; run 'helix-mcp allow <path>' or enable 'Any Folder in Home Directory' at http://127.0.0.1:39400")
	}
	for _, p := range cfg.AllowedProjects {
		if p.Slug == target {
			return p, nil
		}
	}
	if lockedSlug == "" && perms.AllowAllFolders {
		homeReal, herr := canonicalHomeDir()
		if herr != nil {
			return config.ProjectEntry{}, herr
		}
		if target == "home" {
			return config.ProjectEntry{Slug: "home", Path: homeReal}, nil
		}
		if filepath.IsAbs(target) || isTildePath(target) {
			expanded := expandTilde(target, homeReal)
			_, absDir, relDir, serr := security.ResolveSafePathWithOptions(homeReal, expanded, perms.AllowEnvFiles)
			if serr != nil {
				return config.ProjectEntry{}, decorateSensitiveErr(serr, target, perms.AllowEnvFiles)
			}
			info, statErr := os.Stat(absDir)
			if statErr != nil || !info.IsDir() {
				return config.ProjectEntry{}, fmt.Errorf("directory not found or not a directory: %s", target)
			}
			slug := "home"
			if relDir != "." {
				slug = config.Slugify(absDir)
			}
			return config.ProjectEntry{Slug: slug, Path: absDir}, nil
		}
	}
	return config.ProjectEntry{}, fmt.Errorf("project %q is not whitelisted (enable 'Any Folder in Home Directory' at http://127.0.0.1:39400 or run 'helix-mcp allow <path>')", target)
}

func (s *Server) resolveTargetPath(proj config.ProjectEntry, lockedSlug, userPath string, perms config.PermissionsConfig) (realRoot, absPath, relPath, usedSlug string, err error) {
	cleaned := strings.TrimSpace(userPath)
	if lockedSlug == "" && perms.AllowAllFolders && (filepath.IsAbs(cleaned) || isTildePath(cleaned)) {
		homeReal, herr := canonicalHomeDir()
		if herr != nil {
			return "", "", "", proj.Slug, herr
		}
		expanded := expandTilde(cleaned, homeReal)
		projReal, perr := security.ResolveProjectRoot(proj.Path)
		if perr == nil && security.IsWithinRoot(projReal, filepath.Clean(expanded)) {
			rr, ap, rp, serr := security.ResolveSafePathWithOptions(proj.Path, expanded, perms.AllowEnvFiles)
			return rr, ap, rp, proj.Slug, decorateSensitiveErr(serr, userPath, perms.AllowEnvFiles)
		}
		rr, ap, rp, serr := security.ResolveSafePathWithOptions(homeReal, expanded, perms.AllowEnvFiles)
		return rr, ap, rp, "home", decorateSensitiveErr(serr, userPath, perms.AllowEnvFiles)
	}
	rr, ap, rp, serr := security.ResolveSafePathWithOptions(proj.Path, userPath, perms.AllowEnvFiles)
	return rr, ap, rp, proj.Slug, decorateSensitiveErr(serr, userPath, perms.AllowEnvFiles)
}

func (s *Server) toolListProjects(lockedSlug string) (any, error) {
	cfg, err := s.store.LoadConfig()
	if err != nil {
		return nil, err
	}
	perms, _ := cfg.EffectivePermissions(s.cmdModeOverride)
	if err := s.requireRead(perms); err != nil {
		return nil, err
	}
	projects := make([]config.ProjectEntry, 0, len(cfg.AllowedProjects)+1)
	hasHome := false
	for _, p := range cfg.AllowedProjects {
		if lockedSlug == "" || p.Slug == lockedSlug {
			projects = append(projects, p)
			if p.Slug == "home" {
				hasHome = true
			}
		}
	}
	if lockedSlug == "" && perms.AllowAllFolders && !hasHome {
		if homeReal, herr := canonicalHomeDir(); herr == nil {
			alreadyListed := false
			for _, p := range projects {
				if p.Path == homeReal {
					alreadyListed = true
					break
				}
			}
			if !alreadyListed {
				projects = append(projects, config.ProjectEntry{Slug: "home", Path: homeReal})
			}
		}
	}
	sensFn := func(rel string) bool { return security.IsSensitivePathWithOptions(rel, perms.AllowEnvFiles) }
	vsc := s.store.InspectVSCodeEditor(sensFn)
	resp := map[string]any{
		"projects": projects,
		"count":    len(projects),
	}
	if vsc.ActiveProjectSlug != "" && (lockedSlug == "" || vsc.ActiveProjectSlug == lockedSlug) {
		resp["vscode_active_window"] = vsc
	}
	return resp, nil
}

func (s *Server) toolGetActiveEditor(lockedSlug string) (any, string, error) {
	_, perms, _ := s.effectiveAccess()
	if err := s.requireRead(perms); err != nil {
		return nil, "", err
	}
	sensFn := func(rel string) bool { return security.IsSensitivePathWithOptions(rel, perms.AllowEnvFiles) }
	vsc := s.store.InspectVSCodeEditor(sensFn)
	if lockedSlug != "" && vsc.ActiveProjectSlug != "" && vsc.ActiveProjectSlug != lockedSlug {
		return map[string]any{
			"note": fmt.Sprintf("Endpoint is locked to %q; active VS Code window is outside this slug.", lockedSlug),
		}, lockedSlug, nil
	}
	return vsc, vsc.ActiveProjectSlug, nil
}

func (s *Server) toolGetWorkspaceInfo(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project string `json:"project"`
	}
	_ = json.Unmarshal(args, &in)
	cfg, err := s.store.LoadConfig()
	if err != nil {
		return nil, "", "", err
	}
	perms, effMode := cfg.EffectivePermissions(s.cmdModeOverride)
	if err := s.requireRead(perms); err != nil {
		return nil, "", "", err
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", "", err
	}
	entries, err := os.ReadDir(proj.Path)
	if err != nil {
		return nil, proj.Slug, "", err
	}
	sensFn := func(rel string) bool { return security.IsSensitivePathWithOptions(rel, perms.AllowEnvFiles) }
	topItems := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if sensFn(name) {
			continue
		}
		if e.IsDir() {
			topItems = append(topItems, name+"/")
		} else {
			topItems = append(topItems, name)
		}
		if len(topItems) >= 60 {
			break
		}
	}
	sort.Strings(topItems)
	_, gitErr := os.Stat(filepath.Join(proj.Path, ".git"))
	out := map[string]any{
		"project":           proj.Slug,
		"root":              proj.Path,
		"is_git_repo":       gitErr == nil,
		"cmd_mode":          effMode,
		"permissions":       perms,
		"top_level_entries": topItems,
	}
	vsc := s.store.InspectVSCodeEditor(sensFn)
	if vsc.ActiveProjectSlug != "" && (lockedSlug == "" || vsc.ActiveProjectSlug == lockedSlug) {
		out["vscode_active_window"] = vsc
	}
	return out, proj.Slug, ".", nil
}

func (s *Server) toolListDirectory(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project string `json:"project"`
		Path    string `json:"path"`
		Depth   int    `json:"depth"`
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
	if in.Depth <= 0 {
		in.Depth = 2
	}
	if in.Depth > 5 {
		in.Depth = 5
	}
	realRoot, absTarget, relTarget, usedSlug, err := s.resolveTargetPath(proj, lockedSlug, in.Path, perms)
	if err != nil {
		return nil, usedSlug, in.Path, err
	}
	info, err := os.Stat(absTarget)
	if err != nil {
		return nil, usedSlug, relTarget, err
	}
	if !info.IsDir() {
		return nil, usedSlug, relTarget, fmt.Errorf("path is not a directory: %s", relTarget)
	}

	type dirEntry struct {
		Path string `json:"path"`
		Type string `json:"type"`
		Size int64  `json:"size,omitempty"`
	}
	var out []dirEntry
	truncated := false

	err = filepath.WalkDir(absTarget, func(curr string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if curr == absTarget {
			return nil
		}
		relFromBase, _ := filepath.Rel(absTarget, curr)
		relFromRoot, _ := filepath.Rel(realRoot, curr)
		slashRoot := filepath.ToSlash(relFromRoot)
		depth := strings.Count(filepath.ToSlash(relFromBase), "/") + 1

		if d.Name() == ".git" || security.IsSensitivePathWithOptions(slashRoot, perms.AllowEnvFiles) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() && depth > in.Depth {
			return filepath.SkipDir
		}
		if len(out) >= maxListEntries {
			truncated = true
			return filepath.SkipAll
		}
		kind := "file"
		var sz int64
		if d.IsDir() {
			kind = "dir"
		} else if d.Type()&os.ModeSymlink != 0 {
			kind = "symlink"
		} else if fi, ferr := d.Info(); ferr == nil {
			sz = fi.Size()
		}
		out = append(out, dirEntry{
			Path: slashRoot,
			Type: kind,
			Size: sz,
		})
		if d.IsDir() && depth == in.Depth {
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil && !errors.Is(err, filepath.SkipAll) {
		return nil, usedSlug, relTarget, err
	}
	return map[string]any{
		"project":   usedSlug,
		"path":      relTarget,
		"entries":   out,
		"truncated": truncated,
	}, usedSlug, relTarget, nil
}

func (s *Server) toolSearchFiles(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project       string `json:"project"`
		Query         string `json:"query"`
		Path          string `json:"path"`
		Glob          string `json:"glob"`
		Regex         bool   `json:"regex"`
		CaseSensitive bool   `json:"case_sensitive"`
		MaxResults    int    `json:"max_results"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, "", "", err
	}
	_, perms, _ := s.effectiveAccess()
	if err := s.requireRead(perms); err != nil {
		return nil, "", in.Path, err
	}
	if in.Query == "" {
		return nil, "", in.Path, errors.New("query is required")
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", in.Path, err
	}
	if in.MaxResults <= 0 {
		in.MaxResults = 50
	}
	if in.MaxResults > maxSearchMatches {
		in.MaxResults = maxSearchMatches
	}
	realRoot, absTarget, relTarget, usedSlug, err := s.resolveTargetPath(proj, lockedSlug, in.Path, perms)
	if err != nil {
		return nil, usedSlug, in.Path, err
	}

	var re *regexp.Regexp
	if in.Regex {
		pat := in.Query
		if !in.CaseSensitive {
			pat = "(?i)" + pat
		}
		re, err = regexp.Compile(pat)
		if err != nil {
			return nil, usedSlug, relTarget, fmt.Errorf("invalid regex: %w", err)
		}
	}
	needle := in.Query
	if !in.CaseSensitive {
		needle = strings.ToLower(needle)
	}

	type matchItem struct {
		Path string `json:"path"`
		Line int    `json:"line"`
		Text string `json:"text"`
	}
	matches := make([]matchItem, 0, min(in.MaxResults, 32))
	truncated := false

	walkErr := filepath.WalkDir(absTarget, func(curr string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(realRoot, curr)
		if rerr != nil {
			return nil
		}
		slashRel := filepath.ToSlash(rel)
		if d.IsDir() {
			if skipSearchDirs[d.Name()] || security.IsSensitivePathWithOptions(slashRel, perms.AllowEnvFiles) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || security.IsSensitivePathWithOptions(slashRel, perms.AllowEnvFiles) {
			return nil
		}
		if in.Glob != "" {
			okBase, _ := path.Match(in.Glob, d.Name())
			okFull, _ := path.Match(in.Glob, slashRel)
			if !okBase && !okFull {
				return nil
			}
		}
		fi, ferr := d.Info()
		if ferr != nil || fi.Size() > maxReadFileBytes {
			return nil
		}
		raw, rerr := os.ReadFile(curr)
		if rerr != nil {
			return nil
		}
		probe := raw
		if len(probe) > 512 {
			probe = probe[:512]
		}
		if bytes.IndexByte(probe, 0) >= 0 {
			return nil
		}

		lines := strings.Split(string(raw), "\n")
		for idx, line := range lines {
			hit := false
			if re != nil {
				hit = re.MatchString(line)
			} else if in.CaseSensitive {
				hit = strings.Contains(line, needle)
			} else {
				hit = strings.Contains(strings.ToLower(line), needle)
			}
			if !hit {
				continue
			}
			snippet := line
			if len(snippet) > 300 {
				snippet = snippet[:300] + "..."
			}
			matches = append(matches, matchItem{
				Path: slashRel,
				Line: idx + 1,
				Text: snippet,
			})
			if len(matches) >= in.MaxResults {
				truncated = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, filepath.SkipAll) {
		return nil, usedSlug, relTarget, walkErr
	}
	return map[string]any{
		"project":   usedSlug,
		"query":     in.Query,
		"matches":   matches,
		"truncated": truncated,
	}, usedSlug, relTarget, nil
}

func (s *Server) toolReadFile(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project   string `json:"project"`
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, "", "", err
	}
	_, perms, _ := s.effectiveAccess()
	if err := s.requireRead(perms); err != nil {
		return nil, "", in.Path, err
	}
	if strings.TrimSpace(in.Path) == "" {
		return nil, "", "", errors.New("path is required")
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", in.Path, err
	}
	_, absPath, relPath, usedSlug, err := s.resolveTargetPath(proj, lockedSlug, in.Path, perms)
	if err != nil {
		return nil, usedSlug, in.Path, err
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, usedSlug, relPath, err
	}
	if !info.Mode().IsRegular() {
		return nil, usedSlug, relPath, security.ErrNotRegularFile
	}
	if info.Size() > maxReadFileBytes && in.StartLine == 0 && in.EndLine == 0 {
		return nil, usedSlug, relPath, fmt.Errorf("file exceeds %d bytes; specify start_line/end_line", maxReadFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, usedSlug, relPath, err
	}
	lines := strings.Split(string(raw), "\n")
	total := len(lines)
	start := 1
	end := total
	if in.StartLine > 0 {
		start = in.StartLine
	}
	if in.EndLine > 0 && in.EndLine < end {
		end = in.EndLine
	}
	if start > total {
		start = total + 1
	}
	if end < start {
		end = start - 1
	}
	truncated := false
	var slice []string
	if start <= end && start >= 1 {
		slice = lines[start-1 : end]
	}
	content := strings.Join(slice, "\n")
	if len(content) > maxReadFileBytes {
		content = content[:maxReadFileBytes]
		truncated = true
	}
	return map[string]any{
		"project":     usedSlug,
		"path":        relPath,
		"start_line":  start,
		"end_line":    end,
		"total_lines": total,
		"truncated":   truncated,
		"content":     content,
	}, usedSlug, relPath, nil
}

func (s *Server) toolWriteFile(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project string `json:"project"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, "", "", err
	}
	_, perms, _ := s.effectiveAccess()
	if err := s.requireWrite(perms); err != nil {
		return nil, "", in.Path, err
	}
	if strings.TrimSpace(in.Path) == "" {
		return nil, "", "", errors.New("path is required")
	}
	if len(in.Content) > maxWriteFileBytes {
		return nil, "", in.Path, fmt.Errorf("content exceeds %d bytes limit", maxWriteFileBytes)
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", in.Path, err
	}
	realRoot, absPath, relPath, usedSlug, err := s.resolveTargetPath(proj, lockedSlug, in.Path, perms)
	if err != nil {
		return nil, usedSlug, in.Path, err
	}
	if relPath == "." {
		return nil, usedSlug, relPath, errors.New("cannot overwrite project root")
	}
	if _, err := s.backups.RecordBeforeEdit(usedSlug, realRoot, relPath, absPath, "write_file"); err != nil {
		return nil, usedSlug, relPath, fmt.Errorf("backup failed: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return nil, usedSlug, relPath, err
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(absPath); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := config.AtomicWriteFile(absPath, []byte(in.Content), mode); err != nil {
		return nil, usedSlug, relPath, err
	}
	return map[string]any{
		"project": usedSlug,
		"path":    relPath,
		"bytes":   len(in.Content),
		"ok":      true,
	}, usedSlug, relPath, nil
}

func (s *Server) toolEditFile(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project    string `json:"project"`
		Path       string `json:"path"`
		OldText    string `json:"old_text"`
		NewText    string `json:"new_text"`
		ReplaceAll bool   `json:"replace_all"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, "", "", err
	}
	_, perms, _ := s.effectiveAccess()
	if err := s.requireWrite(perms); err != nil {
		return nil, "", in.Path, err
	}
	if strings.TrimSpace(in.Path) == "" {
		return nil, "", "", errors.New("path is required")
	}
	if in.OldText == "" {
		return nil, "", in.Path, errors.New("old_text must be non-empty")
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", in.Path, err
	}
	realRoot, absPath, relPath, usedSlug, err := s.resolveTargetPath(proj, lockedSlug, in.Path, perms)
	if err != nil {
		return nil, usedSlug, in.Path, err
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		return nil, usedSlug, relPath, err
	}
	if !fi.Mode().IsRegular() {
		return nil, usedSlug, relPath, security.ErrNotRegularFile
	}
	if fi.Size() > maxWriteFileBytes {
		return nil, usedSlug, relPath, fmt.Errorf("file exceeds %d bytes limit", maxWriteFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, usedSlug, relPath, err
	}
	orig := string(raw)
	count := strings.Count(orig, in.OldText)
	if count == 0 {
		return nil, usedSlug, relPath, errors.New("old_text not found in file")
	}
	if count > 1 && !in.ReplaceAll {
		return nil, usedSlug, relPath, fmt.Errorf("old_text matched %d times; provide more context or set replace_all=true", count)
	}
	var updated string
	if in.ReplaceAll {
		updated = strings.ReplaceAll(orig, in.OldText, in.NewText)
	} else {
		updated = strings.Replace(orig, in.OldText, in.NewText, 1)
	}
	if len(updated) > maxWriteFileBytes {
		return nil, usedSlug, relPath, fmt.Errorf("resulting file exceeds %d bytes limit", maxWriteFileBytes)
	}
	if _, err := s.backups.RecordBeforeEdit(usedSlug, realRoot, relPath, absPath, "edit_file"); err != nil {
		return nil, usedSlug, relPath, fmt.Errorf("backup failed: %w", err)
	}
	if err := config.AtomicWriteFile(absPath, []byte(updated), fi.Mode().Perm()); err != nil {
		return nil, usedSlug, relPath, err
	}
	return map[string]any{
		"project":      usedSlug,
		"path":         relPath,
		"replacements": count,
		"ok":           true,
	}, usedSlug, relPath, nil
}

func (s *Server) toolDeleteFile(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project string `json:"project"`
		Path    string `json:"path"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, "", "", err
	}
	_, perms, _ := s.effectiveAccess()
	if err := s.requireDelete(perms); err != nil {
		return nil, "", in.Path, err
	}
	if strings.TrimSpace(in.Path) == "" {
		return nil, "", "", errors.New("path is required")
	}
	proj, err := s.resolveProject(lockedSlug, in.Project, perms)
	if err != nil {
		return nil, "", in.Path, err
	}
	realRoot, absPath, relPath, usedSlug, err := s.resolveTargetPath(proj, lockedSlug, in.Path, perms)
	if err != nil {
		return nil, usedSlug, in.Path, err
	}
	if relPath == "." {
		return nil, usedSlug, relPath, errors.New("cannot delete project root")
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		return nil, usedSlug, relPath, err
	}
	if !fi.Mode().IsRegular() {
		return nil, usedSlug, relPath, errors.New("delete_file only deletes regular files, not directories")
	}
	if _, err := s.backups.RecordBeforeEdit(usedSlug, realRoot, relPath, absPath, "delete_file"); err != nil {
		return nil, usedSlug, relPath, fmt.Errorf("backup failed: %w", err)
	}
	if err := os.Remove(absPath); err != nil {
		return nil, usedSlug, relPath, err
	}
	return map[string]any{
		"project": usedSlug,
		"path":    relPath,
		"deleted": true,
	}, usedSlug, relPath, nil
}

func (s *Server) toolUndoLastEdit(lockedSlug string, args json.RawMessage) (any, string, string, error) {
	var in struct {
		Project string `json:"project"`
	}
	_ = json.Unmarshal(args, &in)
	_, perms, _ := s.effectiveAccess()
	if err := s.requireWrite(perms); err != nil {
		return nil, "", "", err
	}
	filterSlug := strings.TrimSpace(in.Project)
	if lockedSlug != "" {
		if filterSlug != "" && filterSlug != lockedSlug {
			return nil, lockedSlug, "", fmt.Errorf("endpoint is locked to project %q", lockedSlug)
		}
		filterSlug = lockedSlug
	}
	entry, err := s.backups.UndoLast(filterSlug)
	if err != nil {
		return nil, filterSlug, "", err
	}
	action := "restored"
	if !entry.Existed {
		action = "removed_created_file"
	}
	return map[string]any{
		"project":     entry.ProjectSlug,
		"path":        entry.RelPath,
		"undone_op":   entry.Op,
		"undo_action": action,
		"ok":          true,
	}, entry.ProjectSlug, entry.RelPath, nil
}
