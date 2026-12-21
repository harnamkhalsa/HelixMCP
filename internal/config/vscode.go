package config

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// VSCodeEditorState represents live read-only Visual Studio Code window & open editor tab state.
type VSCodeEditorState struct {
	ActiveProjectSlug string   `json:"active_project_slug,omitempty"`
	ActiveProjectPath string   `json:"active_project_path,omitempty"`
	ActiveFile        string   `json:"active_file,omitempty"`
	OpenFiles         []string `json:"open_files,omitempty"`
}

var escapedFsPathRe = regexp.MustCompile(`\\"fsPath\\":\\"((?:/|[A-Za-z]:\\\\)[^"\\]+)\\"`)
var plainFileURIRe = regexp.MustCompile(`file://(/[A-Za-z0-9._/%+@~:-]+)`)

type wsStorageCandidate struct {
	folderReal string
	stateDB    string
	modTime    time.Time
}

func vscodeUserDirs(home string) []string {
	ideNames := []string{"Code", "Cursor", "Windsurf", "Antigravity", "VSCodium"}
	out := make([]string, 0, len(ideNames))
	switch runtime.GOOS {
	case "darwin":
		for _, n := range ideNames {
			out = append(out, filepath.Join(home, "Library", "Application Support", n, "User"))
		}
	case "windows":
		base := strings.TrimSpace(os.Getenv("APPDATA"))
		if base == "" {
			base = filepath.Join(home, "AppData", "Roaming")
		}
		for _, n := range ideNames {
			out = append(out, filepath.Join(base, n, "User"))
		}
	default:
		for _, n := range ideNames {
			out = append(out, filepath.Join(home, ".config", n, "User"))
		}
	}
	return out
}

func vscodeStoragePaths(home string) []string {
	dirs := vscodeUserDirs(home)
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		out = append(out, filepath.Join(d, "globalStorage", "storage.json"))
	}
	return out
}

func vscodeWorkspaceStorageRoots(home string) []string {
	dirs := vscodeUserDirs(home)
	out := make([]string, 0, len(dirs))
	for _, d := range dirs {
		out = append(out, filepath.Join(d, "workspaceStorage"))
	}
	return out
}

func isSafeHomeProjectDir(homeReal, real string) bool {
	// On Windows, developers frequently store projects on secondary drives (e.g. D:\Projects\App).
	if runtime.GOOS == "windows" {
		vol := strings.ToLower(filepath.VolumeName(real))
		clean := filepath.Clean(real)
		if vol == "" || clean == vol+`\` {
			return false // reject bare drive roots like C:\ or D:\
		}
		low := strings.ToLower(filepath.ToSlash(clean))
		for _, sysPrefix := range []string{"c:/windows", "c:/program files", "c:/programdata"} {
			if low == sysPrefix || strings.HasPrefix(low, sysPrefix+"/") {
				return false
			}
		}
		if strings.EqualFold(vol, filepath.VolumeName(homeReal)) {
			rel, err := filepath.Rel(homeReal, clean)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return false
			}
			for _, seg := range strings.Split(rel, string(filepath.Separator)) {
				if strings.HasPrefix(seg, ".") {
					return false
				}
			}
			return true
		}
		trimmed := strings.TrimPrefix(clean, filepath.VolumeName(clean)+string(filepath.Separator))
		for _, seg := range strings.Split(trimmed, string(filepath.Separator)) {
			if strings.HasPrefix(seg, ".") {
				return false
			}
		}
		return true
	}

	rel, err := filepath.Rel(homeReal, real)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}

func normalizeFileURIPath(p string) string {
	// Convert /C:/Users/... to C:/Users/... on Windows.
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		return p[1:]
	}
	return p
}

func parseFileURIToRealDir(homeReal, rawURI string) (string, bool) {
	rawURI = strings.TrimSpace(rawURI)
	if !strings.HasPrefix(rawURI, "file://") {
		return "", false
	}
	u, err := url.Parse(rawURI)
	if err != nil || u.Path == "" {
		return "", false
	}
	localPath := normalizeFileURIPath(u.Path)
	real, err := resolveProjectDir(localPath)
	if err != nil {
		return "", false
	}
	if !isSafeHomeProjectDir(homeReal, real) {
		return "", false
	}
	return real, true
}

func scanWorkspaceStorageCandidates(homeReal string, roots []string) []wsStorageCandidate {
	var out []wsStorageCandidate
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			dir := filepath.Join(root, e.Name())
			wsJSON := filepath.Join(dir, "workspace.json")
			b, err := os.ReadFile(wsJSON)
			if err != nil {
				continue
			}
			var doc struct {
				Folder string `json:"folder"`
			}
			if json.Unmarshal(b, &doc) != nil || doc.Folder == "" {
				continue
			}
			real, ok := parseFileURIToRealDir(homeReal, doc.Folder)
			if !ok {
				continue
			}
			stateDB := filepath.Join(dir, "state.vscdb")
			mod := time.Time{}
			if fi, serr := os.Stat(stateDB); serr == nil {
				mod = fi.ModTime()
			} else if fi2, serr2 := os.Stat(wsJSON); serr2 == nil {
				mod = fi2.ModTime()
			}
			out = append(out, wsStorageCandidate{
				folderReal: real,
				stateDB:    stateDB,
				modTime:    mod,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].modTime.After(out[j].modTime)
	})
	return out
}

// InspectVSCodeEditor returns the currently active VS Code workspace project and open editor tabs
// using 100% read-only local disk metadata (zero VS Code extension required).
func (s *Store) InspectVSCodeEditor(isSensitive func(rel string) bool) VSCodeEditorState {
	if s.dir != DefaultStateDir() {
		return VSCodeEditorState{}
	}
	cfg, err := s.LoadConfig()
	if err != nil || len(cfg.AllowedProjects) == 0 {
		return VSCodeEditorState{}
	}
	if cfg.AutoVSCode != nil && !*cfg.AutoVSCode {
		return VSCodeEditorState{}
	}

	home, herr := os.UserHomeDir()
	if herr != nil || home == "" {
		return VSCodeEditorState{}
	}
	homeReal := filepath.Clean(home)
	if hr, rerr := filepath.EvalSymlinks(home); rerr == nil {
		homeReal = hr
	}

	cands := scanWorkspaceStorageCandidates(homeReal, vscodeWorkspaceStorageRoots(home))

	// Active project is AllowedProjects[0] when AutoVSCode placed the active window first.
	activeProj := cfg.AllowedProjects[0]
	var stateDB string
	for _, c := range cands {
		if c.folderReal == activeProj.Path {
			stateDB = c.stateDB
			break
		}
	}
	if len(cands) > 0 && time.Since(cands[0].modTime) < 10*time.Minute {
		for _, p := range cfg.AllowedProjects {
			if p.Path == cands[0].folderReal {
				activeProj = p
				stateDB = cands[0].stateDB
				break
			}
		}
	}

	res := VSCodeEditorState{
		ActiveProjectSlug: activeProj.Slug,
		ActiveProjectPath: activeProj.Path,
	}
	if stateDB == "" {
		return res
	}

	raw, err := os.ReadFile(stateDB)
	if err != nil || len(raw) == 0 {
		return res
	}
	if len(raw) > 2*1024*1024 {
		raw = raw[:2*1024*1024]
	}

	seen := make(map[string]bool)
	addRelIfInside := func(absCandidate string) {
		clean := filepath.Clean(absCandidate)
		rel, rerr := filepath.Rel(activeProj.Path, clean)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return
		}
		slashRel := filepath.ToSlash(rel)
		if isSensitive != nil && isSensitive(slashRel) {
			return
		}
		if fi, serr := os.Stat(filepath.Join(activeProj.Path, rel)); serr != nil || fi.IsDir() {
			return
		}
		if !seen[slashRel] {
			seen[slashRel] = true
			res.OpenFiles = append(res.OpenFiles, slashRel)
		}
	}

	for _, m := range escapedFsPathRe.FindAllSubmatch(raw, 40) {
		if len(m) > 1 {
			cand := strings.ReplaceAll(string(m[1]), `\\`, `\`)
			addRelIfInside(cand)
		}
	}
	for _, m := range plainFileURIRe.FindAllSubmatch(raw, 60) {
		if len(m) > 1 {
			if unesc, uerr := url.PathUnescape(string(m[1])); uerr == nil {
				addRelIfInside(normalizeFileURIPath(unesc))
			}
		}
	}
	if len(res.OpenFiles) > 0 {
		res.ActiveFile = res.OpenFiles[0]
	}
	return res
}
