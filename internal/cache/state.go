package cache

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
)

type CachedFinding struct {
	Agent       string `json:"agent"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	RuleID      string `json:"rule_id"`
	RuleName    string `json:"rule_name"`
	Severity    string `json:"severity"`
	Masked      string `json:"masked"`
	Fingerprint string `json:"fingerprint"`
	Vector      string `json:"vector"`
	Project     string `json:"project,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
}

type FileEntry struct {
	Dev      uint64          `json:"dev"`
	Ino      uint64          `json:"ino"`
	Size     int64           `json:"size"`
	LineCnt  int             `json:"line_cnt"`
	MtimeNS  int64           `json:"mtime_ns"`
	Findings []CachedFinding `json:"findings,omitempty"`
}

type State struct {
	Version int                  `json:"version"`
	Files   map[string]FileEntry `json:"files"`
}

const currentCacheVersion = 2

func DefaultPath() string {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "stopbar", "state.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cache", "stopbar", "state.json")
}

func Load(path string) *State {
	s := &State{Version: currentCacheVersion, Files: make(map[string]FileEntry)}
	raw, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	var parsed State
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Version != currentCacheVersion || parsed.Files == nil {
		return s
	}
	return &parsed
}

func Save(path string, s *State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	s.Version = currentCacheVersion
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func FileIdentity(info os.FileInfo) (dev uint64, ino uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Dev), st.Ino
	}
	return 0, 0
}
