package hook

import (
	"bufio"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// EventRecord is strictly zero-knowledge metadata recorded when a hook blocks or audits
// a risky agent action. Never contains raw secrets, prompts, or file contents.
type EventRecord struct {
	Timestamp     time.Time `json:"timestamp"`
	Action        string    `json:"action"`         // blocked | audited
	Tool          string    `json:"tool"`           // Read | Bash | Grep | Prompt | ...
	RuleKind      string    `json:"rule_kind"`      // blocked_path | blocked_command | secret_in_prompt | secret_in_command | secret_in_tool
	TargetSummary string    `json:"target_summary"` // basename or masked rule name only
}

func eventsLogPath(home string) string {
	return filepath.Join(home, ".cache", "stopbar", "hook_events.jsonl")
}

func lastSyncPath(home string) string {
	return filepath.Join(home, ".cache", "stopbar", "last_sync")
}

func credentialsPath(home string) string {
	return filepath.Join(home, ".config", "stopbar", "credentials.json")
}

// RecordEvent appends a zero-knowledge hook event to ~/.cache/stopbar/hook_events.jsonl.
func RecordEvent(home string, ev EventRecord) {
	if home == "" || ev.Action == "" {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	p := eventsLogPath(home)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(append(raw, '\n'))
}

// DrainEvents atomically rotates and returns all queued hook events for upload during sync.
func DrainEvents(home string) []EventRecord {
	p := eventsLogPath(home)
	tmp := p + ".draining"
	if err := os.Rename(p, tmp); err != nil {
		return nil
	}
	defer func() { _ = os.Remove(tmp) }()

	f, err := os.Open(tmp)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var out []EventRecord
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev EventRecord
		if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Action != "" {
			out = append(out, ev)
		}
	}
	return out
}

// TouchLastSync updates the mtime marker used for zero-latency background sync checks.
func TouchLastSync(home string) {
	p := lastSyncPath(home)
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = os.WriteFile(p, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}

// TriggerStaleSyncIfNeeded performs a sub-millisecond stat check and spawns a detached
// `stopbar sync -quiet` in the background if enrolled and stale (>15m) or if unshipped
// hook events exist (>30s since last sync). Never blocks the calling hook.
func TriggerStaleSyncIfNeeded(home, exe string) {
	if home == "" || exe == "" {
		return
	}
	if _, err := os.Stat(credentialsPath(home)); err != nil {
		return // not enrolled in Cloud
	}
	staleWindow := 15 * time.Minute
	if info, err := os.Stat(eventsLogPath(home)); err == nil && info.Size() > 0 {
		staleWindow = 30 * time.Second
	}
	if info, err := os.Stat(lastSyncPath(home)); err == nil && time.Since(info.ModTime()) < staleWindow {
		return
	}
	// Pre-touch marker so parallel tool calls don't stampede background syncs.
	TouchLastSync(home)
	cmd := exec.Command(exe, "sync", "-quiet")
	cmd.Stdout = nil
	cmd.Stderr = nil
	cmd.Stdin = nil
	_ = cmd.Start()
}
