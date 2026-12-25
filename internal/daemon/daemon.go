package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	launchAgentLabel = "dev.stopbar.sync"
	intervalSeconds  = 900 // 15 minutes
)

type StatusInfo struct {
	Installed bool
	Platform  string
	Config    string
}

func plistPath(home string) string {
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
}

func systemdUnitPaths(home string) (servicePath, timerPath string) {
	dir := filepath.Join(home, ".config", "systemd", "user")
	return filepath.Join(dir, "stopbar-sync.service"), filepath.Join(dir, "stopbar-sync.timer")
}

// Install configures a zero-root user background sync timer (macOS launchd or Linux systemd --user)
// running `stopbar sync -quiet` every 15 minutes and on login.
func Install(home, exe string) (string, error) {
	if home == "" {
		return "", fmt.Errorf("home directory required")
	}
	if exe == "" {
		exe = "stopbar"
	}
	realHome, _ := os.UserHomeDir()
	activateOS := realHome != "" && filepath.Clean(home) == filepath.Clean(realHome)

	if runtime.GOOS == "darwin" {
		p := plistPath(home)
		logPath := filepath.Join(home, ".cache", "stopbar", "sync.log")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
			return "", err
		}
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>sync</string>
    <string>-quiet</string>
  </array>
  <key>StartInterval</key>
  <integer>%d</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, launchAgentLabel, xmlEscape(exe), intervalSeconds, xmlEscape(logPath), xmlEscape(logPath))
		if err := os.WriteFile(p, []byte(plist), 0o644); err != nil {
			return "", err
		}
		if activateOS {
			_ = exec.Command("launchctl", "unload", p).Run()
			_ = exec.Command("launchctl", "load", "-w", p).Run()
		}
		return p, nil
	}

	svcPath, timerPath := systemdUnitPaths(home)
	if err := os.MkdirAll(filepath.Dir(svcPath), 0o755); err != nil {
		return "", err
	}
	svc := fmt.Sprintf(`[Unit]
Description=Stopbar zero-knowledge posture and harness config sync

[Service]
Type=oneshot
ExecStart=%s sync -quiet
`, exe)
	timer := `[Unit]
Description=Run Stopbar sync every 15 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
`
	if err := os.WriteFile(svcPath, []byte(svc), 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(timerPath, []byte(timer), 0o644); err != nil {
		return "", err
	}
	if activateOS {
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		_ = exec.Command("systemctl", "--user", "enable", "--now", "stopbar-sync.timer").Run()
	}
	return timerPath, nil
}

func Uninstall(home string) error {
	realHome, _ := os.UserHomeDir()
	activateOS := realHome != "" && filepath.Clean(home) == filepath.Clean(realHome)

	if runtime.GOOS == "darwin" {
		p := plistPath(home)
		if activateOS {
			_ = exec.Command("launchctl", "unload", "-w", p).Run()
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	svcPath, timerPath := systemdUnitPaths(home)
	if activateOS {
		_ = exec.Command("systemctl", "--user", "disable", "--now", "stopbar-sync.timer").Run()
	}
	_ = os.Remove(timerPath)
	_ = os.Remove(svcPath)
	return nil
}

func Status(home string) StatusInfo {
	if runtime.GOOS == "darwin" {
		p := plistPath(home)
		_, err := os.Stat(p)
		return StatusInfo{Installed: err == nil, Platform: "macOS launchd (15m)", Config: p}
	}
	_, timerPath := systemdUnitPaths(home)
	_, err := os.Stat(timerPath)
	return StatusInfo{Installed: err == nil, Platform: "Linux systemd --user (15m)", Config: timerPath}
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}
