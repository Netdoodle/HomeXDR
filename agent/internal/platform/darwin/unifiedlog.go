package darwin

import (
	"encoding/json"
	"path"
	"strings"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/authparse"
)

// systemDirs hold macOS's own programs, on the sealed system volume that System
// Integrity Protection keeps even root from changing.
var systemDirs = []string{"/usr/sbin/", "/usr/bin/", "/usr/libexec/", "/bin/", "/sbin/"}

// systemImage reports a program directly in one of systemDirs. The unified log takes
// processImagePath from the kernel, not from the process.
func systemImage(p string) bool {
	if path.Clean(p) != p {
		return false
	}
	for _, d := range systemDirs {
		if rest, ok := strings.CutPrefix(p, d); ok && rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}

// unifiedLogTime is the timestamp format of `log stream --style ndjson`.
const unifiedLogTime = "2006-01-02 15:04:05.000000-0700"

// parseUnifiedLogLine turns one `log stream --style ndjson` record into an auth message.
func parseUnifiedLogLine(line []byte) (authparse.Msg, bool) {
	var r struct {
		Timestamp        string `json:"timestamp"`
		EventMessage     string `json:"eventMessage"`
		ProcessImagePath string `json:"processImagePath"`
		ProcessID        int64  `json:"processID"`
		EventType        string `json:"eventType"`
	}
	if json.Unmarshal(line, &r) != nil || r.EventType != "logEvent" || r.EventMessage == "" {
		return authparse.Msg{}, false
	}
	if !systemImage(r.ProcessImagePath) {
		// The predicate matches by process name, which any program can have. Records
		// from sshd, sudo and su count only from the system's own copies.
		return authparse.Msg{}, false
	}
	m := authparse.Msg{App: baseName(r.ProcessImagePath), PID: r.ProcessID, Msg: r.EventMessage}
	if t, err := time.Parse(unifiedLogTime, r.Timestamp); err == nil {
		m.Time = t.UTC()
	}
	return m, true
}
