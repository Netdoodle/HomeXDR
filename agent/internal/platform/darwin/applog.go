package darwin

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
)

const (
	appLogMaxListEntries   = 64
	appLogMaxMessageBytes  = 8192
	appLogDefaultPerMinute = 600
	appLogMaxDedupKeys     = 4096
)

var appLogNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func buildAppLogPredicate(cfg api.AppLogConfig) (string, error) {
	if len(cfg.Subsystems) > appLogMaxListEntries {
		return "", fmt.Errorf("applog: too many subsystems (%d > %d)", len(cfg.Subsystems), appLogMaxListEntries)
	}
	if len(cfg.Exclude) > appLogMaxListEntries {
		return "", fmt.Errorf("applog: too many exclude entries (%d > %d)", len(cfg.Exclude), appLogMaxListEntries)
	}
	for _, s := range cfg.Subsystems {
		if !appLogNameRe.MatchString(s) {
			return "", fmt.Errorf("applog: invalid subsystem %q", s)
		}
	}
	for _, e := range cfg.Exclude {
		if !appLogNameRe.MatchString(e) {
			return "", fmt.Errorf("applog: invalid exclude entry %q", e)
		}
	}

	var levelPart string
	switch cfg.Level {
	case "fault":
		levelPart = "messageType == fault"
	case "default":
		levelPart = "messageType == default OR messageType == error OR messageType == fault"
	default:
		levelPart = "messageType == error OR messageType == fault"
	}

	if len(cfg.Subsystems) == 0 {
		return levelPart, nil
	}

	parts := make([]string, len(cfg.Subsystems))
	for i, s := range cfg.Subsystems {
		parts[i] = `subsystem == "` + s + `"`
	}
	return "(" + levelPart + ") AND (" + strings.Join(parts, " OR ") + ")", nil
}

func parseAppLogLine(line []byte, exclude []string) (*event.Event, bool) {
	var r struct {
		Timestamp        string `json:"timestamp"`
		EventMessage     string `json:"eventMessage"`
		MessageType      string `json:"messageType"`
		Subsystem        string `json:"subsystem"`
		Category         string `json:"category"`
		ProcessImagePath string `json:"processImagePath"`
		ProcessID        int64  `json:"processID"`
		SenderImagePath  string `json:"senderImagePath"`
		EventType        string `json:"eventType"`
	}
	if json.Unmarshal(line, &r) != nil || r.EventType != "logEvent" || r.EventMessage == "" {
		return nil, false
	}

	procName := appLogBaseName(r.ProcessImagePath)
	for _, ex := range exclude {
		if ex == "" {
			continue
		}
		if strings.EqualFold(r.Subsystem, ex) || strings.EqualFold(procName, ex) {
			return nil, false
		}
	}

	ts := time.Now().UTC()
	if t, err := time.Parse(unifiedLogTime, r.Timestamp); err == nil {
		ts = t.UTC()
	}

	logger := r.Subsystem
	if logger != "" && r.Category != "" {
		logger += "/" + r.Category
	}

	var labels map[string]string
	if sender := appLogBaseName(r.SenderImagePath); sender != "" && sender != procName {
		labels = map[string]string{"sender": sender}
	}

	ev := &event.Event{
		Timestamp: ts,
		Event: event.Meta{
			Kind:    event.KindEvent,
			Module:  event.ModuleAppLog,
			Dataset: "macos.unifiedlog",
		},
		Message: truncateUTF8(r.EventMessage, appLogMaxMessageBytes),
		Labels:  labels,
		Log: &event.Log{
			Level:   r.MessageType,
			Logger:  logger,
			AppName: procName,
		},
		Process: &event.Process{
			Executable: r.ProcessImagePath,
			Name:       procName,
			PID:        r.ProcessID,
		},
	}
	return ev, true
}

func appLogBaseName(p string) string {
	if p == "" {
		return ""
	}
	b := path.Base(p)
	if b == "." || b == "/" {
		return ""
	}
	return b
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

type appLogLimiter struct {
	perMinute   int
	now         func() time.Time
	windowStart time.Time
	windowCount int
	seen        map[string]time.Time
	dropped     uint64
	suppressed  uint64
}

func newAppLogLimiter(perMinute int, now func() time.Time) *appLogLimiter {
	if perMinute <= 0 {
		perMinute = appLogDefaultPerMinute
	}
	if now == nil {
		now = time.Now
	}
	return &appLogLimiter{
		perMinute: perMinute,
		now:       now,
		seen:      make(map[string]time.Time),
	}
}

func (l *appLogLimiter) allow(key string) bool {
	t := l.now()
	if l.windowStart.IsZero() || t.Sub(l.windowStart) >= time.Minute {
		l.windowStart = t
		l.windowCount = 0
	}

	if last, ok := l.seen[key]; ok && t.Sub(last) < time.Minute {
		l.suppressed++
		return false
	}

	if l.windowCount >= l.perMinute {
		l.dropped++
		return false
	}

	if _, exists := l.seen[key]; !exists && len(l.seen) >= appLogMaxDedupKeys {
		for k, ts := range l.seen {
			if t.Sub(ts) >= time.Minute {
				delete(l.seen, k)
			}
		}
		if len(l.seen) >= appLogMaxDedupKeys {
			clear(l.seen)
		}
	}

	l.seen[key] = t
	l.windowCount++
	return true
}

func (l *appLogLimiter) counts() (dropped, suppressed uint64) {
	return l.dropped, l.suppressed
}
