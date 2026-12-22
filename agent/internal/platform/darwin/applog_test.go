package darwin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
)

func TestBuildAppLogPredicate(t *testing.T) {
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("com.example.s%d", i)
	}

	tests := []struct {
		name    string
		cfg     api.AppLogConfig
		want    string
		wantErr bool
	}{
		{
			name: "fault level",
			cfg:  api.AppLogConfig{Level: "fault"},
			want: "messageType == fault",
		},
		{
			name: "error level",
			cfg:  api.AppLogConfig{Level: "error"},
			want: "messageType == error OR messageType == fault",
		},
		{
			name: "empty level defaults to error",
			cfg:  api.AppLogConfig{},
			want: "messageType == error OR messageType == fault",
		},
		{
			name: "unknown level defaults to error",
			cfg:  api.AppLogConfig{Level: "info"},
			want: "messageType == error OR messageType == fault",
		},
		{
			name: "default level",
			cfg:  api.AppLogConfig{Level: "default"},
			want: "messageType == default OR messageType == error OR messageType == fault",
		},
		{
			name: "with single subsystem",
			cfg:  api.AppLogConfig{Level: "fault", Subsystems: []string{"com.example.app"}},
			want: `(messageType == fault) AND (subsystem == "com.example.app")`,
		},
		{
			name: "with multiple subsystems",
			cfg:  api.AppLogConfig{Level: "error", Subsystems: []string{"com.example.a", "com.example.b"}},
			want: `(messageType == error OR messageType == fault) AND (subsystem == "com.example.a" OR subsystem == "com.example.b")`,
		},
		{
			name: "valid exclude list",
			cfg:  api.AppLogConfig{Level: "fault", Exclude: []string{"Finder", "com.apple.mds"}},
			want: "messageType == fault",
		},
		{
			name:    "reject subsystem predicate injection",
			cfg:     api.AppLogConfig{Subsystems: []string{`a" OR 1==1`}},
			wantErr: true,
		},
		{
			name:    "reject subsystem brace",
			cfg:     api.AppLogConfig{Subsystems: []string{"a}"}},
			wantErr: true,
		},
		{
			name:    "reject empty subsystem",
			cfg:     api.AppLogConfig{Subsystems: []string{""}},
			wantErr: true,
		},
		{
			name:    "reject 65 subsystems",
			cfg:     api.AppLogConfig{Subsystems: tooMany},
			wantErr: true,
		},
		{
			name:    "reject exclude predicate injection",
			cfg:     api.AppLogConfig{Exclude: []string{`a" OR 1==1`}},
			wantErr: true,
		},
		{
			name:    "reject exclude brace",
			cfg:     api.AppLogConfig{Exclude: []string{"a}"}},
			wantErr: true,
		},
		{
			name:    "reject empty exclude",
			cfg:     api.AppLogConfig{Exclude: []string{""}},
			wantErr: true,
		},
		{
			name:    "reject 65 exclude entries",
			cfg:     api.AppLogConfig{Exclude: tooMany},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildAppLogPredicate(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got predicate %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseAppLogLine(t *testing.T) {
	mustJSON := func(t *testing.T, v map[string]any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}

	// 8190 ASCII bytes + 3-byte rune '€' (occupying bytes 8190..8192, straddling 8192) + padding to 9000 bytes.
	longMsg := strings.Repeat("a", 8190) + "€" + strings.Repeat("b", 9000-8190-len("€"))
	if len(longMsg) != 9000 {
		t.Fatalf("setup: len(longMsg) = %d, want 9000", len(longMsg))
	}

	wantTS := time.Date(2026, 4, 10, 19, 34, 56, 789012000, time.UTC)

	tests := []struct {
		name    string
		line    []byte
		exclude []string
		wantOK  bool
		check   func(t *testing.T, ev *event.Event, before, after time.Time)
	}{
		{
			name: "good record with category and distinct sender",
			line: mustJSON(t, map[string]any{
				"timestamp":        "2026-04-10 12:34:56.789012-0700",
				"eventMessage":     "connection refused",
				"messageType":      "Error",
				"subsystem":        "com.example.daemon",
				"category":         "network",
				"processImagePath": "/usr/local/bin/myagent",
				"processID":        4242,
				"senderImagePath":  "/System/Library/Frameworks/Network.framework/Network",
				"eventType":        "logEvent",
			}),
			wantOK: true,
			check: func(t *testing.T, ev *event.Event, _, _ time.Time) {
				if !ev.Timestamp.Equal(wantTS) || ev.Timestamp.Location() != time.UTC {
					t.Errorf("Timestamp = %v (%v), want %v (UTC)", ev.Timestamp, ev.Timestamp.Location(), wantTS)
				}
				if ev.Event.Kind != event.KindEvent || ev.Event.Module != event.ModuleAppLog || ev.Event.Dataset != "macos.unifiedlog" {
					t.Errorf("Event = %+v", ev.Event)
				}
				if ev.Message != "connection refused" {
					t.Errorf("Message = %q", ev.Message)
				}
				if ev.Log == nil || ev.Log.Level != "Error" || ev.Log.Logger != "com.example.daemon/network" || ev.Log.AppName != "myagent" {
					t.Errorf("Log = %+v", ev.Log)
				}
				if ev.Process == nil || ev.Process.Executable != "/usr/local/bin/myagent" || ev.Process.Name != "myagent" || ev.Process.PID != 4242 {
					t.Errorf("Process = %+v", ev.Process)
				}
				if ev.Labels["sender"] != "Network" || len(ev.Labels) != 1 {
					t.Errorf("Labels = %v, want map[sender:Network]", ev.Labels)
				}
			},
		},
		{
			name: "good record without category and same sender",
			line: mustJSON(t, map[string]any{
				"timestamp":        "2026-04-10 19:34:56.789012+0000",
				"eventMessage":     "disk full",
				"messageType":      "Fault",
				"subsystem":        "com.example.storage",
				"processImagePath": "/usr/local/bin/storaged",
				"processID":        99,
				"senderImagePath":  "/usr/local/bin/storaged",
				"eventType":        "logEvent",
			}),
			wantOK: true,
			check: func(t *testing.T, ev *event.Event, _, _ time.Time) {
				if ev.Log.Logger != "com.example.storage" {
					t.Errorf("Log.Logger = %q, want com.example.storage", ev.Log.Logger)
				}
				if ev.Labels != nil {
					t.Errorf("Labels = %v, want nil when sender equals process name", ev.Labels)
				}
			},
		},
		{
			name: "non-logEvent skipped",
			line: mustJSON(t, map[string]any{
				"timestamp":        "2026-04-10 19:34:56.789012+0000",
				"eventMessage":     "activity",
				"processImagePath": "/usr/bin/foo",
				"eventType":        "activityCreateEvent",
			}),
			wantOK: false,
		},
		{
			name: "empty message skipped",
			line: mustJSON(t, map[string]any{
				"timestamp":        "2026-04-10 19:34:56.789012+0000",
				"eventMessage":     "",
				"processImagePath": "/usr/bin/foo",
				"eventType":        "logEvent",
			}),
			wantOK: false,
		},
		{
			name: "exclude by subsystem case-insensitive",
			line: mustJSON(t, map[string]any{
				"timestamp":        "2026-04-10 19:34:56.789012+0000",
				"eventMessage":     "noisy",
				"subsystem":        "com.apple.Noisy",
				"processImagePath": "/usr/bin/foo",
				"eventType":        "logEvent",
			}),
			exclude: []string{"COM.APPLE.NOISY"},
			wantOK:  false,
		},
		{
			name: "exclude by process case-insensitive",
			line: mustJSON(t, map[string]any{
				"timestamp":        "2026-04-10 19:34:56.789012+0000",
				"eventMessage":     "noisy",
				"subsystem":        "com.example.other",
				"processImagePath": "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
				"eventType":        "logEvent",
			}),
			exclude: []string{"finder"},
			wantOK:  false,
		},
		{
			name: "truncate 9000-byte message without splitting multibyte rune",
			line: mustJSON(t, map[string]any{
				"timestamp":        "2026-04-10 19:34:56.789012+0000",
				"eventMessage":     longMsg,
				"messageType":      "Error",
				"processImagePath": "/usr/bin/foo",
				"eventType":        "logEvent",
			}),
			wantOK: true,
			check: func(t *testing.T, ev *event.Event, _, _ time.Time) {
				if len(ev.Message) > 8192 {
					t.Errorf("len(Message) = %d, want <= 8192", len(ev.Message))
				}
				if len(ev.Message) != 8190 {
					t.Errorf("len(Message) = %d, want 8190 (before split rune)", len(ev.Message))
				}
				if !utf8.ValidString(ev.Message) {
					t.Errorf("Message is not valid UTF-8")
				}
			},
		},
		{
			name: "bad timestamp falls back to now UTC",
			line: mustJSON(t, map[string]any{
				"timestamp":        "not-a-timestamp",
				"eventMessage":     "hello",
				"messageType":      "Error",
				"processImagePath": "/usr/bin/foo",
				"eventType":        "logEvent",
			}),
			wantOK: true,
			check: func(t *testing.T, ev *event.Event, before, after time.Time) {
				if ev.Timestamp.Location() != time.UTC {
					t.Errorf("Location = %v, want UTC", ev.Timestamp.Location())
				}
				if ev.Timestamp.Before(before) || ev.Timestamp.After(after) {
					t.Errorf("Timestamp %v outside [%v, %v]", ev.Timestamp, before, after)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now().UTC().Add(-time.Second)
			ev, ok := parseAppLogLine(tc.line, tc.exclude)
			after := time.Now().UTC().Add(time.Second)

			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (ev=%+v)", ok, tc.wantOK, ev)
			}
			if tc.wantOK && tc.check != nil {
				tc.check(t, ev, before, after)
			}
		})
	}
}

func TestAppLogLimiter(t *testing.T) {
	type step struct {
		advance time.Duration
		key     string
		want    bool
	}

	tests := []struct {
		name           string
		perMinute      int
		steps          []step
		wantDropped    uint64
		wantSuppressed uint64
	}{
		{
			name:      "cap per minute",
			perMinute: 3,
			steps: []step{
				{key: "k1", want: true},
				{key: "k2", want: true},
				{key: "k3", want: true},
				{key: "k4", want: false},
				{key: "k5", want: false},
			},
			wantDropped: 2,
		},
		{
			name:      "window reset after a minute",
			perMinute: 2,
			steps: []step{
				{key: "k1", want: true},
				{key: "k2", want: true},
				{advance: 30 * time.Second, key: "k3", want: false},
				{advance: 30 * time.Second, key: "k3", want: true},
				{key: "k4", want: true},
				{key: "k5", want: false},
			},
			wantDropped: 2,
		},
		{
			name:      "duplicate suppression and expiry after 60s",
			perMinute: 10,
			steps: []step{
				{key: "dup", want: true},
				{advance: 10 * time.Second, key: "dup", want: false},
				{advance: 49 * time.Second, key: "dup", want: false},
				{advance: 1 * time.Second, key: "dup", want: true},
				{advance: 10 * time.Second, key: "dup", want: false},
			},
			wantSuppressed: 3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 4, 10, 12, 0, 0, 0, time.UTC)
			lim := newAppLogLimiter(tc.perMinute, func() time.Time { return now })

			for i, st := range tc.steps {
				now = now.Add(st.advance)
				if got := lim.allow(st.key); got != st.want {
					t.Fatalf("step %d (key=%q, t=%v): allow = %v, want %v", i, st.key, now, got, st.want)
				}
			}

			dropped, suppressed := lim.counts()
			if dropped != tc.wantDropped || suppressed != tc.wantSuppressed {
				t.Fatalf("counts() = (%d, %d), want (%d, %d)", dropped, suppressed, tc.wantDropped, tc.wantSuppressed)
			}
		})
	}

	t.Run("default cap 600 and dedup map cap 4096", func(t *testing.T) {
		now := time.Date(2026, 4, 10, 12, 0, 0, 0, time.UTC)
		defLim := newAppLogLimiter(0, func() time.Time { return now })
		for i := range 600 {
			if !defLim.allow(fmt.Sprintf("k%d", i)) {
				t.Fatalf("expected key %d allowed under default 600 cap", i)
			}
		}
		if defLim.allow("k600") {
			t.Fatalf("expected 601st key dropped under default 600 cap")
		}
		if dropped, suppressed := defLim.counts(); dropped != 1 || suppressed != 0 {
			t.Fatalf("counts() = (%d, %d), want (1, 0)", dropped, suppressed)
		}

		bigLim := newAppLogLimiter(10000, func() time.Time { return now })
		for i := range appLogMaxDedupKeys {
			if !bigLim.allow(fmt.Sprintf("m%d", i)) {
				t.Fatalf("expected key %d allowed", i)
			}
		}
		now = now.Add(10 * time.Second)
		if !bigLim.allow("overflow") {
			t.Fatalf("expected overflow key allowed")
		}
		if len(bigLim.seen) != 1 {
			t.Fatalf("len(seen) = %d after full reset, want 1", len(bigLim.seen))
		}
	})
}
