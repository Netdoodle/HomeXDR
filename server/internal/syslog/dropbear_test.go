package syslog

import (
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

// Lines as an Asuswrt router logs them (addresses are documentation ranges), plus the
// other messages in Dropbear's source.
func TestDropbear(t *testing.T) {
	cases := []struct {
		line, action, outcome, user, ip string
		port                            int
		method                          string
	}{
		{`<86>Dec  6 10:42:29 router-1 dropbear[25339]: Child connection from 192.0.2.10:58534`,
			"ssh-connection", "", "", "192.0.2.10", 58534, ""},
		{`<85>Dec  6 10:42:29 router-1 dropbear[25339]: Pubkey auth succeeded for 'admin' with ssh-ed25519 key SHA256:abc from 192.0.2.10:58534`,
			"ssh-login", event.OutcomeSuccess, "admin", "192.0.2.10", 58534, "publickey"},
		{`<86>Dec  6 10:52:58 router-1 dropbear[30866]: Exit (admin) from <192.0.2.10:61684>: Disconnect received`,
			"ssh-session-end", "", "admin", "192.0.2.10", 61684, ""},
		{`<85>Dec  6 10:00:00 router-1 dropbear[1]: Password auth succeeded for 'root' from 198.51.100.7:40000`,
			"ssh-login", event.OutcomeSuccess, "root", "198.51.100.7", 40000, "password"},
		{`<84>Dec  6 10:00:00 router-1 dropbear[1]: Bad password attempt for 'root' from 198.51.100.7:40000`,
			"ssh-login-failed", event.OutcomeFailure, "root", "198.51.100.7", 40000, "password"},
		{`<84>Dec  6 10:00:00 router-1 dropbear[1]: Bad PAM password attempt for 'bob' from 198.51.100.7:40000`,
			"ssh-login-failed", event.OutcomeFailure, "bob", "198.51.100.7", 40000, "password"},
		{`<84>Dec  6 10:00:00 router-1 dropbear[1]: Login attempt for nonexistent user from 192.0.2.44:5000`,
			"ssh-login-failed", event.OutcomeFailure, "", "192.0.2.44", 5000, ""},
		{`<84>Dec  6 10:00:00 router-1 dropbear[1]: Login attempt for nonexistent user 'guest' from 192.0.2.44:5000`,
			"ssh-login-failed", event.OutcomeFailure, "guest", "192.0.2.44", 5000, ""},
		{`<86>Dec  6 10:00:00 router-1 dropbear[1]: Exit before auth from <2001:db8::5:2222>: (user 'root', 10 fails): Max auth tries reached - user 'root'`,
			"ssh-session-end", "", "root", "2001:db8::5", 2222, ""},
	}
	for _, c := range cases {
		m, err := Parse(c.line, now)
		if err != nil {
			t.Fatal(err)
		}
		ev, kind := Decode(m)
		if kind != "syslog" || ev.Event.Dataset != "syslog.dropbear" {
			t.Fatalf("%s: kind %q dataset %q", c.line, kind, ev.Event.Dataset)
		}
		if ev.Event.Action != c.action || ev.Event.Outcome != c.outcome {
			t.Errorf("%s: action %q outcome %q", c.line, ev.Event.Action, ev.Event.Outcome)
		}
		if got := ""; ev.User != nil {
			got = ev.User.Name
			if got != c.user {
				t.Errorf("%s: user %q", c.line, got)
			}
		} else if c.user != "" {
			t.Errorf("%s: no user", c.line)
		}
		if ev.Source == nil || ev.Source.IP != c.ip || ev.Source.Port != c.port {
			t.Errorf("%s: source %+v", c.line, ev.Source)
		}
		if c.method != "" && ev.Data["method"] != c.method {
			t.Errorf("%s: method %v", c.line, ev.Data["method"])
		}
	}

	// Other Dropbear lines stay plain syslog (dataset syslog.dropbear, no action).
	m, _ := Parse(`<86>Dec  6 10:00:00 router-1 dropbear[1]: Running in background`, now)
	if ev, _ := Decode(m); ev.Event.Action != "" || ev.Source != nil {
		t.Fatalf("unknown line decoded as %q", ev.Event.Action)
	}
}

func TestParseInSenderZone(t *testing.T) {
	chicago, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	m, err := ParseIn(`<30>Dec  6 10:44:04 router-1 dnsmasq[4562]: read /etc/hosts - 40 names`, now, chicago)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 6, 16, 44, 4, 0, time.UTC); !m.Timestamp.Equal(want) {
		t.Fatalf("got %v want %v", m.Timestamp.UTC(), want)
	}
	// A timestamp with its own zone ignores the sender zone.
	m, _ = ParseIn(`<30>2026-12-06T10:44:04Z router-1 app: x`, now, chicago)
	if want := time.Date(2026, 12, 6, 10, 44, 4, 0, time.UTC); !m.Timestamp.Equal(want) {
		t.Fatalf("rfc3339 got %v", m.Timestamp.UTC())
	}
}

func TestUnparsed(t *testing.T) {
	now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	ev := decodeUnparsed("Dec  6 10:44:04 router-1 kernel: no header\r\n", now)
	if ev == nil || ev.Event.Dataset != "syslog.unparsed" || ev.Message != "Dec  6 10:44:04 router-1 kernel: no header" ||
		ev.Log != nil || !ev.Timestamp.Equal(now) || len(ev.Tags) != 1 || ev.Tags[0] != "unparsed" {
		t.Fatalf("unparsed %+v", ev)
	}
	if decodeUnparsed(" \r\n", now) != nil {
		t.Fatal("blank line kept")
	}
}
