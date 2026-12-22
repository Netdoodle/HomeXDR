package core

import (
	"testing"
	"time"
)

func feed(s *SyslogStats, ip string, recognised bool, n int, at time.Time) {
	for i := 0; i < n; i++ {
		s.Seen(ip, "fw", "zyxel")
		s.Classify(ip, recognised, at)
	}
}

func TestSyslogDriftDue(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s := NewSyslogStats()
	feed(s, "192.0.2.1", true, 300, t0)
	feed(s, "192.0.2.1", false, 10, t0) // a few odd lines before the drift
	if got := s.DriftDue(t0.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("too few unrecognised lines: %+v", got)
	}
	feed(s, "192.0.2.1", false, 60, t0.Add(time.Minute))
	if got := s.DriftDue(t0.Add(10 * time.Minute)); len(got) != 0 {
		t.Fatalf("not quiet long enough: %+v", got)
	}
	got := s.DriftDue(t0.Add(time.Hour))
	if len(got) != 1 || got[0].IP != "192.0.2.1" || got[0].SinceRecognised != 70 || got[0].Kind != "zyxel" {
		t.Fatalf("drift not reported: %+v", got)
	}
	if again := s.DriftDue(t0.Add(30 * time.Hour)); len(again) != 0 {
		t.Fatalf("same episode reported twice: %+v", again)
	}
	// Parsing comes back, then drifts again: a new episode, after the gap.
	t1 := t0.Add(40 * time.Hour)
	feed(s, "192.0.2.1", true, 5, t1)
	feed(s, "192.0.2.1", false, 60, t1)
	if got := s.DriftDue(t1.Add(time.Hour)); len(got) != 1 {
		t.Fatalf("second episode not reported: %+v", got)
	}
	src := s.Sources()[0]
	if src.Recognised != 305 || src.Unrecognised != 130 {
		t.Fatalf("counts = %d/%d", src.Recognised, src.Unrecognised)
	}
}

func TestSyslogDriftIgnoresMostlyPlainSenders(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s := NewSyslogStats()
	// A Linux host: mostly plain lines with some sshd lines a decoder reads.
	feed(s, "192.0.2.2", false, 2000, t0)
	feed(s, "192.0.2.2", true, 250, t0)
	feed(s, "192.0.2.2", false, 500, t0)
	if got := s.DriftDue(t0.Add(2 * time.Hour)); len(got) != 0 {
		t.Fatalf("mostly-plain sender reported: %+v", got)
	}
	// Never recognised at all.
	feed(s, "192.0.2.3", false, 500, t0)
	if got := s.DriftDue(t0.Add(2 * time.Hour)); len(got) != 0 {
		t.Fatalf("never-parsing sender reported: %+v", got)
	}
}

func TestSyslogDriftSkipsPlainBinding(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	s := NewSyslogStats()
	feed(s, "192.0.2.4", true, 300, t0)
	s.mu.Lock()
	if s.bindings == nil {
		s.bindings = map[string]string{}
	}
	s.bindings["192.0.2.4"] = "plain"
	s.mu.Unlock()
	feed(s, "192.0.2.4", false, 100, t0)
	if got := s.DriftDue(t0.Add(2 * time.Hour)); len(got) != 0 {
		t.Fatalf("plain-bound sender reported: %+v", got)
	}
}
