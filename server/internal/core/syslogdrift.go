package core

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
)

// Syslog parser coverage and drift. Every line from a sender is either recognised by a
// decoder or kept as a plain syslog line. A sender whose lines used to be recognised and
// now are not has most likely changed its log format (a firmware update), which would
// otherwise only show as an empty dashboard. The counts live in memory and start again
// when the server restarts.
const (
	// DriftMinRecognised is how many lines a sender must have had recognised before it
	// counts as a sender that parses.
	DriftMinRecognised = 200
	// DriftMinShare is the share of its lines that must have been recognised before the
	// drift began, so a host that sends mostly plain syslog with the odd sshd line does
	// not count.
	DriftMinShare = 0.8
	// DriftMinLines and DriftQuiet: at least this many unrecognised lines and at least
	// this long since the last recognised one.
	DriftMinLines = 50
	DriftQuiet    = 30 * time.Minute
	// DriftAlertGap is the least time between two alerts about one sender.
	DriftAlertGap = 6 * time.Hour

	// RuleSyslogDrift is the finding's rule ID.
	RuleSyslogDrift = "health:syslog-parser-drift"
)

// senderDrift is the per-sender state behind the drift check.
type senderDrift struct {
	lastRecognised time.Time
	// sinceRecognised counts unrecognised lines after lastRecognised.
	sinceRecognised uint64
	lastAlert       time.Time
}

// SyslogDrift is a sender whose lines stopped being recognised.
type SyslogDrift struct {
	IP, Name, Kind  string
	Recognised      uint64
	SinceRecognised uint64
	LastRecognised  time.Time
}

// Classify counts one line from ip as recognised by a decoder or not. Call it after Seen.
func (s *SyslogStats) Classify(ip string, recognised bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.sources[ip]
	if !ok {
		src = &SyslogSource{IP: ip}
		s.sources[ip] = src
	}
	if recognised {
		src.Recognised++
		src.drift.lastRecognised = now
		src.drift.sinceRecognised = 0
		return
	}
	src.Unrecognised++
	if !src.drift.lastRecognised.IsZero() {
		src.drift.sinceRecognised++
	}
}

// DriftDue returns the senders that should raise a drift alert now, and marks them as
// alerted. A sender bound to plain syslog is never due: nothing is meant to parse.
func (s *SyslogStats) DriftDue(now time.Time) []SyslogDrift {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []SyslogDrift
	for ip, src := range s.sources {
		d := &src.drift
		if d.lastRecognised.IsZero() || s.bindings[ip] == "plain" { // syslog.PlainParser; core cannot import syslog
			continue
		}
		before := src.Recognised + src.Unrecognised - d.sinceRecognised
		if src.Recognised < DriftMinRecognised || before == 0 ||
			float64(src.Recognised)/float64(before) < DriftMinShare {
			continue
		}
		if d.sinceRecognised < DriftMinLines || now.Sub(d.lastRecognised) < DriftQuiet {
			continue
		}
		// One alert per episode: none since parsing last worked, and not too often.
		if !d.lastAlert.IsZero() && (d.lastAlert.After(d.lastRecognised) || now.Sub(d.lastAlert) < DriftAlertGap) {
			continue
		}
		d.lastAlert = now
		out = append(out, SyslogDrift{
			IP: ip, Name: src.Name, Kind: src.Kind, Recognised: src.Recognised,
			SinceRecognised: d.sinceRecognised, LastRecognised: d.lastRecognised,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// CheckSyslogDrift raises a finding for each sender whose lines stopped parsing.
func (c *Core) CheckSyslogDrift(ctx context.Context) {
	if c.Syslog == nil {
		return
	}
	for _, d := range c.Syslog.DriftDue(time.Now()) {
		name := d.Name
		if name == "" {
			name = d.IP
		}
		f := Finding{
			RuleID:   RuleSyslogDrift,
			Title:    "A syslog sender stopped parsing",
			Severity: store.SevLow,
			Tags:     []string{"homexdr", "syslog", "parser-drift"},
			Description: fmt.Sprintf("Lines from %s (%s) were recognised by the %s decoder until %s; the %d lines since "+
				"are kept as plain syslog. A firmware update that changed the log format is the usual cause. Search "+
				"for the sender's recent lines, and bind it to the right parser under Settings → Integrations if "+
				"auto-detection picks the wrong one.",
				name, d.IP, d.Kind, d.LastRecognised.UTC().Format(time.RFC3339), d.SinceRecognised),
			Entity:   "syslog-sender-" + d.IP,
			Hostname: name,
			Dataset:  "homexdr.health",
			Message:  fmt.Sprintf("syslog from %s stopped parsing: %d unrecognised lines since %s", d.IP, d.SinceRecognised, d.LastRecognised.UTC().Format(time.RFC3339)),
			Data: map[string]any{
				"sender_ip": d.IP, "decoder": d.Kind, "recognised_lines": d.Recognised,
				"unrecognised_since": d.SinceRecognised, "last_recognised": d.LastRecognised.UTC(),
			},
		}
		if err := c.RaiseFinding(ctx, f); err != nil {
			c.Log.Warn("syslog drift finding", "ip", d.IP, "err", err)
		}
	}
}

// runSyslogDrift checks for drift every few minutes.
func (c *Core) runSyslogDrift(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.CheckSyslogDrift(ctx)
		}
	}
}
