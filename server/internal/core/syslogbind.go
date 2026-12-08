package core

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
)

// An admin can bind a syslog sender to one parser when auto-detection picks the wrong one
// or cannot tell (pfSense and OPNsense send the same filterlog lines). The listener reads
// the binding for every message, so it is kept in memory and saved to the kv table.
const syslogBindingsKey = "syslog.bindings"

// maxSyslogBindings keeps the table small; a home network has a handful of senders.
const maxSyslogBindings = 512

// LoadSyslogBindings reads the saved bindings. The listener calls it when it starts.
func (c *Core) LoadSyslogBindings(ctx context.Context) {
	m := map[string]string{}
	if err := c.State.GetKV(ctx, syslogBindingsKey, &m); err != nil && !errors.Is(err, store.ErrNotFound) {
		c.Log.Warn("read syslog parser bindings", "err", err)
	}
	c.Syslog.mu.Lock()
	c.Syslog.bindings = m
	c.Syslog.mu.Unlock()
}

// SetSyslogBinding binds ip to parser, or removes the binding when parser is "". The
// caller checks that parser names a real decoder.
func (c *Core) SetSyslogBinding(ctx context.Context, ip, parser string) (string, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", &ValidationError{Msg: "not an IP address: " + ip}
	}
	ip = a.Unmap().WithZone("").String()
	s := c.Syslog
	s.mu.Lock()
	next := maps.Clone(s.bindings)
	s.mu.Unlock()
	if next == nil {
		next = map[string]string{}
	}
	if parser == "" {
		delete(next, ip)
	} else {
		if _, ok := next[ip]; !ok && len(next) >= maxSyslogBindings {
			return "", &ValidationError{Msg: "too many parser bindings"}
		}
		next[ip] = parser
	}
	if err := c.State.SetKV(ctx, syslogBindingsKey, next); err != nil {
		return "", err
	}
	s.mu.Lock()
	s.bindings = next
	s.mu.Unlock()
	return ip, nil
}

// Binding returns the parser bound to a sender, or "".
func (s *SyslogStats) Binding(ip string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bindings[ip]
}

// BSD syslog timestamps carry no zone. Routers and many appliances log local time, so an
// admin can name the zone a sender logs in; without one the server's own zone is used.
const syslogZonesKey = "syslog.timezones"

// LoadSyslogZones reads the saved sender time zones. The listener calls it when it starts.
func (c *Core) LoadSyslogZones(ctx context.Context) {
	m := map[string]string{}
	if err := c.State.GetKV(ctx, syslogZonesKey, &m); err != nil && !errors.Is(err, store.ErrNotFound) {
		c.Log.Warn("read syslog sender time zones", "err", err)
	}
	locs := map[string]*time.Location{}
	for ip, name := range m {
		loc, err := time.LoadLocation(name)
		if err != nil {
			c.Log.Warn("syslog sender time zone", "ip", ip, "zone", name, "err", err)
			continue
		}
		locs[ip] = loc
	}
	c.Syslog.mu.Lock()
	c.Syslog.zones = m
	c.Syslog.locs = locs
	c.Syslog.mu.Unlock()
}

// SetSyslogZone sets the IANA time zone a sender logs in, or removes it when zone is "".
func (c *Core) SetSyslogZone(ctx context.Context, ip, zone string) (string, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", &ValidationError{Msg: "not an IP address: " + ip}
	}
	ip = a.Unmap().WithZone("").String()
	var loc *time.Location
	if zone != "" {
		// LoadLocation also accepts "" and "Local", which would not mean a fixed zone.
		if zone == "Local" || len(zone) > 64 {
			return "", &ValidationError{Msg: "unknown time zone: " + zone}
		}
		if loc, err = time.LoadLocation(zone); err != nil {
			return "", &ValidationError{Msg: "unknown time zone: " + zone}
		}
	}
	s := c.Syslog
	s.mu.Lock()
	next := maps.Clone(s.zones)
	s.mu.Unlock()
	if next == nil {
		next = map[string]string{}
	}
	if zone == "" {
		delete(next, ip)
	} else {
		if _, ok := next[ip]; !ok && len(next) >= maxSyslogBindings {
			return "", &ValidationError{Msg: "too many sender time zones"}
		}
		next[ip] = zone
	}
	if err := c.State.SetKV(ctx, syslogZonesKey, next); err != nil {
		return "", err
	}
	s.mu.Lock()
	s.zones = next
	locs := maps.Clone(s.locs)
	if locs == nil {
		locs = map[string]*time.Location{}
	}
	if loc == nil {
		delete(locs, ip)
	} else {
		locs[ip] = loc
	}
	s.locs = locs
	s.mu.Unlock()
	return ip, nil
}

// Zone returns the time zone a sender logs in, or nil for the server's own.
func (s *SyslogStats) Zone(ip string) *time.Location {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.locs[ip]
}
