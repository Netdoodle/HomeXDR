//go:build windows

package windows

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
)

// The dns sensor (docs/sysmon.md) reads one of two logs, never both, so a query is
// reported once: Sysmon's event 22 while Sysmon runs HomeXDR's configuration, and
// otherwise (Sysmon off, missing or with someone else's rules) event 3008 of the
// DNS-Client log. That log is off by default: the sensor turns it on, records that in a
// file next to the audit backup, and turns it off again when the sensor is switched off
// or the agent uninstalled.

const (
	dnsClientBackupName = "dnsclient-before-homexdr.json"
	// dnsSourceRecheck is how often the choice of log is looked at again.
	dnsSourceRecheck = 10 * time.Second
	// sysmonDecisionWait is how long after the sensor starts an enabled Sysmon log is
	// trusted while the first Sysmon check has not finished.
	sysmonDecisionWait = 2 * time.Minute
)

// dnsFromSysmon reports whether the dns sensor reads Sysmon's event 22.
func dnsFromSysmon(state int32, sysmonLog bool, waited time.Duration) bool {
	if !sysmonLog {
		return false
	}
	return state == sysmonStateManaged || (state == sysmonStateUnknown && waited < sysmonDecisionWait)
}

// channelSwitch turns an Event Log channel on for a sensor and puts it back. The record
// file exists exactly when HomeXDR turned the channel on.
type channelSwitch struct {
	channel string
	record  string
	enabled func(string) (bool, error)
	set     func(string, bool) error
	write   func(path string, b []byte) error
}

var dnsLogMu sync.Mutex

func dnsClientSwitch() channelSwitch {
	return channelSwitch{
		channel: dnsClientChannel,
		record:  filepath.Join(filepath.Dir((&Platform{}).Paths().ConfigFile), dnsClientBackupName),
		enabled: channelEnabled,
		set:     setChannelEnabled,
		write:   writeProtected,
	}
}

// enable turns the channel on if it is off, and reports whether it did.
func (c channelSwitch) enable() (bool, error) {
	on, err := c.enabled(c.channel)
	if err != nil || on {
		return false, err
	}
	// The record is on disk before anything changes.
	b, _ := json.Marshal(map[string]any{"channel": c.channel, "enabled_by_homexdr": true})
	if err := os.MkdirAll(filepath.Dir(c.record), 0o700); err != nil {
		return false, fmt.Errorf("record the change to %s: %w", c.channel, err)
	}
	if err := c.write(c.record, b); err != nil {
		return false, fmt.Errorf("record the change to %s: %w", c.channel, err)
	}
	if err := c.set(c.channel, true); err != nil {
		_ = os.Remove(c.record)
		return false, fmt.Errorf("enable %s: %w", c.channel, err)
	}
	return true, nil
}

// restore turns the channel off again if HomeXDR turned it on, and reports whether it
// did.
func (c channelSwitch) restore() (bool, error) {
	if _, err := os.Stat(c.record); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := c.set(c.channel, false); err != nil && !errors.Is(err, errChannelNotFound) {
		// Keep the record so a later attempt can retry.
		return false, fmt.Errorf("disable %s: %w", c.channel, err)
	}
	if err := os.Remove(c.record); err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, err
	}
	return true, nil
}

// restoreDNSClientLog undoes what the dns sensor changed.
func restoreDNSClientLog(c channelSwitch) ([]string, error) {
	dnsLogMu.Lock()
	defer dnsLogMu.Unlock()
	did, err := c.restore()
	if !did {
		return nil, err
	}
	return []string{"DNS-Client operational log: on -> off"}, err
}

// dnsSensor is the dns telemetry sensor with its two sources.
type dnsSensor struct {
	*telemetrySensor
	fromClientLog atomic.Bool
}

func newDNSSensor(env platform.Env) *dnsSensor {
	return &dnsSensor{telemetrySensor: newTelemetrySensor("dns", env)}
}

// Status describes the source in use.
func (s *dnsSensor) Status() api.SensorStatus {
	if !s.fromClientLog.Load() {
		return s.telemetrySensor.Status()
	}
	st := s.sensorState.Status()
	if st.State == api.SensorRunning && st.Error == "" {
		st.Message = "from the DNS-Client log (event 3008), as HomeXDR's Sysmon configuration is not in use"
	}
	return st
}

// Run reads the source dnsFromSysmon picks, and switches when the answer changes.
func (s *dnsSensor) Run(ctx context.Context, out platform.Emitter) error {
	s.set(event.ModuleEventLog, api.SensorRunning, "starting")
	counted := countingEmitter{s: &s.sensorState, out: out}
	started := time.Now()
	useSysmon := func() bool {
		ok, err := channelEnabled(sysmonChannel)
		return dnsFromSysmon(sysmonConfigState.Load(), err == nil && ok, time.Since(started))
	}
	for ctx.Err() == nil {
		if useSysmon() {
			s.fromClientLog.Store(false)
			c := &feedConsumer{kind: "dns", st: &s.sensorState, out: counted}
			sysmonTelemetry.add(s.env, c)
			waitWhile(ctx, useSysmon)
			sysmonTelemetry.remove(c)
			continue
		}
		s.fromClientLog.Store(true)
		err := s.readClientLog(ctx, counted, useSysmon)
		if err == nil || ctx.Err() != nil {
			continue
		}
		s.set(event.ModuleEventLog, api.SensorDegraded, "the DNS-Client log cannot be read: "+err.Error())
		s.env.Log.Warn("dns sensor: DNS-Client log not read", "err", err)
		// Meanwhile take what the installed Sysmon logs, if anything. The feed's
		// status goes aside so this one stays.
		var c *feedConsumer
		if ok, serr := channelEnabled(sysmonChannel); serr == nil && ok {
			c = &feedConsumer{kind: "dns", st: &sensorState{}, out: counted}
			sysmonTelemetry.add(s.env, c)
		}
		select {
		case <-ctx.Done():
		case <-time.After(channelRecheck):
		}
		if c != nil {
			sysmonTelemetry.remove(c)
		}
	}
	return nil
}

// waitWhile returns when ctx ends or cond becomes false.
func waitWhile(ctx context.Context, cond func() bool) {
	t := time.NewTicker(dnsSourceRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !cond() {
				return
			}
		}
	}
}

// readClientLog reads the DNS-Client log until ctx ends, Sysmon takes over or the log is
// turned off (all nil), or it cannot be read.
func (s *dnsSensor) readClientLog(ctx context.Context, out platform.Emitter, useSysmon func() bool) error {
	if err := enableDNSClientLog(ctx, s.env.Log); err != nil {
		return err
	}
	m := newProcMapper(s.env, newWinProcs(), nil)
	if _, err := m.loadSnapshot(); err != nil {
		s.env.Log.Debug("dns sensor: process snapshot incomplete", "err", err)
	}
	sub, err := subscribe(subscribeOptions{
		Channel: dnsClientChannel, Query: fmt.Sprintf("*[System[(EventID=%d)]]", dnsClientQueryDone),
		BookmarkFile: bookmarkFile(s.env.DataDir, "dns", dnsClientChannel), Log: s.env.Log,
	})
	if err != nil {
		return err
	}
	defer sub.Close()
	s.set(event.ModuleEventLog, api.SensorRunning, "")
	inner, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		waitWhile(inner, func() bool {
			ok, err := channelEnabled(dnsClientChannel)
			return err == nil && ok && !useSysmon()
		})
		cancel()
	}()
	swept := time.Now()
	return sub.run(inner, func(r *Record) {
		if time.Since(swept) > sweepInterval {
			swept = time.Now()
			m.table.sweep()
		}
		if ev := m.dnsClient(r); ev != nil {
			out.Emit(ev)
		}
	})
}

func enableDNSClientLog(ctx context.Context, log *slog.Logger) error {
	dnsLogMu.Lock()
	defer dnsLogMu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err() // replaced, perhaps by a config that turns the sensor off
	}
	did, err := dnsClientSwitch().enable()
	if did {
		log.Info("dns sensor: enabled the DNS-Client operational log")
	}
	return err
}
