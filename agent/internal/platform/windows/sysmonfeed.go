//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/filerate"
	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
)

// The network, file, registry, dns and library sensors (docs/sysmon.md) all read the
// Sysmon log (dns only while HomeXDR's configuration is in use: dnsclient.go). They share one reader, the feed: one subscription for the events of the
// sensors that are running (sysmonmap.go maps them), plus process start and exit, which
// keep the feed's own process table current so every event gets the entity ID of its
// process. Each sensor registers with the feed while it runs; the feed starts with the
// first, resubscribes when the set changes and stops with the last. Its position is kept
// in its own bookmark.

// Whether HomeXDR manages the Sysmon configuration, as the last Sysmon check found it
// (sysmon.go), for the telemetry sensors' status.
const (
	sysmonStateUnknown int32 = iota
	sysmonStateManaged       // HomeXDR's configuration
	sysmonStateForeign       // someone else's configuration, or a Sysmon HomeXDR does not run
	sysmonStateOff           // the host's "Sysmon events" setting is off
)

var sysmonConfigState atomic.Int32

// telemetrySensor is one of the Sysmon telemetry sensors; the feed sets its status and
// emits its events.
type telemetrySensor struct {
	sensorState
	env     platform.Env
	kind    string
	limiter *filerate.Limiter // file sensor only
}

// File events are rate limited as on Linux and macOS (package filerate): protected,
// decoy and integrity-monitored paths are never limited.
const (
	fileEventsPerSec = 200 // sustained rate per tree; bursts up to fileBurst
	fileBurst        = 1000
)

func newTelemetrySensor(kind string, env platform.Env) *telemetrySensor {
	s := &telemetrySensor{sensorState: sensorState{name: kind}, env: env, kind: kind}
	if kind == "file" {
		s.limiter = filerate.New(fileEventsPerSec, fileBurst, "windows")
	}
	return s
}

// Name returns the sensor kind.
func (s *telemetrySensor) Name() string { return s.kind }

// Run registers with the feed until ctx is cancelled.
func (s *telemetrySensor) Run(ctx context.Context, out platform.Emitter) error {
	s.set(event.ModuleEventLog, api.SensorRunning, "starting")
	c := &feedConsumer{kind: s.kind, st: &s.sensorState, out: countingEmitter{s: &s.sensorState, out: out}, limiter: s.limiter}
	sysmonTelemetry.add(s.env, c)
	<-ctx.Done()
	sysmonTelemetry.remove(c)
	return nil
}

// Status adds why events may be missing although the Sysmon log is read: HomeXDR does
// not manage Sysmon's configuration, so it may not log this sensor's events.
func (s *telemetrySensor) Status() api.SensorStatus {
	st := s.sensorState.Status()
	if st.State != api.SensorRunning || st.Error != "" {
		return st
	}
	what := sysmonIDsText(sysmonKindIDs[s.kind])
	switch sysmonConfigState.Load() {
	case sysmonStateOff:
		st.Message = "Sysmon events are off for this host, so these events come only if Sysmon's own configuration logs " + what
	case sysmonStateForeign:
		st.Message = "HomeXDR does not manage this Sysmon's configuration, so these events come only if it logs " + what
	default:
		st.Message = "from Sysmon " + what
	}
	if s.limiter != nil {
		if d := s.limiter.Summary(); d != "" {
			st.Message += "; " + d
		}
	}
	return st
}

// sysmonIDsText formats event IDs for messages: "event 3", "events 2, 11 and 26".
func sysmonIDsText(ids []uint32) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = fmt.Sprint(id)
	}
	if len(s) == 1 {
		return "event " + s[0]
	}
	return "events " + strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

type feedConsumer struct {
	kind string
	st   *sensorState
	out  platform.Emitter
	// limiter, when set, limits the events by their file path.
	limiter *filerate.Limiter
}

// sysmonFeed is the shared reader.
type sysmonFeed struct {
	mu        sync.Mutex
	consumers map[string]*feedConsumer // by kind
	stop      context.CancelFunc       // nil while not running
	done      chan struct{}
	wake      chan struct{} // the set of consumers changed
}

var sysmonTelemetry = &sysmonFeed{consumers: map[string]*feedConsumer{}, wake: make(chan struct{}, 1)}

func (f *sysmonFeed) add(env platform.Env, c *feedConsumer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.consumers[c.kind] = c
	if f.stop == nil {
		ctx, cancel := context.WithCancel(context.Background())
		f.stop, f.done = cancel, make(chan struct{})
		go f.run(ctx, env, f.done)
		return
	}
	f.poke()
}

// remove unregisters a consumer; the last one stops the feed and waits for it. A
// consumer that was already replaced by its successor (same kind) changes nothing.
func (f *sysmonFeed) remove(c *feedConsumer) {
	f.mu.Lock()
	if f.consumers[c.kind] == c {
		delete(f.consumers, c.kind)
	}
	if len(f.consumers) == 0 && f.stop != nil {
		stop, done := f.stop, f.done
		f.stop, f.done = nil, nil
		f.mu.Unlock()
		stop()
		<-done
		return
	}
	f.poke()
	f.mu.Unlock()
}

func (f *sysmonFeed) poke() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// wanted is the sorted event IDs the running consumers need.
func (f *sysmonFeed) wanted() []uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []uint32
	for kind := range f.consumers {
		ids = append(ids, sysmonKindIDs[kind]...)
	}
	slices.Sort(ids)
	return ids
}

func (f *sysmonFeed) consumer(kind string) *feedConsumer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.consumers[kind]
}

func (f *sysmonFeed) setAll(state, errMsg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.consumers {
		c.st.set(event.ModuleEventLog, state, errMsg)
	}
}

// feedQuery selects process start and exit and the given telemetry events.
func feedQuery(ids []uint32) string {
	parts := []string{"EventID=1", "EventID=5"}
	for _, id := range ids {
		parts = append(parts, fmt.Sprintf("EventID=%d", id))
	}
	return "*[System[(" + strings.Join(parts, " or ") + ")]]"
}

// sysmonMissingHint says how to get Sysmon, for degraded statuses.
const sysmonMissingHint = `: turn on "Sysmon events" for this host (Windows 11 has Sysmon built in) or install Sysmon`

func (f *sysmonFeed) run(ctx context.Context, env platform.Env, done chan struct{}) {
	defer close(done)
	m := newProcMapper(env, newWinProcs(), nil)
	if _, err := m.loadSnapshot(); err != nil {
		env.Log.Debug("sysmon telemetry: process snapshot incomplete", "err", err)
	}
	bm := bookmarkFile(env.DataDir, "telemetry", sysmonChannel)
	retry := 5 * time.Second
	for ctx.Err() == nil {
		ids := f.wanted()
		var problem string
		enabled, err := channelEnabled(sysmonChannel)
		switch {
		case errors.Is(err, errChannelNotFound):
			problem = "Sysmon is not installed" + sysmonMissingHint
		case errors.Is(err, errAccessDenied):
			problem = "the Sysmon log cannot be read: access denied (the agent service runs as SYSTEM)"
		case err != nil:
			problem = "the Sysmon log cannot be read: " + err.Error()
		case !enabled:
			problem = "the Sysmon log is disabled" + sysmonMissingHint
		}
		if problem == "" {
			sub, err := subscribe(subscribeOptions{Channel: sysmonChannel, Query: feedQuery(ids), BookmarkFile: bm, Log: env.Log})
			if err != nil {
				problem = "the Sysmon log cannot be read: " + err.Error()
			} else {
				f.setAll(api.SensorRunning, "")
				env.Log.Info("sysmon telemetry running", "events", ids, "resumed", sub.resumed)
				inner, cancel := context.WithCancel(ctx)
				go f.watch(inner, cancel)
				started := time.Now()
				err = sub.run(inner, func(r *Record) { f.dispatch(m, r) })
				cancel()
				sub.Close()
				if ctx.Err() != nil {
					return
				}
				if err == nil {
					continue // the consumers changed or the log went away: look again
				}
				if time.Since(started) > readRetryMax {
					retry = 5 * time.Second
				}
				problem = "reading the Sysmon log failed: " + err.Error()
				env.Log.Warn("sysmon telemetry: read failed", "err", err, "retry_in", retry)
			}
		}
		f.setAll(api.SensorDegraded, problem)
		wait := channelRecheck
		if strings.HasPrefix(problem, "reading") {
			wait, retry = retry, min(retry*2, readRetryMax)
		}
		select {
		case <-ctx.Done():
			return
		case <-f.wake:
		case <-time.After(wait):
		}
	}
}

// watch ends the current subscription when the consumers change or the Sysmon log is
// gone.
func (f *sysmonFeed) watch(ctx context.Context, cancel context.CancelFunc) {
	t := time.NewTicker(channelRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.wake:
			cancel()
			return
		case <-t.C:
			if ok, err := channelEnabled(sysmonChannel); err != nil || !ok {
				cancel()
				return
			}
		}
	}
}

// dispatch updates the process table from process events and hands telemetry events to
// their sensor.
func (f *sysmonFeed) dispatch(m *procMapper, r *Record) {
	if r.EventID == 1 || r.EventID == 5 {
		m.handle(r)
		return
	}
	c := f.consumer(sysmonKindOf(r.EventID))
	if c == nil {
		return
	}
	ev := m.telemetry(r)
	if ev == nil {
		return
	}
	if c.limiter != nil && ev.File != nil {
		// Changes by LocalSystem have their own budget, which a user's flood cannot use up.
		bySystem := func() bool {
			if ev.Process == nil || ev.Process.User == nil {
				return false
			}
			u := ev.Process.User
			return u.ID == "S-1-5-18" || (u.ID == "" && strings.EqualFold(u.Name, "SYSTEM"))
		}
		if !c.limiter.AllowBy(ev.File.Path, bySystem) {
			// A bucket that starts dropping is reported to the server, at most once a
			// minute per bucket.
			for _, d := range c.limiter.Report(time.Minute) {
				m.env.Log.Warn("file sensor: rate limit reached, events dropped", "tree", d.Bucket, "dropped", d.Dropped)
				c.out.Emit(d.Event(event.ModuleEventLog))
			}
			return
		}
	}
	c.out.Emit(ev)
}
