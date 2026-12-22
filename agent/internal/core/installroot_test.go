package core

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/pipeline"
	"github.com/Netdoodle/homexdr/shared/event"
)

type rootPlatform struct {
	noSensorPlatform
	err   error
	paths []string
}

func (p *rootPlatform) SecureInstallRoot(paths ...string) error {
	p.paths = paths
	return p.err
}

type chanSink chan []byte

func (c chanSink) Append(line []byte) error { c <- append([]byte(nil), line...); return nil }

// A refused program-data folder is reported to the server once the agent is up; a safe
// one is not, and an agent that stops before it was up leaves nothing behind.
func TestSecureInstallRootReportsRefusal(t *testing.T) {
	sink := make(chanSink, 4)
	newAgent := func(p *rootPlatform) *Agent {
		return &Agent{plat: p, configPath: "/x/agent.json", dataDir: "/x/data", log: quiet}
	}
	run := func(a *Agent, ctx context.Context) chan struct{} {
		done := make(chan struct{})
		go func() { a.SecureInstallRoot(ctx); close(done) }()
		return done
	}
	wait := func(done chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("did not return")
		}
	}

	p := &rootPlatform{err: errors.New("made by someone else")}
	a := newAgent(p)
	done := run(a, context.Background())
	// Run sets the pipeline, then the heartbeat loop makes its first try.
	a.pipe = pipeline.New("agent-1", "test", "host", sink, quiet)
	select {
	case <-done:
		t.Fatal("returned before the agent was up")
	case <-time.After(300 * time.Millisecond):
	}
	a.hbMu.Lock()
	a.lastHBEr = "no server"
	a.hbMu.Unlock()
	wait(done)
	var ev event.Event
	if err := json.Unmarshal(<-sink, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Event.Action != ActionInstallRootRefused || ev.Event.Outcome != event.OutcomeFailure || ev.Agent.ID != "agent-1" {
		t.Errorf("event = %+v", ev)
	}
	if len(p.paths) != 2 || p.paths[0] != "/x/agent.json" || p.paths[1] != "/x/data" {
		t.Errorf("paths = %v", p.paths)
	}

	wait(run(newAgent(&rootPlatform{}), context.Background())) // safe: returns at once
	ctx, cancel := context.WithCancel(context.Background())
	done = run(newAgent(&rootPlatform{err: errors.New("x")}), ctx)
	cancel()
	wait(done)
	if len(sink) != 0 {
		t.Errorf("%d more events", len(sink))
	}
}
