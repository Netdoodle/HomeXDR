package core

import (
	"context"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/backoff"
	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/event"
)

// ActionInstallRootRefused is the event.action of the event sent when the folder with the
// agent's config and data is not safe.
const ActionInstallRootRefused = "agent_folder_refused"

// SecureInstallRoot locks down and checks the folder that holds the agent's default config
// and data (see platform.InstallRootSecurer). Checking everything in it can take long, so
// this runs next to Run and never holds up the start. A folder that is refused is logged
// and reported to the server; the agent still runs. ctx must end when Run returns.
func (a *Agent) SecureInstallRoot(ctx context.Context) {
	s, ok := a.plat.(platform.InstallRootSecurer)
	if !ok {
		return
	}
	err := s.SecureInstallRoot(a.configPath, a.dataDir)
	if err == nil {
		return
	}
	a.log.Warn("program-data folder", "err", err)
	if !a.waitRunning(ctx) {
		return
	}
	a.pipe.Emit(&event.Event{
		Event: event.Meta{
			Kind: event.KindEvent, Category: []string{event.CategoryConfiguration}, Type: []string{event.TypeInfo},
			Action: ActionInstallRootRefused, Outcome: event.OutcomeFailure, Module: event.ModuleHomeXDR, Dataset: "agent",
		},
		Message: "the agent's program-data folder is not safe: " + err.Error(),
		Data:    map[string]any{"agent.config_file": a.configPath, "agent.data_dir": a.dataDir},
	})
}

// waitRunning waits until Run has set the agent up, which it has once the first heartbeat
// was tried, and reports false when ctx ends first. The lock it shares with the heartbeat
// loop makes what Run set before starting the loops visible here.
func (a *Agent) waitRunning(ctx context.Context) bool {
	for {
		a.hbMu.Lock()
		ready := !a.lastHB.IsZero() || a.lastHBEr != ""
		a.hbMu.Unlock()
		if ready {
			return ctx.Err() == nil
		}
		if !backoff.SleepCtx(ctx, 200*time.Millisecond) {
			return false
		}
	}
}
