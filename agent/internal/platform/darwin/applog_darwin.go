//go:build darwin

package darwin

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os/exec"
	"path"
	"strconv"
	"syscall"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
)

// appLogMaxLine caps one `log stream` record; longer records are skipped whole.
const appLogMaxLine = 1 << 20

// applogSensor forwards application error and fault messages from the unified log
// (`log stream`), filtered by the app log config and rate-limited, so a chatty app cannot
// flood the server.
type applogSensor struct {
	sensorState
	cfg api.AppLogConfig
	env platform.Env
}

func newAppLogSensor(cfg api.AppLogConfig, env platform.Env) *applogSensor {
	return &applogSensor{sensorState: sensorState{name: "applog"}, cfg: cfg, env: env}
}

// Run streams the unified log until ctx is cancelled, restarting `log stream` with a
// backoff when it exits.
func (s *applogSensor) Run(ctx context.Context, out platform.Emitter) error {
	pred, err := buildAppLogPredicate(s.cfg)
	if err != nil {
		s.set(event.ModuleAppLog, api.SensorDegraded, "invalid app log config: "+err.Error())
		<-ctx.Done()
		return nil
	}
	out = countingEmitter{s: &s.sensorState, out: out}
	lim := newAppLogLimiter(s.cfg.MaxPerMinute, time.Now)
	wait := time.Second
	for {
		s.set(event.ModuleAppLog, api.SensorRunning, "")
		started := time.Now()
		err := s.stream(ctx, pred, lim, out)
		if ctx.Err() != nil {
			return nil
		}
		dropped, suppressed := lim.counts()
		s.set(event.ModuleAppLog, api.SensorDegraded,
			fmt.Sprintf("%v (dropped %d, repeats suppressed %d)", err, dropped, suppressed))
		s.env.Log.Warn("applog sensor: log stream stopped", "err", err, "retry_in", wait)
		if time.Since(started) > 5*time.Minute {
			wait = time.Second // it ran fine for a while: start the backoff again
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		wait = min(wait*2, time.Minute)
	}
}

func (s *applogSensor) stream(ctx context.Context, pred string, lim *appLogLimiter, out platform.Emitter) error {
	args := []string{"stream", "--style", "ndjson"}
	if s.cfg.Level == "default" {
		args = append(args, "--level", "default")
	}
	args = append(args, "--predicate", pred)
	cmd := exec.CommandContext(ctx, "/usr/bin/log", args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	var stderr lockedBuffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start log stream: %w", err)
	}
	r := bufio.NewReaderSize(stdout, 256<<10)
	var long bool // inside a record longer than appLogMaxLine
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !long && len(buf)+len(chunk) <= appLogMaxLine {
				buf = append(buf, chunk...)
			} else {
				long, buf = true, buf[:0]
			}
			continue
		case len(chunk) > 0 && !long && len(buf)+len(chunk) <= appLogMaxLine:
			line := append(buf, chunk...)
			if ev, ok := parseAppLogLine(line, s.cfg.Exclude); ok {
				key := ev.Message
				if ev.Process != nil {
					key = path.Base(ev.Process.Executable) + "\x00" + key
				}
				if ev.Log != nil {
					key = ev.Log.Logger + "\x00" + key
				}
				h := fnv.New64a()
				_, _ = h.Write([]byte(key))
				if lim.allow(strconv.FormatUint(h.Sum64(), 16)) { // bounded memory per key
					out.Emit(ev)
				}
			}
		}
		long, buf = false, buf[:0]
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				_ = cmd.Process.Kill()
			}
			break
		}
	}
	werr := cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("log stream exited (%v): %s", werr, stderr.String())
}
