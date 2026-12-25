//go:build linux

package linux

import (
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Netdoodle/homexdr/agent/internal/filerate"
	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
)

type listEmitter []*event.Event

func (l *listEmitter) Emit(e *event.Event) { *l = append(*l, e) }

// A flood in a folder anyone can write is reported to the server once, and a root
// process's change in the same folder still gets through.
func TestFileSensorReportsDrops(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	s := newFileSensor(api.FileSensorConfig{Paths: []string{dir}}, nil,
		platform.Env{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	s.set(event.ModuleFanotify, api.SensorRunning, "")
	var out listEmitter
	p := filepath.Join(dir, "flood")
	for range fileBurst + 500 {
		s.emit(fileChange{Path: p, Type: event.TypeDeletion, Action: "deleted", Module: event.ModuleFanotify}, &out)
	}
	if len(out) < fileBurst || len(out) >= fileBurst+500 {
		t.Fatalf("%d of %d changes sent", len(out), fileBurst+500)
	}
	out = nil
	s.reportDrops(&out)
	s.reportDrops(&out)
	if len(out) != 1 || out[0].Event.Action != filerate.ActionDropped || out[0].Event.Module != event.ModuleFanotify ||
		out[0].Data["file_rate.bucket"] != filerate.BucketTemp {
		t.Fatalf("reports = %+v, want one for %s", out, filerate.BucketTemp)
	}

	if os.Getuid() != 0 {
		t.Skip("the rest needs root")
	}
	start := func(uid uint32) int64 {
		cmd := exec.Command("sleep", "30")
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return int64(cmd.Process.Pid)
	}
	root, user := start(0), start(1000)
	if !s.byRoot(root) || s.byRoot(user) || s.byRoot(0) || s.byRoot(1<<22+1) {
		t.Errorf("byRoot: root's process %v, user's %v, unknown %v, gone %v", s.byRoot(root), s.byRoot(user), s.byRoot(0), s.byRoot(1<<22+1))
	}
	for _, pid := range []int64{user, root} {
		out = nil
		for range 50 {
			s.emit(fileChange{Path: p, Type: event.TypeDeletion, Action: "deleted", PID: pid, Module: event.ModuleFanotify}, &out)
		}
		if pid == root && len(out) != 50 {
			t.Errorf("%d of 50 changes by root sent after a user's flood", len(out))
		}
		if pid == user && len(out) == 50 {
			t.Error("the user's budget was not used up")
		}
	}
}
