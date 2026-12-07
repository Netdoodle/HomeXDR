package windows

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/event"
)

func TestIsNetworkPath(t *testing.T) {
	remote := func(c byte) bool { return c == 'Z' }
	for _, c := range []struct {
		path string
		want bool
	}{
		{`\\fileserver\share\tool.exe`, true},
		{`//fileserver/share/tool.exe`, true},
		{`\\?\UNC\fileserver\share\tool.exe`, true},
		{`\??\UNC\fileserver\share\tool.exe`, true},
		{`\Device\Mup\fileserver\share\tool.exe`, true},
		{`\device\mup\fileserver\share\tool.exe`, true},
		{`\\?\GLOBALROOT\Device\Mup\fileserver\share\tool.exe`, true},
		{`\\.\pipe\x`, true},
		{`Z:\tool.exe`, true},
		{`z:\tool.exe`, true},
		{`\\?\Z:\tool.exe`, true},
		{`C:\Windows\System32\cmd.exe`, false},
		{`\\?\C:\Windows\System32\cmd.exe`, false},
		{`cmd.exe`, false},
		{``, false},
	} {
		if got := isNetworkPath(c.path, remote); got != c.want {
			t.Errorf("isNetworkPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
	if isNetworkPath(`Z:\x`, nil) {
		t.Error("a drive letter is remote without a drive check")
	}
}

// syncEmitter records emitted events.
type syncEmitter struct {
	mu  sync.Mutex
	evs []*event.Event
	ch  chan *event.Event
}

func newSyncEmitter() *syncEmitter { return &syncEmitter{ch: make(chan *event.Event, 1000)} }

func (e *syncEmitter) Emit(ev *event.Event) {
	e.mu.Lock()
	e.evs = append(e.evs, ev)
	e.mu.Unlock()
	e.ch <- ev
}

func (e *syncEmitter) wait(t *testing.T, d time.Duration) *event.Event {
	t.Helper()
	select {
	case ev := <-e.ch:
		return ev
	case <-time.After(d):
		t.Fatal("no event emitted")
		return nil
	}
}

func startEvent(path string) *event.Event {
	return &event.Event{Event: event.Meta{Action: "exec"}, Process: &event.Process{Executable: path}}
}

var _ platform.Emitter = (*syncEmitter)(nil)

// A share that never answers blocks neither submit nor, beyond the timeout, the event:
// it goes out without a hash, tagged, and the late result is discarded.
func TestNetDetailsSlowShareDoesNotBlockTheReader(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	fetch := func(path string, hash, pe bool) (string, *event.PE) {
		calls.Add(1)
		<-release // the share hangs
		return "late", &event.PE{Company: "late"}
	}
	n := newNetDetails(1, 2, 50*time.Millisecond, fetch)
	out := newSyncEmitter()
	start := time.Now()
	evs := make([]*event.Event, 10)
	for i := range evs {
		evs[i] = startEvent(`\\fileserver\share\tool.exe`)
		n.submit(evs[i], out, true, true)
	}
	if d := time.Since(start); d > 20*time.Millisecond {
		t.Fatalf("submitting 10 events took %v: the reader was blocked", d)
	}
	for range evs {
		ev := out.wait(t, 2*time.Second)
		if ev.Process.Hash != nil || !slices.Contains(ev.Tags, netPathNotHashed) {
			t.Errorf("event without details: hash %+v tags %v", ev.Process.Hash, ev.Tags)
		}
	}
	close(release)
	n.stop()
	time.Sleep(20 * time.Millisecond)
	out.mu.Lock()
	defer out.mu.Unlock()
	if len(out.evs) != len(evs) {
		t.Errorf("%d events emitted, want each of the %d once", len(out.evs), len(evs))
	}
	for _, ev := range evs {
		if ev.Process.Hash != nil || ev.Process.PE != nil {
			t.Error("a late result changed an event that was already sent")
		}
	}
}

func TestNetDetailsFastShare(t *testing.T) {
	fetch := func(path string, hash, pe bool) (string, *event.PE) {
		if path != `Z:\tool.exe` {
			t.Errorf("fetch path %q", path)
		}
		sum := ""
		if hash {
			sum = "abc"
		}
		return sum, &event.PE{OriginalFileName: "tool.exe"}
	}
	n := newNetDetails(2, 8, time.Second, fetch)
	out := newSyncEmitter()
	ev := startEvent(`Z:\tool.exe`)
	n.submit(ev, out, true, true)
	got := out.wait(t, time.Second)
	if got.Process.Hash == nil || got.Process.Hash.SHA256 != "abc" || got.Process.PE == nil || got.Process.PE.OriginalFileName != "tool.exe" || len(got.Tags) != 0 {
		t.Errorf("event = %+v", got.Process)
	}
	// Without hashing only the version resource is read, and a timeout adds no tag.
	ev2 := startEvent(`Z:\tool.exe`)
	n.submit(ev2, out, false, true)
	got = out.wait(t, time.Second)
	if got.Process.Hash != nil || got.Process.PE == nil {
		t.Errorf("event = %+v", got.Process)
	}
	n.stop()
}

// stop returns within about the timeout even with a worker stuck on a share, and every
// queued event has been sent by then.
func TestNetDetailsStopIsBounded(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	n := newNetDetails(1, 4, 100*time.Millisecond, func(string, bool, bool) (string, *event.PE) {
		<-release
		return "", nil
	})
	out := newSyncEmitter()
	for range 3 {
		n.submit(startEvent(`\\fileserver\share\x.exe`), out, true, false)
	}
	start := time.Now()
	n.stop()
	if d := time.Since(start); d > time.Second {
		t.Errorf("stop took %v", d)
	}
	out.mu.Lock()
	defer out.mu.Unlock()
	if len(out.evs) != 3 {
		t.Errorf("%d events sent by stop, want 3", len(out.evs))
	}
}
