package windows

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/event"
)

// Programs started from a network share (a UNC path or a mapped drive) are hashed and
// their version resource read off the event reader, with a deadline: opening a file on
// a slow or unreachable share can block for a long time, and the reader must keep up
// with the event log. The platform-neutral part is here so it is tested on every OS.

// netPathNotHashed is the event tag of a program start from a network path whose hash
// was wanted but could not be read in time (or the workers were busy).
const netPathNotHashed = "network_path_not_hashed"

// Network detail workers: how many, how many starts may wait, and how long a start
// event waits for its details before it is sent without them.
const (
	netDetailWorkers = 2
	netDetailQueue   = 64
	netDetailTimeout = 5 * time.Second
)

// isNetworkPath reports whether path is on a network share: a UNC path (\\server\share,
// \\?\UNC\..., \Device\Mup\...) or a drive letter remoteDrive says is mapped to one.
// Other \\ paths (device paths, \\?\GLOBALROOT) count too, so nothing unusual is opened
// on the reader. remoteDrive gets an upper-case letter and may be nil.
func isNetworkPath(path string, remoteDrive func(letter byte) bool) bool {
	p := strings.ReplaceAll(path, "/", `\`)
	if hasPrefixFold(p, `\Device\Mup\`) || hasPrefixFold(p, `\Device\LanmanRedirector\`) {
		return true
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\??\`) {
		p = p[4:]
		if hasPrefixFold(p, `UNC\`) || hasPrefixFold(p, `GLOBALROOT\`) {
			return true
		}
	} else if strings.HasPrefix(p, `\\`) {
		return true
	}
	if len(p) >= 2 && p[1] == ':' {
		c := p[0]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c >= 'A' && c <= 'Z' {
			return remoteDrive != nil && remoteDrive(c)
		}
	}
	return false
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// netDetails reads the details of programs on network paths with bounded workers.
// Every submitted event is emitted exactly once: with its details when the worker
// finishes before the deadline, otherwise without them (tagged when a hash was wanted).
// A worker stuck on a share is abandoned, not waited for.
type netDetails struct {
	// fetch reads the SHA-256 (when hash) and version resource (when pe) of a file. It
	// may block for as long as the share takes.
	fetch    func(path string, hash, pe bool) (string, *event.PE)
	timeout  time.Duration
	q        chan *netJob
	pending  sync.WaitGroup
	stopping atomic.Bool
}

type netJob struct {
	path     string
	ev       *event.Event
	out      platform.Emitter
	hash, pe bool
	done     atomic.Bool
	timer    *time.Timer
}

func newNetDetails(workers, queue int, timeout time.Duration, fetch func(string, bool, bool) (string, *event.PE)) *netDetails {
	n := &netDetails{fetch: fetch, timeout: timeout, q: make(chan *netJob, queue)}
	for range workers {
		go n.work()
	}
	return n
}

// submit queues a start event; it never blocks.
func (n *netDetails) submit(ev *event.Event, out platform.Emitter, hash, pe bool) {
	j := &netJob{path: ev.Process.Executable, ev: ev, out: out, hash: hash, pe: pe}
	n.pending.Add(1)
	j.timer = time.AfterFunc(n.timeout, func() { n.finish(j, "", nil, false) })
	select {
	case n.q <- j:
	default:
		j.timer.Stop()
		n.finish(j, "", nil, false)
	}
}

func (n *netDetails) work() {
	for j := range n.q {
		if n.stopping.Load() || j.done.Load() {
			j.timer.Stop()
			n.finish(j, "", nil, false)
			continue
		}
		sum, pe := n.fetch(j.path, j.hash, j.pe)
		j.timer.Stop()
		n.finish(j, sum, pe, true)
	}
}

// finish emits the event once: the first caller wins and later ones do nothing, so
// after a timeout the worker's late result never touches the event that was sent.
func (n *netDetails) finish(j *netJob, sum string, pe *event.PE, ok bool) {
	if !j.done.CompareAndSwap(false, true) {
		return
	}
	switch {
	case ok:
		if sum != "" {
			setSHA256(j.ev, sum)
		}
		if pe != nil && j.ev.Process.PE == nil {
			j.ev.Process.PE = pe
		}
	case j.hash:
		j.ev.Tags = append(j.ev.Tags, netPathNotHashed)
	}
	j.out.Emit(j.ev)
	n.pending.Done()
}

// stop sends what is queued without details and waits until every submitted event was
// emitted, at most the timeout. Workers blocked on a share are left behind; their
// results are discarded.
func (n *netDetails) stop() {
	n.stopping.Store(true)
	close(n.q)
	n.pending.Wait()
}

func setSHA256(ev *event.Event, sum string) {
	if ev.Process.Hash == nil {
		ev.Process.Hash = &event.Hash{}
	}
	ev.Process.Hash.SHA256 = sum
}
