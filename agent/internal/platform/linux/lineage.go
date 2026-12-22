//go:build linux

package linux

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/authparse"
	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/agent/internal/safefile"
	"github.com/Netdoodle/homexdr/agent/internal/sensors/logtail"
	"github.com/Netdoodle/homexdr/shared/event"
)

// Lineage labels say where a process came from, so the server can tune maintenance work:
//
//   - ssh_session: the PID of the per-connection sshd process the process descends from.
//     It is the PID sshd logs "Accepted ..." under.
//   - ssh_key: the SHA256 fingerprint of the key that session logged in with.
//   - maintenance: "docker-update" when the process descends from Unraid's Docker update
//     scripts, "appdata-backup" when from the appdata backup plugin (which stops and
//     restarts every container). A descendant running something a user can write loses it.
//
// The labels feed alert suppression, so each comes only from facts an unprivileged user
// cannot set, never from a process name, argv or log text alone (lineage_trust.go):
// sshd is known by a real UID of root and a root-owned sshd program, a maintenance
// script by a root process running a script only root can write, and the key by sshd's own
// log record.
//
// The ancestry is walked once per process and cached, so it costs a few /proc reads
// for processes HomeXDR has not seen start.

// origin is what a process inherits from its ancestors.
type origin struct {
	sshd        bool  // the process itself is one of sshd's (sshdTrusted)
	sshSession  int64 // per-connection sshd PID it descends from
	maintenance string
	script      string // the script that earned maintenance
}

// procFacts is what lineage learns from a process itself.
type procFacts struct {
	sshd        bool   // sshdTrusted
	maintenance string // earned (maintenanceOf) or kept from the parent (keepsMaintenance)
	script      string // the script that earned it
}

// isSSHD reports sshd's process names, including OpenSSH 10's pre-auth helper. A name
// proves nothing by itself (any program can be called sshd): see sshdTrusted.
func isSSHD(comm string) bool { return comm == "sshd" || comm == "sshd-session" || comm == "sshd-auth" }

// combine derives a process's origin from its parent's. The maintenance label is not
// passed on here: factsOf decides whether the process keeps it.
func combine(parent origin, parentKnown bool, pid int64, f procFacts) origin {
	o := origin{sshSession: parent.sshSession, maintenance: f.maintenance, script: f.script}
	if f.sshd {
		o.sshd = true
		if parentKnown && parent.sshd && parent.sshSession == 0 {
			o.sshSession = pid // the first sshd below the listener: the session
		}
	}
	return o
}

const maxLineage = 32

// procOrigin computes the origin of a running process from /proc, caching it.
func (en *enricher) procOrigin(pid int64, depth int) (origin, bool) {
	st, err := readStat(pid)
	if err != nil {
		return origin{}, false
	}
	key := en.env.EntityID(pid, st.StartTick)
	if o, ok := en.origins.get(key); ok {
		return o, true
	}
	var parent origin
	known := false
	if st.PPID > 1 && depth < maxLineage {
		parent, known = en.procOrigin(st.PPID, depth+1)
	}
	o := combine(parent, known, pid, factsOf(parent, pid, st.Comm, 0, false, programOf(pid)))
	en.origins.put(key, o)
	return o, true
}

// labelLineage adds the lineage labels to a process start event.
func (en *enricher) labelLineage(ev *event.Event, pi *procInfo) {
	if en.origins == nil {
		return
	}
	var parent origin
	known := false
	if pi.PPID > 1 {
		if pi.HasParentKey {
			parent, known = en.origins.get(en.env.EntityID(pi.PPID, pi.ParentStartKey))
		}
		if !known {
			parent, known = en.procOrigin(pi.PPID, 1)
		}
	}
	o := combine(parent, known, pi.PID, factsOf(parent, pi.PID, pi.Comm, pi.UID, pi.HasCreds, program{exe: pi.program(), cwd: pi.Cwd, args: pi.Args}))
	en.origins.put(ev.Process.EntityID, o)
	if o.sshSession == 0 && o.maintenance == "" {
		return
	}
	if ev.Labels == nil {
		ev.Labels = map[string]string{}
	}
	if o.sshSession > 0 {
		ev.Labels["ssh_session"] = strconv.FormatInt(o.sshSession, 10)
		if fp := sshLogins.lookup(o.sshSession, !isSSHD(pi.Comm)); fp != "" {
			ev.Labels["ssh_key"] = fp
		}
	}
	if o.maintenance != "" {
		ev.Labels["maintenance"] = o.maintenance
	}
}

// A session's first commands often start before sshd's "Accepted" line reaches the log
// (on Unraid it goes through syslog), so they would miss ssh_key. Their start events are
// held back, off the event-reading path, until the line shows up or keyWaitMax passes.
const (
	keyWaitMax   = 1500 * time.Millisecond
	keyWaitStep  = 100 * time.Millisecond
	keyWaitFresh = 10 * time.Second // only sessions that began this recently are waited for
	keyWaitTail  = 64 << 10         // the line is new, so a short tail is enough
	keyWaitSlots = 64               // events held at once; past that they go out unlabelled
)

// sessionStart returns when a process started, or the zero time if it is gone.
var sessionStart = func(pid int64) time.Time {
	st, err := readStat(pid)
	if err != nil {
		return time.Time{}
	}
	return startTimeFromTicks(st.StartTick)
}

// keyPending returns the SSH session whose login line a start event should wait for, or 0.
func keyPending(ev *event.Event, now time.Time) int64 {
	if ev == nil || ev.Process == nil || ev.Labels == nil || ev.Labels["ssh_key"] != "" {
		return 0
	}
	sess, err := strconv.ParseInt(ev.Labels["ssh_session"], 10, 64)
	if err != nil || sess <= 0 || isSSHD(ev.Process.Name) {
		return 0
	}
	if _, known := sshLogins.known(sess); known {
		return 0 // a password login, already looked up
	}
	st := sessionStart(sess)
	if st.IsZero() || now.Sub(st) > keyWaitFresh {
		return 0
	}
	return sess
}

// keyWaiter emits each event once its session's key is known or the wait runs out.
type keyWaiter struct {
	out   platform.Emitter
	sess  int64
	slots chan struct{}
}

func (w keyWaiter) Emit(ev *event.Event) {
	select {
	case w.slots <- struct{}{}:
	default:
		w.out.Emit(ev)
		return
	}
	go func() {
		defer func() { <-w.slots }()
		if k := sshLogins.await(w.sess); k != "" {
			ev.Labels["ssh_key"] = k
		}
		w.out.Emit(ev)
	}()
}

// sshLoginRegistry maps the PID sshd logged a login under to the key it used ("" for a
// password or other non-key login).
type sshLoginRegistry struct {
	mu   sync.Mutex
	m    map[int64]sshLogin
	miss map[int64]time.Time // PIDs looked up in the logs and not found yet
	wait map[int64]chan struct{}
}

// known returns a session's key and whether its login has been seen.
func (r *sshLoginRegistry) known(pid int64) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.m[pid]
	return l.key, ok
}

// await waits up to keyWaitMax for session pid's login line, polling the end of the log
// files. Callers waiting on the same session share one poll.
func (r *sshLoginRegistry) await(pid int64) string {
	r.mu.Lock()
	if l, ok := r.m[pid]; ok {
		r.mu.Unlock()
		return l.key
	}
	if ch, ok := r.wait[pid]; ok {
		r.mu.Unlock()
		<-ch
		k, _ := r.known(pid)
		return k
	}
	if r.wait == nil {
		r.wait = map[int64]chan struct{}{}
	}
	ch := make(chan struct{})
	r.wait[pid] = ch
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.wait, pid)
		r.mu.Unlock()
		close(ch)
	}()
	deadline := time.Now().Add(keyWaitMax)
	for {
		if k, ok := r.known(pid); ok {
			return k
		}
		if key, found := scanLoginInLogs(pid, keyWaitTail); found {
			r.note(pid, key)
			k, _ := r.known(pid)
			return k
		}
		if !time.Now().Before(deadline) {
			return ""
		}
		time.Sleep(keyWaitStep)
	}
}

type sshLogin struct {
	key string
	at  time.Time
	// conflict: two different logins were logged for the PID of one session, so one of
	// them was forged; the session gets no key.
	conflict bool
}

var sshLogins = &sshLoginRegistry{m: map[int64]sshLogin{}, miss: map[int64]time.Time{}}

const sshLoginMax = 4096

func (r *sshLoginRegistry) note(pid int64, key string) {
	since := sessionStart(pid).Add(-sessionSlack)
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.m[pid]; ok && (old.key != key || old.conflict) && !old.at.Before(since) {
		// Recorded during this session's lifetime: a second, different login for it.
		r.m[pid] = sshLogin{at: old.at, conflict: true}
		delete(r.miss, pid)
		return
	}
	if len(r.m) >= sshLoginMax {
		var oldest int64
		var t time.Time
		for p, l := range r.m {
			if t.IsZero() || l.at.Before(t) {
				oldest, t = p, l.at
			}
		}
		delete(r.m, oldest)
	}
	r.m[pid] = sshLogin{key: key, at: time.Now()}
	delete(r.miss, pid)
}

// lookup returns the key of a session. When the auth sensor has not reported the login
// yet (it reads the log on a timer, and the first command of a session can start
// sooner), it reads the end of the log itself.
// A miss is remembered only when cacheMiss is set: sshd's own processes start before the
// login is logged, and the shell right after them must still look.
func (r *sshLoginRegistry) lookup(pid int64, cacheMiss bool) string {
	r.mu.Lock()
	l, ok := r.m[pid]
	missed, recently := r.miss[pid]
	r.mu.Unlock()
	if ok {
		return l.key
	}
	if recently && time.Since(missed) < 5*time.Second {
		return ""
	}
	if key, found := scanLoginInLogs(pid, sshLogTail); found {
		r.note(pid, key)
		k, _ := r.known(pid)
		return k
	}
	if !cacheMiss {
		return ""
	}
	r.mu.Lock()
	if len(r.miss) > 1024 {
		r.miss = map[int64]time.Time{}
	}
	r.miss[pid] = time.Now()
	r.mu.Unlock()
	return ""
}

// noteSSHLogin records a successful sshd login event from the auth sensor. Callers
// check the sender first (acceptLogin).
func noteSSHLogin(e *event.Event) {
	if e == nil || e.Event.Action != "ssh_login" || e.Event.Outcome != event.OutcomeSuccess || e.Process == nil || e.Process.PID <= 0 {
		return
	}
	sshLogins.note(e.Process.PID, e.Labels["ssh_key"])
}

// sshLogFiles are read when a session's login was not reported yet and journald is not
// running. Unraid and some minimal systems log sshd only to syslog or messages.
var sshLogFiles = []string{"/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages"}

const sshLogTail = 512 << 10

// sessionSlack allows for log timestamps in whole seconds when comparing them with a
// session's start.
const sessionSlack = 2 * time.Second

// reLoginTail matches what follows "Accepted " in a login line.
var reLoginTail = regexp.MustCompile(`^\S+ for \S+ from \S+`)

// scanLoginInLogs finds the login sshd logged under pid: from journald, whose own fields
// say who sent a record, when it runs; else from the log files. found with an empty key
// is a login without a key, or one that cannot be told (two different logins logged
// for the session). A variable for tests.
var scanLoginInLogs = func(pid, tail int64) (key string, found bool) {
	switch {
	case authJournalLive.Load():
		return "", false // the auth sensor follows journald and notes every login
	case useJournal():
		return scanLoginInJournal(pid)
	}
	return scanLoginInFiles(pid, tail)
}

// useJournal reports whether sshd logs reach journald. Then the files (rsyslog's copy)
// are not read: a user can write any text there through syslog. A variable for tests.
var useJournal = func() bool {
	_, ok := journalAvailable()
	return ok
}

// scanLoginInFiles reads the login from the end of the log files. Any local user can
// add lines to them through syslog, so only files root (or syslog) owns are read, only
// lines from the session's lifetime count, and two different logins for one session
// cancel out: found, without a key.
func scanLoginInFiles(pid, tail int64) (key string, found bool) {
	needle := []byte("[" + strconv.FormatInt(pid, 10) + "]: Accepted ")
	start := sessionStart(pid)
	now := time.Now()
	var keys []string
	for _, f := range sshLogFiles {
		b := readTail(f, tail)
		for len(b) > 0 {
			i := bytes.LastIndex(b, needle)
			if i < 0 {
				break
			}
			ls := bytes.LastIndexByte(b[:i], '\n') + 1
			end := i
			for end < len(b) && b[end] != '\n' {
				end++
			}
			line := string(b[ls:end])
			rest := string(b[i+len(needle) : end])
			b = b[:ls]
			// "Accepted key ED25519 SHA256:... found at ..." is logged before authentication
			// ends; only "Accepted <method> for <user> from ..." is the login.
			if !strings.Contains(line, "sshd") || !reLoginTail.MatchString(rest) {
				continue
			}
			if p, ok := logtail.ParseSyslog(line, now); ok && !start.IsZero() && !p.Time.IsZero() && p.Time.Before(start.Add(-sessionSlack)) {
				break // older than the session: an earlier process with the same PID
			}
			k := ""
			if g := authparse.SSHKeyTail.FindStringSubmatch(line); g != nil {
				k = g[2]
			}
			keys = append(keys, k)
		}
	}
	return oneLogin(keys)
}

// oneLogin returns the key of the logins found for one session: found when there is
// any, and no key when they disagree.
func oneLogin(keys []string) (string, bool) {
	if len(keys) == 0 {
		return "", false
	}
	for _, k := range keys[1:] {
		if k != keys[0] {
			return "", true
		}
	}
	return keys[0], true
}

// readTail returns up to n bytes from the end of a log file, if the file is one only
// root (or syslog) can write, reached without links a user could have made.
func readTail(path string, n int64) []byte {
	f, err := safefile.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 || !logFileTrusted(fi) {
		return nil
	}
	off := fi.Size() - n
	if off < 0 {
		off = 0
	}
	b := make([]byte, fi.Size()-off)
	k, _ := f.ReadAt(b, off)
	if k <= 0 {
		return nil
	}
	return b[:k]
}

func lastIndex(b, sep []byte) int { return strings.LastIndex(string(b), string(sep)) }

func lastNL(b []byte) int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == '\n' {
			return i
		}
	}
	return -1
}
