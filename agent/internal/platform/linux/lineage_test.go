//go:build linux

package linux

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/event"
)

// fakeProc stands in for /proc facts: the PIDs that are a trusted sshd, and the real
// UID of each process (missing: root).
type fakeProc struct {
	sshd map[int64]bool
	uid  map[int64]uint32
}

func (f fakeProc) facts(parent origin, pid int64, comm string, args ...string) procFacts {
	return factsOf(parent, pid, comm, f.uid[pid], true, func() []string { return args })
}

// stubTrust replaces the /proc-backed checks for the test: sshdTrusted answers from
// fp.sshd, and maintenance scripts are root-owned when they start with /usr/local/emhttp.
func stubTrust(t *testing.T, fp fakeProc) {
	t.Helper()
	oldSSHD, oldRoot := sshdTrusted, scriptRootOwned
	sshdTrusted = func(pid int64, comm string, uid uint32, hasCreds bool) bool {
		return isSSHD(comm) && fp.sshd[pid] && hasCreds && uid == 0
	}
	scriptRootOwned = func(p string) bool { return strings.HasPrefix(p, "/usr/local/emhttp/") }
	t.Cleanup(func() { sshdTrusted, scriptRootOwned = oldSSHD, oldRoot })
}

func TestLineageSSHSession(t *testing.T) {
	fp := fakeProc{sshd: map[int64]bool{900: true, 1000: true}, uid: map[int64]uint32{1001: 1000, 1002: 1000, 1003: 1000}}
	stubTrust(t, fp)
	// OpenSSH 9.8+: listener sshd -> sshd-session (root, logs Accepted) -> forked
	// sshd-session (the user's) -> bash -> sed
	listener := combine(origin{}, true, 900, fp.facts(origin{}, 900, "sshd", "/usr/sbin/sshd"))
	if listener.sshSession != 0 || !listener.sshd {
		t.Fatalf("listener = %+v", listener)
	}
	session := combine(listener, true, 1000, fp.facts(listener, 1000, "sshd-session", "sshd-session: root [priv]"))
	child := combine(session, true, 1001, fp.facts(session, 1001, "sshd-session", "sshd-session: alice@notty"))
	bash := combine(child, true, 1002, fp.facts(child, 1002, "bash", "bash", "-c", "x"))
	sed := combine(bash, true, 1003, fp.facts(bash, 1003, "sed", "sed", "-i", "s/a/b/", "/etc/x"))
	if session.sshSession != 1000 || child.sshSession != 1000 || sed.sshSession != 1000 {
		t.Fatalf("session %+v child %+v sed %+v", session, child, sed)
	}
	// A process outside any session.
	if o := combine(origin{}, true, 50, fp.facts(origin{}, 50, "cron")); o.sshSession != 0 {
		t.Fatalf("cron = %+v", o)
	}
	// An sshd whose parent is unknown is not taken for a session.
	if o := combine(origin{}, false, 77, procFacts{sshd: true}); o.sshSession != 0 {
		t.Fatalf("orphan sshd = %+v", o)
	}
}

// Forge attempts: a user names their own processes like sshd's, or puts a maintenance
// path in their arguments. None of them may produce a label.
func TestLineageForgery(t *testing.T) {
	fp := fakeProc{
		sshd: map[int64]bool{900: true}, // the real listener
		uid:  map[int64]uint32{2000: 1000, 2001: 1000, 2002: 1000, 2100: 1000, 2101: 1000, 2200: 1000, 2300: 1000},
	}
	stubTrust(t, fp)
	cron := origin{}
	listener := combine(origin{}, true, 900, fp.facts(origin{}, 900, "sshd"))
	cases := []struct {
		name    string
		parent  origin
		pid     int64
		comm    string
		args    []string
		session bool
		maint   string
	}{
		{"user program named sshd", cron, 2000, "sshd", []string{"/home/alice/sshd"}, false, ""},
		{"user program named sshd-session", cron, 2001, "sshd-session", []string{"sshd-session: root [priv]"}, false, ""},
		{"child of a fake listener", combine(cron, true, 2000, fp.facts(cron, 2000, "sshd")), 2002, "sshd-session", nil, false, ""},
		{"user's own sshd under the real listener", listener, 2100, "sshd", []string{"/usr/sbin/sshd", "-D", "-p", "2222"}, false, ""},
		{"argv naming the update script", cron, 2101, "bash", []string{"bash", "-c", "echo /usr/local/emhttp/plugins/dynamix.docker.manager/scripts/x"}, false, ""},
		{"user running the real script", cron, 2200, "php", []string{"/usr/bin/php", "/usr/local/emhttp/plugins/appdata.backup/scripts/backup.php"}, false, ""},
		{"root running a copy elsewhere", cron, 2400, "php", []string{"/usr/bin/php", "/tmp/plugins/appdata.backup/backup.php"}, false, ""},
		{"root, path with dot-dot", cron, 2401, "php", []string{"/usr/bin/php", "/usr/local/emhttp/plugins/appdata.backup/../../../../tmp/x"}, false, ""},
		{"root, script after many arguments", cron, 2402, "php", []string{"/usr/bin/php", "-d", "x=1", "-q", "/usr/local/emhttp/plugins/appdata.backup/scripts/backup.php"}, false, ""},
		{"root running the real script", cron, 2500, "php", []string{"/usr/bin/php", "-q", "/usr/local/emhttp/plugins/appdata.backup/scripts/backup.php"}, false, "appdata-backup"},
		{"root via shebang", cron, 2501, "update_container", []string{"/bin/bash", "/usr/local/emhttp/plugins/dynamix.docker.manager/scripts/update_container", "frigate"}, false, "docker-update"},
	}
	for _, c := range cases {
		o := combine(c.parent, true, c.pid, fp.facts(c.parent, c.pid, c.comm, c.args...))
		if (o.sshSession != 0) != c.session || o.maintenance != c.maint {
			t.Errorf("%s: %+v", c.name, o)
		}
	}
}

func TestLineageMaintenance(t *testing.T) {
	fp := fakeProc{uid: map[int64]uint32{}}
	stubTrust(t, fp)
	php := combine(origin{}, true, 10, fp.facts(origin{}, 10, "php", "/usr/bin/php", "/usr/local/emhttp/plugins/dynamix.docker.manager/scripts/update_container", "frigate"))
	grep := combine(php, true, 11, fp.facts(php, 11, "grep", "grep", "x", "/boot/config/plugins/dockerMan/templates-user/my-frigate.xml"))
	if grep.maintenance != "docker-update" {
		t.Fatalf("grep = %+v", grep)
	}
	bk := combine(origin{}, true, 20, fp.facts(origin{}, 20, "php", "php", "/usr/local/emhttp/plugins/appdata.backup/scripts/backup.php"))
	if bk.maintenance != "appdata-backup" {
		t.Fatalf("backup = %+v", bk)
	}
}

func TestSSHKeyFromLogs(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "syslog")
	log := "Nov 11 09:27:05 NAS01 sshd-session[3078858]: Accepted publickey for root from 192.168.110.52 port 12115 ssh2: ED25519 SHA256:WaETwa68OJhBShgClfIkGSkFhB7ppvxZJJ03HcZ4zoI\n" +
		"Nov 11 09:27:06 NAS01 sshd-session[3078900]: Accepted password for root from 192.168.110.52 port 12116 ssh2\n" +
		"Nov 11 09:27:07 NAS01 emhttpd: something [3078858]: Accepted nothing\n"
	if err := os.WriteFile(f, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	old := sshLogFiles
	sshLogFiles = []string{filepath.Join(dir, "missing"), f}
	defer func() { sshLogFiles = old }()
	trustLogFiles(t)

	r := &sshLoginRegistry{m: map[int64]sshLogin{}, miss: map[int64]time.Time{}}
	if k := r.lookup(3078858, true); k != "SHA256:WaETwa68OJhBShgClfIkGSkFhB7ppvxZJJ03HcZ4zoI" {
		t.Fatalf("key = %q", k)
	}
	if k := r.lookup(3078900, true); k != "" {
		t.Fatalf("password login key = %q", k)
	}
	if _, ok := r.m[3078900]; !ok {
		t.Fatal("password login not remembered")
	}
	if k := r.lookup(42, true); k != "" || r.miss[42].IsZero() {
		t.Fatalf("unknown pid: key %q, miss %v", k, r.miss[42])
	}

	e := parseAuth(authMsg{App: "sshd-session", PID: 3078858, Msg: "Accepted publickey for root from 192.168.110.52 port 12115 ssh2: ED25519 SHA256:WaETwa68OJhBShgClfIkGSkFhB7ppvxZJJ03HcZ4zoI", Time: time.Now()})
	if e == nil || e.Labels["ssh_key"] != "SHA256:WaETwa68OJhBShgClfIkGSkFhB7ppvxZJJ03HcZ4zoI" || e.Data["ssh_key_type"] != "ED25519" {
		t.Fatalf("auth event = %+v", e)
	}
}

// keyWaitSetup points the log scan at a temp file, gives every session a fresh start time
// and empties the login registry. It returns the log path.
func keyWaitSetup(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "syslog")
	if err := os.WriteFile(f, []byte("Nov 14 08:00:00 NAS01 emhttpd: unrelated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldFiles, oldStart, oldReg := sshLogFiles, sessionStart, sshLogins
	sshLogFiles = []string{f}
	sessionStart = func(int64) time.Time { return time.Now().Add(-time.Second) }
	sshLogins = &sshLoginRegistry{m: map[int64]sshLogin{}, miss: map[int64]time.Time{}}
	t.Cleanup(func() { sshLogFiles, sessionStart, sshLogins = oldFiles, oldStart, oldReg })
	trustLogFiles(t)
	return f
}

// trustLogFiles reads the log files from the log files (not journald), and takes the
// test's own files, which are not root's when the test does not run as root, for
// root's.
func trustLogFiles(t *testing.T) {
	t.Helper()
	oldTrusted, oldJournal := logFileTrusted, useJournal
	logFileTrusted = func(os.FileInfo) bool { return true }
	useJournal = func() bool { return false }
	t.Cleanup(func() { logFileTrusted, useJournal = oldTrusted, oldJournal })
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
}

func sshEvent(name, session string) *event.Event {
	return &event.Event{Process: &event.Process{Name: name}, Labels: map[string]string{"ssh_session": session}}
}

func TestKeyWaitLateLoginLine(t *testing.T) {
	logf := keyWaitSetup(t)
	const fp = "SHA256:WaETwa68OJhBShgClfIkGSkFhB7ppvxZJJ03HcZ4zoI"
	got := make(chan *event.Event, 8)
	out := platform.EmitterFunc(func(e *event.Event) { got <- e })
	slots := make(chan struct{}, 4)

	// Two commands of the same session, both started before the login line was logged.
	evs := []*event.Event{sshEvent("bash", "4242"), sshEvent("sqlite3", "4242")}
	for _, ev := range evs {
		sess := keyPending(ev, time.Now())
		if sess != 4242 {
			t.Fatalf("keyPending = %d", sess)
		}
		keyWaiter{out: out, sess: sess, slots: slots}.Emit(ev)
	}
	select {
	case e := <-got:
		t.Fatalf("emitted before the login line: %+v", e.Labels)
	case <-time.After(250 * time.Millisecond):
	}
	appendLine(t, logf, stampNow()+" NAS01 sshd-session[4242]: Accepted publickey for root from 192.168.110.52 port 50000 ssh2: ED25519 "+fp)
	for range evs {
		select {
		case e := <-got:
			if e.Labels["ssh_key"] != fp {
				t.Fatalf("ssh_key = %q", e.Labels["ssh_key"])
			}
		case <-time.After(keyWaitMax):
			t.Fatal("held event never emitted")
		}
	}
	if k, ok := sshLogins.known(4242); !ok || k != fp {
		t.Fatalf("registry = %q, %v", k, ok)
	}
	if len(slots) != 0 {
		t.Fatalf("%d slots still held", len(slots))
	}
	// Later commands of the session no longer wait.
	if sess := keyPending(sshEvent("ls", "4242"), time.Now()); sess != 0 {
		t.Fatalf("known session still pending: %d", sess)
	}
}

// OpenSSH logs "Accepted key ... found at" while checking the key, before the login line.
// A scan between the two must keep looking, not record a keyless (password) login.
func TestKeyWaitIgnoresPreauthLine(t *testing.T) {
	logf := keyWaitSetup(t)
	const fp = "SHA256:WaETwa68OJhBShgClfIkGSkFhB7ppvxZJJ03HcZ4zoI"
	appendLine(t, logf, stampNow()+" NAS01 sshd-session[735599]: Accepted key ED25519 "+fp+" found at /root/.ssh/authorized_keys:1")
	appendLine(t, logf, stampNow()+" NAS01 sshd-session[735599]: Postponed publickey for root from 192.168.110.52 port 21680 ssh2 [preauth]")
	if k, found := scanLoginInLogs(735599, keyWaitTail); found {
		t.Fatalf("pre-auth line taken as the login: key %q", k)
	}
	if k := sshLogins.lookup(735599, false); k != "" {
		t.Fatalf("lookup = %q", k)
	}
	if _, known := sshLogins.known(735599); known {
		t.Fatal("pre-auth line recorded as a login")
	}

	got := make(chan *event.Event, 1)
	keyWaiter{out: platform.EmitterFunc(func(e *event.Event) { got <- e }), sess: 735599, slots: make(chan struct{}, 1)}.Emit(sshEvent("bash", "735599"))
	time.Sleep(2 * keyWaitStep)
	appendLine(t, logf, stampNow()+" NAS01 sshd-session[735599]: Accepted key ED25519 "+fp+" found at /root/.ssh/authorized_keys:1")
	appendLine(t, logf, stampNow()+" NAS01 sshd-session[735599]: Accepted publickey for root from 192.168.110.52 port 21680 ssh2: ED25519 "+fp)
	select {
	case e := <-got:
		if e.Labels["ssh_key"] != fp {
			t.Fatalf("ssh_key = %q", e.Labels["ssh_key"])
		}
	case <-time.After(keyWaitMax + time.Second):
		t.Fatal("held event never emitted")
	}
}

func TestKeyWaitTimesOut(t *testing.T) {
	keyWaitSetup(t)
	got := make(chan *event.Event, 1)
	start := time.Now()
	keyWaiter{out: platform.EmitterFunc(func(e *event.Event) { got <- e }), sess: 99, slots: make(chan struct{}, 1)}.Emit(sshEvent("bash", "99"))
	select {
	case e := <-got:
		if e.Labels["ssh_key"] != "" {
			t.Fatalf("ssh_key = %q", e.Labels["ssh_key"])
		}
		if d := time.Since(start); d < keyWaitMax-keyWaitStep || d > keyWaitMax+time.Second {
			t.Fatalf("waited %v", d)
		}
	case <-time.After(keyWaitMax + 2*time.Second):
		t.Fatal("event lost after the wait ran out")
	}
}

func TestKeyWaitSkips(t *testing.T) {
	keyWaitSetup(t)
	now := time.Now()
	for _, name := range []string{"sshd-session", "sshd-auth"} {
		if s := keyPending(sshEvent(name, "7"), now); s != 0 {
			t.Fatalf("sshd's own process %s waited: %d", name, s)
		}
	}
	labelled := sshEvent("bash", "7")
	labelled.Labels["ssh_key"] = "SHA256:x"
	if s := keyPending(labelled, now); s != 0 {
		t.Fatalf("labelled event waited: %d", s)
	}
	if s := keyPending(&event.Event{Process: &event.Process{Name: "bash"}}, now); s != 0 {
		t.Fatalf("event outside SSH waited: %d", s)
	}
	sshLogins.note(8, "") // a password login
	if s := keyPending(sshEvent("bash", "8"), now); s != 0 {
		t.Fatalf("password session waited: %d", s)
	}
	sessionStart = func(int64) time.Time { return now.Add(-time.Minute) }
	if s := keyPending(sshEvent("bash", "9"), now); s != 0 {
		t.Fatalf("old session waited: %d", s)
	}
	sessionStart = func(int64) time.Time { return time.Time{} }
	if s := keyPending(sshEvent("bash", "9"), now); s != 0 {
		t.Fatalf("ended session waited: %d", s)
	}

	// With every slot taken the event goes out at once, unlabelled.
	var mu sync.Mutex
	var sent []*event.Event
	full := make(chan struct{}, 1)
	full <- struct{}{}
	keyWaiter{out: platform.EmitterFunc(func(e *event.Event) { mu.Lock(); sent = append(sent, e); mu.Unlock() }), sess: 10, slots: full}.Emit(sshEvent("bash", "10"))
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 {
		t.Fatalf("full slots: %d events sent synchronously", len(sent))
	}
}
