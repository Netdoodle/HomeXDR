//go:build linux

package linux

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/safefile"
	"github.com/Netdoodle/homexdr/shared/event"
	"golang.org/x/sys/unix"
)

const (
	keyAdmin = "SHA256:AdminKeyAdminKeyAdminKeyAdminKeyAdminKey0"
	keyUser  = "SHA256:UserKeyUserKeyUserKeyUserKeyUserKeyUserKey0"
)

// TestHelperSleep is the body of the helper process the trust tests start under other
// names; run normally it does nothing.
func TestHelperSleep(t *testing.T) {
	if os.Getenv("HX_HELPER_SLEEP") == "" {
		t.Skip("helper process only")
	}
	time.Sleep(30 * time.Second)
}

// startAs copies the test binary to dir/name and runs it as a sleeping helper. The
// process's name (comm) is then name, as for any program a user starts.
func startAs(t *testing.T, dir, name string) int64 {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	p := filepath.Join(dir, name)
	dst, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	dst.Close()
	cmd := exec.Command(p, "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), "HX_HELPER_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := int64(cmd.Process.Pid)
	for range 100 {
		if readLink(pid, "exe") == p {
			return pid
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("helper did not start")
	return 0
}

// A process named sshd is trusted only when it runs as root from a root-owned program in
// root-owned folders. Run as root and as an ordinary user (see the agent README).
func TestSSHDTrustedRealProcess(t *testing.T) {
	dir := t.TempDir()
	pid := startAs(t, dir, "sshd")
	st, err := readStat(pid)
	if err != nil || st.Comm != "sshd" {
		t.Fatalf("helper comm = %q, %v", st.Comm, err)
	}
	root := os.Getuid() == 0
	// The temp folder sits under /tmp, which anyone can write.
	if sshdTrusted(pid, st.Comm, 0, false) {
		t.Fatal("a program called sshd in a temp folder was trusted")
	}
	// The agent's own process is not sshd, whatever it is called.
	if sshdTrusted(int64(os.Getpid()), "sshd", 0, true) {
		t.Fatal("a process merely called sshd was trusted")
	}

	// Pretend every folder is root's: then only the owner of the program and the
	// process's real UID decide.
	trustDirs(t)
	if got := sshdTrusted(pid, st.Comm, 0, false); got != root {
		t.Fatalf("in trusted folders, running as uid %d: trusted = %v", os.Getuid(), got)
	}
	if sshdTrusted(pid, st.Comm, 1000, true) {
		t.Fatal("trusted with a real UID that is not root")
	}
	other := startAs(t, dir, "sshd-helper")
	if sshdTrusted(other, "sshd", 0, false) {
		t.Fatal("a program not called sshd was trusted under a forced name")
	}
}

func TestMaintenanceRealScript(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "emhttp", "plugins", "appdata.backup", "scripts", "backup.php")
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("<?php\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "php")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	prog := program{exe: exe, cwd: "/", args: []string{"/usr/bin/php", script}}
	maintenanceOf := func(uid uint32) string {
		l, _ := maintenanceOf(1, uid, true, prog)
		return l
	}
	uid := uint32(os.Getuid())
	if l := maintenanceOf(uid); l != "" {
		t.Fatalf("a script under /tmp counted: %q", l)
	}
	trustDirs(t)
	want := ""
	if uid == 0 {
		want = "appdata-backup"
	}
	if l := maintenanceOf(uid); l != want {
		t.Fatalf("uid %d: label %q, want %q", uid, l, want)
	}
	keeps := func() bool { return keepsMaintenance(script, prog) }
	if keeps() != (uid == 0) {
		t.Fatalf("uid %d: a child keeps the label: %v", uid, keeps())
	}
	for _, c := range []struct {
		path string
		mode os.FileMode
		back os.FileMode
	}{{script, 0o777, 0o644}, {script, 0o664, 0o644}, {exe, 0o775, 0o755}} {
		if err := os.Chmod(c.path, c.mode); err != nil {
			t.Fatal(err)
		}
		if l := maintenanceOf(0); l != "" || keeps() {
			t.Fatalf("%s with mode %o: label %q, kept by a child %v", c.path, c.mode, l, keeps())
		}
		if err := os.Chmod(c.path, c.back); err != nil {
			t.Fatal(err)
		}
	}
	// The folder's own permissions count too.
	safefile.RootWrites = strictRootWrites
	if l := maintenanceOf(0); l != "" || keeps() {
		t.Fatalf("below a folder anyone can write: label %q, kept by a child %v", l, keeps())
	}
}

// strictRootWrites is safefile.RootWrites as shipped, which trustDirs replaces.
var strictRootWrites = safefile.RootWrites

func TestLoginLineChecks(t *testing.T) {
	logf := keyWaitSetup(t)
	start := time.Now().Add(-time.Minute)
	sessionStart = func(int64) time.Time { return start }
	ts := func(d time.Duration) string { return start.Add(d).Local().Format(time.Stamp) }
	login := func(pid, key string, at time.Duration) string {
		return ts(at) + " NAS01 sshd-session[" + pid + "]: Accepted publickey for alice from 192.0.2.10 port 50000 ssh2: ED25519 " + key
	}
	// 5001: the real login, plus a forged line from before the session (an earlier
	// process with that PID, or a line written ahead of time): the old one is ignored.
	appendLine(t, logf, login("5001", keyAdmin, -time.Hour))
	appendLine(t, logf, login("5001", keyUser, time.Second))
	// 5002: a second, different login for the same session: one of them was forged.
	appendLine(t, logf, login("5002", keyUser, time.Second))
	appendLine(t, logf, login("5002", keyAdmin, 2*time.Second))
	// 5003: the same line twice (logged to two files) is one login.
	appendLine(t, logf, login("5003", keyUser, time.Second))
	appendLine(t, logf, login("5003", keyUser, time.Second))
	cases := []struct {
		pid   int64
		key   string
		found bool
	}{
		{5001, keyUser, true},
		{5002, "", true},
		{5003, keyUser, true},
		{5004, "", false},
	}
	for _, c := range cases {
		if k, found := scanLoginInFiles(c.pid, sshLogTail); k != c.key || found != c.found {
			t.Errorf("pid %d: %q %v", c.pid, k, found)
		}
	}
}

// Log files only root (or syslog) can write are read; one a user can write is not.
func TestLoginLogFileOwner(t *testing.T) {
	logf := keyWaitSetup(t)
	logFileTrusted = func(fi os.FileInfo) bool { return fi.Mode().Perm()&0o002 == 0 }
	appendLine(t, logf, "Nov 14 08:00:01 NAS01 sshd-session[6001]: Accepted publickey for root from 192.0.2.10 port 1 ssh2: ED25519 "+keyAdmin)
	if err := os.Chmod(logf, 0o666); err != nil {
		t.Fatal(err)
	}
	if k, found := scanLoginInFiles(6001, sshLogTail); found || k != "" {
		t.Fatalf("read a log file anyone can write: %q %v", k, found)
	}
}

func TestLogFileTrusted(t *testing.T) {
	f := filepath.Join(t.TempDir(), "auth.log")
	if err := os.WriteFile(f, []byte("x\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(f)
	if got := logFileTrusted(fi); got != (os.Getuid() == 0) {
		t.Fatalf("owner uid %d: trusted = %v", os.Getuid(), got)
	}
	os.Chmod(f, 0o646)
	fi, _ = os.Lstat(f)
	if logFileTrusted(fi) {
		t.Fatal("a file anyone can write was trusted")
	}
	l := f + ".link"
	os.Symlink(f, l)
	fi, _ = os.Lstat(l)
	if logFileTrusted(fi) {
		t.Fatal("a link was trusted")
	}
}

func TestLoginRegistryConflict(t *testing.T) {
	keyWaitSetup(t)
	start := time.Now()
	sessionStart = func(int64) time.Time { return start }
	sshLogins.note(7001, keyUser)
	sshLogins.note(7001, keyUser)
	if k, _ := sshLogins.known(7001); k != keyUser {
		t.Fatalf("same login twice: %q", k)
	}
	sshLogins.note(7001, keyAdmin) // a forged second login
	if k, ok := sshLogins.known(7001); k != "" || !ok {
		t.Fatalf("conflict: %q %v", k, ok)
	}
	sshLogins.note(7001, keyUser)
	if k, _ := sshLogins.known(7001); k != "" {
		t.Fatalf("conflict undone: %q", k)
	}
	// A record from before the session started belongs to an earlier process.
	sshLogins.mu.Lock()
	sshLogins.m[7002] = sshLogin{key: keyAdmin, at: start.Add(-time.Hour)}
	sshLogins.mu.Unlock()
	sshLogins.note(7002, keyUser)
	if k, _ := sshLogins.known(7002); k != keyUser {
		t.Fatalf("PID reused: %q", k)
	}
}

func TestAcceptLogin(t *testing.T) {
	keyWaitSetup(t)
	oldTrusted := sshdTrusted
	defer func() { sshdTrusted = oldTrusted }()
	sshdPID := int64(os.Getpid()) // stands in for a running sshd
	sshdTrusted = func(pid int64, _ string, _ uint32, _ bool) bool { return pid == sshdPID }
	login := func(pid int64) *event.Event {
		e := parseAuth(authMsg{App: "sshd", PID: pid, Msg: "Accepted publickey for root from 192.0.2.10 port 1 ssh2: ED25519 " + keyAdmin, Time: time.Now()})
		if e == nil || e.Labels["ssh_key"] != keyAdmin {
			t.Fatalf("parse: %+v", e)
		}
		return e
	}
	gone := int64(1 << 22)
	for gone < 1<<30 {
		if _, err := os.Stat(procPath(gone, "stat")); err != nil {
			break
		}
		gone++
	}
	helper := startAs(t, t.TempDir(), "logger")

	cases := []struct {
		name             string
		pid              int64
		fromFile, sender bool
		keepLabel, noted bool
	}{
		{"journal: sent by sshd", 100, false, true, true, true},
		{"journal: logger -t sshd", 101, false, false, false, false},
		{"file: PID is a running sshd", sshdPID, true, false, true, true},
		{"file: PID is some other process", helper, true, false, false, false},
		{"file: PID is gone", gone, true, false, true, false},
	}
	for _, c := range cases {
		e := login(c.pid)
		acceptLogin(e, c.fromFile, c.sender)
		_, noted := sshLogins.known(c.pid)
		if (e.Labels["ssh_key"] != "") != c.keepLabel || noted != c.noted {
			t.Errorf("%s: labels %v, noted %v", c.name, e.Labels, noted)
		}
	}
}

func TestLoginFromJournal(t *testing.T) {
	old := sshdProgram
	sshdProgram = func(p string) bool { return p == "/usr/lib/openssh/sshd-session" }
	defer func() { sshdProgram = old }()
	start := time.Now().Add(-time.Minute)
	us := func(d time.Duration) string { return itoa(start.Add(d).UnixMicro()) }
	rec := func(uid, exe, ident, msg string, at time.Duration) string {
		return `{"__REALTIME_TIMESTAMP":"` + us(at) + `","SYSLOG_IDENTIFIER":"` + ident + `","_PID":"8001","_UID":"` + uid + `","_EXE":"` + exe + `","MESSAGE":"` + msg + `"}`
	}
	accepted := func(key string) string {
		return "Accepted publickey for alice from 192.0.2.10 port 1 ssh2: ED25519 " + key
	}
	cases := []struct {
		name  string
		lines []string
		key   string
		found bool
	}{
		{"sshd's record", []string{rec("0", "/usr/lib/openssh/sshd-session", "sshd-session", accepted(keyUser), time.Second)}, keyUser, true},
		{"logger -t sshd as a user", []string{rec("1000", "/usr/bin/logger", "sshd", accepted(keyAdmin), time.Second)}, "", false},
		{"logger -t sshd as root", []string{rec("0", "/usr/bin/logger", "sshd", accepted(keyAdmin), time.Second)}, "", false},
		{"a user's copy of sshd", []string{rec("1000", "/home/alice/sshd-session", "sshd-session", accepted(keyAdmin), time.Second)}, "", false},
		{"forged next to the real one", []string{
			rec("0", "/usr/lib/openssh/sshd-session", "sshd-session", accepted(keyUser), time.Second),
			rec("1000", "/usr/bin/logger", "sshd-session", accepted(keyAdmin), 2*time.Second),
		}, keyUser, true},
		{"before the session", []string{rec("0", "/usr/lib/openssh/sshd-session", "sshd-session", accepted(keyAdmin), -time.Hour)}, "", false},
	}
	for _, c := range cases {
		k, found := loginFromJournal([]byte(strings.Join(c.lines, "\n")+"\n"), start)
		if k != c.key || found != c.found {
			t.Errorf("%s: %q %v", c.name, k, found)
		}
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

// stampNow is a syslog timestamp for now.
func stampNow() string { return time.Now().Format(time.Stamp) }

// trustDirs makes every folder count as root's for the test; files are still checked.
func trustDirs(t *testing.T) {
	t.Helper()
	old := safefile.DirTrusted
	safefile.DirTrusted = func(st *unix.Stat_t) bool { return st.Mode&unix.S_IFMT == unix.S_IFDIR || old(st) }
	oldWrites := safefile.RootWrites
	safefile.RootWrites = func(st *unix.Stat_t) bool { return st.Mode&unix.S_IFMT == unix.S_IFDIR || oldWrites(st) }
	t.Cleanup(func() { safefile.DirTrusted, safefile.RootWrites = old, oldWrites })
}
