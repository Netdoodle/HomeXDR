//go:build windows

package windows

import (
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

const (
	sysOpenSSH = `C:\Windows\System32\OpenSSH`
	pfOpenSSH  = `C:\Program Files\OpenSSH`
	userSID    = "S-1-5-21-1000-2000-3000-1001"
)

// stubSSHDDirs fixes the trusted OpenSSH folders, and makes every login record come from
// sshd, for the test.
func stubSSHDDirs(t *testing.T) {
	t.Helper()
	oldDirs, oldSender := sshdDirs, openSSHSender
	sshdDirs = func() []string { return []string{sysOpenSSH, pfOpenSSH} }
	openSSHSender = func(uint32) (bool, bool) { return true, true }
	t.Cleanup(func() { sshdDirs, openSSHSender = oldDirs, oldSender })
}

type lineageTable struct {
	m  *procMapper
	at time.Time
}

func (l lineageTable) add(pid, ppid int64, exe string, user *event.User) *procEntry {
	e := &procEntry{PID: pid, PPID: ppid, Name: baseName(exe), Executable: exe, User: user,
		EntityID: baseName(exe) + string(rune('a'+pid%26)) + time.Duration(pid).String(), Start: l.at}
	l.m.table.put(e)
	return e
}

func (l lineageTable) labels(e *procEntry) map[string]string {
	ev := &event.Event{Event: event.Meta{Action: "exec"}, Process: &event.Process{PID: e.PID, EntityID: e.EntityID}}
	l.m.labelLineage(ev)
	return ev.Labels
}

var system = &event.User{ID: "S-1-5-18", Name: "SYSTEM", Domain: "NT AUTHORITY"}

func TestWindowsSSHLineage(t *testing.T) {
	stubSSHDDirs(t)
	l := lineageTable{m: newProcMapper(testEnv(t), nil, nil), at: time.Now()}
	l.add(924, 776, `C:\Windows\System32\services.exe`, system)
	listener := l.add(3724, 924, sysOpenSSH+`\sshd.exe`, system)
	// The VM case: the service started at boot reads as hours in the future after NTP
	// sets the clock back, so only the recorded parent links the session to it.
	listener.Start = l.at.Add(8 * time.Hour)
	r := l.add(2140, 3724, sysOpenSSH+`\sshd.exe`, system)
	r.ParentEntityID = listener.EntityID
	l.add(4268, 2140, sysOpenSSH+`\sshd.exe`, nil)                      // -y, pre-auth
	l.add(6628, 2140, sysOpenSSH+`\sshd.exe`, &event.User{ID: userSID}) // -z, the user's
	ps := l.add(6344, 6628, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, &event.User{ID: userSID})
	other := l.add(100, 924, `C:\Windows\System32\svchost.exe`, system)

	sshLogins.note(2140, "SHA256:CbPtkGqAGFaaH0z/4IqYEnoLzKAIbUcg7YUvw6haT+A")
	if got := l.labels(ps); got["ssh_session"] != "2140" || got["ssh_key"] != "SHA256:CbPtkGqAGFaaH0z/4IqYEnoLzKAIbUcg7YUvw6haT+A" {
		t.Fatalf("labels = %v", got)
	}
	if got := l.labels(other); got != nil {
		t.Fatalf("svchost labels = %v", got)
	}
}

// OpenSSH 9.8 and later: sshd.exe starts sshd-session.exe per connection, which logs the
// login.
func TestWindowsSSHSessionProcess(t *testing.T) {
	stubSSHDDirs(t)
	l := lineageTable{m: newProcMapper(testEnv(t), nil, nil), at: time.Now()}
	l.add(924, 776, `C:\Windows\System32\services.exe`, system)
	l.add(3000, 924, pfOpenSSH+`\sshd.exe`, system)
	l.add(3100, 3000, pfOpenSSH+`\sshd-session.exe`, system)
	l.add(3101, 3100, pfOpenSSH+`\sshd-auth.exe`, nil)
	l.add(3102, 3100, pfOpenSSH+`\sshd-session.exe`, &event.User{ID: userSID})
	sh := l.add(3103, 3102, `C:\Windows\System32\cmd.exe`, &event.User{ID: userSID})
	sshLogins.note(3100, "")
	if got := l.labels(sh); got["ssh_session"] != "3100" {
		t.Fatalf("labels = %v", got)
	}
}

// Forge attempts: a program named like sshd elsewhere, or the real sshd run by a user.
func TestWindowsSSHForgery(t *testing.T) {
	stubSSHDDirs(t)
	l := lineageTable{m: newProcMapper(testEnv(t), nil, nil), at: time.Now()}
	alice := &event.User{ID: userSID, Name: "alice"}
	l.add(924, 776, `C:\Windows\System32\services.exe`, system)
	explorer := l.add(500, 924, `C:\Windows\explorer.exe`, alice)
	cases := []struct {
		name         string
		listener, s  string
		listenerUser *event.User
	}{
		{"sshd.exe in the user's folder", `C:\Users\alice\sshd.exe`, `C:\Users\alice\sshd.exe`, alice},
		{"sshd-session.exe in a temp folder", `C:\Users\alice\AppData\Local\Temp\sshd.exe`, `C:\Users\alice\AppData\Local\Temp\sshd-session.exe`, alice},
		{"look-alike folder", `C:\Windows\System32\OpenSSH2\sshd.exe`, `C:\Windows\System32\OpenSSH2\sshd.exe`, system},
		{"the real sshd run by the user", sysOpenSSH + `\sshd.exe`, sysOpenSSH + `\sshd.exe`, alice},
		{"by name only, no path", `sshd.exe`, `sshd.exe`, system},
	}
	for i, c := range cases {
		base := int64(1000 * (i + 1))
		ln := l.add(base, explorer.PID, c.listener, c.listenerUser)
		s := l.add(base+1, ln.PID, c.s, c.listenerUser)
		sh := l.add(base+2, s.PID, `C:\Windows\System32\cmd.exe`, alice)
		sshLogins.note(base+1, "SHA256:CbPtkGqAGFaaH0z/4IqYEnoLzKAIbUcg7YUvw6haT+A")
		if got := l.labels(sh); got != nil {
			t.Errorf("%s: labels %v", c.name, got)
		}
	}
}

func TestSSHDImage(t *testing.T) {
	stubSSHDDirs(t)
	cases := map[string]bool{
		sysOpenSSH + `\sshd.exe`:                   true,
		`c:\windows\system32\openssh\SSHD.EXE`:     true,
		`\\?\C:\Windows\System32\OpenSSH\sshd.exe`: true,
		pfOpenSSH + `\sshd-session.exe`:            true,
		pfOpenSSH + `\sshd-auth.exe`:               true,
		pfOpenSSH + `\ssh.exe`:                     false,
		pfOpenSSH + `\sub\sshd.exe`:                false,
		`C:\Program Files\OpenSSH-Win64\sshd.exe`:  false,
		`C:\Users\alice\sshd.exe`:                  false,
		`C:\Windows\System32\OpenSSH\..\sshd.exe`:  false,
		`sshd.exe`: false,
		``:         false,
	}
	for p, want := range cases {
		if got := sshdImage(p); got != want {
			t.Errorf("%q: %v", p, got)
		}
	}
}

func TestOpenSSHLoginRecord(t *testing.T) {
	stubSSHDDirs(t)
	rec := func(pid uint32) *Record {
		return &Record{Channel: "OpenSSH/Operational", EventID: 4, ProcessID: pid, Data: map[string]string{
			"process": "sshd",
			"payload": "Accepted publickey for hxadmin from 192.0.2.52 port 40941 ssh2: ED25519 SHA256:CbPtkGqAGFaaH0z/4IqYEnoLzKAIbUcg7YUvw6haT+A",
		}}
	}
	e := &event.Event{Data: map[string]any{}}
	mapOpenSSH(e, rec(2140))
	if e.Event.Action != "ssh_login" || e.User.Name != "hxadmin" || e.Source.IP != "192.0.2.52" || e.Process.PID != 2140 ||
		e.Labels["ssh_key"] != "SHA256:CbPtkGqAGFaaH0z/4IqYEnoLzKAIbUcg7YUvw6haT+A" || !sshLogins.known(2140) {
		t.Fatalf("event = %+v", e)
	}

	// Written into the channel by a process that is not sshd: no key, not remembered.
	openSSHSender = func(uint32) (bool, bool) { return false, true }
	e = &event.Event{Data: map[string]any{}}
	mapOpenSSH(e, rec(2141))
	if e.Event.Action != "ssh_login" || e.Labels != nil || sshLogins.known(2141) {
		t.Fatalf("forged record: %+v", e)
	}
	// From a process that is gone: the event keeps its key, the session table does not.
	openSSHSender = func(uint32) (bool, bool) { return false, false }
	e = &event.Event{Data: map[string]any{}}
	mapOpenSSH(e, rec(2142))
	if e.Labels["ssh_key"] == "" || sshLogins.known(2142) {
		t.Fatalf("gone sender: %+v", e)
	}
}
