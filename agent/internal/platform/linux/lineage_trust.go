//go:build linux

package linux

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/safefile"
	"github.com/Netdoodle/homexdr/shared/event"
)

// What the lineage labels trust. A local user controls their processes' names, argv and
// cgroups (with delegation), and can write any text to syslog, so none of those decide
// a label alone.

// sshdTrusted reports one of sshd's own processes from facts a user cannot set: it runs
// with a real UID of root, from a root-owned sshd program in root-owned folders, as
// /proc/<pid>/exe shows. A user's program called sshd, a link called sshd to a setuid
// program, and the real sshd started by a user all fail. uid is the real UID when
// hasCreds is set; otherwise it is read from /proc. A variable for tests.
var sshdTrusted = func(pid int64, comm string, uid uint32, hasCreds bool) bool {
	if pid <= 0 || !isSSHD(comm) {
		return false
	}
	if !hasCreds {
		st, err := readStatus(pid)
		if err != nil {
			return false
		}
		uid = st.UID
	}
	return uid == 0 && rootProgram(pid, isSSHD)
}

// rootProgram reports whether process pid runs a program whose file name passes name
// and that only root can change (safefile.RootOwned). The running file is checked
// through /proc/<pid>/exe as well, so this holds after an upgrade replaced it on disk.
func rootProgram(pid int64, name func(string) bool) bool {
	path := readLink(pid, "exe")
	if path == "" || !name(filepath.Base(path)) || !safefile.RootOwned(path) {
		return false
	}
	fi, err := os.Stat(procPath(pid, "exe"))
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && fi.Mode().IsRegular() && st.Uid == 0 && st.Mode&0o022 == 0
}

// sshdProgram reports a path that is an sshd program only root can change, for log
// records that name their sender's executable (journald's _EXE). A variable for tests.
var sshdProgram = func(path string) bool {
	return filepath.IsAbs(path) && isSSHD(filepath.Base(path)) && safefile.RootOwned(path)
}

// maintenanceMarkers map a path in a maintenance script's location to its label.
var maintenanceMarkers = []struct{ path, label string }{
	{"/plugins/dynamix.docker.manager/", "docker-update"},
	{"/plugins/ca.update.applications/", "docker-update"},
	{"/plugins/appdata.backup/", "appdata-backup"},
}

// maintenanceArgs is how many leading arguments may name the script: the interpreter,
// an option or two, and the script ("/usr/bin/php -q /usr/local/emhttp/plugins/...").
const maintenanceArgs = 4

// maintenanceOf returns the maintenance label of a process: a root process (real UID 0)
// running one of the marked scripts, named by a clean absolute path among its first
// arguments, which must be a root-owned file in root-owned folders. A user running the
// same script, a command line that only mentions the path, and a copy of the script
// elsewhere all get nothing.
func maintenanceOf(pid int64, uid uint32, hasCreds bool, args []string) string {
	label, script := maintenanceScript(args)
	if label == "" {
		return ""
	}
	if !hasCreds {
		st, err := readStatus(pid)
		if err != nil {
			return ""
		}
		uid = st.UID
	}
	if uid != 0 || !scriptRootOwned(script) {
		return ""
	}
	return label
}

// scriptRootOwned is safefile.RootOwned, a variable for tests.
var scriptRootOwned = safefile.RootOwned

// maintenanceScript finds a marked script among the leading arguments.
func maintenanceScript(args []string) (label, path string) {
	for i, a := range args {
		if i >= maintenanceArgs {
			break
		}
		if !filepath.IsAbs(a) || filepath.Clean(a) != a {
			continue
		}
		for _, m := range maintenanceMarkers {
			if strings.Contains(a, m.path) {
				return m.label, a
			}
		}
	}
	return "", ""
}

// factsOf reads what lineage needs from a process. args is called only when needed.
func factsOf(parent origin, pid int64, comm string, uid uint32, hasCreds bool, args func() []string) procFacts {
	f := procFacts{sshd: sshdTrusted(pid, comm, uid, hasCreds)}
	if parent.maintenance == "" {
		f.maintenance = maintenanceOf(pid, uid, hasCreds, args())
	}
	return f
}

// logFileTrusted reports a log file only root, or the syslog account (Ubuntu), can
// write. A variable for tests.
var logFileTrusted = func(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || st.Mode&0o002 != 0 || (st.Mode&0o020 != 0 && st.Gid != 0) {
		return false
	}
	return st.Uid == 0 || users.name(st.Uid) == "syslog"
}

// authJournalLive is set while the auth sensor follows journald: every login then
// reaches the registry from records journald vouches for, and nothing else is read.
var authJournalLive atomic.Bool

// acceptLogin decides whether a login record may label anything (ssh_key) and be
// noted for the session's processes. senderSSHD is what journald says about the
// sender; for a log file line (fromFile) the line's own PID must be a running sshd
// (sshdTrusted). A line naming a process that is gone cannot be checked: its event
// keeps its label, but it is not noted, so it cannot label a later session that gets
// the same PID. Anything else loses the label.
func acceptLogin(e *event.Event, fromFile, senderSSHD bool) {
	if e == nil || e.Event.Action != "ssh_login" {
		return
	}
	if fromFile && e.Process != nil && e.Process.PID > 0 {
		if st, err := readStat(e.Process.PID); err == nil {
			senderSSHD = sshdTrusted(e.Process.PID, st.Comm, 0, false)
		} else {
			return // gone
		}
	}
	if !senderSSHD {
		if e.Labels != nil {
			delete(e.Labels, "ssh_key")
			if len(e.Labels) == 0 {
				e.Labels = nil
			}
		}
		return
	}
	noteSSHLogin(e)
}

// scanLoginInJournal asks journald for the login sshd logged under pid, when the auth
// sensor is not following the journal. Only records journald says sshd sent count.
func scanLoginInJournal(pid int64) (string, bool) {
	jc, ok := journalAvailable()
	if !ok {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, jc, "--output=json", "--no-pager", "--quiet", "--lines=200",
		"_PID="+strconv.FormatInt(pid, 10)).Output()
	if err != nil && len(out) == 0 {
		return "", false
	}
	return loginFromJournal(out, sessionStart(pid))
}

// loginFromJournal reads the logins in journal JSON lines: only records sent by sshd
// (journald's own fields) and logged since the session started.
func loginFromJournal(out []byte, start time.Time) (string, bool) {
	var keys []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), maxJournalLine)
	for sc.Scan() {
		rec, ok := parseJournalEntry(sc.Bytes())
		if !ok || !rec.sshd {
			continue
		}
		if !start.IsZero() && !rec.msg.Time.IsZero() && rec.msg.Time.Before(start.Add(-sessionSlack)) {
			continue
		}
		e := parseAuth(rec.msg)
		if e == nil || e.Event.Action != "ssh_login" || e.Event.Outcome != event.OutcomeSuccess {
			continue
		}
		keys = append(keys, e.Labels["ssh_key"])
	}
	return oneLogin(keys)
}
