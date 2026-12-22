//go:build linux

package linux

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// program is what a process runs.
type program struct {
	exe, cwd string // "" when unknown
	args     []string
}

// programOf reads a running process's program from /proc.
func programOf(pid int64) program {
	return program{exe: readLink(pid, "exe"), cwd: readLink(pid, "cwd"), args: readCmdline(pid)}
}

// maintenanceOf returns the maintenance label of a process and the script that earned it:
// a root process (real UID 0) running one of the marked scripts, named by a clean absolute
// path among its first arguments. The script and the program running it must be files only
// root can write, in folders only root can write (rootOnly). A user running the same
// script, a command line that only mentions the path, a copy of the script elsewhere, and
// a script someone else could have changed all get nothing.
func maintenanceOf(pid int64, uid uint32, hasCreds bool, p program) (label, script string) {
	label, script = maintenanceScript(p.args)
	if label == "" {
		return "", ""
	}
	if !hasCreds {
		st, err := readStatus(pid)
		if err != nil {
			return "", ""
		}
		uid = st.UID
	}
	if uid != 0 || !rootOnly(script) || p.exe == "" || !rootOnly(p.exe) {
		return "", ""
	}
	return label, script
}

// keepsMaintenance reports whether a child of a labelled process gets the label too:
// the script that earned it is still one only root can write, and so is what the child
// itself runs. A maintenance script may start others (a backup's own hooks, say); one a
// user can write would otherwise run that user's commands under the label. When it cannot
// be told what the child runs, it gets no label: that costs an alert, not a gap.
func keepsMaintenance(script string, p program) bool {
	if script == "" || p.exe == "" || !rootOnly(script) || !rootOnly(p.exe) {
		return false
	}
	files, known := interpretedFiles(p)
	return known && !slices.ContainsFunc(files, func(f string) bool { return !rootOnly(f) })
}

// interpreters are the programs whose scripts are checked, each with the option letters
// that take code from the command line instead of a file.
var interpreters = map[string]string{
	"sh": "c", "bash": "c", "dash": "c", "ash": "c", "ksh": "c", "mksh": "c", "zsh": "c", "fish": "c",
	"php": "rBRE", "python": "c", "perl": "eE", "ruby": "e", "node": "ep", "nodejs": "ep", "lua": "e",
}

// interpreterOf returns the interpreters entry of a program name such as "bash",
// "python3.12" or "-sh" (a login shell).
func interpreterOf(path string) (code string, ok bool) {
	name := strings.TrimPrefix(filepath.Base(path), "-")
	code, ok = interpreters[strings.TrimRight(name, "0123456789.")]
	return code, ok
}

// takesCode reports an option that is followed by code: "-c", and in shells also "-ec".
func takesCode(opt, code string) bool {
	if code == "c" && strings.Contains(opt, "c") {
		return opt != "-norc" && opt != "-rcfile" // bash's long options work with one dash
	}
	return strings.Contains(code, opt[1:2])
}

// interpretedFiles returns the files an interpreter runs: its script, which is the first
// argument that names a file. A file right after an option may be the option's value
// (--rcfile FILE) or the script (-x SCRIPT), so it is returned and the search goes on.
// There are none for a program that is no interpreter and for code given on the command
// line, whose text comes from the parent. known is false when an interpreter runs
// something that is not visible here (standard input, a module, a file that is gone).
func interpretedFiles(p program) (files []string, known bool) {
	code, ok := interpreterOf(p.exe)
	if !ok && len(p.args) > 0 {
		code, ok = interpreterOf(p.args[0]) // busybox runs as its applet's name
	}
	if !ok {
		return nil, true
	}
	option := false
	for i, a := range p.args {
		if i == 0 || a == "" {
			continue
		}
		if a[0] == '-' {
			if len(a) > 1 && a[1] != '-' && takesCode(a, code) {
				return files, true
			}
			option = true
			continue
		}
		if !filepath.IsAbs(a) {
			if p.cwd == "" {
				return nil, false
			}
			a = filepath.Join(p.cwd, a)
		}
		if isRegular(a) {
			files = append(files, a)
			if !option {
				break
			}
		}
		option = false
	}
	return files, len(files) > 0
}

// isRegular reports a path to a regular file, through links. A variable for tests.
var isRegular = func(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// rootOnly is safefile.RootOnly, a variable for tests.
var rootOnly = safefile.RootOnly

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

// factsOf reads what lineage needs from a process: also whether it keeps its parent's
// maintenance label or earns one itself.
func factsOf(parent origin, pid int64, comm string, uid uint32, hasCreds bool, p program) procFacts {
	f := procFacts{sshd: sshdTrusted(pid, comm, uid, hasCreds)}
	if parent.maintenance != "" && keepsMaintenance(parent.script, p) {
		f.maintenance, f.script = parent.maintenance, parent.script
	} else {
		f.maintenance, f.script = maintenanceOf(pid, uid, hasCreds, p)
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
