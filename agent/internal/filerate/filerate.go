// Package filerate limits how many file events the file sensors send, with one limit
// per tree of the file system, so a flood of changes in one place (a temp folder, a
// build in someone's home) cannot use up the budget of another. Changes to system and
// protected paths (system binaries and configuration, decoy files, paths under file
// integrity monitoring) are never limited: writing there needs root, or is itself what
// an alert is about.
//
// Each tree has two budgets: one for places only root can change and for changes a root
// process made, and one for everything else. So a user (or a world-writable folder in a
// root-owned tree) can only empty the second, never the one root's changes count against.
package filerate

import (
	"fmt"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/sensors/decoy"
	"github.com/Netdoodle/homexdr/shared/event"
)

// maxBuckets bounds the buckets of one limiter (each home gets up to four). Homes beyond
// it share "home" and "persistence"; the fixed trees always have their own.
const maxBuckets = 256

// rootSuffix marks the bucket of a tree for places only root can change and changes a
// root process made.
const rootSuffix = " (root)"

// Limiter is a token bucket per tree. It is safe for concurrent use.
type Limiter struct {
	rate, burst float64
	classify    func(path string) (bucket string, protected bool)
	now         func() time.Time
	rootOnly    func(path string) bool // only root can change path

	mu      sync.Mutex
	buckets map[string]*bucket
	warned  time.Time
}

type bucket struct {
	tokens  float64
	last    time.Time
	dropped uint64 // since the last warning
	total   uint64 // since the start

	unreported uint64 // since the last Report
	reported   time.Time
}

// New returns a limiter allowing rate events a second per tree, in bursts up to burst,
// with the trees and protected paths of goos (runtime.GOOS).
func New(rate, burst float64, goos string) *Limiter {
	return &Limiter{rate: rate, burst: burst, now: time.Now, buckets: map[string]*bucket{},
		rootOnly: newOwnerCache().rootOnly,
		classify: func(p string) (string, bool) {
			b, prot := Classify(goos, p)
			return b, prot || decoy.IsDecoy(p) || integrityPath(p)
		}}
}

// Allow reports whether a change to path may be sent, for sensors that do not know which
// process made it.
func (l *Limiter) Allow(path string) bool { return l.AllowBy(path, nil) }

// AllowBy is Allow for a change whose process is known. byRoot reports whether that
// process belongs to root (its real UID, which a user cannot set) and is called only when
// the path itself does not settle which budget the change counts against.
func (l *Limiter) AllowBy(path string, byRoot func() bool) bool {
	name, protected := l.classify(path)
	if protected {
		return true
	}
	suffix := ""
	if l.rootOnly(path) || (byRoot != nil && byRoot()) {
		suffix = rootSuffix
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucketFor(name, suffix, now)
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	b.dropped++
	b.total++
	b.unreported++
	return false
}

// bucketFor returns the bucket of a tree, making it on first use. Only the names with a
// user in them ("home/<user>") can grow in number, so only those are bounded. The caller
// holds l.mu.
func (l *Limiter) bucketFor(name, suffix string, now time.Time) *bucket {
	if b := l.buckets[name+suffix]; b != nil {
		return b
	}
	if tree, _, _ := strings.Cut(name, "/"); len(l.buckets) >= maxBuckets && (tree == BucketHome || tree == BucketPersistence) {
		name = tree
		if b := l.buckets[name+suffix]; b != nil {
			return b
		}
	}
	b := &bucket{tokens: l.burst, last: now}
	l.buckets[name+suffix] = b
	return b
}

// Drop is what one bucket dropped since it was last reported.
type Drop struct {
	Bucket  string
	Dropped uint64 // since the last report
	Total   uint64 // since the sensor started
}

// Report returns the buckets whose drops should be reported now: one that started
// dropping at once, and then each bucket at most once per interval with what it dropped
// in between. Callers poll it.
func (l *Limiter) Report(interval time.Duration) []Drop {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var out []Drop
	for name, b := range l.buckets {
		if b.unreported == 0 || (!b.reported.IsZero() && now.Sub(b.reported) < interval) {
			continue
		}
		out = append(out, Drop{Bucket: name, Dropped: b.unreported, Total: b.total})
		b.unreported, b.reported = 0, now
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bucket < out[j].Bucket })
	return out
}

// Event describes the drop to the server. module is the sensor's event.Module* value.
// It carries no file: nothing is known about the changes that were dropped but where
// they were.
func (d Drop) Event(module string) *event.Event {
	return &event.Event{
		Event: event.Meta{
			Kind: event.KindEvent, Category: []string{event.CategoryFile}, Type: []string{event.TypeInfo},
			Action: ActionDropped, Outcome: event.OutcomeFailure, Module: module, Dataset: "file",
		},
		Message: fmt.Sprintf("file events dropped by the rate limit: %d in %s", d.Dropped, d.Bucket),
		Data: map[string]any{
			"file_rate.bucket": d.Bucket, "file_rate.dropped": d.Dropped, "file_rate.dropped_total": d.Total,
		},
	}
}

// ActionDropped is the event.action of Drop.Event.
const ActionDropped = "file_events_dropped"

// DroppedSince returns the events dropped per bucket since the last call that returned
// any, at most once per interval (for a periodic warning); nil when there is nothing to
// report yet.
func (l *Limiter) DroppedSince(interval time.Duration) map[string]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := l.now(); !l.warned.IsZero() && now.Sub(l.warned) < interval {
		return nil
	}
	var out map[string]uint64
	for name, b := range l.buckets {
		if b.dropped > 0 {
			if out == nil {
				out = map[string]uint64{}
			}
			out[name] = b.dropped
			b.dropped = 0
		}
	}
	if out != nil {
		l.warned = l.now()
	}
	return out
}

// Totals returns the events dropped per bucket since the limiter started.
func (l *Limiter) Totals() map[string]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]uint64{}
	for name, b := range l.buckets {
		if b.total > 0 {
			out[name] = b.total
		}
	}
	return out
}

// Summary describes the drops for the sensor status ("" when none): the buckets with
// the most drops first.
func (l *Limiter) Summary() string {
	t := l.Totals()
	if len(t) == 0 {
		return ""
	}
	names := make([]string, 0, len(t))
	for n := range t {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if t[names[i]] != t[names[j]] {
			return t[names[i]] > t[names[j]]
		}
		return names[i] < names[j]
	})
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, fmt.Sprintf("%s %d", n, t[n]))
	}
	return "events dropped by the rate limit: " + strings.Join(parts, ", ")
}

// ---- trees ----

// Bucket names.
const (
	BucketTemp        = "temp"
	BucketHome        = "home"
	BucketPersistence = "persistence" // + "/<user>": autostart files in a home
	BucketVar         = "var"         // what is in none of the var/ trees below
	BucketVarLog      = "var/log"
	BucketVarSpool    = "var/spool"
	BucketVarLib      = "var/lib"
	BucketVarCache    = "var/cache"
	BucketVarWWW      = "var/www"
	BucketContainers  = "var/containers" // container images and writable layers
	BucketLibCaches   = "library/caches"
	BucketLibLogs     = "library/logs"
	BucketApps        = "apps"
	BucketProgramData = "programdata" // Windows %ProgramData%
	BucketWindows     = "windows"     // what is in %WINDIR% outside the protected folders
	BucketOther       = "other"
)

// tree is a path prefix and what it maps to.
type tree struct {
	prefix    string
	bucket    string
	protected bool
}

// Longer prefixes are listed first where they overlap (the first match wins).
var linuxTrees = []tree{
	{"/root/.ssh", "", true},
	{"/var/spool/cron", "", true},
	{"/etc", "", true}, {"/bin", "", true}, {"/sbin", "", true}, {"/lib", "", true}, {"/lib32", "", true},
	{"/lib64", "", true}, {"/libx32", "", true}, {"/boot", "", true},
	{"/usr/bin", "", true}, {"/usr/sbin", "", true}, {"/usr/lib", "", true}, {"/usr/lib32", "", true},
	{"/usr/lib64", "", true}, {"/usr/libexec", "", true}, {"/usr/local/bin", "", true},
	{"/usr/local/sbin", "", true}, {"/usr/local/lib", "", true},
	{"/tmp", BucketTemp, false}, {"/var/tmp", BucketTemp, false}, {"/dev/shm", BucketTemp, false},
	{"/var/crash", BucketTemp, false}, // world-writable, like /var/tmp
	{"/home", BucketHome, false}, {"/root", BucketHome, false},
	{"/var/log", BucketVarLog, false}, {"/var/spool", BucketVarSpool, false}, {"/var/mail", BucketVarSpool, false},
	{"/var/lib/docker", BucketContainers, false}, {"/var/lib/containerd", BucketContainers, false},
	{"/var/lib/containers", BucketContainers, false},
	{"/var/lib", BucketVarLib, false}, {"/var/cache", BucketVarCache, false}, {"/var/www", BucketVarWWW, false},
	{"/var", BucketVar, false},
	{"/opt", BucketApps, false}, {"/usr/local", BucketApps, false}, {"/srv", BucketApps, false},
}

var darwinTrees = []tree{
	{"/var/root/.ssh", "", true},
	{"/library/caches", BucketLibCaches, false}, {"/library/logs", BucketLibLogs, false},
	{"/system", "", true}, {"/library", "", true},
	{"/etc", "", true}, {"/bin", "", true}, {"/sbin", "", true},
	{"/usr/bin", "", true}, {"/usr/sbin", "", true}, {"/usr/lib", "", true}, {"/usr/libexec", "", true},
	{"/tmp", BucketTemp, false}, {"/var/tmp", BucketTemp, false}, {"/var/folders", BucketTemp, false},
	{"/users", BucketHome, false}, {"/var/root", BucketHome, false},
	{"/var/log", BucketVarLog, false}, {"/var/spool", BucketVarSpool, false}, {"/var/mail", BucketVarSpool, false},
	{"/var/db", BucketVarLib, false},
	{"/var", BucketVar, false},
	{"/applications", BucketApps, false}, {"/usr/local", BucketApps, false}, {"/opt", BucketApps, false},
}

// windowsTrees use lower-case paths with forward slashes and no drive letter.
var windowsTrees = []tree{
	{"/windows/system32", "", true}, {"/windows/syswow64", "", true}, {"/windows/tasks", "", true},
	{"/programdata/microsoft/windows/start menu/programs/startup", "", true},
	{"/windows/temp", BucketTemp, false},
	{"/windows", BucketWindows, false},
	{"/users", BucketHome, false},
	{"/programdata", BucketProgramData, false},
	{"/program files (x86)", BucketApps, false}, {"/program files", BucketApps, false},
}

// homePersistence are places in a home folder that start programs (relative to it):
// they get their own bucket per user, so a flood elsewhere in the home cannot hide them.
var homePersistence = []string{
	".ssh", ".config/autostart", ".config/systemd", ".bashrc", ".bash_profile", ".bash_login", ".profile",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", "library/launchagents",
	"appdata/roaming/microsoft/windows/start menu/programs/startup",
}

// Classify returns the bucket of a path on goos and whether it is a protected system
// path that is never rate limited. Paths in homes get a bucket per user
// ("home/<user>", "persistence/<user>").
func Classify(goos, path string) (string, bool) {
	p := filepath.ToSlash(filepath.Clean(path))
	trees := linuxTrees
	if goos == "darwin" {
		// Endpoint Security reports real paths: the data volume through its firmlink
		// and /etc, /tmp and /var under /private. APFS is case-insensitive by default.
		p = strings.ToLower(p)
		if rest, ok := strings.CutPrefix(p, "/system/volumes/data/"); ok {
			p = "/" + rest
		}
		for _, d := range []string{"/private/etc", "/private/tmp", "/private/var"} {
			if p == d || strings.HasPrefix(p, d+"/") {
				p = strings.TrimPrefix(p, "/private")
				break
			}
		}
		trees = darwinTrees
	}
	if goos == "windows" {
		// NTFS is case-insensitive; a local drive letter is dropped, so C:\Windows and
		// D:\Windows map alike. UNC paths (//server/share) stay in "other".
		p = strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
		if len(p) >= 2 && p[1] == ':' {
			p = p[2:]
		}
		p = cleanSlash(p)
		trees = windowsTrees
	}
	for _, t := range trees {
		rest, ok := under(p, t.prefix)
		if !ok {
			continue
		}
		if t.protected {
			return "", true
		}
		if t.bucket == BucketHome {
			return homeBucket(t.prefix, rest), false
		}
		return t.bucket, false
	}
	return BucketOther, false
}

// homeBucket names the bucket of a path below a homes folder (/home, /Users) or a
// single home (/root, /var/root); rest is the path below prefix.
func homeBucket(prefix, rest string) string {
	user, inHome := "root", rest
	if prefix == "/home" || prefix == "/users" {
		u, r, _ := strings.Cut(rest, "/")
		if u == "" {
			return BucketHome
		}
		user, inHome = u, r
	}
	lower := strings.ToLower(inHome)
	for _, h := range homePersistence {
		if lower == h || strings.HasPrefix(lower, h+"/") {
			return BucketPersistence + "/" + user
		}
	}
	return BucketHome + "/" + user
}

// under reports whether p is prefix or below it, and returns the part below it.
func under(p, prefix string) (string, bool) {
	if p == prefix {
		return "", true
	}
	if rest, ok := strings.CutPrefix(p, prefix+"/"); ok {
		return rest, true
	}
	// Native separator too: Windows paths use a backslash.
	if sep := string(filepath.Separator); sep != "/" {
		if rest, ok := strings.CutPrefix(p, prefix+sep); ok {
			return rest, true
		}
	}
	return "", false
}

// ---- integrity-monitored paths ----

var integrity atomic.Pointer[[]string]

// SetIntegrityPaths records the paths under file integrity monitoring, whose changes are
// never rate limited. Links in them are resolved too, since sensors report real paths.
func SetIntegrityPaths(paths []string) {
	var out []string
	for _, p := range paths {
		if p == "" || !filepath.IsAbs(p) {
			continue
		}
		c := filepath.Clean(p)
		out = append(out, c)
		if real, err := filepath.EvalSymlinks(c); err == nil && real != c {
			out = append(out, real)
		}
	}
	integrity.Store(&out)
}

func integrityPath(p string) bool {
	roots := integrity.Load()
	if roots == nil {
		return false
	}
	c := filepath.Clean(p)
	for _, r := range *roots {
		if _, ok := under(c, r); ok {
			return true
		}
		if r == "/" {
			return true
		}
	}
	return false
}

// cleanSlash cleans a slash-separated path the way path.Clean does, on every OS.
func cleanSlash(p string) string {
	if p == "" {
		return "/"
	}
	return pathpkg.Clean(p)
}
