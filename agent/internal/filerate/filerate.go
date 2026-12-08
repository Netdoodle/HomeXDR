// Package filerate limits how many file events the file sensors send, with one limit
// per tree of the file system, so a flood of changes in one place (a temp folder, a
// build in someone's home) cannot use up the budget of another. Changes to system and
// protected paths (system binaries and configuration, decoy files, paths under file
// integrity monitoring) are never limited: writing there needs root, or is itself what
// an alert is about.
package filerate

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/sensors/decoy"
)

// maxBuckets bounds the buckets of one limiter (homes get one each); changes in trees
// beyond it share the "other" bucket.
const maxBuckets = 64

// Limiter is a token bucket per tree. It is safe for concurrent use.
type Limiter struct {
	rate, burst float64
	classify    func(path string) (bucket string, protected bool)
	now         func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
	warned  time.Time
}

type bucket struct {
	tokens  float64
	last    time.Time
	dropped uint64 // since the last warning
	total   uint64 // since the start
}

// New returns a limiter allowing rate events a second per tree, in bursts up to burst,
// with the trees and protected paths of goos (runtime.GOOS).
func New(rate, burst float64, goos string) *Limiter {
	return &Limiter{rate: rate, burst: burst, now: time.Now, buckets: map[string]*bucket{},
		classify: func(p string) (string, bool) {
			b, prot := Classify(goos, p)
			return b, prot || decoy.IsDecoy(p) || integrityPath(p)
		}}
}

// Allow reports whether a change to path may be sent.
func (l *Limiter) Allow(path string) bool {
	name, protected := l.classify(path)
	if protected {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[name]
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			name = "other"
			b = l.buckets[name]
		}
		if b == nil {
			b = &bucket{tokens: l.burst, last: now}
			l.buckets[name] = b
		}
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	b.dropped++
	b.total++
	return false
}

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
	BucketVar         = "var"
	BucketApps        = "apps"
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
	{"/home", BucketHome, false}, {"/root", BucketHome, false},
	{"/var", BucketVar, false},
	{"/opt", BucketApps, false}, {"/usr/local", BucketApps, false}, {"/srv", BucketApps, false},
}

var darwinTrees = []tree{
	{"/var/root/.ssh", "", true},
	{"/library/caches", BucketVar, false}, {"/library/logs", BucketVar, false},
	{"/system", "", true}, {"/library", "", true},
	{"/etc", "", true}, {"/bin", "", true}, {"/sbin", "", true},
	{"/usr/bin", "", true}, {"/usr/sbin", "", true}, {"/usr/lib", "", true}, {"/usr/libexec", "", true},
	{"/tmp", BucketTemp, false}, {"/var/tmp", BucketTemp, false}, {"/var/folders", BucketTemp, false},
	{"/users", BucketHome, false}, {"/var/root", BucketHome, false},
	{"/var", BucketVar, false},
	{"/applications", BucketApps, false}, {"/usr/local", BucketApps, false}, {"/opt", BucketApps, false},
}

// homePersistence are places in a home folder that start programs (relative to it):
// they get their own bucket per user, so a flood elsewhere in the home cannot hide them.
var homePersistence = []string{
	".ssh", ".config/autostart", ".config/systemd", ".bashrc", ".bash_profile", ".bash_login", ".profile",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", "library/launchagents",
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
