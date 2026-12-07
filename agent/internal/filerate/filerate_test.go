package filerate

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testLimiter is a limiter with a clock the test moves.
func testLimiter(rate, burst float64, goos string) (*Limiter, *time.Time) {
	l := New(rate, burst, goos)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	return l, &now
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		goos, path, bucket string
		protected          bool
	}{
		{"linux", "/etc/passwd", "", true},
		{"linux", "/etc", "", true},
		{"linux", "/usr/bin/ls", "", true},
		{"linux", "/usr/local/bin/tool", "", true},
		{"linux", "/bin/sh", "", true},
		{"linux", "/sbin/init", "", true},
		{"linux", "/lib64/ld-linux-x86-64.so.2", "", true},
		{"linux", "/boot/vmlinuz", "", true},
		{"linux", "/root/.ssh/authorized_keys", "", true},
		{"linux", "/var/spool/cron/crontabs/root", "", true},
		{"linux", "/etcetera/file", BucketOther, false},
		{"linux", "/tmp/build/x.o", BucketTemp, false},
		{"linux", "/var/tmp/x", BucketTemp, false},
		{"linux", "/dev/shm/x", BucketTemp, false},
		{"linux", "/home/alice/src/x.go", "home/alice", false},
		{"linux", "/home/bob/notes", "home/bob", false},
		{"linux", "/home/alice/.ssh/authorized_keys", "persistence/alice", false},
		{"linux", "/home/alice/.bashrc", "persistence/alice", false},
		{"linux", "/home/alice/.config/autostart/x.desktop", "persistence/alice", false},
		{"linux", "/home/alice/.bashrc.bak", "home/alice", false},
		{"linux", "/home", BucketHome, false},
		{"linux", "/root/build/x", "home/root", false},
		{"linux", "/var/log/syslog", BucketVar, false},
		{"linux", "/opt/app/x", BucketApps, false},
		{"linux", "/usr/local/share/x", BucketApps, false},
		{"linux", "/data/x", BucketOther, false},
		{"linux", "/tmp/../etc/shadow", "", true},

		{"darwin", "/System/Library/x", "", true},
		{"darwin", "/Library/LaunchDaemons/com.example.plist", "", true},
		{"darwin", "/Library/Caches/x", BucketVar, false},
		{"darwin", "/private/etc/hosts", "", true},
		{"darwin", "/usr/bin/true", "", true},
		{"darwin", "/private/tmp/x", BucketTemp, false},
		{"darwin", "/private/var/folders/ab/x", BucketTemp, false},
		{"darwin", "/Users/alice/Downloads/x", "home/alice", false},
		{"darwin", "/Users/alice/Library/LaunchAgents/com.example.plist", "persistence/alice", false},
		{"darwin", "/System/Volumes/Data/Users/alice/x", "home/alice", false},
		{"darwin", "/Applications/Example.app/Contents/MacOS/Example", BucketApps, false},
		{"darwin", "/usr/local/bin/tool", BucketApps, false}, // often owned by a user (Homebrew)
		{"darwin", "/private/var/root/.ssh/authorized_keys", "", true},
		{"darwin", "/LIBRARY/LaunchDaemons/x.plist", "", true},
	} {
		b, prot := Classify(c.goos, c.path)
		if b != c.bucket || prot != c.protected {
			t.Errorf("Classify(%s, %s) = %q, %v; want %q, %v", c.goos, c.path, b, prot, c.bucket, c.protected)
		}
	}
}

// A flood in a temp folder uses up only the temp bucket: a change to a system path,
// to a home and to a home's autostart files right after it is still reported.
func TestTempFloodDoesNotHideOtherTrees(t *testing.T) {
	l, _ := testLimiter(10, 20, "linux")
	allowed := 0
	for range 5000 {
		if l.Allow("/tmp/flood/file") {
			allowed++
		}
	}
	if allowed != 20 {
		t.Fatalf("temp flood: %d allowed, want the burst (20)", allowed)
	}
	for _, p := range []string{"/etc/cron.d/job", "/usr/bin/sudo", "/home/alice/.ssh/authorized_keys", "/home/alice/doc.txt"} {
		if !l.Allow(p) {
			t.Errorf("%s dropped after a temp flood", p)
		}
	}
	if got := l.Totals(); len(got) != 1 || got[BucketTemp] != 4980 {
		t.Errorf("totals = %v, want temp 4980", got)
	}
}

// System and protected paths are never dropped, however many changes they get.
func TestProtectedPathsAreNeverDropped(t *testing.T) {
	l, _ := testLimiter(1, 1, "darwin")
	for i := range 10000 {
		if !l.Allow("/Library/LaunchDaemons/x.plist") || !l.Allow("/private/etc/hosts") {
			t.Fatalf("protected change %d dropped", i)
		}
	}
	if got := l.Totals(); len(got) != 0 {
		t.Errorf("totals = %v, want none", got)
	}
}

func TestIntegrityPathsAreProtected(t *testing.T) {
	dir := t.TempDir()
	SetIntegrityPaths([]string{dir, "relative/ignored"})
	defer SetIntegrityPaths(nil)
	l, _ := testLimiter(1, 1, "linux")
	inside := filepath.Join(dir, "watched.conf")
	for range 100 {
		if !l.Allow(inside) {
			t.Fatal("change under an integrity-monitored path dropped")
		}
	}
	if l.Allow(filepath.Join(dir+"-sibling", "x")) && l.Allow(filepath.Join(dir+"-sibling", "x")) {
		t.Error("a sibling of the integrity path was not limited")
	}
	SetIntegrityPaths(nil)
	if l.Allow(inside) && l.Allow(inside) && l.Allow(inside) {
		t.Error("integrity path still protected after it was removed")
	}
}

func TestPerBucketCountersAndRefill(t *testing.T) {
	l, now := testLimiter(2, 2, "linux")
	for range 5 {
		l.Allow("/tmp/a")
	}
	for range 4 {
		l.Allow("/home/bob/a")
	}
	want := map[string]uint64{BucketTemp: 3, "home/bob": 2}
	if got := l.Totals(); len(got) != 2 || got[BucketTemp] != 3 || got["home/bob"] != 2 {
		t.Fatalf("totals = %v, want %v", got, want)
	}
	if s := l.Summary(); s != "events dropped by the rate limit: temp 3, home/bob 2" {
		t.Errorf("summary = %q", s)
	}
	d := l.DroppedSince(time.Minute)
	if len(d) != 2 || d[BucketTemp] != 3 || d["home/bob"] != 2 {
		t.Errorf("dropped since = %v", d)
	}
	// Tokens come back with time.
	*now = now.Add(time.Second)
	if !l.Allow("/tmp/a") || !l.Allow("/tmp/a") || l.Allow("/tmp/a") {
		t.Error("bucket did not refill to its rate")
	}
	// The periodic warning waits for its interval, then reports only the new drops.
	if d := l.DroppedSince(time.Minute); d != nil {
		t.Errorf("dropped since within the interval = %v", d)
	}
	*now = now.Add(time.Minute)
	if d := l.DroppedSince(time.Minute); len(d) != 1 || d[BucketTemp] != 1 {
		t.Errorf("dropped since = %v, want temp 1", d)
	}
	if got := l.Totals(); got[BucketTemp] != 4 {
		t.Errorf("total temp = %d, want 4", got[BucketTemp])
	}
}

func TestBucketsAreBounded(t *testing.T) {
	l, _ := testLimiter(1, 1, "linux")
	for i := range maxBuckets + 20 {
		l.Allow("/home/user" + strings.Repeat("x", i) + "/f")
	}
	if n := len(l.buckets); n > maxBuckets+1 {
		t.Errorf("%d buckets, want at most %d", n, maxBuckets+1)
	}
}
