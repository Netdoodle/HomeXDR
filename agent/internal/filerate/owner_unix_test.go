//go:build unix

package filerate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The system's own folders, on any host: /etc is root's, /tmp is not.
func TestRootOnlySystemPaths(t *testing.T) {
	c := newOwnerCache()
	tmp, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Skip(err)
	}
	usr := "/usr/bin/homexdr-test-not-there" // removed: root did that
	if !c.rootOnly(usr) {
		t.Errorf("%s: not root's", usr)
	}
	for _, p := range []string{filepath.Join(tmp, "homexdr-test-not-there"), filepath.Join(tmp, "homexdr-gone", "x"), "relative/x"} {
		if c.rootOnly(p) {
			t.Errorf("%s: root's", p)
		}
	}
}

// Ownership below a folder that stands in for a root-owned one.
func TestRootOnlyPermissions(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		// The folders above the temp folder belong to root or to the test user; only one
		// of them can stand in for root.
		t.Skip("needs root (run the test binary in a container)")
	}
	mk := func(rel string, mode os.FileMode, uid int) string {
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, uid, 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file := func(dir string, mode os.FileMode, uid int) string {
		p := filepath.Join(dir, "f")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, uid, 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(mk("plain", 0o755, 0), link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path string
		want       bool
	}{
		{"root's folder", file(mk("root", 0o755, 0), 0o644, 0), true},
		{"file gone", filepath.Join(mk("root", 0o755, 0), "gone"), true},
		{"folder gone", filepath.Join(base, "gone", "f"), true},
		{"user's file in root's folder", file(mk("mixed", 0o755, 0), 0o644, 1000), false},
		{"world-writable file", file(mk("mixed2", 0o755, 0), 0o666, 0), false},
		{"user's folder", file(mk("user", 0o755, 1000), 0o644, 0), false},
		{"root's folder in a user's", file(mk("user/root", 0o755, 0), 0o644, 0), false},
		{"world-writable folder", file(mk("open", 0o777, 0), 0o644, 0), false},
		{"group-writable folder", file(mk("group", 0o775, 0), 0o644, 0), false},
		{"root's folder in an open one", file(mk("open/root", 0o755, 0), 0o644, 0), false},
		{"sticky folder", file(mk("sticky", 0o777|os.ModeSticky, 0), 0o644, 0), false},
		{"root's folder in a sticky one", file(mk("sticky/root", 0o755, 0), 0o644, 0), true},
		{"folder gone from a sticky one", filepath.Join(base, "sticky", "gone", "f"), false},
		{"through a link", filepath.Join(link, "f"), false},
	} {
		if got := newOwnerCache().rootOnly(c.path); got != c.want {
			t.Errorf("%s: rootOnly(%s) = %v, want %v", c.name, c.path, got, c.want)
		}
	}
}

func TestOwnerCacheExpires(t *testing.T) {
	c := newOwnerCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	c.dirs["/usr/bin"] = ownerEntry{root: false, at: now}
	if c.rootOnly("/usr/bin/homexdr-test-not-there") {
		t.Error("cached answer not used")
	}
	now = now.Add(ownerTTL)
	if !c.rootOnly("/usr/bin/homexdr-test-not-there") {
		t.Error("cached answer used after it expired")
	}
	for i := range ownerMaxDirs * 2 {
		c.rootOnly(filepath.Join("/", "none", string(rune('a'+i%26)), time.Duration(i).String(), "x"))
	}
	if len(c.dirs) > ownerMaxDirs {
		t.Errorf("%d folders cached, want at most %d", len(c.dirs), ownerMaxDirs)
	}
}
