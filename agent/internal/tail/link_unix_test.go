//go:build unix

package tail

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/safefile"
)

// userDir is a tailed folder a user other than root can write (run as root, the test
// hands it to nobody), and a secret file outside it.
func userDir(t *testing.T) (dir, secret string) {
	t.Helper()
	root := t.TempDir()
	dir = filepath.Join(root, "logs")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	secret = filepath.Join(root, "secret")
	if err := os.WriteFile(secret, []byte("root:secret-hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, secret
}

type refusals struct {
	mu sync.Mutex
	m  map[string]int
	ok []string // paths that opened again
}

func (r *refusals) add(p string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.ok = append(r.ok, p)
		return
	}
	if !errors.Is(err, safefile.ErrLink) {
		panic(err)
	}
	if r.m == nil {
		r.m = map[string]int{}
	}
	r.m[p]++
}

func (r *refusals) count(p string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[p]
}

func TestLinksInUserFolderNotFollowed(t *testing.T) {
	dir, secret := userDir(t)
	app := filepath.Join(dir, "app.log")
	appendTo(t, app, "")
	// Forged before the agent starts: a link and a hard link to the secret.
	if err := os.Symlink(secret, filepath.Join(dir, "sym.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secret, filepath.Join(dir, "hard.log")); err != nil {
		t.Fatal(err)
	}
	var ref refusals
	tl := &Tailer{Patterns: []string{filepath.Join(dir, "*.log")}, Poll: 20 * time.Millisecond, FromStart: true, OnRefused: ref.add}
	c := &lines{}
	stop := run(t, tl, c)
	defer stop()

	appendTo(t, app, "normal line\n")
	waitFor(t, c, 1)

	// Swapped in while the agent follows the file: the next rotation check sees a
	// different file and must not open it through the link.
	if err := os.Rename(app, app+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, app); err != nil {
		t.Fatal(err)
	}
	appendTo(t, secret, "root:new-secret\n")
	deadline := time.Now().Add(5 * time.Second)
	for ref.count(app) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // several polls and a glob
	got := c.get()
	for _, l := range got {
		if l != "normal line" {
			t.Fatalf("read through a link: %q (all: %v)", l, got)
		}
	}
	for _, p := range []string{filepath.Join(dir, "sym.log"), filepath.Join(dir, "hard.log"), app} {
		if n := ref.count(p); n != 1 {
			t.Errorf("%s reported %d times, want once", filepath.Base(p), n)
		}
	}

	// Back to a real file: followed again.
	if err := os.Remove(app); err != nil {
		t.Fatal(err)
	}
	appendTo(t, app, "after\n")
	got = waitFor(t, c, 2)
	if !slices.Contains(got, "after") {
		t.Fatalf("real file not followed again: %v", got)
	}
	ref.mu.Lock()
	defer ref.mu.Unlock()
	if !slices.Equal(ref.ok, []string{app}) {
		t.Fatalf("recovery reported for %v", ref.ok)
	}
}
