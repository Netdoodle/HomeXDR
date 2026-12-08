//go:build darwin

package darwin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/agent/internal/fsutil"
)

func testSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Only files owned by root that the group and others cannot write are cached.
func TestFileKeyCacheable(t *testing.T) {
	for _, tc := range []struct {
		name string
		uid  uint32
		perm os.FileMode
		want bool
	}{
		{"root 0644", 0, 0o644, true},
		{"root 0755", 0, 0o755, true},
		{"root 0700", 0, 0o700, true},
		{"root 0775", 0, 0o775, false},
		{"root 0757", 0, 0o757, false},
		{"root 0666", 0, 0o666, false},
		{"user 0755", 501, 0o755, false},
		{"user 0644", 1000, 0o644, false},
		{"user 0775", 1000, 0o775, false},
	} {
		if got := (fileKey{uid: tc.uid, perm: tc.perm}).cacheable(); got != tc.want {
			t.Errorf("%s: cacheable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A file's owner can change its content and put the size and modification time back;
// the change time in the cache key still moves, so the key no longer matches.
func TestFileKeySeesContentChangeWithSameSizeAndMTime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool")
	a, b := []byte("first content!"), []byte("other content!")
	keyAfter := func(content []byte) fileKey {
		t.Helper()
		if err := os.WriteFile(p, content, 0o755); err != nil {
			t.Fatal(err)
		}
		mt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
		f, key, err := openHashable(p)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		return key
	}
	k1 := keyAfter(a)
	time.Sleep(20 * time.Millisecond) // a later change time even on coarse clocks
	k2 := keyAfter(b)
	if k1.size != k2.size || k1.mtime != k2.mtime {
		t.Fatalf("test setup: keys %+v and %+v differ in size or mtime", k1, k2)
	}
	if k1 == k2 {
		t.Fatalf("same key %+v after a same-size, same-mtime rewrite", k1)
	}
}

// The key and the hash come from the one open file: renaming the path away and putting
// another file in its place after the open changes neither.
func TestOpenHashableKeyAndHashFromSameHandle(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tool")
	benign, evil := []byte("benign binary"), []byte("malicious binary, longer")
	if err := os.WriteFile(p, benign, 0o755); err != nil {
		t.Fatal(err)
	}
	f, key, err := openHashable(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	moved := filepath.Join(dir, "tool.old")
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, evil, 0o755); err != nil {
		t.Fatal(err)
	}
	h, err := fsutil.SHA256Open(f, maxHashBytes)
	if err != nil {
		t.Fatal(err)
	}
	if h != testSHA256(benign) {
		t.Errorf("hash = %s, want the opened file's", h)
	}
	if key.size != int64(len(benign)) {
		t.Errorf("key size = %d, want the opened file's %d", key.size, len(benign))
	}
	opened, _ := os.Stat(moved)
	if want, _ := keyOf(opened); key.ino != want.ino || key.dev != want.dev {
		t.Errorf("key inode %d, want the opened file's %d", key.ino, want.ino)
	}
	now, _ := os.Stat(p)
	if other, _ := keyOf(now); key.ino == other.ino {
		t.Errorf("key has the replacement's inode %d", other.ino)
	}
}

// Non-regular files are refused, and a FIFO does not block the open.
func TestOpenHashableRefusesNonRegular(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, fifo} {
		if f, _, err := openHashable(p); !errors.Is(err, errNotRegular) {
			if f != nil {
				f.Close()
			}
			t.Errorf("%s: err = %v, want errNotRegular", p, err)
		}
	}
	if got := fileHash(newLRU[fileKey, string](4), fifo); got != "" {
		t.Errorf("FIFO hash = %q", got)
	}
}

// Files not owned by root are hashed every time and never cached, whatever their mode.
func TestFileHashDoesNotCacheNonRootFiles(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("files made by root are root-owned")
	}
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o755, 0o644, 0o775, 0o757, 0o666} {
		p := filepath.Join(dir, "f"+mode.String())
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		hc := newLRU[fileKey, string](16)
		if got := fileHash(hc, p); got != testSHA256([]byte("x")) {
			t.Fatalf("%v: hash = %s", mode, got)
		}
		if n := hc.ll.Len(); n != 0 {
			t.Errorf("mode %v: %d cache entries, want none", mode, n)
		}
	}
}

// A root-owned file nobody else can write is cached, and the cached hash is right.
func TestFileHashCachesRootOwnedFiles(t *testing.T) {
	var p string
	for _, c := range []string{"/bin/ls", "/bin/sh", "/usr/bin/env", "/bin/cat"} {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o022 == 0 &&
			fi.Size() <= maxHashBytes {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == 0 {
				p = c
				break
			}
		}
	}
	if p == "" {
		t.Skip("no root-owned system binary found")
	}
	want, err := fsutil.SHA256File(p, maxHashBytes)
	if err != nil {
		t.Fatal(err)
	}
	hc := newLRU[fileKey, string](16)
	for i := range 2 {
		if got := fileHash(hc, p); got != want {
			t.Fatalf("pass %d: hash = %s, want %s", i, got, want)
		}
	}
	if n := hc.ll.Len(); n != 1 {
		t.Errorf("%s: %d cache entries, want 1", p, n)
	}
}
