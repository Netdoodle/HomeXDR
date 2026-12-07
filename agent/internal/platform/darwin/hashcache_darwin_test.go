//go:build darwin

package darwin

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// A file's owner can change its content and put the size and modification time back;
// the change time in the cache key still moves, so the next hash is of the new content.
func TestFileHashCacheSeesContentChangeWithSameSizeAndMTime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool")
	a, b := []byte("first content!"), []byte("other content!")
	if err := os.WriteFile(p, a, 0o755); err != nil {
		t.Fatal(err)
	}
	mt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
	hc := newLRU[fileKey, string](16)
	if got := fileHash(hc, p); got != testSHA256(a) {
		t.Fatalf("first hash = %s", got)
	}
	time.Sleep(20 * time.Millisecond) // a later change time even on coarse clocks
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Size() != int64(len(a)) || !fi.ModTime().Equal(mt) {
		t.Fatalf("test setup: size %d mtime %v", fi.Size(), fi.ModTime())
	}
	if got := fileHash(hc, p); got != testSHA256(b) {
		t.Fatalf("hash after a same-size, same-mtime rewrite = %s, want the new content's", got)
	}
}

// Files the group or others can write are hashed every time and never cached.
func TestFileHashDoesNotCacheWritableFiles(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o775, 0o757, 0o666} {
		p := filepath.Join(dir, "w"+mode.String())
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
	p := filepath.Join(dir, "private")
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	hc := newLRU[fileKey, string](16)
	fileHash(hc, p)
	if n := hc.ll.Len(); n != 1 {
		t.Errorf("owner-only writable file: %d cache entries, want 1", n)
	}
}
