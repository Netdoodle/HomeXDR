//go:build windows

package windows

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// userWritableFile creates a file that BUILTIN\Users may change (whoever runs the test,
// SYSTEM included, would otherwise get only the temp folder's inherited permissions).
func userWritableFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mine.exe")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	return p
}

// Rewriting a file with the same size and putting its modification time back still
// changes its cache key (change time, USN).
func TestFileKeyChangesWithSameSizeAndMTime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool.exe")
	if err := os.WriteFile(p, []byte("first content!"), 0o644); err != nil {
		t.Fatal(err)
	}
	mt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
	k1, err := openFileKey(p)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(p, []byte("other content!"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
	k2, err := openFileKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if k1.key.size != k2.key.size || k1.key.mtime != k2.key.mtime {
		t.Fatalf("test setup: keys %+v and %+v differ in size or mtime", k1.key, k2.key)
	}
	if k1.key == k2.key {
		t.Errorf("key unchanged after a rewrite: %+v", k1.key)
	}
	if k1.key.id != k2.key.id || k1.key.vol != k2.key.vol {
		t.Error("file identity changed on an in-place rewrite")
	}
}

// System executables are cached; a file the test user owns or can write is not.
func TestFileKeyCacheable(t *testing.T) {
	cmd := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	ki, err := openFileKey(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if !ki.cache || ki.dir {
		t.Errorf("cmd.exe: cache=%v dir=%v, want cacheable", ki.cache, ki.dir)
	}
	ki, err = openFileKey(userWritableFile(t, "x"))
	if err != nil {
		t.Fatal(err)
	}
	if ki.cache {
		t.Error("a file users can write is cacheable")
	}
}

// A link is not opened as the program it points to, and an open program can be deleted.
func TestOpenExecutable(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "tool.exe")
	if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, ki, err := openExecutable(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ki.dir || ki.size != 7 {
		t.Errorf("key info = %+v", ki)
	}
	if k2, err := openFileKey(p); err != nil || k2.key != ki.key {
		t.Errorf("key by attributes only: %+v, %v; want %+v", k2.key, err, ki.key)
	}
	link := filepath.Join(d, "link.exe")
	if err := os.Symlink(p, link); err != nil {
		t.Logf("no symbolic links here: %v", err)
	} else {
		if _, _, err := openExecutable(link); !errors.Is(err, errIsLink) {
			t.Errorf("openExecutable of a link: %v", err)
		}
		if _, err := openFileKey(link); !errors.Is(err, errIsLink) {
			t.Errorf("openFileKey of a link: %v", err)
		}
	}
	if err := os.Remove(p); err != nil {
		t.Errorf("delete while open: %v", err)
	}
}

// The hasher hashes a user-writable file every time instead of caching it.
func TestHasherDoesNotCacheUserFiles(t *testing.T) {
	p := userWritableFile(t, "first")
	h := newHasher(1)
	out := newSyncEmitter()
	ev := startEvent(p)
	h.submit(ev, out)
	out.wait(t, 10*time.Second)
	h.stop()
	if ev.Process.Hash == nil || ev.Process.Hash.SHA256 == "" {
		t.Fatalf("no hash: %+v", ev.Process.Hash)
	}
	if n := h.cache.ll.Len(); n != 0 {
		t.Errorf("%d cache entries for a user-writable file, want none", n)
	}
}
