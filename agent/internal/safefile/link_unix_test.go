//go:build unix

package safefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// trustAll makes every directory count as root's for the test, as it would for the
// agent (root) reading root's folders.
func trustAll(t *testing.T) {
	old := DirTrusted
	DirTrusted = func(*unix.Stat_t) bool { return true }
	t.Cleanup(func() { DirTrusted = old })
}

// userDir is a folder a user other than root owns: links in it are refused unless
// trustAll. Run as root, the test hands it to nobody.
func userDir(t *testing.T) string {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(d, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefusesLinksInUserFolders(t *testing.T) {
	d := userDir(t)
	secret := filepath.Join(d, "secret")
	write(t, secret, "secret\n")
	write(t, filepath.Join(d, "app.log"), "line\n")
	if err := os.Mkdir(filepath.Join(d, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(d, "real", "app.log"), "line\n")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink(secret, filepath.Join(d, "swapped.log")))
	must(os.Symlink(filepath.Join(d, "real"), filepath.Join(d, "dirlink")))
	must(os.Link(secret, filepath.Join(d, "hard.log")))
	must(unix.Mkfifo(filepath.Join(d, "fifo.log"), 0o600))

	cases := []struct {
		name, path string
		link       bool   // refused as a link
		errText    string // other error expected
		want       string // content when it opens
	}{
		{"plain file", filepath.Join(d, "app.log"), false, "", "line\n"},
		{"file in a subfolder", filepath.Join(d, "real", "app.log"), false, "", "line\n"},
		{"symlink swapped in for the file", filepath.Join(d, "swapped.log"), true, "", ""},
		{"symlinked folder on the way", filepath.Join(d, "dirlink", "app.log"), true, "", ""},
		{"hard link to another file", filepath.Join(d, "hard.log"), true, "", ""},
		{"FIFO", filepath.Join(d, "fifo.log"), false, "not a regular file", ""},
		{"folder", filepath.Join(d, "real"), false, "not a regular file", ""},
		{"missing", filepath.Join(d, "none.log"), false, "no such file", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			done := make(chan struct{})
			var f *os.File
			var err error
			go func() { f, err = Open(c.path); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Open blocked")
			}
			switch {
			case c.link:
				var le *LinkError
				if !errors.Is(err, ErrLink) || !errors.As(err, &le) {
					t.Fatalf("err = %v, want a link refusal", err)
				}
			case c.errText != "":
				if err == nil || !strings.Contains(err.Error(), c.errText) {
					t.Fatalf("err = %v, want %q", err, c.errText)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(f)
				f.Close()
				if string(b) != c.want {
					t.Fatalf("read %q", b)
				}
			}
		})
	}
}

func TestOpenFollowsLinksRootMade(t *testing.T) {
	trustAll(t)
	d := userDir(t)
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(d, "pods", "a"), 0o755))
	write(t, filepath.Join(d, "pods", "a", "0.log"), "pod\n")
	must(os.Mkdir(filepath.Join(d, "containers"), 0o755))
	must(os.Symlink(filepath.Join(d, "pods", "a", "0.log"), filepath.Join(d, "containers", "abs.log")))
	must(os.Symlink("../pods/a/0.log", filepath.Join(d, "containers", "rel.log")))
	must(os.Symlink("pods", filepath.Join(d, "podlink")))
	must(os.Link(filepath.Join(d, "pods", "a", "0.log"), filepath.Join(d, "hard.log")))
	must(os.Symlink("loop2", filepath.Join(d, "loop1")))
	must(os.Symlink("loop1", filepath.Join(d, "loop2")))
	for _, p := range []string{
		filepath.Join(d, "containers", "abs.log"),
		filepath.Join(d, "containers", "rel.log"),
		filepath.Join(d, "podlink", "a", "0.log"),
		filepath.Join(d, "hard.log"),
	} {
		f, err := Open(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		b, _ := io.ReadAll(f)
		f.Close()
		if string(b) != "pod\n" {
			t.Fatalf("%s: read %q", p, b)
		}
	}
	if _, err := Open(filepath.Join(d, "loop1")); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("loop: %v", err)
	}
}

func TestOpenSystemPath(t *testing.T) {
	// /etc is a link on macOS (to private/etc), made by root in a root folder.
	f, err := Open("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func TestRootOwned(t *testing.T) {
	d := userDir(t)
	write(t, filepath.Join(d, "sshd"), "#!/bin/sh\n")
	if RootOwned(filepath.Join(d, "sshd")) {
		t.Fatal("a file in a temp folder passed")
	}
	if !RootOwned("/bin/sh") {
		t.Fatal("/bin/sh did not pass")
	}
	if RootOwned("/bin") {
		t.Fatal("a folder passed")
	}
}

func TestDirTrusted(t *testing.T) {
	cases := []struct {
		uid, gid uint32
		mode     uint32
		want     bool
	}{
		{0, 0, 0o755, true},
		{0, 0, 0o775, true},    // group root
		{0, 4, 0o755, true},    // read-only for the group
		{0, 104, 0o775, false}, // a group of users can write
		{0, 0, 0o1777, false},  // /tmp: anyone can make links
		{1000, 1000, 0o700, false},
	}
	for _, c := range cases {
		var st unix.Stat_t
		st.Uid, st.Gid = c.uid, c.gid
		setMode(&st.Mode, unix.S_IFDIR|c.mode)
		if got := DirTrusted(&st); got != c.want {
			t.Errorf("uid %d gid %d mode %o: got %v", c.uid, c.gid, c.mode, got)
		}
	}
}

// setMode sets Stat_t.Mode, which is 16 bits on macOS and 32 on Linux.
func setMode[T ~uint16 | ~uint32](p *T, m uint32) { *p = T(m) }
