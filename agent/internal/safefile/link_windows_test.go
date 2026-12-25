//go:build windows

package safefile

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// junction makes link a junction to target (any user can make one in a folder they can
// write).
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
}

func TestOpenJunctions(t *testing.T) {
	d := t.TempDir()
	secret := filepath.Join(d, "secret")
	if err := os.MkdirAll(secret, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secret, "app.log"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(d, "logs")
	junction(t, logs, secret)
	if err := os.WriteFile(filepath.Join(d, "plain.log"), []byte("plain\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var owners []*windows.SID
	old := LinkOwnerTrusted
	defer func() { LinkOwnerTrusted = old }()

	// Made by a user: refused.
	LinkOwnerTrusted = func(o *windows.SID) bool { owners = append(owners, o); return false }
	if _, err := Open(filepath.Join(logs, "app.log")); !errors.Is(err, ErrLink) {
		t.Fatalf("through a user's junction: %v", err)
	}
	if len(owners) != 1 || owners[0] == nil {
		t.Fatalf("junction owner not read: %v", owners)
	}
	// A plain file next to it is read as before.
	f, err := Open(filepath.Join(d, "plain.log"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "plain\n" {
		t.Fatalf("read %q", b)
	}

	// Made by an administrator: followed.
	LinkOwnerTrusted = func(*windows.SID) bool { return true }
	f, err = Open(filepath.Join(logs, "app.log"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(f)
	f.Close()
	if string(b) != "secret\n" {
		t.Fatalf("read %q", b)
	}
	if _, err := Open(d); err == nil {
		t.Fatal("opened a folder")
	}
}

// The real path of an open file decides: a handle on another file than the path that was
// checked is refused, whatever the path says by now.
func TestCheckFinalPath(t *testing.T) {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"logs", "a folder with a long name"} {
		if err := os.Mkdir(filepath.Join(d, sub), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, sub, "app.log"), []byte(sub), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	long := filepath.Join(d, "a folder with a long name", "app.log")
	f, err := openShared(long)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := windows.Handle(f.Fd())
	for _, p := range []string{long, strings.ToUpper(long), `\\?\` + long, shortPath(t, long)} {
		if err := checkFinalPath(h, p, p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{filepath.Join(d, "logs", "app.log"), filepath.Join(d, "app.log"), d} {
		if err := checkFinalPath(h, p, p); !errors.Is(err, ErrLink) {
			t.Errorf("%s: %v, want a refusal", p, err)
		}
	}
	// The folder is swapped for a junction after it was opened by its own name.
	if err := os.Rename(filepath.Join(d, "logs"), filepath.Join(d, "old")); err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(d, "logs")
	junction(t, logs, filepath.Join(d, "a folder with a long name"))
	g, err := openShared(filepath.Join(logs, "app.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if err := checkFinalPath(windows.Handle(g.Fd()), "x", filepath.Join(logs, "app.log")); !errors.Is(err, ErrLink) {
		t.Errorf("opened through a junction: %v, want a refusal", err)
	}
}

func shortPath(t *testing.T, p string) string {
	t.Helper()
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 1024)
	n, err := windows.GetShortPathName(name, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	return windows.UTF16ToString(buf[:n])
}

// A user's junction on the way to the target of an administrator's link is refused too.
func TestOpenLinkToAUsersJunction(t *testing.T) {
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "secret", "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "secret", "logs", "app.log"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction(t, filepath.Join(d, "user"), filepath.Join(d, "secret"))
	junction(t, filepath.Join(d, "admin"), filepath.Join(d, "user", "logs"))
	old := LinkOwnerTrusted
	defer func() { LinkOwnerTrusted = old }()
	asked := 0
	LinkOwnerTrusted = func(*windows.SID) bool { asked++; return asked == 1 } // only the first link
	if _, err := Open(filepath.Join(d, "admin", "app.log")); !errors.Is(err, ErrLink) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	LinkOwnerTrusted = func(*windows.SID) bool { return true }
	f, err := Open(filepath.Join(d, "admin", "app.log"))
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// An open file can still be deleted and renamed by others.
func TestOpenSharesDelete(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.log")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(p, p+".1"); err != nil {
		t.Errorf("rename while open: %v", err)
	}
	if err := os.Remove(p + ".1"); err != nil {
		t.Errorf("delete while open: %v", err)
	}
}

func TestLinkOwnerTrusted(t *testing.T) {
	for _, s := range []string{"S-1-5-18", "S-1-5-32-544", trustedInstaller} {
		sid, err := windows.StringToSid(s)
		if err != nil {
			t.Fatal(err)
		}
		if !LinkOwnerTrusted(sid) {
			t.Errorf("%s not trusted", s)
		}
	}
	for _, s := range []string{"S-1-5-32-545", "S-1-1-0", "S-1-5-21-1000-2000-3000-1001"} {
		sid, _ := windows.StringToSid(s)
		if LinkOwnerTrusted(sid) {
			t.Errorf("%s trusted", s)
		}
	}
	if LinkOwnerTrusted(nil) {
		t.Error("no owner trusted")
	}
}
