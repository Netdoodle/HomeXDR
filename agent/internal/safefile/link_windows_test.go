//go:build windows

package safefile

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
