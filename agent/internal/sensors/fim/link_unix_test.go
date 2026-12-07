//go:build unix

package fim

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Netdoodle/homexdr/agent/internal/fsutil"
	"github.com/Netdoodle/homexdr/shared/api"
)

// A monitored folder a user can write (run as root, the test hands it to nobody): links
// there must not make the agent hash files outside it.
func TestLinksInUserFolderNotRead(t *testing.T) {
	top := t.TempDir()
	root := filepath.Join(top, "share")
	if err := os.Mkdir(root, 0o777); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(root, 65534, 65534); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(top, "secret")
	if err := os.WriteFile(secret, []byte("root only"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "plain.conf"), []byte("plain"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "sym.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secret, filepath.Join(root, "hard.conf")); err != nil {
		t.Fatal(err)
	}
	s := New(api.FIMConfig{Paths: []string{root}}, nil, t.TempDir(), slog.New(slog.DiscardHandler))
	base, err := s.ScanOnce(context.Background(), &Baseline{}, &collector{})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := fsutil.SHA256File(filepath.Join(root, "plain.conf"), 0)
	cases := []struct {
		name, typ string
		hashed    bool
	}{
		{"plain.conf", "file", true},
		{"sym.conf", "symlink", false}, // recorded as a link, with its target
		{"hard.conf", "file", false},   // a second name for the secret: not read
	}
	for _, c := range cases {
		e, ok := base.Entries[filepath.Join(root, c.name)]
		if !ok || e.Type != c.typ || (e.SHA256 != "") != c.hashed {
			t.Errorf("%s: %+v", c.name, e)
		}
		if c.hashed && e.SHA256 != want {
			t.Errorf("%s: hash %s", c.name, e.SHA256)
		}
	}
	st := s.Status()
	if st.State != api.SensorDegraded || !strings.Contains(st.Error, "1 files not hashed") || !strings.Contains(st.Error, "hard link") {
		t.Fatalf("status: %+v", st)
	}

	// Without the hard link the next scan is clean again.
	if err := os.Remove(filepath.Join(root, "hard.conf")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScanOnce(context.Background(), &base, &collector{}); err != nil {
		t.Fatal(err)
	}
	if st := s.Status(); st.State != api.SensorRunning || st.Error != "" {
		t.Fatalf("status after: %+v", st)
	}
}

// A file swapped after the walk looked at it is not hashed in its place.
func TestHashFileRefusesSwappedFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "a.conf")
	if err := os.WriteFile(p, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	seen, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hashFile(p, seen, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := hashFile(p, seen, 0); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("swapped file: %v", err)
	}
}
