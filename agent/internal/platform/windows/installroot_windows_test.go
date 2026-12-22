//go:build windows

package windows

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func rootSec(t *testing.T, path string) pathSec {
	t.Helper()
	s, err := pathSecOf(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// Folders an elevated administrator creates are owned by Administrators, which the
// install folder check requires; without elevation the owner is the test user.
func needElevation(t *testing.T) {
	if !elevated() {
		t.Skip("needs an elevated administrator")
	}
}

func TestSecureInstallRootCreates(t *testing.T) {
	needElevation(t)
	root := filepath.Join(t.TempDir(), "HomeXDR")
	if err := secureInstallRoot(root); err != nil {
		t.Fatal(err)
	}
	s := rootSec(t, root)
	if !s.Dir || !onlyAdminsWrite(s) {
		t.Fatalf("created folder %+v is not admin-only", s)
	}
	for _, a := range s.ACEs {
		if a.Flags&aceFlagInherited != 0 {
			t.Errorf("created folder inherits %+v", a)
		}
	}
	// Running it again keeps the folder.
	if err := secureInstallRoot(root); err != nil {
		t.Fatal(err)
	}
}

// A folder an earlier version made (inheriting a parent's user permissions) is locked
// down when what is in it is the administrators'.
func TestSecureInstallRootResecuresEarlierInstall(t *testing.T) {
	needElevation(t)
	parent := t.TempDir()
	// The parent stands in for C:\ProgramData: users may add files to folders below it.
	setDACL(t, parent, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)")
	root := filepath.Join(parent, "HomeXDR")
	if err := os.MkdirAll(filepath.Join(root, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "agent.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if plan, why := judgeInstallRoot(rootSec(t, root), installSIDLookup()); plan != rootResecure {
		t.Fatalf("test setup: plan %d (%s), want re-secure", plan, why)
	}
	if err := secureInstallRoot(root); err != nil {
		t.Fatal(err)
	}
	if s := rootSec(t, root); !onlyAdminsWrite(s) {
		t.Errorf("folder not locked down: %+v", s)
	}
	// The data folder's owner is whoever created it (Administrators or the
	// administrator's own account); what matters is that users lost their write access.
	if s := rootSec(t, filepath.Join(root, "data")); len(untrustedWritesBy(s.ACEs, installSIDLookup().trusted)) != 0 {
		t.Errorf("data folder still open to users after the root was locked: %+v", s)
	}
}

// A refusal because of the contents is not forgotten once the folder is locked down, and
// ends when the contents are fine.
func TestSecureInstallRootKeepsRefusing(t *testing.T) {
	needElevation(t)
	parent := t.TempDir()
	setDACL(t, parent, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)")
	root := filepath.Join(parent, "HomeXDR")
	bad := filepath.Join(root, "planted")
	if err := os.MkdirAll(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, bad, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x2;;;BU)")
	for i := range 2 {
		if err := secureInstallRoot(root); err == nil || !strings.Contains(err.Error(), "planted") {
			t.Fatalf("run %d: err = %v, want a refusal of %s", i, err, bad)
		}
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if err := secureInstallRoot(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, recheckMarker)); err == nil {
		t.Error("the marker is still there after the contents passed")
	}
}

func TestSecureInstallRootRefuses(t *testing.T) {
	needElevation(t)
	root := filepath.Join(t.TempDir(), "HomeXDR")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	setDACL(t, root, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x2;;;BU)")
	err := secureInstallRoot(root)
	if err == nil || !strings.Contains(err.Error(), "refusing to install") {
		t.Fatalf("err = %v, want a refusal", err)
	}
	// Nothing was changed.
	if s := rootSec(t, root); onlyAdminsWrite(s) {
		t.Error("a refused folder was changed")
	}
}

func TestSecureInstallRootOnlyForItsPaths(t *testing.T) {
	p := &Platform{}
	if err := p.SecureInstallRoot(filepath.Join(t.TempDir(), "agent.json"), ""); err != nil {
		t.Errorf("paths outside the program-data folder: %v", err)
	}
}
