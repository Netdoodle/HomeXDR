//go:build windows

package safefile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// trustedInstaller is NT SERVICE\TrustedInstaller, which owns the Windows system files.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// LinkOwnerTrusted reports whether a junction or symbolic link was made by the system or
// an administrator: owned by SYSTEM, Administrators or TrustedInstaller. A standard user
// can make a junction in any folder they can write, and it is then theirs. It is a
// variable so tests can stand in for it.
var LinkOwnerTrusted = func(owner *windows.SID) bool {
	return owner != nil && (owner.IsWellKnown(windows.WinLocalSystemSid) ||
		owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.String() == trustedInstaller)
}

// Open opens a regular file for reading. Every folder on the way and the file itself are
// checked first: a junction, mount point or symbolic link (a reparse point that names
// another path) is followed only when the system or an administrator owns it; one a
// standard user made is refused with a *LinkError (errors.Is(err, ErrLink)). Other
// reparse points (cloud placeholders, deduplicated files) are ordinary files here.
// After opening, the path is checked again and must still lead to the file that was
// opened, so a link swapped in meanwhile is caught.
//
// Hard links are not checked on Windows (only on Unix).
func Open(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := checkLinks(path, abs); err != nil {
		return nil, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if err := checkLinks(path, abs); err != nil {
		f.Close()
		return nil, err
	}
	if lfi, err := os.Lstat(abs); err != nil || !os.SameFile(lfi, fi) {
		f.Close()
		return nil, &LinkError{Path: path, At: abs, Kind: "file replaced while opening"}
	}
	return f, nil
}

// checkLinks checks every component of abs below the volume root.
func checkLinks(path, abs string) error {
	vol := filepath.VolumeName(abs)
	p := vol + `\`
	for _, c := range strings.Split(strings.TrimPrefix(abs[len(vol):], `\`), `\`) {
		if c == "" {
			continue
		}
		p = filepath.Join(p, c)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
		if !ok || d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
			continue
		}
		surrogate, owner, err := reparseInfo(p)
		if err != nil {
			return &LinkError{Path: path, At: p, Kind: "unreadable reparse point"}
		}
		if surrogate && !LinkOwnerTrusted(owner) {
			return &LinkError{Path: path, At: p, Kind: "junction or symbolic link"}
		}
	}
	return nil
}

// reparseInfo opens the reparse point itself and returns whether it names another path
// (symbolic link, junction, mount point) and who owns it.
func reparseInfo(p string) (surrogate bool, owner *windows.SID, err error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false, nil, err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false, nil, err
	}
	defer windows.CloseHandle(h)
	var info struct {
		FileAttributes uint32
		ReparseTag     uint32
	}
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return false, nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return false, nil, nil
	}
	// Bit 29 of a reparse tag marks a name surrogate: a tag that redirects to another
	// name (IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT, ...).
	if info.ReparseTag&0x20000000 == 0 {
		return false, nil, nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return true, nil, err
	}
	owner, _, err = sd.Owner()
	return true, owner, err
}
