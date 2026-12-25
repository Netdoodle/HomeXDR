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
// standard user made is refused with a *LinkError (errors.Is(err, ErrLink)), also when it
// is on the way to a followed link's target. Other reparse points (cloud placeholders,
// deduplicated files) are ordinary files here.
//
// After opening, the file's real path, as the kernel gives it for the open handle, must be
// the one the checks arrived at, so a junction swapped in between the check and the open
// (and possibly out again) is caught.
//
// Hard links are not checked on Windows (only on Unix).
func Open(path string) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	resolved, err := resolveLinks(path, abs)
	if err != nil {
		return nil, err
	}
	f, err := openShared(abs)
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
	if err := checkFinalPath(windows.Handle(f.Fd()), path, resolved); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// openShared opens a file for reading and lets others write, rename and delete it
// meanwhile.
func openShared(abs string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: abs, Err: err}
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: abs, Err: err}
	}
	return os.NewFile(uintptr(h), abs), nil
}

// resolveLinks checks every component of abs below the volume root and returns the path
// without the links it followed.
func resolveLinks(path, abs string) (string, error) {
	for range maxLinkHops {
		target, err := firstLink(path, abs)
		if err != nil {
			return "", err
		}
		if target == "" {
			return abs, nil
		}
		abs = target
	}
	return "", &LinkError{Path: path, At: abs, Kind: "too many links"}
}

// firstLink looks for the first link in abs. It returns the path with that link replaced
// by its target, or "" when there is none.
func firstLink(path, abs string) (string, error) {
	root := filepath.VolumeName(abs) + `\`
	parts := pathParts(abs)
	p := root
	for i, c := range parts {
		dir := p
		p = filepath.Join(p, c)
		fi, err := os.Lstat(p)
		if err != nil {
			return "", err
		}
		d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
		if !ok || d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
			continue
		}
		surrogate, owner, err := reparseInfo(p)
		if err != nil {
			return "", &LinkError{Path: path, At: p, Kind: "unreadable reparse point"}
		}
		if !surrogate {
			continue
		}
		if !LinkOwnerTrusted(owner) {
			return "", &LinkError{Path: path, At: p, Kind: "junction or symbolic link"}
		}
		target, err := os.Readlink(p)
		if err != nil || target == "" {
			return "", &LinkError{Path: path, At: p, Kind: "unreadable reparse point"}
		}
		switch {
		case filepath.IsAbs(target):
		case target[0] == '\\' || target[0] == '/': // from the root of the same volume
			target = filepath.VolumeName(abs) + target
		default:
			target = filepath.Join(dir, target)
		}
		return joinPath(target, parts[i+1:]), nil
	}
	return "", nil
}

// pathParts returns the components of an absolute path below its volume root.
func pathParts(abs string) []string {
	return strings.FieldsFunc(abs[len(filepath.VolumeName(abs)):], func(r rune) bool { return r == '\\' || r == '/' })
}

func joinPath(p string, parts []string) string {
	return filepath.Join(append([]string{p}, parts...)...)
}

// checkFinalPath compares the real path of an open file with resolved, the path without
// links it was opened by. Both are compared as the kernel names them, from the volume's
// device on, so drive letters, mapped and substituted drives and volumes without a letter
// need no special care; letter case does not count and short (8.3) names are expanded.
func checkFinalPath(h windows.Handle, path, resolved string) error {
	got, err := finalPath(h)
	if err != nil {
		return fmt.Errorf("%s: not read: cannot confirm its real path: %w", path, err)
	}
	root, err := rootFinalPath(filepath.VolumeName(resolved) + `\`)
	if err != nil {
		return fmt.Errorf("%s: not read: cannot confirm its real path: %w", path, err)
	}
	want := func(p string) string { return root + `\` + strings.Join(pathParts(p), `\`) }
	if strings.EqualFold(got, want(resolved)) || strings.EqualFold(got, want(longPath(resolved))) {
		return nil
	}
	return &LinkError{Path: path, At: got, Kind: "different file opened"}
}

// rootFinalPath returns the final path of a volume root, without a trailing backslash.
func rootFinalPath(root string) (string, error) {
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	return finalPath(h)
}

// volumeNameNT makes GetFinalPathNameByHandle start the path with the volume's device
// (\Device\HarddiskVolume3\...), which every volume has; 0 in the rest of the flags asks for
// the normalized name, with short names expanded.
const volumeNameNT = 0x2 // VOLUME_NAME_NT

// finalPath returns the real path of an open file or folder, without a trailing backslash.
func finalPath(h windows.Handle) (string, error) {
	s, err := growString(func(buf []uint16) (uint32, error) {
		return windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameNT)
	})
	return strings.TrimRight(s, `\`), err
}

// longPath expands the short (8.3) names in p; it returns p when that fails.
func longPath(p string) string {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	s, err := growString(func(buf []uint16) (uint32, error) {
		return windows.GetLongPathName(name, &buf[0], uint32(len(buf)))
	})
	if err != nil {
		return p
	}
	return s
}

// growString calls a Windows function that fills buf and returns the length, or the size
// it needs when buf is too small.
func growString(call func(buf []uint16) (uint32, error)) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for range 4 {
		n, err := call(buf)
		switch {
		case err != nil:
			return "", err
		case n == 0:
			return "", windows.ERROR_INVALID_NAME
		case int(n) < len(buf):
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1)
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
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
