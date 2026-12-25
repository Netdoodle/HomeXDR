//go:build windows

package windows

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SecureInstallRoot implements platform.InstallRootSecurer: when one of paths is in
// HomeXDR's program-data folder (C:\ProgramData\HomeXDR), it makes sure that folder is
// created, owned and protected by SYSTEM and Administrators. Any user may create
// folders in C:\ProgramData, and one created there first by someone else would let that
// user swap the agent's config or data. See judgeInstallRoot for the rule.
func (p *Platform) SecureInstallRoot(paths ...string) error {
	root := filepath.Clean(filepath.Dir(p.Paths().ConfigFile))
	for _, x := range paths {
		if x == "" {
			continue
		}
		c := filepath.Clean(x)
		if strings.EqualFold(c, root) || hasPrefixFold(c, root+`\`) {
			return secureInstallRoot(root)
		}
	}
	return nil
}

// recheckMarker is an empty file in the program-data folder that says its contents were
// not checked yet, or were refused, since the folder was locked down. The folder's own
// permissions look right from then on, so without it a check that was cut short (the
// service stopped, the host went down) or a refusal would be forgotten at the next start.
const recheckMarker = "contents-not-checked"

// createMarker creates recheckMarker, or leaves whatever is there under that name (never
// opening or following it).
func createMarker(path string) error {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p16, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil
	}
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

func secureInstallRoot(root string) error {
	p16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}
	// Created with the protected DACL in one step, so it is never open to users, and
	// owned by Administrators (or, if the token cannot assign that, its default owner).
	created := false
	for _, sddl := range []string{"O:BA" + dirSDDL, dirSDDL} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			return fmt.Errorf("build security descriptor: %w", err)
		}
		sa := windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(sa))
		err = windows.CreateDirectory(p16, &sa)
		if errors.Is(err, windows.ERROR_INVALID_OWNER) {
			continue
		}
		if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("create %s: %w", root, err)
		}
		created = err == nil
		break
	}
	// The handle does not follow links, so a junction is seen as one, and the DACL is
	// set through it, so the folder cannot be swapped between the check and the change.
	// A folder that does not even let administrators change it is opened to read only,
	// for the refusal message.
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT)
	writable := true
	h, err := windows.CreateFile(p16, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES,
		share, nil, windows.OPEN_EXISTING, flags, 0)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		writable = false
		h, err = windows.CreateFile(p16, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, share, nil, windows.OPEN_EXISTING, flags, 0)
	}
	if err != nil {
		return fmt.Errorf("open %s: %w", root, err)
	}
	defer windows.CloseHandle(h)
	s, err := handleSec(h, root)
	if err != nil {
		return fmt.Errorf("read the permissions of %s: %w", root, err)
	}
	sids := installSIDLookup()
	plan, why := judgeInstallRoot(s, sids)
	switch {
	case plan == rootRefuse:
		return fmt.Errorf("refusing to install: %s; check what is in it, delete it and run the install again", why)
	case plan == rootCreate:
		return fmt.Errorf("%s disappeared while it was checked", root)
	case created && plan != rootKeep:
		return fmt.Errorf("%s was created with unexpected permissions", root)
	case !writable:
		return fmt.Errorf("refusing to install: administrators may not change the permissions of %s; "+
			"check what is in it, delete it and run the install again", root)
	}
	sd, err := windows.SecurityDescriptorFromString(dirSDDL)
	if err != nil {
		return fmt.Errorf("build security descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read DACL: %w", err)
	}
	// SetSecurityInfo also pushes the inheritable ACEs down to what is inside, replacing
	// the ones it inherited from C:\ProgramData. A folder an administrator's own account
	// owns is given to the Administrators group.
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var owner *windows.SID
	if !trustedSID(s.Owner) {
		if owner, err = windows.StringToSid(sidAdministrators); err != nil {
			return err
		}
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	marker := filepath.Join(root, recheckMarker)
	if plan == rootResecure {
		_ = createMarker(marker) // again below: users can still remove it here
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil); err != nil {
		return fmt.Errorf("set ACL on %s: %w", root, err)
	}
	recheck := plan == rootResecure
	if recheck {
		if err := createMarker(marker); err != nil {
			return fmt.Errorf("mark %s for the check of its contents: %w", root, err)
		}
	} else if _, err := os.Lstat(marker); err == nil {
		recheck = true
	}
	if recheck {
		entries, truncated := walkSec(root)
		if why := judgeRootContents(root, entries, truncated, sids); why != "" {
			return fmt.Errorf("refusing to install: %s had permissions that let any user add files, and %s; "+
				"the folder is locked down now, but check what is in it, delete it and run the install again", root, why)
		}
		if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("the contents of %s are safe, but the marker for the check stays: %w", root, err)
		}
	}
	return nil
}

// handleSec reads what judgeInstallRoot needs from an open handle.
func handleSec(h windows.Handle, path string) (pathSec, error) {
	s := pathSec{Path: path, Exists: true}
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		return s, err
	}
	s.Dir = bi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	s.Reparse = bi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	return s, readSecurity(h, &s)
}

// walkSec reads the security of everything below root, without following links, up to
// maxRootEntries entries. Entries that cannot be read are returned with Err set.
func walkSec(root string) ([]pathSec, bool) {
	var out []pathSec
	truncated := false
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if path == root {
			if err != nil {
				out = append(out, pathSec{Path: path, Exists: true, Err: err.Error()})
			}
			return nil
		}
		if len(out) >= maxRootEntries {
			truncated = true
			return filepath.SkipAll
		}
		if err != nil {
			out = append(out, pathSec{Path: path, Exists: true, Err: err.Error()})
			return nil
		}
		s, err := pathSecOf(path)
		if err != nil {
			s.Err = err.Error()
		}
		out = append(out, s)
		if d.IsDir() && s.Reparse {
			return filepath.SkipDir
		}
		return nil
	})
	return out, truncated
}

func pathSecOf(path string) (pathSec, error) {
	s := pathSec{Path: path, Exists: true}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return s, err
	}
	h, err := windows.CreateFile(p16, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return s, err
	}
	defer windows.CloseHandle(h)
	return handleSec(h, path)
}
