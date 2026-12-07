package windows

import (
	"fmt"
	"strings"
)

// Platform-neutral checks on file security descriptors, shared by the install folder
// check (installroot_windows.go) and the executable hash cache (filekey_windows.go). The
// Win32 reads live in the _windows files; the decisions here are tested on every OS.

// Well-known SIDs that may write HomeXDR's folders and system executables.
const (
	sidSystem           = "S-1-5-18"
	sidAdministrators   = "S-1-5-32-544"
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	// CREATOR OWNER and CREATOR GROUP only appear in inherit-only ACEs: they stand for
	// whoever creates a child, and grant nothing on the object itself.
	sidCreatorOwner = "S-1-3-0"
	sidCreatorGroup = "S-1-3-1"
)

// ACE header flag (winnt.h) besides those in dcsacl.go.
const aceFlagInherited uint8 = 0x10 // INHERITED_ACE

// writeRights are the access rights that let a principal change a file or folder, its
// contents or its permissions: write/add file, append/add subfolder, write extended
// attributes, delete child, write attributes, delete, write DAC, write owner, generic
// all and generic write.
const writeRights uint32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

// aceInfo is one ACE of a DACL. Allow is false for deny ACEs; ACE types the reader does
// not know are reported as Allow with an empty SID, so they count as untrusted.
type aceInfo struct {
	Allow bool
	SID   string
	Mask  uint32
	Flags uint8
}

// pathSec is what the checks need to know about a file or folder.
type pathSec struct {
	Path    string
	Exists  bool
	Dir     bool
	Reparse bool // a symbolic link, junction or other reparse point
	Owner   string
	// NullDACL is a missing DACL, which grants everyone full access.
	NullDACL bool
	ACEs     []aceInfo
	// Err is set when the entry could not be read; it then counts as unsafe.
	Err string
}

// trustedSID reports whether sid is SYSTEM, Administrators or TrustedInstaller: the
// principals that may own and write HomeXDR's folders and cached executables.
func trustedSID(sid string) bool {
	switch strings.ToUpper(sid) {
	case sidSystem, sidAdministrators, strings.ToUpper(sidTrustedInstaller):
		return true
	}
	return false
}

// untrustedWrites returns the ACEs that let someone other than SYSTEM, Administrators
// or TrustedInstaller change the object. Deny ACEs are ignored (they only take rights
// away, so ignoring them errs on the safe side).
func untrustedWrites(aces []aceInfo) []aceInfo { return untrustedWritesBy(aces, trustedSID) }

// untrustedWritesBy is untrustedWrites with trusted deciding who may write.
func untrustedWritesBy(aces []aceInfo, trusted func(sid string) bool) []aceInfo {
	var out []aceInfo
	for _, a := range aces {
		if !a.Allow || a.Mask&writeRights == 0 || (a.SID != "" && trusted(a.SID)) {
			continue
		}
		if a.SID == sidCreatorOwner || a.SID == sidCreatorGroup {
			continue
		}
		out = append(out, a)
	}
	return out
}

// onlyAdminsWrite reports whether only SYSTEM, Administrators and TrustedInstaller can
// change the object: it is owned by one of them (an owner can always rewrite the DACL)
// and its DACL grants write rights to no one else.
func onlyAdminsWrite(s pathSec) bool {
	return trustedSID(s.Owner) && !s.NullDACL && len(untrustedWrites(s.ACEs)) == 0
}

// rootPlan is what the install step does with HomeXDR's program-data folder.
type rootPlan int

const (
	// rootCreate: the folder does not exist; create it with the protected DACL.
	rootCreate rootPlan = iota + 1
	// rootKeep: the folder exists and only administrators can change it; the protected
	// DACL is applied again (it may lack the "no inheritance" flag).
	rootKeep
	// rootResecure: an earlier install left the default ProgramData permissions on the
	// folder (users may add files). It is locked down, and then its contents are checked
	// with judgeRootContents before it is used.
	rootResecure
	// rootRefuse: someone else made or controls the folder; installation stops.
	rootRefuse
)

// sidLookup resolves SIDs for the install folder checks. Both functions may be nil.
type sidLookup struct {
	// name returns a readable account name for messages.
	name func(sid string) string
	// admin reports whether a user is a member of the local Administrators group:
	// folders an administrator created (not elevated, or with the default owner set to
	// the object creator) are owned by that user rather than the group.
	admin func(sid string) bool
}

// trusted reports whether sid is SYSTEM, Administrators, TrustedInstaller or an
// administrator.
func (l sidLookup) trusted(sid string) bool {
	return trustedSID(sid) || (sid != "" && l.admin != nil && l.admin(sid))
}

func (l sidLookup) describe(sid string) string {
	if sid == "" {
		return "an unknown principal"
	}
	if l.name != nil {
		if s := l.name(sid); s != "" && s != sid {
			return s + " (" + sid + ")"
		}
	}
	return sid
}

// judgeInstallRoot decides what to do with an existing (or missing) program-data folder
// from its own security descriptor. The rule:
//
//   - missing: create it, owned by Administrators/SYSTEM, protected DACL;
//   - a link or junction, or not a folder: refuse (it could point anywhere);
//   - owned by anyone but SYSTEM, Administrators, TrustedInstaller or a member of the
//     Administrators group: refuse, someone else created it (an owner can always
//     change the permissions back);
//   - no DACL, or an explicit (not inherited) ACE that lets anyone else write: refuse,
//     someone granted that on purpose;
//   - write access for others only through ACEs inherited from ProgramData: this is what
//     an earlier HomeXDR version left (it protected only the data folder and the config
//     file), so the folder is re-secured, but only if everything in it passes
//     judgeRootContents after it was locked down;
//   - otherwise it is already locked down and is kept.
//
// "Anyone else" is everyone but SYSTEM, Administrators, TrustedInstaller and members of
// the Administrators group. A kept or re-secured folder owned by an administrator's own
// account is given to the Administrators group.
func judgeInstallRoot(root pathSec, n sidLookup) (rootPlan, string) {
	switch {
	case !root.Exists:
		return rootCreate, ""
	case root.Reparse:
		return rootRefuse, fmt.Sprintf("%s is a link or junction, not a folder", root.Path)
	case !root.Dir:
		return rootRefuse, fmt.Sprintf("%s exists but is not a folder", root.Path)
	case !n.trusted(root.Owner):
		return rootRefuse, fmt.Sprintf("%s is owned by %s, not SYSTEM or Administrators: someone else created it",
			root.Path, n.describe(root.Owner))
	case root.NullDACL:
		return rootRefuse, fmt.Sprintf("%s has no access control list, so everyone has full access to it", root.Path)
	}
	w := untrustedWritesBy(root.ACEs, n.trusted)
	if len(w) == 0 {
		return rootKeep, ""
	}
	for _, a := range w {
		if a.Flags&aceFlagInherited == 0 {
			return rootRefuse, fmt.Sprintf("%s gives %s write access (an explicit permission someone added)",
				root.Path, n.describe(a.SID))
		}
	}
	return rootResecure, ""
}

// maxRootEntries bounds the walk of an existing program-data folder.
const maxRootEntries = 10000

// judgeRootContents checks what an earlier install left in the program-data folder,
// after the folder itself was locked down. While the folder had ProgramData's default
// permissions any user could add files and folders to it, and an owner can always
// grant itself access again, so every entry must be owned by SYSTEM, Administrators,
// TrustedInstaller or an administrator, must not be a link or junction, and no ACE may
// let anyone else
// write. Entries are read after the folder was locked down, which replaced the ACEs
// they inherited from it, so an inherited one left over means propagation did not
// reach it and counts too. It returns "" when the contents are safe.
func judgeRootContents(root string, entries []pathSec, truncated bool, n sidLookup) string {
	if truncated {
		return fmt.Sprintf("%s holds more than %d files and folders, too many to check", root, maxRootEntries)
	}
	for _, e := range entries {
		switch {
		case e.Err != "":
			return fmt.Sprintf("%s cannot be checked (%s)", e.Path, e.Err)
		case e.Reparse:
			return fmt.Sprintf("%s is a link or junction", e.Path)
		case !n.trusted(e.Owner):
			return fmt.Sprintf("%s is owned by %s, not SYSTEM or Administrators", e.Path, n.describe(e.Owner))
		case e.NullDACL:
			return fmt.Sprintf("%s has no access control list", e.Path)
		}
		if w := untrustedWritesBy(e.ACEs, n.trusted); len(w) > 0 {
			return fmt.Sprintf("%s gives %s write access", e.Path, n.describe(w[0].SID))
		}
	}
	return ""
}
