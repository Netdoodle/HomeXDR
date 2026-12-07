//go:build windows

package windows

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ACE types (winnt.h) with the ACCESS_ALLOWED_ACE layout: mask, then the SID.
const (
	aceTypeAccessAllowed         uint8 = 0  // ACCESS_ALLOWED_ACE_TYPE
	aceTypeAccessDenied          uint8 = 1  // ACCESS_DENIED_ACE_TYPE
	aceTypeAccessAllowedCallback uint8 = 9  // ACCESS_ALLOWED_CALLBACK_ACE_TYPE
	aceTypeAccessDeniedCallback  uint8 = 10 // ACCESS_DENIED_CALLBACK_ACE_TYPE
	aceTypeAccessDeniedObject    uint8 = 6  // ACCESS_DENIED_OBJECT_ACE_TYPE
	aceTypeAccessDeniedCbObject  uint8 = 12 // ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE
)

// readSecurity reads the owner and DACL of an open file or folder handle (opened with
// READ_CONTROL) into s.
func readSecurity(h windows.Handle, s *pathSec) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if o, _, err := sd.Owner(); err == nil && o != nil {
		s.Owner = o.String()
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		// No DACL, or a NULL DACL: everyone has full access.
		s.NullDACL = true
		return nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		a := aceInfo{Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask)}
		switch ace.Header.AceType {
		case aceTypeAccessAllowed, aceTypeAccessAllowedCallback:
			a.Allow = true
			a.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		case aceTypeAccessDenied, aceTypeAccessDeniedCallback:
			a.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		case aceTypeAccessDeniedObject, aceTypeAccessDeniedCbObject:
			// A deny ACE only takes rights away.
		default:
			// Object and other allow types: the SID is not read, so the ACE counts as
			// one granting its rights to someone untrusted.
			a.Allow = true
		}
		s.ACEs = append(s.ACEs, a)
	}
	return nil
}

var procNetUserGetLocalGroups = windows.NewLazySystemDLL("netapi32.dll").NewProc("NetUserGetLocalGroups")

// isLocalAdmin reports whether a user SID is a member (directly or through a domain
// group) of the local Administrators group. Groups and unknown SIDs are not.
func isLocalAdmin(sid string) bool {
	if trustedSID(sid) {
		return true
	}
	name := lookupSIDName(sid)
	if name == "" {
		return false
	}
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	const lgIncludeIndirect = 1 // LG_INCLUDE_INDIRECT
	var buf *byte
	var read, total uint32
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(u)), 0, lgIncludeIndirect,
		uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)))
	if buf != nil {
		defer windows.NetApiBufferFree(buf)
	}
	if r != 0 || buf == nil {
		return false
	}
	// LOCALGROUP_USERS_INFO_0 is one name pointer. Group names are localized, so each
	// is compared by SID.
	names := unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read)
	for _, n := range names {
		g, _, _, err := windows.LookupSID("", windows.UTF16PtrToString(n))
		if err == nil && g.String() == sidAdministrators {
			return true
		}
	}
	return false
}

// installSIDLookup is the sidLookup of the install folder check, with each SID looked
// up once.
func installSIDLookup() sidLookup {
	admins := map[string]bool{}
	return sidLookup{name: lookupSIDName, admin: func(sid string) bool {
		v, ok := admins[sid]
		if !ok {
			v = isLocalAdmin(sid)
			admins[sid] = v
		}
		return v
	}}
}

// lookupSIDName returns DOMAIN\name for a SID string, or "".
func lookupSIDName(sid string) string {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return ""
	}
	acct, dom, _, err := s.LookupAccount("")
	if err != nil {
		return ""
	}
	if dom != "" {
		return dom + `\` + acct
	}
	return acct
}
