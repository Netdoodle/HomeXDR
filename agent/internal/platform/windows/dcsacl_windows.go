//go:build windows

package windows

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Netdoodle/homexdr/shared/api"
)

// readSACL returns the parsed SACL entries of a directory object by DN. Needs
// SeSecurityPrivilege, which the caller enables on the thread.
func readSACL(dn string) ([]saclACE, error) {
	sd, err := windows.GetNamedSecurityInfo(dn, windows.SE_DS_OBJECT_ALL, windows.SACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	acl, _, err := sd.SACL()
	if err != nil {
		return nil, err
	}
	if acl == nil {
		return nil, nil
	}
	var out []saclACE
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, err
		}
		a := saclACE{Type: ace.Header.AceType, Flags: ace.Header.AceFlags, Mask: uint32(ace.Mask)}
		// Layout after the header and mask: for plain ACEs the SID starts right
		// away; for object ACEs a flags DWORD and up to two GUIDs come first.
		off := unsafe.Offsetof(ace.SidStart)
		if a.Type == aceTypeSystemAuditObject {
			base := unsafe.Pointer(ace)
			flags := *(*uint32)(unsafe.Add(base, off))
			off += 4
			if flags&1 != 0 { // ACE_OBJECT_TYPE_PRESENT
				a.ObjType = guidString(unsafe.Add(base, off))
				off += 16
			}
			if flags&2 != 0 { // ACE_INHERITED_OBJECT_TYPE_PRESENT
				a.InhType = guidString(unsafe.Add(base, off))
				off += 16
			}
		}
		if a.Type == aceTypeSystemAudit || a.Type == aceTypeSystemAuditObject {
			if uintptr(ace.Header.AceSize) <= off {
				return nil, fmt.Errorf("malformed ACE %d", i)
			}
			sid := (*windows.SID)(unsafe.Add(unsafe.Pointer(ace), off))
			a.SID = sid.String()
		}
		out = append(out, a)
	}
	return out, nil
}

// guidString formats the GUID at p as lowercase text without braces.
func guidString(p unsafe.Pointer) string {
	g := *(*windows.GUID)(p)
	return strings.ToLower(strings.Trim(g.String(), "{}"))
}

// queryDCSACLGaps checks the SACLs on the domain root, AdminSDHolder and the policies
// container, and the domain root entry that makes computer objects audit RBCD changes. On any read error it returns the error text and no gaps, so the console
// shows the check as unknown instead of reporting false gaps.
func queryDCSACLGaps() ([]api.SACLGap, string) {
	// The DC's own DNS domain, not NTDS "Root Domain" (the forest root), so a DC in a
	// child domain checks its own domain naming context.
	n := uint32(256)
	buf := make([]uint16, n)
	if err := windows.GetComputerNameEx(windows.ComputerNameDnsDomain, &buf[0], &n); err != nil {
		return nil, "read DNS domain name: " + err.Error()
	}
	root := dnsDomainToDN(windows.UTF16ToString(buf[:n]))
	if root == "" {
		return nil, "read DNS domain name: empty"
	}
	var gaps []api.SACLGap
	var errText string
	_ = withSecurityPrivilege(func() error {
		for _, t := range saclTargets(root) {
			aces, err := readSACL(t.DN)
			if err != nil {
				errText = fmt.Sprintf("read SACL of %s: %v", t.Object, err)
				gaps = nil
				return nil
			}
			if g, bad := evaluateSACL(t, aces); bad {
				gaps = append(gaps, g)
			}
			if t.DN == root && !saclAuditsRBCD(aces) {
				d := delegationTarget(root)
				gaps = append(gaps, api.SACLGap{Object: d.Object, DN: d.DN, Needed: d.Needed})
			}
		}
		return nil
	})
	return gaps, errText
}
