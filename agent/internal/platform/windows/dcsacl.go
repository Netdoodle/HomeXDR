package windows

import (
	"strings"

	"github.com/Netdoodle/homexdr/shared/api"
)

// Platform-neutral part of the domain controller SACL check. The Win32 read lives in
// dcsacl_windows.go. HomeXDR only reports gaps; it never changes a SACL.

// ACE types and flags (winnt.h) the SACL check looks at.
const (
	aceTypeSystemAudit       uint8 = 2 // SYSTEM_AUDIT_ACE_TYPE
	aceTypeSystemAuditObject uint8 = 7 // SYSTEM_AUDIT_OBJECT_ACE_TYPE
	aceFlagInheritOnly       uint8 = 0x08
	aceFlagSuccessfulAccess  uint8 = 0x40
)

const (
	sidEveryone           = "S-1-1-0"
	sidAuthenticatedUsers = "S-1-5-11"
)

// saclACE is one parsed SACL entry.
type saclACE struct {
	Type  uint8
	Flags uint8
	SID   string // trustee, in S-1-... form
}

// saclHasSuccessAudit reports whether the entries include a success audit ACE for
// Everyone or Authenticated Users that applies to the object itself (an inherit-only
// ACE only applies to children, so it does not count).
func saclHasSuccessAudit(aces []saclACE) bool {
	for _, a := range aces {
		if a.Type != aceTypeSystemAudit && a.Type != aceTypeSystemAuditObject {
			continue
		}
		if a.Flags&aceFlagSuccessfulAccess == 0 || a.Flags&aceFlagInheritOnly != 0 {
			continue
		}
		if a.SID == sidEveryone || a.SID == sidAuthenticatedUsers {
			return true
		}
	}
	return false
}

// saclTarget is a directory object whose SACL is checked.
type saclTarget struct {
	Object string
	DN     string
	Needed string
}

// dnsDomainToDN turns a DNS domain name ("corp.example") into its naming context DN
// ("DC=corp,DC=example"). It returns "" for an empty name.
func dnsDomainToDN(domain string) string {
	domain = strings.Trim(strings.TrimSpace(domain), ".")
	if domain == "" {
		return ""
	}
	parts := strings.Split(domain, ".")
	for i, p := range parts {
		parts[i] = "DC=" + p
	}
	return strings.Join(parts, ",")
}

// saclTargets returns the objects to check for a domain DN such as "DC=corp,DC=example".
func saclTargets(rootDN string) []saclTarget {
	return []saclTarget{
		{"Domain root", rootDN, "audit Everyone: Control access (replication) for DCSync detection (event 4662)"},
		{"AdminSDHolder", "CN=AdminSDHolder,CN=System," + rootDN, "audit Everyone: Write all properties, for directory change detection (event 5136)"},
		{"Group Policy container", "CN=Policies,CN=System," + rootDN, "audit Everyone: Write all properties, for GPO change detection (event 5136)"},
	}
}

// evaluateSACL returns the gap for a target given its parsed SACL entries, or false.
func evaluateSACL(t saclTarget, aces []saclACE) (api.SACLGap, bool) {
	if saclHasSuccessAudit(aces) {
		return api.SACLGap{}, false
	}
	return api.SACLGap{Object: t.Object, DN: t.DN, Needed: t.Needed}, true
}
