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
	aceFlagContainerInherit  uint8 = 0x02
	aceFlagInheritOnly       uint8 = 0x08
	aceFlagSuccessfulAccess  uint8 = 0x40
)

const (
	sidEveryone           = "S-1-1-0"
	sidAuthenticatedUsers = "S-1-5-11"
)

// adsRightWriteProp is ADS_RIGHT_DS_WRITE_PROP in an ACE access mask.
const adsRightWriteProp uint32 = 0x20

// Schema GUIDs (lowercase, no braces) used by the delegation SACL check.
const (
	guidAttrAllowedToActOnBehalf = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79" // msDS-AllowedToActOnBehalfOfOtherIdentity
	guidClassComputer            = "bf967a86-0de6-11d0-a285-00aa003049e2" // computer
)

// saclACE is one parsed SACL entry.
type saclACE struct {
	Type    uint8
	Flags   uint8
	SID     string // trustee, in S-1-... form
	Mask    uint32 // access mask
	ObjType string // object ACE: attribute or right the entry is limited to ("" = all)
	InhType string // object ACE: class of child objects that inherit it ("" = all)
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

// delegationTarget is the gap reported when computer objects do not audit changes to
// resource-based constrained delegation. The entry lives on the domain root and is
// inherited by computers, so it is checked against the domain root's SACL.
func delegationTarget(rootDN string) saclTarget {
	return saclTarget{"Computer objects (delegation)", rootDN,
		"audit Everyone: Write msDS-AllowedToActOnBehalfOfOtherIdentity on descendant computer objects, for RBCD detection (event 5136)"}
}

// saclAuditsRBCD reports whether the domain root's entries make computer objects audit
// writes to msDS-AllowedToActOnBehalfOfOtherIdentity: a success audit ACE for Everyone or
// Authenticated Users that is inherited by children, grants write property, and is not
// limited to another attribute or to a class other than computer.
func saclAuditsRBCD(aces []saclACE) bool {
	for _, a := range aces {
		if a.Type != aceTypeSystemAudit && a.Type != aceTypeSystemAuditObject {
			continue
		}
		if a.Flags&aceFlagSuccessfulAccess == 0 || a.Flags&aceFlagContainerInherit == 0 {
			continue
		}
		if a.SID != sidEveryone && a.SID != sidAuthenticatedUsers {
			continue
		}
		if a.Mask&adsRightWriteProp == 0 {
			continue
		}
		if a.ObjType != "" && a.ObjType != guidAttrAllowedToActOnBehalf {
			continue
		}
		if a.InhType != "" && a.InhType != guidClassComputer {
			continue
		}
		return true
	}
	return false
}

// evaluateSACL returns the gap for a target given its parsed SACL entries, or false.
func evaluateSACL(t saclTarget, aces []saclACE) (api.SACLGap, bool) {
	if saclHasSuccessAudit(aces) {
		return api.SACLGap{}, false
	}
	return api.SACLGap{Object: t.Object, DN: t.DN, Needed: t.Needed}, true
}
