package windows

import (
	"strconv"

	"github.com/Netdoodle/homexdr/shared/api"
)

// This file holds the platform-neutral part of the domain controller and certificate authority audit check: the
// subcategories HomeXDR's directory and Kerberos detections need and the comparison
// with the current policy. The Win32 read lives in dcaudit_windows.go. HomeXDR only
// reports gaps; it never changes audit policy.

// Audit outcome bits, the same values as AuditSuccess and AuditFailure.
const (
	dcAuditSuccess uint32 = 1
	dcAuditFailure uint32 = 2
)

// dcAuditSpec is one required audit subcategory.
type dcAuditSpec struct {
	Name   string
	GUID   string
	Wanted uint32 // dcAuditSuccess, dcAuditFailure or both
}

// dcAuditSpecs are the subcategories a domain controller needs, with the GUIDs
// Microsoft documents for them (auditpol /list /subcategory:* /v).
var dcAuditSpecs = []dcAuditSpec{
	{"Credential Validation", "{0CCE923F-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
	{"Kerberos Authentication Service", "{0CCE9242-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
	{"Kerberos Service Ticket Operations", "{0CCE9240-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
	{"Computer Account Management", "{0CCE9236-69AE-11D9-BED3-505054503030}", dcAuditSuccess},
	{"Security Group Management", "{0CCE9237-69AE-11D9-BED3-505054503030}", dcAuditSuccess},
	{"User Account Management", "{0CCE9235-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
	{"Directory Service Access", "{0CCE923B-69AE-11D9-BED3-505054503030}", dcAuditSuccess},
	{"Directory Service Changes", "{0CCE923C-69AE-11D9-BED3-505054503030}", dcAuditSuccess},
	{"Logon", "{0CCE9215-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
	{"Sensitive Privilege Use", "{0CCE9228-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
	{"DPAPI Activity", "{0CCE922D-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure}, // 4692
	{"Authentication Policy Change", "{0CCE9230-69AE-11D9-BED3-505054503030}", dcAuditSuccess},    // 4706 trust created
	{"Authorization Policy Change", "{0CCE9231-69AE-11D9-BED3-505054503030}", dcAuditSuccess},     // 4704
	{"Registry", "{0CCE921E-69AE-11D9-BED3-505054503030}", dcAuditSuccess},                        // 4657, only fires for keys with a SACL
	// Detailed File Share is noisy (event 5145 for every SMB file access) and some sites leave it off.
	{"Detailed File Share", "{0CCE9244-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
}

// caAuditSpecs are the subcategories an Active Directory Certificate Services CA needs.
var caAuditSpecs = []dcAuditSpec{
	{"Certification Services", "{0CCE9221-69AE-11D9-BED3-505054503030}", dcAuditSuccess | dcAuditFailure},
}

// caAuditFilterAll is the CA AuditFilter value with all seven audit bits set.
const caAuditFilterAll uint32 = 127

// caAuditFilterSubcategory is the AuditGap.Subcategory used for the CA's own audit filter.
const caAuditFilterSubcategory = `CA audit filter (certutil -setreg CA\AuditFilter 127)`

// evaluateCAAuditFilter reports a gap when the CA's AuditFilter lacks any of the seven
// bits. found is false when the value does not exist (which means no auditing).
func evaluateCAAuditFilter(value uint32, found bool) (api.AuditGap, bool) {
	if found && value&caAuditFilterAll == caAuditFilterAll {
		return api.AuditGap{}, false
	}
	cur := "not set"
	if found {
		cur = strconv.FormatUint(uint64(value), 10)
	}
	return api.AuditGap{Subcategory: caAuditFilterSubcategory, Wanted: "127 (all 7 events)", Current: cur}, true
}

func dcAuditName(bits uint32) string {
	switch bits & (dcAuditSuccess | dcAuditFailure) {
	case dcAuditSuccess:
		return "success"
	case dcAuditFailure:
		return "failure"
	case dcAuditSuccess | dcAuditFailure:
		return "success and failure"
	}
	return "none"
}

// evaluateDCAudit compares the current setting of each dcAuditSpecs entry (same order,
// as outcome bits) with what is wanted and returns the subcategories that lack some of
// it. current may be shorter than the specs; missing entries count as none.
func evaluateDCAudit(current []uint32) []api.AuditGap {
	return evaluateAuditSpecs(dcAuditSpecs, current)
}

// evaluateCAAudit is evaluateDCAudit for caAuditSpecs.
func evaluateCAAudit(current []uint32) []api.AuditGap {
	return evaluateAuditSpecs(caAuditSpecs, current)
}

func evaluateAuditSpecs(specs []dcAuditSpec, current []uint32) []api.AuditGap {
	var gaps []api.AuditGap
	for i, s := range specs {
		var cur uint32
		if i < len(current) {
			cur = current[i] & (dcAuditSuccess | dcAuditFailure)
		}
		if cur&s.Wanted == s.Wanted {
			continue
		}
		gaps = append(gaps, api.AuditGap{
			Subcategory: s.Name, GUID: s.GUID, Wanted: dcAuditName(s.Wanted), Current: dcAuditName(cur),
		})
	}
	return gaps
}
