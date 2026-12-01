//go:build windows

package windows

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Netdoodle/homexdr/shared/api"
)

// isDomainController reports whether the Active Directory Domain Services service
// (NTDS) is installed. A member server or workstation does not have it.
func isDomainController() bool { return serviceInstalled("NTDS") }

// isCertificateAuthority reports whether the Active Directory Certificate Services
// service (CertSvc) is installed.
func isCertificateAuthority() bool { return serviceInstalled("CertSvc") }

func serviceInstalled(name string) bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return false
	}
	s.Close()
	return true
}

// collectDirectoryRoles detects the DC and CA roles and fills in their audit checks.
// DC specs run only on DCs and CA specs only on CAs; a host can be both.
func collectDirectoryRoles(info *api.HostInfo) {
	var errs []string
	if isDomainController() {
		info.Roles = append(info.Roles, api.HostRoleDomainController)
		gaps, e := queryAuditSpecGaps(dcAuditSpecs, evaluateDCAudit)
		info.DCAuditGaps = append(info.DCAuditGaps, gaps...)
		if e != "" {
			errs = append(errs, e)
		}
		info.DCSACLGaps, info.DCSACLError = queryDCSACLGaps()
	}
	if isCertificateAuthority() {
		info.Roles = append(info.Roles, api.HostRoleCertificateAuthority)
		gaps, e := queryAuditSpecGaps(caAuditSpecs, evaluateCAAudit)
		info.DCAuditGaps = append(info.DCAuditGaps, gaps...)
		if e != "" {
			errs = append(errs, e)
		}
		if g, e := queryCAAuditFilterGap(); e != "" {
			errs = append(errs, e)
		} else if g != nil {
			info.DCAuditGaps = append(info.DCAuditGaps, *g)
		}
	}
	info.DCAuditError = strings.Join(errs, "; ")
}

// queryCAAuditFilterGap reads the active CA's AuditFilter from the registry.
func queryCAAuditFilterGap() (*api.AuditGap, string) {
	const base = `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, base, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil, "read CA configuration: " + err.Error()
	}
	active, _, err := k.GetStringValue("Active")
	k.Close()
	if err != nil || active == "" {
		return nil, "read active CA name: " + fmt.Sprint(err)
	}
	ck, err := registry.OpenKey(registry.LOCAL_MACHINE, base+`\`+active, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil, "read CA configuration: " + err.Error()
	}
	defer ck.Close()
	v, _, err := ck.GetIntegerValue("AuditFilter")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return nil, "read CA AuditFilter: " + err.Error()
	}
	gap, bad := evaluateCAAuditFilter(uint32(v), err == nil)
	if !bad {
		return nil, ""
	}
	return &gap, ""
}

// queryAuditSpecGaps reads the system audit policy for the given subcategories. It needs SeSecurityPrivilege (the agent runs as SYSTEM). On error it
// returns the error text so the console shows the check as unknown, not as passing.
func queryAuditSpecGaps(specs []dcAuditSpec, eval func([]uint32) []api.AuditGap) ([]api.AuditGap, string) {
	guids := make([]windows.GUID, len(specs))
	for i, s := range specs {
		guids[i] = mustGUID(s.GUID)
	}
	flags, err := QueryAuditSubcategories(guids...)
	if err != nil {
		return nil, err.Error()
	}
	cur := make([]uint32, len(flags))
	for i, f := range flags {
		cur[i] = uint32(f)
	}
	return eval(cur), ""
}
