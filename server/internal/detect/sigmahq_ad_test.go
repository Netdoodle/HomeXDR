package detect

// SigmaHQ's public Active Directory rules, run against events shaped like the ones the
// Windows agent sends from a domain controller (agent/internal/platform/windows/
// eventlogmap.go keeps EventData verbatim under event.data, with Channel and the event's
// real provider). testdata/sigmahq_ad holds copies of the rules; its README says where
// they come from. Each rule is put in one of three classes:
//
//	works         the engine loads it, every field it uses is in the event the agent sends,
//	              and an event built from the rule's own intended match fires it
//	needs fields  the engine loads it, but the data it reads is not collected
//	unsupported   the engine cannot load it (a Sigma feature it does not implement)
//
// The events use the Windows EventData field names Microsoft documents for each event ID.
// The IDs Phase 1 verified on a real domain controller are 4662, 4720, 4738, 4741, 4742,
// 4728, 4729, 4732, 4733, 4756, 4757, 4768, 4769, 4771, 4776 and 5136; for the others the
// agent's behaviour (every Security-channel event is kept verbatim, bar the few it skips)
// is what makes the field names right. Set SIGMAHQ_AD_TABLE=1 to print the table the
// docs/active-directory.md rule list is built from.

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Netdoodle/homexdr/shared/event"
)

type sgClass string

const (
	sgWorks       sgClass = "works"
	sgNeedsFields sgClass = "needs fields"
	sgUnsupported sgClass = "unsupported"
)

const (
	sgSecurityProvider = "Microsoft-Windows-Security-Auditing"
	sgSubjectSID       = "S-1-5-21-1-2-3-1105"
)

// sgEv is one event as the agent emits it.
type sgEv struct {
	code     string
	provider string // default: the Security auditing provider
	channel  string // default: Security
	dataset  string // default: windows.security
	data     map[string]string
}

// sec builds a Security-channel event. Codes that carry the Subject* block get a default
// one (an ordinary domain user) unless kv sets it.
func sec(code string, kv ...string) sgEv {
	d := map[string]string{}
	switch code {
	case "4768", "4769", "4771", "4776":
	default:
		d["SubjectUserSid"], d["SubjectUserName"], d["SubjectDomainName"], d["SubjectLogonId"] = sgSubjectSID, "alice", "EXAMPLE", "0x4a2b1"
	}
	for i := 0; i+1 < len(kv); i += 2 {
		d[kv[i]] = kv[i+1]
	}
	return sgEv{code: code, data: d}
}

func (s sgEv) event() *event.Event {
	prov, ch, ds := s.provider, s.channel, s.dataset
	if prov == "" {
		prov = sgSecurityProvider
	}
	if ch == "" {
		ch = "Security"
	}
	if ds == "" {
		ds = "windows.security"
	}
	data := map[string]any{"Channel": ch, "winlog.channel": ch, "winlog.record_id": uint64(1000)}
	for k, v := range s.data {
		data[k] = v
	}
	return &event.Event{
		ID:   event.NewID(),
		Host: event.Host{ID: "dc1", Name: "dc01.example.local", OS: &event.OS{Platform: event.PlatformWindows}},
		Event: event.Meta{Kind: event.KindEvent, Module: event.ModuleEventLog, Dataset: ds,
			Provider: prov, Code: s.code},
		Data: data,
	}
}

type sgCase struct {
	file  string
	class sgClass
	// ids and audit feed the docs table: the event IDs the rule reads and the audit
	// subcategory that has to be on for a DC to log them.
	ids   string
	audit string
	// note is a caveat for works, the blocker for needs fields, the feature for unsupported.
	note  string
	fire  []sgEv // events that must fire the rule
	quiet []sgEv // events that must not
	// wantErr is a substring of the load error (unsupported only).
	wantErr string
}

const (
	auditKerbAS   = "Kerberos Authentication Service"
	auditKerbTGS  = "Kerberos Service Ticket Operations"
	auditUser     = "User Account Management"
	auditComputer = "Computer Account Management"
	auditGroup    = "Security Group Management"
	auditDSAccess = "Directory Service Access"
	auditDSChange = "Directory Service Changes"
	auditCredVal  = "Credential Validation"
	auditLogon    = "Logon"
)

const (
	gDCSyncAll  = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	gDomainDNS  = "19195a5b-6da0-11d0-afd3-00c04fd930c9"
	gUserClass  = "bf967aba-0de6-11d0-a285-00aa003049e2"
	gpoDefault  = "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=local"
	dnsCoercion = "DC=srv1UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAwbEAYBAAAA,DC=example.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=local"
)

// ldapEvent is what the rule needs and the agent does not send: Microsoft-Windows-LDAP-
// Client/Debug (ETW) event 30.
func ldapEvent(filter string) sgEv {
	return sgEv{code: "30", provider: "Microsoft-Windows-LDAP-Client", channel: "Microsoft-Windows-LDAP-Client/Debug", dataset: "windows.ldap",
		data: map[string]string{"SearchFilter": filter, "DistinguishedName": "DC=example,DC=local", "Channel": "Microsoft-Windows-LDAP-Client/Debug"}}
}

var sgCases = []sgCase{
	{
		file: "win_security_account_backdoor_dcsync_rights.yml", class: sgWorks, ids: "5136", audit: auditDSChange,
		note: "needs a SACL on the object; the default policy does not audit user objects",
		fire: []sgEv{sec("5136", "AttributeLDAPDisplayName", "ntSecurityDescriptor", "ObjectClass", "domainDNS", "OperationType", "%%14674",
			"AttributeValue", "O:DAG:DAD:(OA;;CR;"+gDCSyncAll+";;S-1-5-21-1-2-3-1105)")},
		quiet: []sgEv{sec("5136", "AttributeLDAPDisplayName", "ntSecurityDescriptor", "ObjectClass", "dnsZone", "AttributeValue", "(OA;;CR;"+gDCSyncAll+";;WD)")},
	},
	{
		file: "win_security_ad_object_writedac_access.yml", class: sgWorks, ids: "4662", audit: auditDSAccess,
		note: "upstream compares ObjectType exactly; a real DC logs it as %{guid}, which does not match, so only the bare form fires",
		fire: []sgEv{sec("4662", "ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", gDomainDNS)},
		quiet: []sgEv{
			sec("4662", "ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", "%{"+gDomainDNS+"}"), // the shape a real DC logs
			sec("4662", "ObjectServer", "DS", "AccessMask", "0x100", "ObjectType", gDomainDNS),
		},
	},
	{
		file: "win_security_ad_replication_machine_account.yml", class: sgWorks, ids: "4662", audit: auditDSAccess,
		note: "needs a SACL on the domain root object",
		fire: []sgEv{sec("4662", "SubjectUserName", "WS01$", "SubjectUserSid", "S-1-5-21-1-2-3-1108", "ObjectServer", "DS",
			"ObjectType", "%{"+gDomainDNS+"}", "Properties", "%%7688 {"+gDCSyncAll+"}", "AccessMask", "0x100")},
		quiet: []sgEv{
			sec("4662", "SubjectUserName", "DC01$", "SubjectUserSid", "S-1-5-18", "Properties", "{"+gDCSyncAll+"}"),
			sec("4662", "SubjectUserName", "alice", "Properties", "{"+gDCSyncAll+"}"),
		},
	},
	{
		file: "win_security_ad_replication_non_machine_account.yml", class: sgWorks, ids: "4662", audit: auditDSAccess,
		note: "needs a SACL on the domain root object",
		fire: []sgEv{sec("4662", "ObjectServer", "DS", "ObjectType", "%{"+gDomainDNS+"}", "Properties", "%%7688 {"+gDCSyncAll+"}", "AccessMask", "0x100")},
		quiet: []sgEv{
			sec("4662", "SubjectUserName", "DC01$", "Properties", "{"+gDCSyncAll+"}"),
			sec("4662", "SubjectUserName", "MSOL_1a2b3c", "Properties", "{"+gDCSyncAll+"}"),
			sec("4662", "Properties", "{BF967A86-0DE6-11D0-A285-00AA003049E2}"),
		},
	},
	{
		file: "win_security_ad_user_enumeration.yml", class: sgWorks, ids: "4662", audit: auditDSAccess,
		note: "needs Read all properties audited for Everyone on user objects; noisy",
		fire: []sgEv{sec("4662", "ObjectServer", "DS", "ObjectType", "%{"+gUserClass+"}", "AccessMask", "0x10", "Properties", "%{"+gUserClass+"}")},
		quiet: []sgEv{
			sec("4662", "SubjectUserName", "WS01$", "ObjectType", "%{"+gUserClass+"}", "AccessMask", "0x10"),
			sec("4662", "ObjectType", "%{"+gUserClass+"}", "AccessMask", "0x4"),
		},
	},
	{
		file: "win_security_adcs_certificate_template_configuration_vulnerability.yml", class: sgWorks, ids: "4898, 4899", audit: "Certification Services (on the CA)",
		note: "logged on the certification authority server, not the DC",
		fire: []sgEv{
			sec("4898", "TemplateName", "UserCopy", "TemplateContent", "msPKI-Certificate-Name-Flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"),
			sec("4899", "TemplateName", "UserCopy", "NewTemplateContent", "msPKI-Certificate-Name-Flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"),
		},
		quiet: []sgEv{sec("4898", "TemplateName", "User", "TemplateContent", "msPKI-Certificate-Name-Flag = CT_FLAG_SUBJECT_ALT_REQUIRE_UPN")},
	},
	{
		file: "win_security_adcs_certificate_template_configuration_vulnerability_eku.yml", class: sgWorks, ids: "4898, 4899", audit: "Certification Services (on the CA)",
		note: "logged on the certification authority server, not the DC",
		fire: []sgEv{
			sec("4898", "TemplateName", "UserCopy", "TemplateContent", "pKIExtendedKeyUsage = 1.3.6.1.5.5.7.3.2 msPKI-Certificate-Name-Flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"),
			sec("4899", "TemplateName", "UserCopy", "NewTemplateContent", "pKIExtendedKeyUsage = 2.5.29.37.0 msPKI-Certificate-Name-Flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT"),
		},
		quiet: []sgEv{sec("4898", "TemplateName", "UserCopy", "TemplateContent", "msPKI-Certificate-Name-Flag = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT")},
	},
	{
		file: "win_security_add_remove_computer.yml", class: sgWorks, ids: "4741, 4743", audit: auditComputer,
		fire:  []sgEv{sec("4741", "TargetUserName", "WS-EXAMPLE02$", "TargetDomainName", "EXAMPLE"), sec("4743", "TargetUserName", "WS-EXAMPLE02$")},
		quiet: []sgEv{sec("4742", "TargetUserName", "WS-EXAMPLE02$")},
	},
	{
		file: "win_security_alert_active_directory_user_control.yml", class: sgWorks, ids: "4704", audit: "Authorization Policy Change",
		fire:  []sgEv{sec("4704", "TargetSid", "S-1-5-21-1-2-3-1106", "PrivilegeList", "SeEnableDelegationPrivilege")},
		quiet: []sgEv{sec("4704", "PrivilegeList", "SeBackupPrivilege")},
	},
	{
		file: "win_security_alert_ad_user_backdoors.yml", class: sgWorks, ids: "4738, 5136", audit: auditUser + ", " + auditDSChange,
		fire: []sgEv{
			sec("4738", "TargetUserName", "svc-sql", "AllowedToDelegateTo", "cifs/fs01.example.local", "UserAccountControl", "%%2050"),
			sec("5136", "ObjectClass", "computer", "AttributeLDAPDisplayName", "msDS-AllowedToActOnBehalfOfOtherIdentity"),
			sec("5136", "ObjectClass", "user", "AttributeLDAPDisplayName", "servicePrincipalName", "AttributeValue", "http/web01"),
		},
		quiet: []sgEv{
			sec("4738", "TargetUserName", "svc-sql", "AllowedToDelegateTo", "-"),
			sec("4738", "TargetUserName", "svc-sql"),
			sec("5136", "ObjectClass", "computer", "AttributeLDAPDisplayName", "servicePrincipalName"),
		},
	},
	{
		file: "win_security_alert_enable_weak_encryption.yml", class: sgWorks, ids: "4738", audit: auditUser,
		fire:  []sgEv{sec("4738", "TargetUserName", "svc-sql", "OldUacValue", "0x15", "NewUacValue", "0x8015")},
		quiet: []sgEv{sec("4738", "TargetUserName", "svc-sql", "OldUacValue", "0x8015", "NewUacValue", "0x8015"), sec("4738", "OldUacValue", "0x15", "NewUacValue", "0x15")},
	},
	{
		file: "win_security_audit_log_cleared.yml", class: sgWorks, ids: "1102, 517", audit: "always logged",
		note: "1102 comes from provider Microsoft-Windows-Eventlog in the Security channel; the rule's service filter accepts it by channel",
		fire: []sgEv{
			{code: "1102", provider: "Microsoft-Windows-Eventlog", data: map[string]string{"SubjectUserName": "alice", "SubjectDomainName": "EXAMPLE"}},
			{code: "517", provider: "Security", data: map[string]string{"SubjectUserName": "alice"}},
		},
		quiet: []sgEv{sec("4624", "LogonType", "3")},
	},
	{
		file: "win_security_default_domain_gpo_modification.yml", class: sgWorks, ids: "5136", audit: auditDSChange,
		fire:  []sgEv{sec("5136", "ObjectClass", "groupPolicyContainer", "ObjectDN", gpoDefault, "AttributeLDAPDisplayName", "versionNumber")},
		quiet: []sgEv{sec("5136", "ObjectClass", "groupPolicyContainer", "ObjectDN", "CN={11111111-2222-3333-4444-555555555555},CN=Policies,CN=System,DC=example,DC=local")},
	},
	{
		file: "win_security_dpapi_domain_backupkey_extraction.yml", class: sgWorks, ids: "4662", audit: auditDSAccess,
		fire:  []sgEv{sec("4662", "ObjectServer", "LSA", "ObjectType", "SecretObject", "AccessMask", "0x2", "ObjectName", "Policy\\Secrets\\G$BCKUPKEY_P")},
		quiet: []sgEv{sec("4662", "ObjectType", "SecretObject", "AccessMask", "0x1", "ObjectName", "Policy\\Secrets\\G$BCKUPKEY_P")},
	},
	{
		file: "win_security_dpapi_domain_masterkey_backup_attempt.yml", class: sgWorks, ids: "4692", audit: "DPAPI Activity",
		note:  "DPAPI Activity is not in the audit set the DC audit check asks for",
		fire:  []sgEv{sec("4692", "MasterKeyId", "11111111-2222-3333-4444-555555555555", "RecoveryServer", "dc01.example.local")},
		quiet: []sgEv{sec("4693")},
	},
	{
		file: "win_security_hidden_user_creation.yml", class: sgWorks, ids: "4720", audit: auditUser,
		fire:  []sgEv{sec("4720", "TargetUserName", "svc$", "TargetDomainName", "EXAMPLE", "SamAccountName", "svc$")},
		quiet: []sgEv{sec("4720", "TargetUserName", "HomeGroupUser$"), sec("4720", "TargetUserName", "bob")},
	},
	{
		file: "win_security_kerberoasting_activity.yml", class: sgWorks, ids: "4769", audit: auditKerbTGS,
		fire: []sgEv{sec("4769", "TargetUserName", "alice@EXAMPLE.LOCAL", "TargetDomainName", "EXAMPLE.LOCAL", "ServiceName", "svc-sql",
			"TicketOptions", "0x40810000", "TicketEncryptionType", "0x17", "IpAddress", "::ffff:10.0.0.50", "IpPort", "49822", "Status", "0x0")},
		quiet: []sgEv{
			sec("4769", "TargetUserName", "WS01$@EXAMPLE.LOCAL", "ServiceName", "svc-sql", "TicketEncryptionType", "0x17", "Status", "0x0"),
			sec("4769", "TargetUserName", "alice@EXAMPLE.LOCAL", "ServiceName", "krbtgt", "TicketEncryptionType", "0x17", "Status", "0x0"),
			sec("4769", "TargetUserName", "alice@EXAMPLE.LOCAL", "ServiceName", "svc-sql", "TicketEncryptionType", "0x12", "Status", "0x0"),
			sec("4769", "TargetUserName", "alice@EXAMPLE.LOCAL", "ServiceName", "svc-sql", "TicketEncryptionType", "0x17", "Status", "0x1b"),
		},
	},
	{
		file: "win_security_kerberos_asrep_roasting.yml", class: sgWorks, ids: "4768", audit: auditKerbAS,
		fire: []sgEv{sec("4768", "TargetUserName", "bob", "ServiceName", "krbtgt", "TicketEncryptionType", "0x17", "PreAuthType", "0",
			"TicketOptions", "0x40810010", "Status", "0x0", "IpAddress", "::ffff:10.0.0.51")},
		quiet: []sgEv{sec("4768", "TargetUserName", "bob", "ServiceName", "krbtgt", "TicketEncryptionType", "0x17", "PreAuthType", "15")},
	},
	{
		file: "win_security_kerberos_coercion_via_dns_object.yml", class: sgWorks, ids: "5136, 5137, 4662", audit: auditDSChange + ", " + auditDSAccess,
		note: "MicrosoftDNS objects are not audited by default",
		fire: []sgEv{
			sec("5137", "ObjectClass", "dnsNode", "ObjectDN", dnsCoercion),
			sec("5136", "ObjectClass", "dnsNode", "ObjectDN", dnsCoercion, "AttributeLDAPDisplayName", "dnsRecord"),
			sec("4662", "ObjectServer", "DS", "AdditionalInfo", dnsCoercion),
		},
		quiet: []sgEv{sec("5136", "ObjectClass", "dnsNode", "ObjectDN", "DC=www,DC=example.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=local")},
	},
	{
		file: "win_security_member_added_security_enabled_global_group.yml", class: sgWorks, ids: "4728", audit: auditGroup,
		fire:  []sgEv{sec("4728", "MemberName", "CN=bob,OU=Staff,DC=example,DC=local", "MemberSid", "S-1-5-21-1-2-3-1106", "TargetUserName", "Domain Admins")},
		quiet: []sgEv{sec("4732", "TargetUserName", "Administrators")},
	},
	{
		file: "win_security_net_ntlm_downgrade.yml", class: sgWorks, ids: "4657", audit: "Registry (object access, not in the DC audit set)",
		note:  "needs a SACL on the Lsa registry key",
		fire:  []sgEv{sec("4657", "ObjectName", `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa`, "ObjectValueName", "LmCompatibilityLevel", "OperationType", "%%1905")},
		quiet: []sgEv{sec("4657", "ObjectName", `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa`, "ObjectValueName", "RunAsPPL")},
	},
	{
		file: "win_security_new_or_renamed_user_account_with_dollar_sign.yml", class: sgWorks, ids: "4720, 4781", audit: auditUser,
		fire: []sgEv{
			sec("4720", "TargetUserName", "evil$", "SamAccountName", "evil$"),
			sec("4781", "OldTargetUserName", "bob", "NewTargetUserName", "bob$"),
		},
		quiet: []sgEv{
			sec("4720", "TargetUserName", "HomeGroupUser$", "SamAccountName", "HomeGroupUser$"),
			sec("4720", "TargetUserName", "bob", "SamAccountName", "bob"),
		},
	},
	{
		file: "win_security_petitpotam_susp_tgt_request.yml", class: sgWorks, ids: "4768", audit: auditKerbAS,
		fire: []sgEv{sec("4768", "TargetUserName", "DC01$", "ServiceName", "krbtgt", "PreAuthType", "16", "Status", "0x0",
			"IpAddress", "::ffff:10.0.0.60", "CertThumbprint", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678")},
		quiet: []sgEv{
			sec("4768", "TargetUserName", "DC01$", "IpAddress", "::1", "CertThumbprint", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"),
			sec("4768", "TargetUserName", "DC01$", "IpAddress", "::ffff:10.0.0.60", "CertThumbprint", ""),
			sec("4768", "TargetUserName", "alice", "IpAddress", "::ffff:10.0.0.60", "CertThumbprint", "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"),
		},
	},
	{
		file: "win_security_possible_dc_shadow.yml", class: sgWorks, ids: "4742, 5136", audit: auditComputer + ", " + auditDSChange,
		fire: []sgEv{
			sec("4742", "TargetUserName", "WS-EXAMPLE02$", "ServicePrincipalNames", "GC/ws-example02.example.local/example.local"),
			sec("5136", "AttributeLDAPDisplayName", "servicePrincipalName", "AttributeValue", "GC/ws-example02.example.local/example.local"),
		},
		quiet: []sgEv{sec("4742", "TargetUserName", "WS-EXAMPLE02$", "ServicePrincipalNames", "HOST/ws-example02.example.local")},
	},
	{
		file: "win_security_replay_attack_detected.yml", class: sgWorks, ids: "4649", audit: auditLogon,
		fire: []sgEv{sec("4649", "ProcessName", `C:\Windows\System32\lsass.exe`)},
	},
	{
		file: "win_security_security_enabled_global_group_deleted.yml", class: sgWorks, ids: "4730", audit: auditGroup,
		fire:  []sgEv{sec("4730", "TargetUserName", "Helpdesk", "TargetSid", "S-1-5-21-1-2-3-1200")},
		quiet: []sgEv{sec("4731", "TargetUserName", "Helpdesk")},
	},
	{
		file: "win_security_susp_add_domain_trust.yml", class: sgWorks, ids: "4706", audit: "Authentication Policy Change",
		note: "Authentication Policy Change is not in the audit set the DC audit check asks for",
		fire: []sgEv{sec("4706", "DomainName", "partner.example", "DomainSid", "S-1-5-21-9-9-9", "TdoType", "%%1797")},
	},
	{
		file: "win_security_susp_add_sid_history.yml", class: sgWorks, ids: "4765, 4766, 4738", audit: auditUser,
		fire: []sgEv{
			sec("4765", "TargetUserName", "bob", "SourceUserName", "svc-old", "SourceSid", "S-1-5-21-1-2-3-500"),
			sec("4766", "TargetUserName", "bob", "SourceUserName", "svc-old"),
			sec("4738", "TargetUserName", "bob", "SidHistory", "S-1-5-21-1-2-3-512"),
		},
		quiet: []sgEv{sec("4738", "TargetUserName", "bob", "SidHistory", "-"), sec("4738", "TargetUserName", "bob", "SidHistory", "%%1793"), sec("4738", "TargetUserName", "bob")},
	},
	{
		file: "win_security_susp_dsrm_password_change.yml", class: sgWorks, ids: "4794", audit: auditUser,
		fire: []sgEv{sec("4794", "Workstation", "DC01")},
	},
	{
		file: "win_security_susp_failed_logon_reasons.yml", class: sgWorks, ids: "4625, 4776", audit: auditLogon + ", " + auditCredVal,
		fire: []sgEv{
			sec("4625", "SubjectUserSid", "S-1-5-18", "TargetUserName", "bob", "Status", "0xc000006d", "SubStatus", "0xc0000072", "LogonType", "3"),
			sec("4776", "TargetUserName", "bob", "Workstation", "WS01", "Status", "0xc0000070"),
		},
		quiet: []sgEv{
			sec("4625", "SubjectUserSid", "S-1-0-0", "TargetUserName", "bob", "Status", "0xc000006d", "SubStatus", "0xc0000072"),
			sec("4625", "SubjectUserSid", "S-1-5-18", "TargetUserName", "bob", "Status", "0xc000006d", "SubStatus", "0xc000006a"),
		},
	},
	{
		file: "win_security_susp_failed_logon_source.yml", class: sgWorks, ids: "4625", audit: auditLogon,
		note: "a DC exposed to the internet is the case it exists for; behind NAT every source is private",
		fire: []sgEv{sec("4625", "TargetUserName", "administrator", "LogonType", "3", "IpAddress", "203.0.113.7", "IpPort", "51544", "Status", "0xc000006d")},
		quiet: []sgEv{
			sec("4625", "IpAddress", "10.0.0.5"),
			sec("4625", "IpAddress", "-"),
			sec("4625", "IpAddress", "::1"),
			sec("4625", "IpAddress", "192.168.1.9"),
		},
	},
	{
		file: "win_security_susp_group_policy_abuse_privilege_addition.yml", class: sgWorks, ids: "5136", audit: auditDSChange,
		fire: []sgEv{sec("5136", "ObjectClass", "groupPolicyContainer", "AttributeLDAPDisplayName", "gPCMachineExtensionNames",
			"AttributeValue", "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]")},
		quiet: []sgEv{sec("5136", "ObjectClass", "groupPolicyContainer", "AttributeLDAPDisplayName", "gPCMachineExtensionNames", "AttributeValue", "[{00000000-0000-0000-0000-000000000000}]")},
	},
	{
		file: "win_security_susp_group_policy_startup_script_added_to_gpo.yml", class: sgWorks, ids: "5136, 5145", audit: auditDSChange + ", Detailed File Share",
		note: "the 5145 branch needs Detailed File Share auditing, which is very noisy on a DC; the 5136 branch does not",
		fire: []sgEv{
			sec("5136", "ObjectClass", "groupPolicyContainer", "AttributeLDAPDisplayName", "gPCMachineExtensionNames",
				"AttributeValue", "[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B66650-4972-11D1-A7CA-0000F87571E3}]"),
			sec("5145", "ShareName", `\\*\SYSVOL`, "RelativeTargetName", `example.local\Policies\{11111111-2222-3333-4444-555555555555}\Machine\Scripts\psscripts.ini`, "AccessList", "%%4417"),
		},
		quiet: []sgEv{sec("5136", "ObjectClass", "groupPolicyContainer", "AttributeLDAPDisplayName", "gPCMachineExtensionNames", "AttributeValue", "[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}]")},
	},
	{
		file: "win_security_susp_kerberos_manipulation.yml", class: sgWorks, ids: "4768, 4769, 4771", audit: auditKerbAS + ", " + auditKerbTGS,
		fire: []sgEv{
			sec("4769", "TargetUserName", "alice", "ServiceName", "krbtgt", "Status", "0x1f"),
			sec("4768", "TargetUserName", "bob", "Status", "0x24", "TicketEncryptionType", "0xffffffff"),
			sec("4771", "TargetUserName", "bob", "Status", "0x9"),
		},
		quiet: []sgEv{sec("4771", "TargetUserName", "bob", "Status", "0x18"), sec("4768", "TargetUserName", "bob", "Status", "0x0")},
	},
	{
		file: "win_security_susp_ldap_dataexchange.yml", class: sgWorks, ids: "5136", audit: auditDSChange,
		fire:  []sgEv{sec("5136", "ObjectClass", "user", "AttributeLDAPDisplayName", "primaryTelexNumber", "AttributeValue", "payload")},
		quiet: []sgEv{sec("5136", "ObjectClass", "user", "AttributeLDAPDisplayName", "telephoneNumber", "AttributeValue", "payload")},
	},
	{
		file: "win_security_susp_possible_shadow_credentials_added.yml", class: sgWorks, ids: "5136", audit: auditDSChange,
		note:  "needs a SACL on the object; the default policy does not audit user objects",
		fire:  []sgEv{sec("5136", "ObjectClass", "user", "AttributeLDAPDisplayName", "msDS-KeyCredentialLink", "OperationType", "%%14674")},
		quiet: []sgEv{sec("5136", "ObjectClass", "user", "AttributeLDAPDisplayName", "description")},
	},
	{
		file: "win_security_susp_privesc_kerberos_relay_over_ldap.yml", class: sgWorks, ids: "4624", audit: auditLogon,
		fire: []sgEv{sec("4624", "LogonType", "3", "AuthenticationPackageName", "Kerberos", "IpAddress", "127.0.0.1", "IpPort", "49152",
			"TargetUserSid", "S-1-5-21-1-2-3-500", "TargetUserName", "Administrator")},
		quiet: []sgEv{sec("4624", "LogonType", "3", "AuthenticationPackageName", "Kerberos", "IpAddress", "127.0.0.1", "IpPort", "0", "TargetUserSid", "S-1-5-21-1-2-3-500")},
	},
	{
		file: "win_security_susp_rc4_kerberos.yml", class: sgWorks, ids: "4769", audit: auditKerbTGS,
		fire: []sgEv{sec("4769", "TargetUserName", "alice@EXAMPLE.LOCAL", "ServiceName", "svc-sql", "TicketOptions", "0x40810000", "TicketEncryptionType", "0x17", "Status", "0x0")},
		quiet: []sgEv{
			sec("4769", "ServiceName", "WS01$", "TicketOptions", "0x40810000", "TicketEncryptionType", "0x17"),
			sec("4769", "ServiceName", "svc-sql", "TicketOptions", "0x40810000", "TicketEncryptionType", "0x12"),
		},
	},
	{
		file: "win_security_user_added_to_local_administrators.yml", class: sgWorks, ids: "4732", audit: auditGroup,
		fire:  []sgEv{sec("4732", "MemberSid", "S-1-5-21-1-2-3-1106", "TargetUserName", "Administrators", "TargetDomainName", "Builtin", "TargetSid", "S-1-5-32-544")},
		quiet: []sgEv{sec("4732", "SubjectUserName", "WS01$", "TargetUserName", "Administrators", "TargetSid", "S-1-5-32-544"), sec("4732", "TargetUserName", "Remote Desktop Users", "TargetSid", "S-1-5-32-555")},
	},
	{
		file: "win_security_user_creation.yml", class: sgWorks, ids: "4720", audit: auditUser,
		note:  "upstream intends it for member servers; on a DC every new account fires it",
		fire:  []sgEv{sec("4720", "TargetUserName", "bob", "TargetDomainName", "EXAMPLE", "SamAccountName", "bob")},
		quiet: []sgEv{sec("4722", "TargetUserName", "bob")},
	},
	{
		file: "win_security_explicit_credential_local_logon.yml", class: sgWorks, ids: "4648", audit: auditLogon,
		note: "uses |fieldref",
		fire: []sgEv{sec("4648", "TargetUserName", "svc-admin", "TargetServerName", "localhost", "ProcessName", `C:\Users\Public\tool.exe`, "IpAddress", "127.0.0.1")},
		quiet: []sgEv{
			sec("4648", "TargetUserName", "alice", "TargetServerName", "localhost", "ProcessName", `C:\Users\Public\tool.exe`),
			sec("4648", "TargetUserName", "svc-admin", "TargetServerName", "localhost", "ProcessName", `C:\Windows\System32\svchost.exe`),
		},
	},
	{
		file: "win_ldap_recon.yml", class: sgNeedsFields, ids: "30 (LDAP client)", audit: "n/a (ETW)",
		note: "reads SearchFilter and DistinguishedName from Microsoft-Windows-LDAP-Client/Debug (ETW) event 30, which no HomeXDR sensor collects",
		fire: []sgEv{ldapEvent("(&(objectCategory=person)(objectClass=user)(adminCount=1))")},
	},
	{
		file: "rules-placeholder/win_security_dc_machine_account_tgs_non_dc_ip.yml", class: sgUnsupported, ids: "4769", audit: auditKerbTGS,
		note: "|expand with %dc_machine_accounts% and %dc_ip_addresses% placeholders", wantErr: "expand",
	},
	{
		file: "rules-placeholder/win_security_kds_root_key_access.yml", class: sgUnsupported, ids: "4662", audit: auditDSAccess,
		note: "|expand with a %Domain_Controller% placeholder", wantErr: "expand",
	},
	{
		file: "rules-placeholder/win_security_exploit_cve_2020_1472.yml", class: sgUnsupported, ids: "4742", audit: auditComputer,
		note: "|expand with a %DC-MACHINE-NAME% placeholder", wantErr: "expand",
	},
}

func sgDir() string { return filepath.Join("testdata", "sigmahq_ad") }

func sgLoad(t *testing.T, c sgCase) (*Rule, error) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(sgDir(), filepath.FromSlash(c.file)))
	if err != nil {
		t.Fatalf("%s: %v", c.file, err)
	}
	return ParseRule(b)
}

// Every rule file in the folder is in the table, and the other way round.
func TestSigmaHQADFolderMatchesTable(t *testing.T) {
	inTable := map[string]bool{}
	for _, c := range sgCases {
		if inTable[c.file] {
			t.Errorf("%s listed twice", c.file)
		}
		inTable[c.file] = true
	}
	for _, p := range ruleFiles(sgDir()) {
		rel, _ := filepath.Rel(sgDir(), p)
		rel = filepath.ToSlash(rel)
		if !inTable[rel] {
			t.Errorf("%s is in testdata/sigmahq_ad but not in sgCases", rel)
		}
		delete(inTable, rel)
	}
	for f := range inTable {
		t.Errorf("%s is in sgCases but missing from testdata/sigmahq_ad", f)
	}
}

// Every rule parses, keeps its upstream attribution, and loads or fails as its class says.
func TestSigmaHQADRulesLoad(t *testing.T) {
	for _, c := range sgCases {
		t.Run(c.file, func(t *testing.T) {
			r, err := sgLoad(t, c)
			if c.class == sgUnsupported {
				if err == nil {
					t.Fatalf("loaded, but the table says it uses an unsupported feature (%s)", c.note)
				}
				if !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error %q does not mention %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("does not parse: %v", err)
			}
			if r.Author == "" || r.ID == "" || r.Title == "" {
				t.Errorf("missing attribution: author %q id %q title %q", r.Author, r.ID, r.Title)
			}
			if r.LogSource.Product != "windows" {
				t.Errorf("logsource product = %q", r.LogSource.Product)
			}
		})
	}
}

// The works rules fire on events the agent could send and stay quiet on the near misses;
// each firing event is also checked with Coverage, the check the Rules page uses to say
// whether a rule can fire on an install's real data.
func TestSigmaHQADWorks(t *testing.T) {
	for _, c := range sgCases {
		if c.class != sgWorks {
			continue
		}
		t.Run(c.file, func(t *testing.T) {
			r, err := sgLoad(t, c)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.fire) == 0 {
				t.Fatal("a works rule needs a firing event")
			}
			cov := NewCoverage()
			for i, f := range c.fire {
				ev := f.event()
				if !r.Match(NewDoc(ev)) {
					t.Errorf("fire[%d] (event %s) did not fire", i, f.code)
				}
				cov.Add(ev)
			}
			if got := cov.Check(r); !got.CanFire {
				t.Errorf("coverage: cannot fire on the agent's events (source seen %v, missing %v)", got.SourceSeen, got.Missing)
			}
			for i, q := range c.quiet {
				if r.Match(NewDoc(q.event())) {
					t.Errorf("quiet[%d] (event %s %v) fired", i, q.code, q.data)
				}
			}
		})
	}
}

// The needs-fields rules are logically sound (an event shaped like their source fires
// them) but nothing the agent sends gives them data: against a sample of every event
// the works rules use, they cannot fire.
func TestSigmaHQADNeedsFields(t *testing.T) {
	sample := NewCoverage()
	for _, c := range sgCases {
		if c.class == sgWorks {
			for _, f := range c.fire {
				sample.Add(f.event())
			}
		}
	}
	if sample.Size() < 40 {
		t.Fatalf("sample has only %d events", sample.Size())
	}
	for _, c := range sgCases {
		if c.class != sgNeedsFields {
			continue
		}
		t.Run(c.file, func(t *testing.T) {
			r, err := sgLoad(t, c)
			if err != nil {
				t.Fatal(err)
			}
			for i, f := range c.fire {
				if !r.Match(NewDoc(f.event())) {
					t.Errorf("fire[%d]: the rule is wrong even for its own source", i)
				}
			}
			got := sample.Check(r)
			if got.CanFire {
				t.Errorf("coverage says it can fire on agent events; the table is out of date")
			}
			if got.SourceSeen {
				t.Errorf("an agent event passes its logsource; the table is out of date")
			}
		})
	}
}

// IPv4 addresses reach the rules as the DC logged them, often "::ffff:10.0.0.5". A private
// source in that form must not look like a public one.
func TestSigmaHQADIPv4MappedPrivateSource(t *testing.T) {
	var c sgCase
	for _, x := range sgCases {
		if strings.HasSuffix(x.file, "win_security_susp_failed_logon_source.yml") {
			c = x
		}
	}
	r, err := sgLoad(t, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"::ffff:10.0.0.5", "::ffff:192.168.1.9"} {
		if r.Match(NewDoc(sec("4625", "IpAddress", ip).event())) {
			t.Errorf("IpAddress %s counted as a public address", ip)
		}
	}
	if !r.Match(NewDoc(sec("4625", "IpAddress", "::ffff:203.0.113.7").event())) {
		t.Errorf("a public IPv4-mapped address did not fire")
	}
}

// Engine-level view of the whole folder: what the console would load and skip.
func TestSigmaHQADFolderImport(t *testing.T) {
	rules, errs := LoadDir(sgDir())
	var unsupported int
	for _, c := range sgCases {
		if c.class == sgUnsupported {
			unsupported++
		}
	}
	if len(errs) != unsupported {
		t.Errorf("%d files failed to load, want %d: %v", len(errs), unsupported, errs)
	}
	for _, e := range errs {
		if !strings.Contains(e.Err, "expand") {
			t.Errorf("%s: unexpected load error %s", e.Path, e.Err)
		}
	}
	if len(rules) != len(sgCases)-unsupported {
		t.Errorf("loaded %d rules, want %d", len(rules), len(sgCases)-unsupported)
	}
	// Loaded as one rule set, an event fires exactly the rules that name it.
	e := NewEngine()
	e.SetRules(rules)
	ev := sec("4769", "TargetUserName", "alice@EXAMPLE.LOCAL", "ServiceName", "svc-sql", "TicketOptions", "0x40810000",
		"TicketEncryptionType", "0x17", "Status", "0x0").event()
	var titles []string
	for _, r := range e.Evaluate(ev) {
		titles = append(titles, r.Title)
	}
	sort.Strings(titles)
	want := []string{"Kerberoasting Activity - Initial Query", "Suspicious Kerberos RC4 Ticket Encryption"}
	if !slices.Equal(titles, want) {
		t.Errorf("a kerberoast ticket fired %v, want %v", titles, want)
	}
}

// SIGMAHQ_AD_TABLE=1 go test -run TestSigmaHQADTable -v prints the docs table.
func TestSigmaHQADTable(t *testing.T) {
	counts := map[sgClass]int{}
	var rows []string
	for _, c := range sgCases {
		counts[c.class]++
		title := c.file
		if r, err := sgLoad(t, c); err == nil {
			title = r.Title
		} else if b, e := os.ReadFile(filepath.Join(sgDir(), filepath.FromSlash(c.file))); e == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "title:") {
					title = strings.TrimSpace(strings.TrimPrefix(l, "title:"))
					break
				}
			}
		}
		verdict := string(c.class)
		if c.note != "" {
			verdict += ": " + c.note
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s |", title, c.ids, c.audit, strings.ReplaceAll(verdict, "|", `\|`)))
	}
	t.Logf("works %d, needs fields %d, unsupported %d", counts[sgWorks], counts[sgNeedsFields], counts[sgUnsupported])
	if os.Getenv("SIGMAHQ_AD_TABLE") != "" {
		t.Log("\n" + strings.Join(rows, "\n"))
	}
}
