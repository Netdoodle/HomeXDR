package detect

import (
	"path/filepath"
	"testing"

	"github.com/Netdoodle/homexdr/shared/event"
)

// AD directory-change rules: events shaped as the agent emits them (EventData verbatim under
// Data, the code in event.code), one that fires and one ordinary DC event that stays quiet.
func TestShippedRulesADDirectoryChanges(t *testing.T) {
	rules, errs := LoadDir(filepath.Join("..", "..", "..", "rules"))
	for _, e := range errs {
		t.Errorf("load %s: %v", e.Path, e.Err)
	}
	eng := NewEngine()
	eng.SetRules(rules)

	const (
		privGroup   = "d576a6ab-0cc0-4735-b29c-90f325750efe"
		adminSD     = "c35d03cf-9dcf-4473-9a17-aacce83806ac"
		compCreated = "339d4352-4fc5-425f-910c-da30daf1b8d3"
		compSPN     = "5d49a5a1-df55-4bc9-97b8-c8dc5439e393"
		rbcd        = "181cbeaa-cb5d-4c16-8802-ff236264fde7"
		gpo         = "37e0d04a-1f96-4dda-bf76-3768f2899ad7"
		sidHistory  = "42dc487a-7e4c-4f76-b17e-3de50cd0eb49"
		unconstr    = "a5d28259-7c92-4e59-ad87-c937b58ab091"
		constr      = "a50d4986-5778-4709-80f9-b4b37e56c3dc"
		adcs        = "49d0894d-5989-41c6-9e9a-6f382ea36f92"
		logCleared  = "7b215f51-2e4c-45b3-abfc-0ce35e6c193b"
	)
	ours := map[string]bool{privGroup: true, adminSD: true, compCreated: true, compSPN: true, rbcd: true, gpo: true,
		sidHistory: true, unconstr: true, constr: true, adcs: true, logCleared: true}

	ev := func(channel, code string, data map[string]any) *event.Event {
		provider := "Microsoft-Windows-Security-Auditing"
		if channel == "System" {
			provider = "Microsoft-Windows-Eventlog"
		}
		d := map[string]any{"Channel": channel, "SubjectUserName": "adm-alice", "SubjectDomainName": "EXAMPLE",
			"SubjectUserSid": "S-1-5-21-1-2-3-1105"}
		for k, v := range data {
			d[k] = v
		}
		return &event.Event{
			ID:   event.NewID(),
			Host: event.Host{ID: "dc", Name: "dc01.example.local", IP: []string{"10.0.0.5"}, OS: &event.OS{Platform: "windows"}},
			Event: event.Meta{Kind: "event", Module: event.ModuleEventLog, Dataset: "windows." + map[bool]string{true: "system", false: "security"}[channel == "System"],
				Provider: provider, Code: code},
			Data: d,
		}
	}
	sec := func(code string, data map[string]any) *event.Event { return ev("Security", code, data) }
	m := func(kv ...any) map[string]any {
		out := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}

	cases := []struct {
		name string
		ev   *event.Event
		want string
	}{
		{"domain admins added", sec("4728", m("TargetUserName", "Domain Admins", "TargetSid", "S-1-5-21-1-2-3-512", "MemberSid", "S-1-5-21-1-2-3-1106")), privGroup},
		{"domain admins, other language", sec("4728", m("TargetUserName", "Domänen-Admins", "TargetSid", "S-1-5-21-1-2-3-512")), privGroup},
		{"builtin administrators", sec("4732", m("TargetUserName", "Administrators", "TargetSid", "S-1-5-32-544")), privGroup},
		{"enterprise admins universal", sec("4756", m("TargetUserName", "Enterprise Admins", "TargetSid", "S-1-5-21-1-2-3-519")), privGroup},
		{"dnsadmins by name", sec("4732", m("TargetUserName", "DnsAdmins", "TargetSid", "S-1-5-21-1-2-3-1101")), privGroup},
		{"protected users removal", sec("4729", m("TargetUserName", "Protected Users", "TargetSid", "S-1-5-21-1-2-3-525")), privGroup},
		{"ordinary group", sec("4728", m("TargetUserName", "Engineering", "TargetSid", "S-1-5-21-1-2-3-1301")), ""},
		{"ordinary local group", sec("4732", m("TargetUserName", "Remote Desktop Users", "TargetSid", "S-1-5-32-555")), ""},
		{"domain admins removal", sec("4729", m("TargetUserName", "Domain Admins", "TargetSid", "S-1-5-21-1-2-3-512")), ""},
		{"protected users added", sec("4728", m("TargetUserName", "Protected Users", "TargetSid", "S-1-5-21-1-2-3-525")), ""},

		{"adminsdholder write", sec("5136", m("ObjectDN", "CN=AdminSDHolder,CN=System,DC=example,DC=local", "ObjectClass", "container",
			"AttributeLDAPDisplayName", "nTSecurityDescriptor", "OperationType", "%%14674")), adminSD},
		{"user attribute write", sec("5136", m("ObjectDN", "CN=bob,OU=Staff,DC=example,DC=local", "ObjectClass", "user",
			"AttributeLDAPDisplayName", "description", "OperationType", "%%14674")), ""},

		{"computer created by user", sec("4741", m("TargetUserName", "ATTACK01$", "TargetDomainName", "EXAMPLE")), compCreated},
		{"computer created by machine", sec("4741", m("SubjectUserName", "DC02$", "TargetUserName", "WS-EXAMPLE02$")), ""},

		{"noPac rename", sec("4742", m("TargetUserName", "ATTACK01$", "SamAccountName", "dc01", "SubjectUserName", "bob")), compSPN},
		{"spn set by user", sec("4742", m("TargetUserName", "ATTACK01$", "SamAccountName", "-", "ServicePrincipalNames", "HOST/attack01.example.local", "SubjectUserName", "bob")), compSPN},
		{"dns host name set by user", sec("4742", m("TargetUserName", "ATTACK01$", "SamAccountName", "-", "DnsHostName", "dc01.example.local", "SubjectUserName", "bob")), compSPN},
		{"computer sets own spn", sec("4742", m("TargetUserName", "WS01$", "SamAccountName", "-", "ServicePrincipalNames", "HOST/ws01.example.local", "SubjectUserName", "WS01$")), ""},
		{"computer changed, nothing set", sec("4742", m("TargetUserName", "WS01$", "SamAccountName", "-", "ServicePrincipalNames", "-", "DnsHostName", "-", "SubjectUserName", "bob")), ""},
		{"computer renamed keeps dollar", sec("4742", m("TargetUserName", "WS01$", "SamAccountName", "WS02$", "SubjectUserName", "adm-alice")), ""},

		{"rbcd added", sec("5136", m("ObjectDN", "CN=FS01,CN=Computers,DC=example,DC=local", "ObjectClass", "computer",
			"AttributeLDAPDisplayName", "msDS-AllowedToActOnBehalfOfOtherIdentity", "OperationType", "%%14674")), rbcd},
		{"rbcd removed", sec("5136", m("ObjectDN", "CN=FS01,CN=Computers,DC=example,DC=local", "ObjectClass", "computer",
			"AttributeLDAPDisplayName", "msDS-AllowedToActOnBehalfOfOtherIdentity", "OperationType", "%%14675")), ""},

		{"gpo file path", sec("5136", m("ObjectDN", "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=example,DC=local",
			"ObjectClass", "groupPolicyContainer", "AttributeLDAPDisplayName", "gPCFileSysPath", "OperationType", "%%14674")), gpo},
		{"ou attribute write", sec("5136", m("ObjectDN", "OU=Staff,DC=example,DC=local", "ObjectClass", "organizationalUnit",
			"AttributeLDAPDisplayName", "description", "OperationType", "%%14674")), ""},

		{"sid history in 4738", sec("4738", m("TargetUserName", "bob", "SidHistory", "%{S-1-5-21-1-2-3-512}")), sidHistory},
		{"sid history 4765", sec("4765", m("TargetUserName", "bob")), sidHistory},
		{"4738 without sid history", sec("4738", m("TargetUserName", "bob", "SidHistory", "-", "DisplayName", "Bob")), ""},

		{"unconstrained delegation", sec("4742", m("TargetUserName", "APP01$", "SamAccountName", "-", "OldUacValue", "0x80", "NewUacValue", "0x2080", "SubjectUserName", "adm-alice")), unconstr},
		{"unconstrained user 4738", sec("4738", m("TargetUserName", "svc-app", "OldUacValue", "0x10", "NewUacValue", "0x2010")), unconstr},
		{"already unconstrained", sec("4742", m("TargetUserName", "DC01$", "SamAccountName", "-", "OldUacValue", "0x2100", "NewUacValue", "0x2101", "SubjectUserName", "adm-alice")), ""},
		{"uac change without delegation", sec("4738", m("TargetUserName", "bob", "OldUacValue", "0x210", "NewUacValue", "0x211")), ""},
		{"delegation removed", sec("4738", m("TargetUserName", "svc-app", "OldUacValue", "0x2010", "NewUacValue", "0x10")), ""},
		{"ldap-style 0x80000 is not the event format", sec("4738", m("TargetUserName", "svc-app", "OldUacValue", "0x10", "NewUacValue", "0x80010")), ""},
		{"delegation with high flags", sec("4742", m("TargetUserName", "APP02$", "OldUacValue", "0x100080", "NewUacValue", "0x102080")), unconstr},

		{"constrained delegation 4738", sec("4738", m("TargetUserName", "svc-sql", "AllowedToDelegateTo", "cifs/fs01.example.local")), constr},
		{"constrained delegation 5136", sec("5136", m("ObjectDN", "CN=svc-sql,CN=Users,DC=example,DC=local", "ObjectClass", "user",
			"AttributeLDAPDisplayName", "msDS-AllowedToDelegateTo", "OperationType", "%%14674")), constr},
		{"4738 no delegation targets", sec("4738", m("TargetUserName", "svc-sql", "AllowedToDelegateTo", "-")), ""},

		{"enrollee supplies subject", sec("5136", m("ObjectDN", "CN=WebServer,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=local",
			"ObjectClass", "pKICertificateTemplate", "AttributeLDAPDisplayName", "msPKI-Certificate-Name-Flag", "AttributeValue", "1", "OperationType", "%%14674")), adcs},
		{"template name flag without subject bit", sec("5136", m("ObjectDN", "CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=local",
			"ObjectClass", "pKICertificateTemplate", "AttributeLDAPDisplayName", "msPKI-Certificate-Name-Flag", "AttributeValue", "134217728", "OperationType", "%%14674")), ""},
		{"template other attribute", sec("5136", m("ObjectDN", "CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=local",
			"ObjectClass", "pKICertificateTemplate", "AttributeLDAPDisplayName", "displayName", "AttributeValue", "1", "OperationType", "%%14674")), ""},

		{"security log cleared", sec("1102", nil), logCleared},
		{"system log cleared", ev("System", "104", nil), logCleared},
		{"event 104 in another log", ev("Application", "104", nil), ""},
		{"ordinary logon", sec("4624", nil), ""},
	}
	for _, c := range cases {
		var got []string
		for _, r := range eng.Evaluate(c.ev) {
			if ours[r.ID] {
				got = append(got, r.ID)
			}
		}
		switch {
		case c.want == "" && len(got) > 0:
			t.Errorf("%s: hits %v, want none", c.name, got)
		case c.want != "" && (len(got) != 1 || got[0] != c.want):
			t.Errorf("%s: hits %v, want %s", c.name, got, c.want)
		}
	}
}
