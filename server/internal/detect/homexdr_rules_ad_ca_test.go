package detect

import (
	"path/filepath"
	"testing"

	"github.com/Netdoodle/homexdr/shared/event"
)

// AD domain-root WRITE_DAC and AD CS (CA-side) rules.
func TestShippedRulesADCertificationAuthority(t *testing.T) {
	rules, errs := LoadDir(filepath.Join("..", "..", "..", "rules"))
	for _, e := range errs {
		t.Errorf("load %s: %v", e.Path, e.Err)
	}
	eng := NewEngine()
	eng.SetRules(rules)

	const (
		writeDAC = "8f3c1d52-6a47-4b9e-9d0a-2c71e5b4a913"
		sanAttr  = "b2a6e9c4-31d8-4f70-8e15-7d94c0a3f562"
		caChange = "d41e7b08-5c92-4a63-b3f1-69e8a02c7d35"
	)
	ours := map[string]bool{writeDAC: true, sanAttr: true, caChange: true}

	sec := func(code string, data map[string]any) *event.Event {
		d := map[string]any{"Channel": "Security", "SubjectUserName": "adm-alice", "SubjectDomainName": "EXAMPLE"}
		for k, v := range data {
			d[k] = v
		}
		return &event.Event{
			ID:   event.NewID(),
			Host: event.Host{ID: "dc", Name: "dc01.example.local", IP: []string{"10.0.0.5"}, OS: &event.OS{Platform: "windows"}},
			Event: event.Meta{Kind: "event", Module: event.ModuleEventLog, Dataset: "windows.security",
				Provider: "Microsoft-Windows-Security-Auditing", Code: code},
			Data: d,
		}
	}
	m := func(kv ...any) map[string]any {
		out := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	const guid = "19195a5b-6da0-11d0-afd3-00c04fd930c9"

	cases := []struct {
		name string
		ev   *event.Event
		want string
	}{
		{"writedac bare guid", sec("4662", m("ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", guid)), writeDAC},
		{"writedac braced guid", sec("4662", m("ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", "%{"+guid+"}")), writeDAC},
		{"writedac upper guid", sec("4662", m("ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", "19195A5B-6DA0-11D0-AFD3-00C04FD930C9")), writeDAC},
		{"writedac class name", sec("4662", m("ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", "domainDNS")), writeDAC},
		{"writedac machine account", sec("4662", m("SubjectUserName", "DC01$", "ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", guid)), ""},
		{"other access mask", sec("4662", m("ObjectServer", "DS", "AccessMask", "0x100", "ObjectType", guid)), ""},
		{"other object class", sec("4662", m("ObjectServer", "DS", "AccessMask", "0x40000", "ObjectType", "bf967aba-0de6-11d0-a285-00aa003049e2")), ""},
		{"not the DS server", sec("4662", m("ObjectServer", "Security", "AccessMask", "0x40000", "ObjectType", guid)), ""},

		{"4886 with san", sec("4886", m("RequestId", "12", "Requester", "EXAMPLE\\bob", "Attributes", "CertificateTemplate:User\nsan:upn=administrator@example.local")), sanAttr},
		{"4887 with san", sec("4887", m("RequestId", "12", "Requester", "EXAMPLE\\bob", "Attributes", "san:dns=dc01.example.local")), sanAttr},
		{"4887 without san", sec("4887", m("RequestId", "13", "Requester", "EXAMPLE\\bob", "Attributes", "CertificateTemplate:User")), ""},
		{"4886 empty attributes", sec("4886", m("RequestId", "14", "Requester", "EXAMPLE\\bob", "Attributes", "")), ""},
		{"san in another event", sec("4624", m("Attributes", "san:upn=x@example.local")), ""},

		{"ca permissions changed", sec("4882", m("SecurityPermissions", "D:(A;;CC;;;S-1-5-11)")), caChange},
		{"ca audit filter changed", sec("4885", m("AuditFilter", "0")), caChange},
		{"ca request logged", sec("4886", m("RequestId", "15", "Attributes", "")), ""},
		{"ca template change not matched", sec("4898", nil), ""},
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
