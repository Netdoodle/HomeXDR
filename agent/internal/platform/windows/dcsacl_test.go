package windows

import "testing"

func TestSaclHasSuccessAudit(t *testing.T) {
	ok := saclACE{Type: aceTypeSystemAudit, Flags: aceFlagSuccessfulAccess, SID: sidEveryone}
	cases := []struct {
		name string
		aces []saclACE
		want bool
	}{
		{"empty", nil, false},
		{"everyone success", []saclACE{ok}, true},
		{"authenticated users object ace", []saclACE{{aceTypeSystemAuditObject, aceFlagSuccessfulAccess | 0x02, sidAuthenticatedUsers}}, true},
		{"failure only", []saclACE{{aceTypeSystemAudit, 0x80, sidEveryone}}, false},
		{"other trustee", []saclACE{{aceTypeSystemAudit, aceFlagSuccessfulAccess, "S-1-5-32-544"}}, false},
		{"inherit only", []saclACE{{aceTypeSystemAudit, aceFlagSuccessfulAccess | aceFlagInheritOnly, sidEveryone}}, false},
		{"wrong type", []saclACE{{0, aceFlagSuccessfulAccess, sidEveryone}}, false},
		{"found after others", []saclACE{{aceTypeSystemAudit, 0x80, sidEveryone}, ok}, true},
	}
	for _, c := range cases {
		if got := saclHasSuccessAudit(c.aces); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestSaclTargetsAndEvaluate(t *testing.T) {
	ts := saclTargets("DC=corp,DC=example")
	if len(ts) != 3 || ts[0].DN != "DC=corp,DC=example" ||
		ts[1].DN != "CN=AdminSDHolder,CN=System,DC=corp,DC=example" || ts[2].DN != "CN=Policies,CN=System,DC=corp,DC=example" {
		t.Fatalf("targets: %+v", ts)
	}
	g, bad := evaluateSACL(ts[0], nil)
	if !bad || g.Object != "Domain root" || g.DN != ts[0].DN || g.Needed == "" {
		t.Fatalf("gap: %+v", g)
	}
	if _, bad := evaluateSACL(ts[0], []saclACE{{aceTypeSystemAudit, aceFlagSuccessfulAccess, sidEveryone}}); bad {
		t.Fatal("audited object flagged")
	}
}

func TestDNSDomainToDN(t *testing.T) {
	for in, want := range map[string]string{
		"corp.example":        "DC=corp,DC=example",
		"child.corp.example.": "DC=child,DC=corp,DC=example",
		"lab":                 "DC=lab",
		"":                    "",
	} {
		if got := dnsDomainToDN(in); got != want {
			t.Errorf("dnsDomainToDN(%q) = %q, want %q", in, got, want)
		}
	}
}
