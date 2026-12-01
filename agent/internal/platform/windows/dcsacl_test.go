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
		{"authenticated users object ace", []saclACE{{Type: aceTypeSystemAuditObject, Flags: aceFlagSuccessfulAccess | 0x02, SID: sidAuthenticatedUsers}}, true},
		{"failure only", []saclACE{{Type: aceTypeSystemAudit, Flags: 0x80, SID: sidEveryone}}, false},
		{"other trustee", []saclACE{{Type: aceTypeSystemAudit, Flags: aceFlagSuccessfulAccess, SID: "S-1-5-32-544"}}, false},
		{"inherit only", []saclACE{{Type: aceTypeSystemAudit, Flags: aceFlagSuccessfulAccess | aceFlagInheritOnly, SID: sidEveryone}}, false},
		{"wrong type", []saclACE{{Type: 0, Flags: aceFlagSuccessfulAccess, SID: sidEveryone}}, false},
		{"found after others", []saclACE{{Type: aceTypeSystemAudit, Flags: 0x80, SID: sidEveryone}, ok}, true},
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
	if _, bad := evaluateSACL(ts[0], []saclACE{{Type: aceTypeSystemAudit, Flags: aceFlagSuccessfulAccess, SID: sidEveryone}}); bad {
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

func TestSaclAuditsRBCD(t *testing.T) {
	const s, ci = aceFlagSuccessfulAccess, aceFlagContainerInherit
	ok := saclACE{Type: aceTypeSystemAuditObject, Flags: s | ci | aceFlagInheritOnly, SID: sidEveryone,
		Mask: adsRightWriteProp, ObjType: guidAttrAllowedToActOnBehalf, InhType: guidClassComputer}
	cases := []struct {
		name string
		aces []saclACE
		want bool
	}{
		{"empty", nil, false},
		{"attribute on computers", []saclACE{ok}, true},
		{"write all properties on all children", []saclACE{{aceTypeSystemAudit, s | ci, sidAuthenticatedUsers, 0x20 | 0x10, "", ""}}, true},
		{"not inherited", []saclACE{{aceTypeSystemAuditObject, s, sidEveryone, adsRightWriteProp, guidAttrAllowedToActOnBehalf, guidClassComputer}}, false},
		{"other attribute", []saclACE{{aceTypeSystemAuditObject, s | ci, sidEveryone, adsRightWriteProp, "bf967950-0de6-11d0-a285-00aa003049e2", ""}}, false},
		{"other class", []saclACE{{aceTypeSystemAuditObject, s | ci, sidEveryone, adsRightWriteProp, "", "bf967aba-0de6-11d0-a285-00aa003049e2"}}, false},
		{"read only", []saclACE{{aceTypeSystemAudit, s | ci, sidEveryone, 0x10, "", ""}}, false},
		{"failure only", []saclACE{{aceTypeSystemAudit, 0x80 | ci, sidEveryone, adsRightWriteProp, "", ""}}, false},
		{"other trustee", []saclACE{{aceTypeSystemAudit, s | ci, "S-1-5-32-544", adsRightWriteProp, "", ""}}, false},
	}
	for _, c := range cases {
		if got := saclAuditsRBCD(c.aces); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	if d := delegationTarget("DC=corp,DC=example"); d.DN != "DC=corp,DC=example" || d.Needed == "" {
		t.Fatalf("delegation target: %+v", d)
	}
}
