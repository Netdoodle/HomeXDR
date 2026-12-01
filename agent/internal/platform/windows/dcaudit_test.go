package windows

import (
	"strings"
	"testing"
)

func TestEvaluateDCAudit(t *testing.T) {
	all := make([]uint32, len(dcAuditSpecs))
	for i, s := range dcAuditSpecs {
		all[i] = s.Wanted
	}
	if g := evaluateDCAudit(all); len(g) != 0 {
		t.Fatalf("fully audited: %+v", g)
	}

	// More auditing than wanted is fine.
	more := make([]uint32, len(dcAuditSpecs))
	for i := range more {
		more[i] = dcAuditSuccess | dcAuditFailure
	}
	if g := evaluateDCAudit(more); len(g) != 0 {
		t.Fatalf("over-audited: %+v", g)
	}

	// Nothing set: every subcategory is a gap, in spec order.
	g := evaluateDCAudit(nil)
	if len(g) != len(dcAuditSpecs) || g[0].Subcategory != "Credential Validation" || g[0].Current != "none" || g[0].Wanted != "success and failure" {
		t.Fatalf("empty policy: %+v", g)
	}

	// Success only where success and failure are wanted, and failure only where success is.
	cur := append([]uint32(nil), all...)
	cur[0] = dcAuditSuccess // Credential Validation wants both
	cur[3] = dcAuditFailure // Computer Account Management wants success
	g = evaluateDCAudit(cur)
	if len(g) != 2 {
		t.Fatalf("partial: %+v", g)
	}
	if g[0].Subcategory != "Credential Validation" || g[0].Current != "success" || g[0].GUID != "{0CCE923F-69AE-11D9-BED3-505054503030}" {
		t.Errorf("gap 0: %+v", g[0])
	}
	if g[1].Subcategory != "Computer Account Management" || g[1].Wanted != "success" || g[1].Current != "failure" {
		t.Errorf("gap 1: %+v", g[1])
	}
}

func TestDCAuditSpecsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range dcAuditSpecs {
		if seen[s.GUID] || seen[s.Name] || s.Wanted == 0 {
			t.Errorf("bad spec %+v", s)
		}
		seen[s.GUID], seen[s.Name] = true, true
	}
}

func TestAuditSpecsPerRole(t *testing.T) {
	for name, specs := range map[string][]dcAuditSpec{"dc": dcAuditSpecs, "ca": caAuditSpecs} {
		seen := map[string]bool{}
		for _, s := range specs {
			if !strings.HasSuffix(s.GUID, "-69AE-11D9-BED3-505054503030}") || seen[s.GUID] {
				t.Errorf("%s: bad or duplicate GUID %s", name, s.GUID)
			}
			seen[s.GUID] = true
		}
	}
	// DC specs never contain the CA subcategory and vice versa.
	for _, s := range dcAuditSpecs {
		if s.Name == "Certification Services" {
			t.Error("DC specs include Certification Services")
		}
	}
	if len(caAuditSpecs) != 1 || caAuditSpecs[0].GUID != "{0CCE9221-69AE-11D9-BED3-505054503030}" || caAuditSpecs[0].Wanted != dcAuditSuccess|dcAuditFailure {
		t.Fatalf("ca specs: %+v", caAuditSpecs)
	}
	g := evaluateCAAudit([]uint32{dcAuditSuccess})
	if len(g) != 1 || g[0].Subcategory != "Certification Services" || g[0].Current != "success" {
		t.Fatalf("ca gap: %+v", g)
	}
	if g := evaluateCAAudit([]uint32{3}); len(g) != 0 {
		t.Fatalf("ca ok: %+v", g)
	}
}

func TestEvaluateCAAuditFilter(t *testing.T) {
	if _, bad := evaluateCAAuditFilter(127, true); bad {
		t.Error("127 flagged")
	}
	if _, bad := evaluateCAAuditFilter(255, true); bad {
		t.Error("255 flagged")
	}
	g, bad := evaluateCAAuditFilter(63, true)
	if !bad || g.Current != "63" || !strings.Contains(g.Subcategory, "certutil -setreg CA\\AuditFilter 127") {
		t.Errorf("63: %+v", g)
	}
	if g, bad := evaluateCAAuditFilter(0, false); !bad || g.Current != "not set" {
		t.Errorf("missing: %+v", g)
	}
}
