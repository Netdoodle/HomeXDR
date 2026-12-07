package behavior

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/event"
)

// spnTicket is a successful service ticket for user, for the service account svc, with the
// encryption type etype.
func spnTicket(ts time.Time, host event.Host, user, svc, ip, etype string) *event.Event {
	e := krb(ts, host, "4769", user, map[string]any{"ServiceName": svc, "TicketEncryptionType": etype, "TransmittedServices": "-"})
	e.Source = &event.Endpoint{IP: ip}
	return e
}

// sweepHistory gives the domain controllers service tickets older than the warm-up.
func (h *harness) sweepHistory() {
	h.insert(tgs(h.now.Add(-2*24*time.Hour), dc1, "WIN-DC01$@"+realm, "192.0.2.10"))
}

func byRule(fs []Finding, rule string) []Finding {
	var out []Finding
	for _, f := range fs {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func TestKerberoastSweep(t *testing.T) { kerberoastSweep(t, newHarness(t)) }

func kerberoastSweep(t *testing.T, h *harness) {
	h.sweepHistory()
	at := func(m float64) time.Time { return h.now.Add(-time.Duration(m * float64(time.Minute))) }
	var evs []*event.Event
	// The sweep: AES tickets for three service accounts within seconds.
	for i, svc := range []string{"sqlsvc", "websvc", "backupsvc"} {
		evs = append(evs, spnTicket(at(6).Add(time.Duration(i)*time.Second), dc1, "lowuser@"+realm, svc, "192.0.2.66", "0x12"))
	}
	// alice uses the same three every day: routine.
	for _, svc := range []string{"sqlsvc", "websvc", "backupsvc"} {
		evs = append(evs,
			spnTicket(h.now.Add(-3*24*time.Hour), dc2, "alice@"+realm, svc, "192.0.2.21", "0x12"),
			spnTicket(at(5), dc1, "Alice@"+realm, svc, "192.0.2.21", "0x12"))
	}
	evs = append(evs,
		// bob: two new ones, below the threshold.
		spnTicket(at(5), dc1, "bob@"+realm, "sqlsvc", "192.0.2.22", "0x12"),
		spnTicket(at(5), dc1, "bob@"+realm, "websvc", "192.0.2.22", "0x12"),
		// carol: three new ones, but never three within 10 minutes.
		spnTicket(at(26), dc1, "carol@"+realm, "sqlsvc", "192.0.2.23", "0x12"),
		spnTicket(at(14), dc1, "carol@"+realm, "websvc", "192.0.2.23", "0x12"),
		spnTicket(at(3), dc1, "carol@"+realm, "backupsvc", "192.0.2.23", "0x12"),
		// svcx asking for a ticket to itself (S4U2self) does not count, so two remain.
		spnTicket(at(4), dc1, "svcx@"+realm, "svcx", "192.0.2.24", "0x12"),
		spnTicket(at(4), dc1, "svcx@"+realm, "sqlsvc", "192.0.2.24", "0x12"),
		spnTicket(at(4), dc1, "svcx@"+realm, "websvc", "192.0.2.24", "0x12"),
	)
	for _, svc := range []string{"sqlsvc", "websvc", "backupsvc", "appsvc"} {
		evs = append(evs,
			// A computer account asking is left out.
			spnTicket(at(4), dc1, "WS01$@"+realm, svc, "192.0.2.25", "0x12"),
			// Tickets got on another account's behalf are left out.
			func() *event.Event {
				e := spnTicket(at(4), dc1, "erin@"+realm, svc, "192.0.2.26", "0x12")
				e.Data["TransmittedServices"] = "HTTP/web01.ad.homexdr.test@" + realm
				return e
			}(),
			// Failed requests give nothing to crack.
			func() *event.Event {
				e := spnTicket(at(4), dc1, "heidi@"+realm, svc, "192.0.2.27", "0x12")
				e.Event.Outcome, e.Data["Status"] = event.OutcomeFailure, "0x1b"
				return e
			}(),
			// Not a domain controller.
			spnTicket(at(4), notDC, "grace@"+realm, svc, "192.0.2.28", "0x12"),
		)
	}
	// Computer services and krbtgt are the tickets every account gets.
	for _, svc := range []string{"WS01$", "WS02$", "FS01$", "krbtgt", "DC01$@" + realm} {
		evs = append(evs, spnTicket(at(4), dc1, "dave@"+realm, svc, "192.0.2.29", "0x12"))
	}
	h.insert(evs...)

	f := h.run("kerberoast_sweep")
	if got := accounts(f); !slices.Equal(got, []string{"lowuser"}) {
		t.Fatalf("accounts %v", got)
	}
	x := f[0]
	if x.Rule != "ad:kerberoast-sweep" || x.Title != sweepTitle || x.Severity != store.SevHigh || x.Entity != "kerberoast_sweep|lowuser" ||
		x.HostID != "dc1" || x.Hostname != "DC01" || x.Source == nil || x.Source.IP != "192.0.2.66" ||
		!slices.Contains(x.Tags, "attack.t1558.003") || !slices.Contains(x.Tags, "attack.credential_access") {
		t.Fatalf("finding %+v", x)
	}
	if got := x.Data["services"].([]string); !slices.Equal(got, []string{"sqlsvc", "websvc", "backupsvc"}) {
		t.Fatalf("services %v", got)
	}
	if x.Data["service_count"] != 3 || x.Data["window_minutes"] != 10.0 || x.Data["history_days"] != 14.0 {
		t.Fatalf("data %+v", x.Data)
	}
	for _, want := range []string{"DC01", "lowuser@" + realm, "192.0.2.66", "3 service accounts", "14 days", "10 minutes", "AES256 (0x12)", "sqlsvc, websvc, backupsvc", "Requesting accounts to leave out"} {
		if !strings.Contains(x.Description, want) {
			t.Errorf("description lacks %q: %s", want, x.Description)
		}
	}
	if st := h.status("kerberoast_sweep"); st.State != StatusOK || st.LastFindings != 1 {
		t.Fatalf("status %+v", st)
	}
	// The next run reads the same window again but reports the account once a day.
	h.now = h.now.Add(15 * time.Minute)
	if f := h.run("kerberoast_sweep"); len(f) != 0 {
		t.Fatalf("repeat %+v", f)
	}
}

// A sweep that two runs split is still seen: each run reads one window before its watermark.
func TestKerberoastSweepAcrossRuns(t *testing.T) { kerberoastAcrossRuns(t, newHarness(t)) }

func kerberoastAcrossRuns(t *testing.T, h *harness) {
	h.sweepHistory()
	t0 := h.now
	h.insert(
		spnTicket(t0.Add(-5*time.Minute), dc1, "lowuser@"+realm, "sqlsvc", "192.0.2.66", "0x11"),
		spnTicket(t0.Add(-5*time.Minute), dc1, "lowuser@"+realm, "websvc", "192.0.2.66", "0x11"),
	)
	if f := h.run("kerberoast_sweep"); len(f) != 0 {
		t.Fatalf("first run %+v", f)
	}
	h.now = t0.Add(15 * time.Minute)
	h.insert(spnTicket(t0.Add(time.Minute), dc2, "lowuser@"+realm, "backupsvc", "192.0.2.66", "0x17"))
	f := h.run("kerberoast_sweep")
	if len(f) != 1 || f[0].Data["service_count"] != 3 {
		t.Fatalf("second run %+v", f)
	}
	if et := f[0].Data["encryption_types"].([]string); !slices.Equal(et, []string{"AES128 (0x11)", "RC4 (0x17)"}) {
		t.Fatalf("encryption %v", et)
	}
}

func TestKerberoastSweepSettings(t *testing.T) {
	h := newHarness(t)
	h.sweepHistory()
	h.settings("kerberoast_sweep", DetectorSetting{
		Values: map[string]float64{"min_services": 2, "window_minutes": 30},
		Lists:  map[string][]string{"ignore_accounts": {"AD\\Scanner"}},
	})
	h.insert(
		spnTicket(h.now.Add(-25*time.Minute), dc1, "bob@"+realm, "sqlsvc", "192.0.2.22", "0x12"),
		spnTicket(h.now.Add(-5*time.Minute), dc1, "bob@"+realm, "websvc", "192.0.2.22", "0x12"),
		spnTicket(h.now.Add(-5*time.Minute), dc1, "scanner@"+realm, "sqlsvc", "192.0.2.40", "0x12"),
		spnTicket(h.now.Add(-5*time.Minute), dc1, "scanner@"+realm, "websvc", "192.0.2.40", "0x12"),
	)
	if got := accounts(h.run("kerberoast_sweep")); !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("accounts %v", got)
	}
}

// Without a day of service tickets before the window every service looks new, so nothing
// is reported and the watermark moves on.
func TestKerberoastSweepWarmUp(t *testing.T) { kerberoastWarmUp(t, newHarness(t)) }

func kerberoastWarmUp(t *testing.T, h *harness) {
	h.insert(tgs(h.now.Add(-20*time.Hour), dc1, "WIN-DC01$@"+realm, "192.0.2.10"))
	for _, svc := range []string{"sqlsvc", "websvc", "backupsvc"} {
		h.insert(spnTicket(h.now.Add(-5*time.Minute), dc1, "lowuser@"+realm, svc, "192.0.2.66", "0x12"))
	}
	if f := h.run("kerberoast_sweep"); len(f) != 0 {
		t.Fatalf("findings while warming up %+v", f)
	}
	if st := h.status("kerberoast_sweep"); st.State != StatusLearning {
		t.Fatalf("status %+v", st)
	}
	if wm := h.watermark("kerberoast_sweep"); !wm.Equal(h.now.Add(-ticketSettle)) {
		t.Fatalf("watermark %v", wm)
	}
}

// A decoy account needs no history: any request for its ticket is critical, issued or not,
// whoever asks.
func TestKerberoastDecoy(t *testing.T) { kerberoastDecoy(t, newHarness(t)) }

func kerberoastDecoy(t *testing.T, h *harness) {
	h.settings("kerberoast_sweep", DetectorSetting{Lists: map[string][]string{
		"decoy_accounts":  {"AD\\HoneySvc"},
		"ignore_accounts": {"mallory"},
	}})
	refused := spnTicket(h.now.Add(-4*time.Minute), dc2, "WS07$@"+realm, "HONEYSVC", "192.0.2.51", "0x12")
	refused.Event.Outcome, refused.Data["Status"] = event.OutcomeFailure, "0xe"
	h.insert(
		spnTicket(h.now.Add(-5*time.Minute), dc1, "mallory@"+realm, "honeysvc", "192.0.2.50", "0x12"),
		spnTicket(h.now.Add(-5*time.Minute), dc1, "mallory@"+realm, "sqlsvc", "192.0.2.50", "0x12"),
		refused,
		// Not a domain controller, a different account, and too old.
		spnTicket(h.now.Add(-5*time.Minute), notDC, "oscar@"+realm, "honeysvc", "192.0.2.52", "0x12"),
		spnTicket(h.now.Add(-5*time.Minute), dc1, "oscar@"+realm, "honeysvc2", "192.0.2.52", "0x12"),
		spnTicket(h.now.Add(-time.Hour), dc1, "peggy@"+realm, "honeysvc", "192.0.2.53", "0x12"),
	)
	f := h.run("kerberoast_sweep")
	if got := accounts(f); !slices.Equal(got, []string{"mallory", "ws07$"}) {
		t.Fatalf("accounts %v", got)
	}
	for _, x := range f {
		if x.Rule != decoyRule || x.Title != decoyTitle || x.Severity != store.SevCritical ||
			!slices.Contains(x.Tags, "attack.t1558.003") || !slices.Equal(x.Data["decoy_accounts"].([]string), []string{"honeysvc"}) {
			t.Fatalf("finding %+v", x)
		}
		want := "issued the ticket"
		if x.Data["account"] == "ws07$" {
			if x.HostID != "dc2" || x.Source.IP != "192.0.2.51" {
				t.Fatalf("finding %+v", x)
			}
			want = "refused the request"
		}
		if !strings.Contains(x.Description, want) || !strings.Contains(x.Description, "decoy account honeysvc") {
			t.Errorf("description: %s", x.Description)
		}
	}
	h.now = h.now.Add(15 * time.Minute)
	if f := h.run("kerberoast_sweep"); len(f) != 0 {
		t.Fatalf("repeat %+v", f)
	}
}

// A sweep that includes a decoy raises both.
func TestKerberoastSweepAndDecoy(t *testing.T) {
	h := newHarness(t)
	h.sweepHistory()
	h.settings("kerberoast_sweep", DetectorSetting{Lists: map[string][]string{"decoy_accounts": {"honeysvc@" + realm}}})
	for _, svc := range []string{"sqlsvc", "websvc", "honeysvc"} {
		h.insert(spnTicket(h.now.Add(-5*time.Minute), dc1, "lowuser@"+realm, svc, "192.0.2.66", "0x12"))
	}
	f := h.run("kerberoast_sweep")
	if len(byRule(f, decoyRule)) != 1 || len(byRule(f, "ad:kerberoast-sweep")) != 1 {
		t.Fatalf("findings %+v", f)
	}
}

func TestAccountListKind(t *testing.T) {
	h := newHarness(t)
	for _, bad := range []string{"WS01$", "krbtgt", "AD\\", "@" + realm} {
		var ie *InputError
		err := h.r.SetSettings(context.Background(), Settings{Detectors: map[string]DetectorSetting{"kerberoast_sweep": {Lists: map[string][]string{"decoy_accounts": {bad}}}}})
		if !errors.As(err, &ie) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
	h.settings("kerberoast_sweep", DetectorSetting{Lists: map[string][]string{"decoy_accounts": {"AD\\HoneySvc", "Bait@" + realm}}})
	for _, v := range h.r.DetectorViews() {
		if v.ID == "kerberoast_sweep" && !slices.Equal(v.Lists["decoy_accounts"], []string{"honeysvc", "bait"}) {
			t.Fatalf("lists %v", v.Lists)
		}
	}
}

// --- pure logic -----------------------------------------------------------------------------

func TestSweep(t *testing.T) {
	t0 := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	m := func(min float64) time.Time { return t0.Add(time.Duration(min * float64(time.Minute))) }
	cases := []struct {
		name     string
		services map[string]time.Time
		known    map[string]bool
		window   time.Duration
		want     []string
	}{
		{"empty", nil, nil, 10 * time.Minute, nil},
		{"all within", map[string]time.Time{"a": m(0), "b": m(1), "c": m(2)}, nil, 10 * time.Minute, []string{"a", "b", "c"}},
		{"known left out", map[string]time.Time{"a": m(0), "b": m(1), "c": m(2)}, map[string]bool{"b": true}, 10 * time.Minute, []string{"a", "c"}},
		{"window edge counts", map[string]time.Time{"a": m(0), "b": m(10)}, nil, 10 * time.Minute, []string{"a", "b"}},
		{"just past the edge", map[string]time.Time{"a": m(0), "b": m(10.01)}, nil, 10 * time.Minute, []string{"a"}},
		{"densest cluster", map[string]time.Time{"a": m(0), "b": m(20), "c": m(21), "d": m(22), "e": m(40)}, nil, 5 * time.Minute, []string{"b", "c", "d"}},
		{"same second, by name", map[string]time.Time{"z": m(0), "y": m(0)}, nil, time.Minute, []string{"y", "z"}},
	}
	for _, c := range cases {
		got, first, last := sweep(c.services, c.known, c.window)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
			continue
		}
		if len(got) > 0 && (!first.Equal(c.services[got[0]]) || !last.Equal(c.services[got[len(got)-1]])) {
			t.Errorf("%s: span %v..%v", c.name, first, last)
		}
	}
}

func TestSpnUses(t *testing.T) {
	ts := "2026-11-05T12:00:00Z"
	r := func(user, svc, transmitted, first string, n float64, src ...string) row {
		return row{"data.TargetUserName": user, "data.ServiceName": svc, "data.TransmittedServices": transmitted,
			"first": first, "n": n, "sources": src, "etypes": []any{"0x12"}, "host.id": "dc1", "host.name": "DC01"}
	}
	uses := spnUses([]row{
		r("LowUser@"+realm, "sqlsvc", "-", "2026-11-05T12:00:05Z", 2, "192.0.2.66"),
		r("lowuser@"+realm, "SQLSVC", "", ts, 1, "192.0.2.67"),
		r("AD\\lowuser", "websvc@"+realm, "-", ts, 1),
		r("lowuser@"+realm, "lowuser", "-", ts, 1),     // itself
		r("lowuser@"+realm, "FS01$", "-", ts, 1),       // a computer
		r("lowuser@"+realm, "KRBTGT", "-", ts, 1),      // krbtgt
		r("lowuser@"+realm, "appsvc", "cifs/x", ts, 1), // delegation
		r("lowuser@"+realm, "appsvc", "-", "bad", 1),   // unreadable time
		r("WS01$@"+realm, "sqlsvc", "-", ts, 1),        // a computer asking
		r("krbtgt", "sqlsvc", "-", ts, 1),              // krbtgt asking
		r("scanner@"+realm, "sqlsvc", "-", ts, 1),      // left out by the owner
		r("bob@"+realm, "sqlsvc", "-", ts, 1, "192.0.2.22"),
	}, accountSet([]string{"AD\\Scanner"}))
	if len(uses) != 2 || uses[0].account != "bob" || uses[1].account != "lowuser" {
		t.Fatalf("uses %+v", uses)
	}
	u := uses[1]
	if len(u.services) != 2 || !u.services["sqlsvc"].Equal(time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)) || u.count != 4 ||
		!slices.Equal(sortedKeys(u.sources), []string{"192.0.2.66", "192.0.2.67"}) || u.dcName != "DC01" {
		t.Fatalf("use %+v", u)
	}
}

func TestEncryptionNames(t *testing.T) {
	if got := encryptionNames([]string{"0x12", "0X17", "0x99", ""}); !slices.Equal(got, []string{"AES256 (0x12)", "RC4 (0x17)", "0x99"}) {
		t.Fatalf("%v", got)
	}
}
