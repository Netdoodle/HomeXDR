package behavior

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/event"
)

const realm = "AD.HOMEXDR.TEST"

var (
	dc1   = event.Host{ID: "dc1", Name: "DC01", Roles: []string{"domain_controller"}}
	dc2   = event.Host{ID: "dc2", Name: "DC02", Roles: []string{"domain_controller"}}
	notDC = event.Host{ID: "ws1", Name: "WS01"}
)

// krb is a Security log Kerberos event as the Windows agent maps it.
func krb(ts time.Time, host event.Host, code, user string, data map[string]any) *event.Event {
	d := map[string]any{"TargetUserName": user, "Status": "0x0"}
	for k, v := range data {
		d[k] = v
	}
	outcome := event.OutcomeSuccess
	if d["Status"] != "0x0" {
		outcome = event.OutcomeFailure
	}
	if code == "4770" {
		outcome = "" // the agent leaves 4770 unmapped
		delete(d, "Status")
	}
	return &event.Event{
		ID: event.NewID(), Timestamp: ts, Host: host,
		Event: event.Meta{Kind: event.KindEvent, Module: event.ModuleEventLog, Dataset: "windows.security",
			Provider: "Microsoft-Windows-Security-Auditing", Code: code, Outcome: outcome},
		User:   &event.User{Name: user},
		Source: &event.Endpoint{IP: "192.0.2.20"},
		Data:   d,
	}
}

// tgs is a successful service ticket for user, from the client at ip.
func tgs(ts time.Time, host event.Host, user, ip string) *event.Event {
	e := krb(ts, host, "4769", user, map[string]any{"ServiceName": "WIN-DC01$", "TicketEncryptionType": "0x12", "TransmittedServices": "-"})
	e.Source = &event.Endpoint{IP: ip}
	return e
}

// kerberosHistory gives the domain controllers history older than any lookback window.
func (h *harness) kerberosHistory() {
	h.insert(tgs(h.now.Add(-20*time.Hour), dc1, "WIN-DC01$@"+realm, "192.0.2.10"))
}

func accounts(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Data["account"].(string))
	}
	slices.Sort(out)
	return out
}

func TestTicketWithoutTGT(t *testing.T) {
	h := newHarness(t)
	h.kerberosHistory()
	recent := h.now.Add(-5 * time.Minute)
	h.insert(
		// The golden ticket: a service ticket and no TGT at all.
		tgs(recent, dc1, "Administrator@"+realm, "192.0.2.66"),
		// TGTs inside the window, in other cases and forms, on any host.
		krb(h.now.Add(-3*time.Hour), dc2, "4768", "HXLAB_LOW", nil),
		tgs(recent, dc1, "hxlab_low@"+realm, "192.0.2.21"),
		krb(h.now.Add(-9*time.Hour), notDC, "4768", "alice@ad.homexdr.test", nil),
		tgs(recent, dc1, "Alice@"+realm, "192.0.2.22"),
		// Only a renewal.
		krb(h.now.Add(-2*time.Hour), dc1, "4770", "dave@"+realm, nil),
		tgs(recent, dc2, "dave@"+realm, "192.0.2.23"),
		// A TGT older than the window, and a failed TGT request, do not count.
		krb(h.now.Add(-11*time.Hour), dc1, "4768", "bob", nil),
		tgs(recent, dc1, "bob@"+realm, "192.0.2.24"),
		krb(h.now.Add(-time.Hour), dc1, "4768", "carol", map[string]any{"Status": "0x18"}),
		tgs(recent, dc1, "carol@"+realm, "192.0.2.25"),
		// Service tickets older than the first run's interval, or from a host that is not a
		// domain controller, are not looked at.
		tgs(h.now.Add(-time.Hour), dc1, "frank@"+realm, "192.0.2.26"),
		tgs(recent, notDC, "grace@"+realm, "192.0.2.27"),
	)
	f := h.run("kerberos_no_tgt")
	if got := accounts(f); !slices.Equal(got, []string{"administrator", "bob", "carol"}) {
		t.Fatalf("accounts %v", got)
	}
	var adm Finding
	for _, x := range f {
		if x.Data["account"] == "administrator" {
			adm = x
		}
	}
	if adm.Rule != "ad:service-ticket-without-tgt" || adm.Title != ticketTitle || adm.Severity != store.SevHigh ||
		adm.HostID != "dc1" || adm.Hostname != "DC01" || adm.Source == nil || adm.Source.IP != "192.0.2.66" ||
		!slices.Contains(adm.Tags, "attack.t1558.001") || !slices.Contains(adm.Tags, "attack.credential_access") {
		t.Fatalf("finding %+v", adm)
	}
	for _, want := range []string{"DC01", "administrator", "Administrator@" + realm, "WIN-DC01$", "192.0.2.66", "10 hours", "krbtgt", "DCSync", "without the HomeXDR agent"} {
		if !strings.Contains(adm.Description, want) {
			t.Errorf("description lacks %q: %s", want, adm.Description)
		}
	}
	if adm.Data["domain_controller"] != "DC01" || adm.Data["service_tickets"] != 1 {
		t.Fatalf("data %+v", adm.Data)
	}
	if st := h.status("kerberos_no_tgt"); st.State != StatusOK || st.LastFindings != 3 {
		t.Fatalf("status %+v", st)
	}
}

func TestTicketWithoutTGTSkips(t *testing.T) {
	h := newHarness(t)
	h.kerberosHistory()
	recent := h.now.Add(-5 * time.Minute)
	s4u := tgs(recent, dc1, "erin@"+realm, "192.0.2.30")
	s4u.Data["TransmittedServices"] = "HTTP/web01.ad.homexdr.test@" + realm
	failed := tgs(recent, dc1, "heidi@"+realm, "192.0.2.31")
	failed.Event.Outcome, failed.Data["Status"] = event.OutcomeFailure, "0x1b"
	h.insert(
		tgs(recent, dc1, "WS01$@"+realm, "192.0.2.32"),
		tgs(recent, dc1, "WS02$", "192.0.2.33"),
		tgs(recent, dc1, "krbtgt@"+realm, "192.0.2.34"),
		s4u, failed,
	)
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("findings %+v", accounts(f))
	}
}

// Without domain controller history older than the window, a missing TGT may only mean
// the agent was not there yet.
func TestTicketWithoutTGTWarmUp(t *testing.T) {
	h := newHarness(t)
	h.insert(
		tgs(h.now.Add(-9*time.Hour), dc1, "WIN-DC01$@"+realm, "192.0.2.10"), // inside the window only
		tgs(h.now.Add(-5*time.Minute), dc1, "Administrator@"+realm, "192.0.2.66"),
	)
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("findings while warming up %+v", f)
	}
	if st := h.status("kerberos_no_tgt"); st.State != StatusLearning {
		t.Fatalf("status %+v", st)
	}
	// Ten hours on, the history is there.
	h.now = h.now.Add(10 * time.Hour)
	h.insert(tgs(h.now.Add(-5*time.Minute), dc1, "Administrator@"+realm, "192.0.2.66"))
	if f := h.run("kerberos_no_tgt"); len(f) != 1 {
		t.Fatalf("findings after warm-up %+v", f)
	}
	if st := h.status("kerberos_no_tgt"); st.State != StatusOK {
		t.Fatalf("status %+v", st)
	}
}

func TestTicketWithoutTGTOncePerDay(t *testing.T) {
	h := newHarness(t)
	h.kerberosHistory()
	h.insert(tgs(h.now.Add(-5*time.Minute), dc1, "Administrator@"+realm, "192.0.2.66"))
	if f := h.run("kerberos_no_tgt"); len(f) != 1 {
		t.Fatalf("first %+v", f)
	}
	for _, step := range []time.Duration{15 * time.Minute, 6 * time.Hour, 12 * time.Hour} {
		h.now = h.now.Add(step)
		h.insert(tgs(h.now.Add(-5*time.Minute), dc2, "ADMINISTRATOR@"+realm, "192.0.2.67"))
		if f := h.run("kerberos_no_tgt"); len(f) != 0 {
			t.Fatalf("repeat after %s %+v", step, f)
		}
	}
	h.now = h.now.Add(6 * time.Hour) // 24h15m after the first report
	h.insert(tgs(h.now.Add(-5*time.Minute), dc1, "Administrator@"+realm, "192.0.2.66"))
	if f := h.run("kerberos_no_tgt"); len(f) != 1 {
		t.Fatalf("next day %+v", f)
	}
}

// Each run reads the service tickets since the last one, once.
func TestTicketWithoutTGTWatermark(t *testing.T) {
	h := newHarness(t)
	h.kerberosHistory()
	h.settings("kerberos_no_tgt", DetectorSetting{Values: map[string]float64{"reported_days": 1}})
	h.insert(tgs(h.now.Add(-5*time.Minute), dc1, "mallory@"+realm, "192.0.2.70"))
	if f := h.run("kerberos_no_tgt"); len(f) != 1 {
		t.Fatalf("first %+v", f)
	}
	// Late but within the settle time: stored before the next run reads its range.
	h.insert(tgs(h.now.Add(-time.Minute), dc1, "oscar@"+realm, "192.0.2.71"))
	h.now = h.now.Add(20 * time.Minute)
	if f := h.run("kerberos_no_tgt"); !slices.Equal(accounts(f), []string{"oscar"}) {
		t.Fatalf("second %v", accounts(f))
	}
}

// An account whose TGTs in the batch's range lie on both sides of its own window is
// checked exactly: the earliest and latest of them say nothing about the middle.
func TestTicketWithoutTGTBothSides(t *testing.T) {
	h := newHarness(t)
	h.kerberosHistory()
	early, mid, late := h.now.Add(-16*time.Minute), h.now.Add(-10*time.Minute), h.now.Add(-3*time.Minute)
	before, after := mid.Add(-10*time.Hour-3*time.Minute), mid.Add(3*time.Minute)
	h.insert(
		krb(early.Add(-time.Hour), dc1, "4768", "walter", nil),
		tgs(early, dc1, "walter@"+realm, "192.0.2.80"),
		krb(late.Add(-time.Hour), dc1, "4768", "xavier", nil),
		tgs(late, dc1, "xavier@"+realm, "192.0.2.81"),
		// victor: TGTs just before his window and just after his ticket, none inside.
		krb(before, dc1, "4768", "victor", nil),
		krb(after, dc1, "4768", "victor", nil),
		tgs(mid, dc1, "victor@"+realm, "192.0.2.82"),
		// ursula: the same, and one inside.
		krb(before, dc1, "4768", "ursula", nil),
		krb(mid.Add(-time.Hour), dc2, "4768", "ursula", nil),
		krb(after, dc1, "4768", "ursula", nil),
		tgs(mid, dc1, "ursula@"+realm, "192.0.2.83"),
	)
	if f := h.run("kerberos_no_tgt"); !slices.Equal(accounts(f), []string{"victor"}) {
		t.Fatalf("accounts %v", accounts(f))
	}
}

func TestTicketWithoutTGTNeedsDCLogs(t *testing.T) {
	h := newHarness(t)
	h.insert(tgs(h.now.Add(-5*time.Minute), notDC, "Administrator@"+realm, "192.0.2.66"))
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("findings %+v", f)
	}
	if st := h.status("kerberos_no_tgt"); st.State != StatusNeedData || st.DataNeeded != wantDCLogs {
		t.Fatalf("status %+v", st)
	}
}

func TestAccountTerms(t *testing.T) {
	for in, want := range map[string]string{
		"Administrator@AD.HOMEXDR.TEST": "administrator",
		"AD\\Bob":                       "bob",
		" hxlab_low ":                   "hxlab_low",
	} {
		if got := normalAccount(in); got != want {
			t.Errorf("normalAccount(%q) = %q", in, got)
		}
	}
	if got := accountTerms([]string{"a b-c"}); got != `(data.TargetUserName:a\ b\-c OR data.TargetUserName:a\ b\-c@*)` {
		t.Fatalf("terms %s", got)
	}
	if got := fieldAccountTerms("data.ServiceName", []string{"x", "y"}); got != `(data.ServiceName:x OR data.ServiceName:x@* OR data.ServiceName:y OR data.ServiceName:y@*)` {
		t.Fatalf("terms %s", got)
	}
}

// --- pure logic -----------------------------------------------------------------------------

func TestTicketRange(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	to := now.Add(-ticketSettle)
	cases := []struct {
		name      string
		every     time.Duration
		watermark string
		from      time.Time
		ok        bool
	}{
		{"first run, default interval", 0, "", to.Add(-defaultEvery), true},
		{"first run, own interval", time.Hour, "", to.Add(-time.Hour), true},
		{"from the watermark", 0, to.Add(-5 * time.Minute).Format(time.RFC3339Nano), to.Add(-5 * time.Minute), true},
		{"bad watermark", 0, "yesterday", to.Add(-defaultEvery), true},
		{"long outage, capped", 0, to.Add(-48 * time.Hour).Format(time.RFC3339Nano), to.Add(-10 * time.Hour), true},
		{"nothing new", 0, to.Format(time.RFC3339Nano), to, false},
		{"watermark ahead (clock moved back)", 0, to.Add(time.Hour).Format(time.RFC3339Nano), to.Add(time.Hour), false},
	}
	for _, c := range cases {
		from, gotTo, ok := ticketRange(now, c.every, c.watermark, 10*time.Hour)
		if !from.Equal(c.from) || !gotTo.Equal(to) || ok != c.ok {
			t.Errorf("%s: %v..%v %v", c.name, from, gotTo, ok)
		}
	}
}

func TestTGTCovers(t *testing.T) {
	t0 := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	wFrom, wTo := t0.Add(-10*time.Hour), t0.Add(tgtSkew)
	h := func(x float64) time.Time { return t0.Add(time.Duration(x * float64(time.Hour))) }
	cases := []struct {
		name         string
		spans        []tgtSpan
		seen, unsure bool
	}{
		{"none", nil, false, false},
		{"first inside", []tgtSpan{{h(-2), h(-2)}}, true, false},
		{"last inside", []tgtSpan{{h(-20), h(-1)}}, true, false},
		{"at the window start", []tgtSpan{{wFrom, wFrom}}, true, false},
		{"at the window end", []tgtSpan{{wTo, wTo}}, false, false},
		{"within the skew", []tgtSpan{{t0.Add(30 * time.Second), t0.Add(30 * time.Second)}}, true, false},
		{"all before", []tgtSpan{{h(-20), h(-11)}}, false, false},
		{"all after", []tgtSpan{{h(1), h(2)}}, false, false},
		{"both sides", []tgtSpan{{h(-11), h(1)}}, false, true},
		{"both sides, then inside", []tgtSpan{{h(-11), h(1)}, {h(-3), h(-3)}}, true, false},
	}
	for _, c := range cases {
		if seen, unsure := tgtCovers(c.spans, wFrom, wTo); seen != c.seen || unsure != c.unsure {
			t.Errorf("%s: seen %v unsure %v", c.name, seen, unsure)
		}
	}
}

func TestTicketUses(t *testing.T) {
	r := func(user, transmitted, first, host string, n float64, src, svc string) row {
		return row{"data.TargetUserName": user, "data.TransmittedServices": transmitted, "first": first, "n": n,
			"sources": []any{src}, "services": []string{svc}, "host.id": host, "host.name": strings.ToUpper(host)}
	}
	uses := ticketUses([]row{
		r("Administrator@"+realm, "-", "2026-11-05T12:00:10Z", "dc2", 2, "192.0.2.66", "cifs"),
		r("administrator@"+realm, "", "2026-11-05T12:00:00Z", "dc1", 1, "192.0.2.67", "ldap"),
		r("bob@"+realm, "-", "2026-11-05T11:59:00Z", "dc1", 1, "192.0.2.22", "cifs"),
		r("WS01$@"+realm, "-", "2026-11-05T11:00:00Z", "dc1", 1, "192.0.2.30", "cifs"),
		r("KRBTGT", "-", "2026-11-05T11:00:00Z", "dc1", 1, "192.0.2.31", "cifs"),
		r("erin@"+realm, "HTTP/web01@"+realm, "2026-11-05T11:00:00Z", "dc1", 1, "192.0.2.32", "cifs"),
		r("frank@"+realm, "-", "not a time", "dc1", 1, "192.0.2.33", "cifs"),
		r("", "-", "2026-11-05T11:00:00Z", "dc1", 1, "192.0.2.34", "cifs"),
	})
	if len(uses) != 2 || uses[0].account != "bob" || uses[1].account != "administrator" {
		t.Fatalf("uses %+v", uses)
	}
	a := uses[1]
	if a.count != 3 || a.dcID != "dc1" || a.name != "administrator@"+realm ||
		!slices.Equal(sortedKeys(a.sources), []string{"192.0.2.66", "192.0.2.67"}) || !slices.Equal(sortedKeys(a.service), []string{"cifs", "ldap"}) {
		t.Fatalf("administrator %+v", a)
	}
}
