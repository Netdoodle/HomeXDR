package behavior

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"
)

// The Kerberos detectors lean on the event store more than the others: time ranges at the
// edges, case-insensitive account terms, values() and min() over data fields. These
// scenarios run on whichever store newHarness opens (SQLite unless
// HOMEXDR_TEST_CLICKHOUSE_DSN is set), and TestClickHouseKerberos runs them on ClickHouse,
// skipping when no server is configured. CI runs it with the other TestClickHouse tests.

var kerberosScenarios = []struct {
	name string
	run  func(t *testing.T, h *harness)
}{
	{"no-tgt warm-up advances the watermark", scenarioNoTGTWarmUp},
	{"no-tgt forged ticket", scenarioNoTGTForged},
	{"no-tgt normal ticket", scenarioNoTGTNormal},
	{"no-tgt clock skew", scenarioNoTGTSkew},
	{"no-tgt machine accounts", scenarioNoTGTMachine},
	{"no-tgt settle time", scenarioNoTGTSettle},
	{"sweep", kerberoastSweep},
	{"sweep across runs", kerberoastAcrossRuns},
	{"sweep warm-up", kerberoastWarmUp},
	{"decoy", kerberoastDecoy},
}

func TestKerberosScenarios(t *testing.T) {
	for _, s := range kerberosScenarios {
		t.Run(s.name, func(t *testing.T) { s.run(t, newHarness(t)) })
	}
}

func TestClickHouseKerberos(t *testing.T) {
	if os.Getenv("HOMEXDR_TEST_CLICKHOUSE_DSN") == "" {
		t.Skip("HOMEXDR_TEST_CLICKHOUSE_DSN not set")
	}
	TestKerberosScenarios(t)
}

func (h *harness) watermark(id string) time.Time {
	h.t.Helper()
	st, err := h.st.BehaviorState(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	t, err := time.Parse(time.RFC3339Nano, st["watermark"])
	if err != nil {
		h.t.Fatalf("watermark %q: %v", st["watermark"], err)
	}
	return t
}

// No domain controller history before the lookback window: nothing is reported, the status
// says it is learning, and the tickets read are not read again.
func scenarioNoTGTWarmUp(t *testing.T, h *harness) {
	h.insert(tgs(h.now.Add(-5*time.Minute), dc1, "Administrator@"+realm, "192.0.2.66"))
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("findings %+v", f)
	}
	if st := h.status("kerberos_no_tgt"); st.State != StatusLearning {
		t.Fatalf("status %+v", st)
	}
	if wm := h.watermark("kerberos_no_tgt"); !wm.Equal(h.now.Add(-ticketSettle)) {
		t.Fatalf("watermark %v", wm)
	}
	// History arrives late (a backfill): the warm-up ticket stays behind the watermark.
	h.kerberosHistory()
	h.now = h.now.Add(15 * time.Minute)
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("warm-up ticket reported later %+v", f)
	}
	if wm := h.watermark("kerberos_no_tgt"); !wm.Equal(h.now.Add(-ticketSettle)) {
		t.Fatalf("watermark %v", wm)
	}
}

func scenarioNoTGTForged(t *testing.T, h *harness) {
	h.kerberosHistory()
	h.insert(tgs(h.now.Add(-5*time.Minute), dc1, "Administrator@"+realm, "192.0.2.66"))
	f := h.run("kerberos_no_tgt")
	if !slices.Equal(accounts(f), []string{"administrator"}) || f[0].Rule != "ad:service-ticket-without-tgt" {
		t.Fatalf("findings %+v", f)
	}
}

func scenarioNoTGTNormal(t *testing.T, h *harness) {
	h.kerberosHistory()
	h.insert(
		krb(h.now.Add(-8*time.Minute), dc1, "4768", "alice@"+realm, nil),
		tgs(h.now.Add(-5*time.Minute), dc1, "alice@"+realm, "192.0.2.22"),
		// A TGT on one DC and the ticket on another.
		krb(h.now.Add(-9*time.Hour), dc2, "4768", "BOB", nil),
		tgs(h.now.Add(-5*time.Minute), dc1, "bob@"+realm, "192.0.2.23"),
	)
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("findings %+v", accounts(f))
	}
}

// A TGT stamped up to tgtSkew after its service ticket, by a DC whose clock runs ahead,
// still counts; one later than that does not.
func scenarioNoTGTSkew(t *testing.T, h *harness) {
	h.kerberosHistory()
	ticket := h.now.Add(-6 * time.Minute)
	h.insert(
		tgs(ticket, dc1, "alice@"+realm, "192.0.2.22"),
		krb(ticket.Add(tgtSkew-time.Second), dc2, "4768", "alice", nil),
		tgs(ticket, dc1, "bob@"+realm, "192.0.2.23"),
		krb(ticket.Add(tgtSkew+30*time.Second), dc2, "4768", "bob", nil),
	)
	if f := h.run("kerberos_no_tgt"); !slices.Equal(accounts(f), []string{"bob"}) {
		t.Fatalf("accounts %v", accounts(f))
	}
}

func scenarioNoTGTMachine(t *testing.T, h *harness) {
	h.kerberosHistory()
	recent := h.now.Add(-5 * time.Minute)
	h.insert(
		tgs(recent, dc1, "WS01$@"+realm, "192.0.2.32"),
		tgs(recent, dc1, "WS02$", "192.0.2.33"),
		tgs(recent, dc1, "AD\\FS01$", "192.0.2.34"),
		tgs(recent, dc1, "krbtgt@"+realm, "192.0.2.35"),
	)
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("findings %+v", accounts(f))
	}
}

// Tickets from the last ticketSettle are left for the next run, so a TGT that another
// domain controller's agent sends a moment later is stored by then.
func scenarioNoTGTSettle(t *testing.T, h *harness) {
	h.kerberosHistory()
	ticket := h.now.Add(-time.Minute)
	h.insert(
		tgs(ticket, dc1, "carol@"+realm, "192.0.2.24"),
		tgs(ticket, dc1, "Administrator@"+realm, "192.0.2.66"),
	)
	if f := h.run("kerberos_no_tgt"); len(f) != 0 {
		t.Fatalf("tickets inside the settle time were read %+v", accounts(f))
	}
	// carol's TGT, from the other domain controller, arrives late.
	h.insert(krb(ticket.Add(-30*time.Second), dc2, "4768", "carol", nil))
	h.now = h.now.Add(15 * time.Minute)
	if f := h.run("kerberos_no_tgt"); !slices.Equal(accounts(f), []string{"administrator"}) {
		t.Fatalf("accounts %v", accounts(f))
	}
}
