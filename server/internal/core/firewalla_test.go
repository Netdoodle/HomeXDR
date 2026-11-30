package core

import (
	"context"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/firewalla"
	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/event"
)

func firewallaAlarm(typ int) *event.Event {
	a := firewalla.Alarm{TS: float64(time.Now().Unix()), GID: "g1", AID: "1", Type: typ, Message: "test alarm", Direction: "inbound",
		Device: &firewalla.AlarmDevice{IP: "192.168.1.5"}, Remote: &firewalla.Remote{IP: "203.0.113.7", Port: 22}}
	return a.Event(&firewalla.Box{GID: "g1", Name: "fw-box"})
}

func TestFirewallaAlarmsRaiseAlerts(t *testing.T) {
	c := newRepoTestCore(t)
	ctx := context.Background()
	evs := []*event.Event{firewallaAlarm(1), firewallaAlarm(5)}
	if err := c.ingestFirewalla(ctx, "g1", &firewalla.Box{GID: "g1", Name: "fw-box"}, evs); err != nil {
		t.Fatal(err)
	}
	alerts, _, err := c.State.ListAlerts(ctx, store.AlertFilter{RuleID: "firewalla:1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Severity != store.SevHigh || alerts[0].Hostname != "fw-box" {
		t.Fatalf("alerts = %+v", alerts)
	}
	if other, _, _ := c.State.ListAlerts(ctx, store.AlertFilter{RuleID: "firewalla:5"}); len(other) != 0 {
		t.Fatal("a new-device alarm became an alert")
	}

	// The same event from a syslog host is stored but raises nothing.
	host, err := c.State.EnsureNetworkHost(ctx, "192.168.1.1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	forged := firewallaAlarm(14)
	if err := c.Ingest(ctx, host, []*event.Event{forged}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := c.State.ListAlerts(ctx, store.AlertFilter{RuleID: "firewalla:14"}); len(got) != 0 {
		t.Fatal("a non-Firewalla host raised a Firewalla alert")
	}
}
