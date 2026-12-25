//go:build windows

package windows

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

func dnsClientXML(id, pid int, data [][2]string) string {
	x := eventXML("Microsoft-Windows-DNS-Client", dnsClientChannel, id, 40000, "2026-11-07T10:31:00.1234567Z", data)
	return strings.Replace(x, "ProcessID='4'", "ProcessID='"+strconv.Itoa(pid)+"'", 1)
}

func TestDNSClientMapping(t *testing.T) {
	m, ids := crossMapper(t)
	ev := m.dnsClient(mustParse(t, dnsClientXML(3008, 8692, [][2]string{
		{"QueryName", "www.example.com."}, {"QueryType", "1"}, {"QueryOptions", "140737488355328"}, {"QueryStatus", "0"},
		{"QueryResults", "type:  5 edge.example.com;::ffff:192.0.2.10;"},
	})))
	if ev == nil {
		t.Fatal("no event")
	}
	if ev.Event.Dataset != "dns" || ev.Event.Action != "dns_query" || ev.Event.Code != "3008" ||
		ev.Event.Outcome != event.OutcomeSuccess || ev.Event.Category[0] != event.CategoryNetwork ||
		ev.Network == nil || ev.Network.Protocol != "dns" {
		t.Errorf("meta = %+v network %+v", ev.Event, ev.Network)
	}
	if d := ev.DNS; d == nil || d.Question.Name != "www.example.com" || d.Question.Type != "A" || d.ResponseCode != "NOERROR" ||
		!slices.Equal(d.ResolvedIP, []string{"192.0.2.10"}) || len(d.Answers) != 2 || d.Answers[0].Type != "CNAME" {
		t.Errorf("dns = %+v", ev.DNS)
	}
	if p := ev.Process; p == nil || p.PID != 8692 || p.EntityID != ids[8692] || p.Executable != psExe {
		t.Errorf("process = %+v", ev.Process)
	}

	ev = m.dnsClient(mustParse(t, dnsClientXML(3008, 0, [][2]string{
		{"QueryName", "missing.example.com"}, {"QueryType", "28"}, {"QueryStatus", "9003"}, {"QueryResults", ""},
	})))
	if ev == nil || ev.Event.Outcome != event.OutcomeFailure || ev.DNS.ResponseCode != "NXDOMAIN" ||
		ev.DNS.Question.Type != "AAAA" || ev.Process != nil {
		t.Errorf("nxdomain = %+v", ev)
	}

	for name, x := range map[string]string{
		"other event": dnsClientXML(3006, 8692, [][2]string{{"QueryName", "example.com"}}),
		"reverse":     dnsClientXML(3008, 8692, [][2]string{{"QueryName", "10.2.0.192.in-addr.arpa"}}),
		"no name":     dnsClientXML(3008, 8692, nil),
		"agent":       dnsClientXML(3008, int(m.selfPID), [][2]string{{"QueryName", "example.com"}}),
	} {
		if ev := m.dnsClient(mustParse(t, x)); ev != nil {
			t.Errorf("%s: %+v", name, ev.DNS)
		}
	}
}

func TestDNSSourceChoice(t *testing.T) {
	cases := []struct {
		state  int32
		log    bool
		waited time.Duration
		want   bool
	}{
		{sysmonStateManaged, true, time.Hour, true},
		{sysmonStateManaged, false, 0, false},
		{sysmonStateForeign, true, 0, false},
		{sysmonStateOff, true, 0, false},
		{sysmonStateUnknown, true, 0, true},
		{sysmonStateUnknown, true, sysmonDecisionWait, false},
		{sysmonStateUnknown, false, 0, false},
	}
	for _, c := range cases {
		if got := dnsFromSysmon(c.state, c.log, c.waited); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func TestChannelSwitch(t *testing.T) {
	on := false
	var setErr error
	c := channelSwitch{
		channel: dnsClientChannel,
		record:  filepath.Join(t.TempDir(), dnsClientBackupName),
		enabled: func(string) (bool, error) { return on, nil },
		set: func(_ string, v bool) error {
			if setErr != nil {
				return setErr
			}
			on = v
			return nil
		},
		write: func(p string, b []byte) error { return os.WriteFile(p, b, 0o600) },
	}
	// Already on (someone else's): never turned off.
	on = true
	if did, err := c.enable(); did || err != nil {
		t.Fatalf("enable when on = %v, %v", did, err)
	}
	if lines, err := restoreDNSClientLog(c); lines != nil || err != nil || !on {
		t.Fatalf("restore without record = %v, %v, on %v", lines, err, on)
	}
	// Off: turned on, recorded, and put back.
	on = false
	if did, err := c.enable(); !did || err != nil || !on {
		t.Fatalf("enable = %v, %v", did, err)
	}
	if lines, err := restoreDNSClientLog(c); len(lines) != 1 || err != nil || on {
		t.Fatalf("restore = %v, %v, on %v", lines, err, on)
	}
	if _, err := os.Stat(c.record); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("record left behind: %v", err)
	}
	// A failed enable leaves no record.
	setErr = errAccessDenied
	if _, err := c.enable(); !errors.Is(err, errAccessDenied) {
		t.Fatalf("enable err = %v", err)
	}
	if _, err := os.Stat(c.record); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("record after a failure: %v", err)
	}
}
