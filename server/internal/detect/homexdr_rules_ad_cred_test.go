package detect

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

// AD credential and ticket abuse rules, driven with events shaped like the agent's
// mapping of Security events from a domain controller.
const (
	adKerberoastID  = "add69434-31b5-4485-8f35-4775fb0f87c0"
	adKerberoastMul = "7d39ba8d-4b9f-4ad9-95cf-7542e39c2ea9"
	adASREPID       = "ea4d9a5d-d97f-41c6-a321-edfc667b55fb"
	adDCSyncID      = "04b86fbf-478c-47f9-b59b-a8ef99b5d266"
	adSprayBaseID   = "004d0a52-7da4-444d-b234-7ef92c172781"
	adSprayID       = "c770ac86-51e4-49d7-bc75-07eaf3acb4d5"
	adGoldenID      = "1dfa0842-29c9-4a7b-9f7b-49028032f9f3"
	adNTLMID        = "878bed65-53bf-4d8a-85fe-adca0dadf4bd"
)

func adCredEngine(t *testing.T) *Engine {
	t.Helper()
	rules, errs := LoadDir(filepath.Join("..", "..", "..", "rules"))
	for _, e := range errs {
		t.Errorf("load %s: %v", e.Path, e.Err)
	}
	e := NewEngine()
	e.SetRules(rules)
	return e
}

// adEv builds a DC Security event: the raw EventData stays under Data, as the agent keeps it.
func adEv(code string, at time.Duration, data map[string]any) *event.Event {
	data["Channel"] = "Security"
	return &event.Event{
		ID:        event.NewID(),
		Timestamp: t0.Add(at),
		Host:      event.Host{ID: "dc1", Name: "dc01", OS: &event.OS{Platform: "windows"}, Roles: []string{"domain_controller"}},
		Event: event.Meta{Kind: "event", Module: event.ModuleEventLog, Dataset: "windows.security",
			Provider: "Microsoft-Windows-Security-Auditing", Code: code},
		Data: data,
	}
}

func adKerb(code, action, outcome string, at time.Duration, data map[string]any, k *event.Kerberos, ip string) *event.Event {
	e := adEv(code, at, data)
	e.Event.Category = []string{event.CategoryAuthentication}
	e.Event.Type = []string{event.TypeStart}
	e.Event.Action = action
	e.Event.Outcome = outcome
	e.Kerberos = k
	if ip != "" {
		e.Source = &event.Endpoint{IP: ip, Port: 50000}
	}
	return e
}

func tgs(user, service, enc string, at time.Duration) *event.Event {
	k := &event.Kerberos{ServiceName: service, TicketEncryptionType: enc, Status: "0x0"}
	return adKerb("4769", "kerberos_service_ticket", event.OutcomeSuccess, at, map[string]any{
		"TargetUserName": user + "@EXAMPLE.LOCAL", "TargetDomainName": "EXAMPLE.LOCAL", "ServiceName": service,
		"TicketEncryptionType": enc, "Status": "0x0", "IpAddress": "::ffff:10.0.0.50",
	}, k, "10.0.0.50")
}

func adHits(e *Engine, ev *event.Event) map[string]bool {
	got := map[string]bool{}
	for _, r := range e.Evaluate(ev) {
		got[r.ID] = true
	}
	return got
}

func TestADCredSingleEventRules(t *testing.T) {
	e := adCredEngine(t)
	asrep := func(pre, status string) *event.Event {
		return adKerb("4768", "kerberos_tgt_request", event.OutcomeSuccess, 0, map[string]any{
			"TargetUserName": "svc-old", "TargetDomainName": "EXAMPLE.LOCAL", "PreAuthType": pre, "Status": status,
			"TicketEncryptionType": "0x17", "IpAddress": "::ffff:10.0.0.50",
		}, &event.Kerberos{PreAuthType: pre, Status: status}, "10.0.0.50")
	}
	dcsync := func(subject string, props string) *event.Event {
		ev := adEv("4662", 0, map[string]any{
			"SubjectUserName": subject, "SubjectDomainName": "EXAMPLE", "Properties": props,
		})
		ev.Event.Action = "directory_object_accessed"
		if props != "" {
			ev.Data["ds_replication_right"] = true
		}
		return ev
	}
	ntlm := func(user, pkg, logonType string) *event.Event {
		ev := adEv("4624", 0, map[string]any{
			"TargetUserName": user, "TargetDomainName": "EXAMPLE", "LogonType": logonType,
			"AuthenticationPackageName": pkg, "IpAddress": "::ffff:10.0.0.60",
		})
		ev.Event.Category = []string{event.CategoryAuthentication}
		ev.Event.Action = "logon"
		ev.Source = &event.Endpoint{IP: "10.0.0.60", Port: 49000}
		return ev
	}
	ntlmOn := func(roles []string) *event.Event {
		ev := ntlm("FILE01$", "NTLM", "3")
		ev.Host.Roles = roles
		return ev
	}
	const repl = "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"
	cases := []struct {
		name string
		ev   *event.Event
		want string // "" = none of the AD credential rules
	}{
		{"kerberoast rc4 user service", tgs("alice", "svc-sql", "0x17", 0), adKerberoastID},
		{"aes ticket", tgs("alice", "svc-sql", "0x12", 0), ""},
		{"rc4 computer service", tgs("alice", "FILE01$", "0x17", 0), ""},
		{"rc4 krbtgt is golden ticket only", tgs("alice", "krbtgt", "0x17", 0), adGoldenID},
		{"krbtgt aes", tgs("alice", "krbtgt", "0x12", 0), ""},
		{"asrep no preauth", asrep("0", "0x0"), adASREPID},
		{"asrep normal preauth", asrep("2", "0x0"), ""},
		{"asrep failed", asrep("0", "0x6"), ""},
		{"dcsync user", dcsync("alice", repl), adDCSyncID},
		{"dc replication", dcsync("DC02$", repl), ""},
		{"4662 without replication right", dcsync("alice", ""), ""},
		{"ntlm machine account network", ntlm("FILE01$", "NTLM", "3"), adNTLMID},
		{"ntlm machine account on certificate authority", ntlmOn([]string{"certificate_authority"}), adNTLMID},
		{"ntlm machine account on dc and ca", ntlmOn([]string{"certificate_authority", "domain_controller"}), adNTLMID},
		{"ntlm machine account on workstation", ntlmOn(nil), ""},
		{"ntlm machine account on other role", ntlmOn([]string{"file_server"}), ""},
		{"kerberos machine account", ntlm("FILE01$", "Kerberos", "3"), ""},
		{"ntlm user", ntlm("alice", "NTLM", "3"), ""},
		{"ntlm machine account interactive", ntlm("FILE01$", "NTLM", "5"), ""},
	}
	ours := map[string]bool{adKerberoastID: true, adASREPID: true, adDCSyncID: true, adSprayBaseID: true, adGoldenID: true, adNTLMID: true}
	for _, c := range cases {
		var got []string
		for id := range adHits(e, c.ev) {
			if ours[id] && id != adSprayBaseID {
				got = append(got, id)
			}
		}
		switch {
		case c.want == "" && len(got) > 0:
			t.Errorf("%s: hits %v", c.name, got)
		case c.want != "" && (len(got) != 1 || got[0] != c.want):
			t.Errorf("%s: hits %v, want %s", c.name, got, c.want)
		}
	}
}

func TestADCredKerberoastCorrelation(t *testing.T) {
	e := adCredEngine(t)
	var evs []*event.Event
	// Four different services: under the threshold. Repeats of one service are one value.
	for i := 0; i < 4; i++ {
		evs = append(evs, tgs("mallory", fmt.Sprintf("svc-%d", i), "0x17", time.Duration(i)*time.Second))
	}
	evs = append(evs, tgs("mallory", "svc-0", "0x17", 5*time.Second))
	// Another account with many AES tickets and one with a few RC4 ones stays quiet.
	for i := 0; i < 8; i++ {
		evs = append(evs, tgs("bob", fmt.Sprintf("svc-%d", i), "0x12", 6*time.Second))
	}
	if ms, _ := run(e, evs...); len(ms) != 0 {
		t.Fatalf("fired below the threshold: %+v", ms)
	}
	ms, _ := run(e, tgs("mallory", "svc-4", "0x17", 10*time.Second))
	if len(ms) != 1 || ms[0].Rule.ID != adKerberoastMul || ms[0].Count != 5 || ms[0].Level != "high" {
		t.Fatalf("matches = %+v", ms)
	}
}

func sprayFail(code, user string, at time.Duration) *event.Event {
	data := map[string]any{"TargetUserName": user, "TargetDomainName": "EXAMPLE", "IpAddress": "::ffff:10.0.0.70"}
	var ev *event.Event
	if code == "4771" {
		data["Status"] = "0x18"
		ev = adKerb("4771", "kerberos_preauth_failed", event.OutcomeFailure, at, data, &event.Kerberos{Status: "0x18"}, "10.0.0.70")
	} else {
		ev = adEv("4625", at, data)
		ev.Event.Category = []string{event.CategoryAuthentication}
		ev.Event.Action = "logon_failed"
		ev.Event.Outcome = event.OutcomeFailure
		ev.Source = &event.Endpoint{IP: "10.0.0.70", Port: 49000}
	}
	return ev
}

func TestADCredPasswordSprayCorrelation(t *testing.T) {
	e := adCredEngine(t)
	// One user failing many times is not a spray; neither are a few users.
	var evs []*event.Event
	for i := 0; i < 30; i++ {
		evs = append(evs, sprayFail("4625", "alice", time.Duration(i)*time.Second))
	}
	for i := 0; i < 4; i++ {
		evs = append(evs, sprayFail("4771", fmt.Sprintf("user%d", i), 40*time.Second))
	}
	ms, hits := run(e, evs...)
	for _, m := range ms {
		// The shipped auth burst rule also counts 4625s (20+ in 5m); only ours matters here.
		if m.Rule.ID == adSprayID {
			t.Fatalf("fired for few users: %+v", m)
		}
	}
	for _, h := range hits {
		if h.ID == adSprayBaseID {
			t.Fatalf("the spray base rule alerted on its own")
		}
	}
	// alice plus user0..user7 is 9 distinct users; user8 (4771) makes ten.
	evs = nil
	for i := 4; i < 8; i++ {
		evs = append(evs, sprayFail("4625", fmt.Sprintf("user%d", i), time.Minute))
	}
	if ms, _ := run(e, evs...); len(ms) != 0 {
		t.Fatalf("fired at 9 users: %+v", ms)
	}
	ms, _ = run(e, sprayFail("4771", "user8", 2*time.Minute))
	if len(ms) != 1 || ms[0].Rule.ID != adSprayID || ms[0].GroupLabel() != "source.ip=10.0.0.70" || ms[0].Level != "medium" {
		t.Fatalf("matches = %+v", ms)
	}
}
