package detect

import (
	"testing"

	"github.com/Netdoodle/homexdr/shared/event"
)

func TestDocHostRoles(t *testing.T) {
	d := NewDoc(&event.Event{Host: event.Host{Name: "dc01", Roles: []string{"certificate_authority", "domain_controller"}}})
	v, ok := d.Get("host.roles")
	if !ok || len(v) != 2 {
		t.Fatalf("host.roles = %v, %v", v, ok)
	}
	if _, ok := NewDoc(&event.Event{Host: event.Host{Name: "pc"}}).Get("host.roles"); ok {
		t.Error("host without roles should not have host.roles")
	}
}

func TestSigmaHostRoles(t *testing.T) {
	const y = `title: roles
id: 11111111-2222-3333-4444-555555555555
detection:
  a:
    host.roles: domain_controller
  b:
    host.roles|contains: authority
  condition: a or b
`
	r, err := ParseRule([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine()
	e.SetRules([]*Rule{r})
	for _, c := range []struct {
		roles []string
		want  bool
	}{
		{[]string{"domain_controller"}, true},
		{[]string{"other", "domain_controller"}, true},
		{[]string{"certificate_authority"}, true},
		{[]string{"file_server"}, false},
		{nil, false},
	} {
		ev := &event.Event{Host: event.Host{Name: "h", Roles: c.roles}, Event: event.Meta{Kind: "event"}}
		if got := len(e.Evaluate(ev)) > 0; got != c.want {
			t.Errorf("roles %v: fired=%v want %v", c.roles, got, c.want)
		}
	}
}
