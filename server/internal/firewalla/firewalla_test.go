package firewalla

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/event"
)

const testToken = "msp-token-do-not-leak"

// The example objects below are the ones in Firewalla's API docs (docs.firewalla.net),
// with documentation addresses.
const docBox = `{"gid":"00000000-0000-0000-0000-000000000000","model":"gold","name":"My Firewalla","mode":"router","online":true,"version":"1.975","license":"00000000-1111-1111-1111-000000000000","publicIP":"203.0.113.9","location":"Los Angeles, US","lastSeen":1648632679.193,"group":null,"deviceCount":11,"ruleCount":34,"alarmCount":89}`

const docFlow = `{"ts":1647550615.011,"gid":"00000000-0000-0000-0000-000000000000","protocol":"tcp","direction":"outbound","block":false,"download":1000,"upload":500,"duration":0.77,"category":"shopping","count":1,"region":"CN","device":{"id":"AA:BB:CC:DD:EE:FF","ip":"192.168.1.110","name":"My iPhone","port":"55664"},"network":{"id":"99285a11-aaaa-bbbb-cccc-510596edaaaa","name":"Home Office"},"group":{"id":"2","name":"Mobile"},"source":{"id":"AA:BB:CC:DD:EE:FF","ip":"192.168.1.110","name":"My iPhone"},"destination":{"id":"firewalla.com","ip":"198.51.100.32","name":"firewalla.com"}}`

const docAlarm = `{"aid":1,"type":5,"message":"Found a new device iPhone connected to your network.","ts":1664522841.895,"gid":"00000000-0000-0000-0000-000000000000"}`

// fakeMSP serves /v2/boxes, /v2/flows and /v2/alarms like the MSP API: newest first,
// a ts:<from>-<to> range in query, base64 next_cursor, null on the last page.
type fakeMSP struct {
	mu       sync.Mutex
	flows    []map[string]any // any order; served newest first
	alarms   []map[string]any
	calls    map[string]int
	queries  []string
	failNext int // status to answer the next search with
}

func newFake() *fakeMSP { return &fakeMSP{calls: map[string]int{}} }

func (f *fakeMSP) addFlow(ts float64, mut func(m map[string]any)) {
	var m map[string]any
	_ = json.Unmarshal([]byte(docFlow), &m)
	m["ts"] = ts
	if mut != nil {
		mut(m)
	}
	f.mu.Lock()
	f.flows = append(f.flows, m)
	f.mu.Unlock()
}

func (f *fakeMSP) addAlarm(ts float64, aid, typ int, mut func(m map[string]any)) {
	var m map[string]any
	_ = json.Unmarshal([]byte(docAlarm), &m)
	m["ts"], m["aid"], m["type"] = ts, aid, typ
	if mut != nil {
		mut(m)
	}
	f.mu.Lock()
	f.alarms = append(f.alarms, m)
	f.mu.Unlock()
}

func parseRange(q string) (from, to float64, ok bool) {
	q = strings.TrimPrefix(q, "ts:")
	a, b, found := strings.Cut(q, "-")
	if !found {
		return 0, 0, false
	}
	x, err1 := strconv.ParseFloat(a, 64)
	y, err2 := strconv.ParseFloat(b, 64)
	return x, y, err1 == nil && err2 == nil
}

func (f *fakeMSP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Token "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"Permission Denied"}`))
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[r.URL.Path]++
	var items []map[string]any
	switch r.URL.Path {
	case "/v2/boxes":
		_, _ = w.Write([]byte("[" + docBox + "]"))
		return
	case "/v2/flows":
		items = f.flows
	case "/v2/alarms":
		items = f.alarms
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if f.failNext != 0 {
		w.WriteHeader(f.failNext)
		f.failNext = 0
		return
	}
	q := r.URL.Query()
	f.queries = append(f.queries, q.Get("query"))
	from, to, ranged := parseRange(q.Get("query"))
	sel := []map[string]any{}
	for _, it := range items {
		ts := it["ts"].(float64)
		if ranged && (ts < from || ts > to) {
			continue
		}
		sel = append(sel, it)
	}
	// newest first, stable
	for i := 1; i < len(sel); i++ {
		for j := i; j > 0 && sel[j]["ts"].(float64) > sel[j-1]["ts"].(float64); j-- {
			sel[j], sel[j-1] = sel[j-1], sel[j]
		}
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	off := 0
	if c := q.Get("cursor"); c != "" {
		b, _ := base64.StdEncoding.DecodeString(c)
		off, _ = strconv.Atoi(string(b))
	}
	end := min(off+limit, len(sel))
	if off > len(sel) {
		off = len(sel)
	}
	var next any
	if end < len(sel) {
		next = base64.StdEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"count": end - off, "results": sel[off:end], "next_cursor": next})
}

type harness struct {
	p    *Poller
	fake *fakeMSP
	mu   sync.Mutex
	got  []*event.Event
	gids []string
	boxN []string
	now  time.Time
}

func (h *harness) events() []*event.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*event.Event(nil), h.got...)
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h := &harness{fake: newFake(), now: time.Unix(1700000000, 0).UTC()}
	srv := httptest.NewTLSServer(h.fake)
	t.Cleanup(srv.Close)
	h.p = New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), func(_ context.Context, gid string, box *Box, evs []*event.Event) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.got = append(h.got, evs...)
		h.gids = append(h.gids, gid)
		if box != nil {
			h.boxN = append(h.boxN, box.Name)
		}
		return nil
	})
	h.p.now = func() time.Time { return h.now }
	h.p.newClient = func(set Settings) (*Client, error) {
		if _, err := ParseURL(set.URL); err != nil {
			return nil, err
		}
		u, _ := url.Parse(srv.URL)
		return newClient(u, set.Token, srv.Client()), nil
	}
	if err := h.p.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.p.Save(context.Background(), Input{Settings: Settings{Enabled: true, URL: "https://mydomain.firewalla.net", Token: testToken}}); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) poll(t *testing.T) pollResult {
	t.Helper()
	res, err := h.p.poll(context.Background(), h.p.settings())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func ts(t time.Time) float64 { return float64(t.UnixMilli()) / 1000 }

func TestFirstPollStartsFromNow(t *testing.T) {
	h := newHarness(t)
	h.fake.addFlow(ts(h.now.Add(-time.Hour)), nil)
	h.fake.addAlarm(ts(h.now.Add(-time.Hour)), 1, 1, nil)
	res := h.poll(t)
	if res.flows+res.alarms != 0 || len(h.events()) != 0 {
		t.Fatalf("first poll imported history: %+v", res)
	}
	if res.since.IsZero() {
		t.Fatal("since not set")
	}
	if got := res.boxes; len(got) != 1 || got[0] != "My Firewalla" {
		t.Fatalf("boxes = %v", got)
	}
}

func TestPollsNewFlowsAndAlarmsOnce(t *testing.T) {
	h := newHarness(t)
	h.poll(t) // cursor = now
	start := h.now
	h.now = h.now.Add(time.Minute)
	h.fake.addFlow(ts(start.Add(-time.Second)), nil) // older than the cursor: skipped
	h.fake.addFlow(ts(start.Add(10*time.Second)), nil)
	h.fake.addFlow(ts(start.Add(20*time.Second)), func(m map[string]any) {
		m["block"], m["blockType"] = true, "ip"
		delete(m, "download")
		delete(m, "upload")
	})
	h.fake.addAlarm(ts(start.Add(15*time.Second)), 7, 1, func(m map[string]any) {
		m["message"] = "Suspicious activity from 192.168.1.110"
		m["direction"] = "outbound"
		m["device"] = map[string]any{"id": "AA:BB:CC:DD:EE:FF", "ip": "192.168.1.110", "name": "My iPhone"}
		m["remote"] = map[string]any{"ip": "198.51.100.66", "domain": "bad.example.com", "region": "RU", "port": 4444}
	})
	h.fake.addAlarm(ts(start.Add(16*time.Second)), 8, 5, nil)
	res := h.poll(t)
	if res.flows != 2 || res.alarms != 2 {
		t.Fatalf("got flows=%d alarms=%d", res.flows, res.alarms)
	}
	evs := h.events()
	// Flows come oldest first.
	if evs[0].Event.Action != "pass" || evs[1].Event.Action != "block" {
		t.Fatalf("flow order/actions: %s %s", evs[0].Event.Action, evs[1].Event.Action)
	}
	if h.boxN[0] != "My Firewalla" || h.gids[0] != "00000000-0000-0000-0000-000000000000" {
		t.Fatalf("box = %v %v", h.boxN, h.gids)
	}
	// A second poll with nothing new reads nothing.
	if res := h.poll(t); res.flows+res.alarms != 0 {
		t.Fatalf("repeat poll re-read: %+v", res)
	}
	for _, q := range h.fake.queries {
		if !strings.HasPrefix(q, "ts:") {
			t.Fatalf("search without a ts range: %q", q)
		}
	}
}

func TestSameInstantNotRepeatedButNewOneRead(t *testing.T) {
	h := newHarness(t)
	h.poll(t)
	at := ts(h.now.Add(5 * time.Second))
	h.now = h.now.Add(time.Minute)
	h.fake.addFlow(at, nil)
	if res := h.poll(t); res.flows != 1 {
		t.Fatalf("flows = %d", res.flows)
	}
	// Another flow at exactly the cursor's instant, from another device.
	h.fake.addFlow(at, func(m map[string]any) {
		m["device"] = map[string]any{"id": "11:22:33:44:55:66", "ip": "192.168.1.111", "name": "Laptop"}
		m["source"] = map[string]any{"id": "11:22:33:44:55:66", "ip": "192.168.1.111", "name": "Laptop"}
	})
	if res := h.poll(t); res.flows != 1 {
		t.Fatalf("second flow at the same instant: flows = %d", res.flows)
	}
	if res := h.poll(t); res.flows != 0 {
		t.Fatalf("re-read: %d", res.flows)
	}
}

func TestPagingAndResumeAfterRestart(t *testing.T) {
	h := newHarness(t)
	h.poll(t)
	base := h.now
	h.now = h.now.Add(time.Hour)
	for i := 0; i < 1200; i++ { // three pages of 500
		h.fake.addFlow(ts(base.Add(time.Duration(i+1)*time.Second)), nil)
	}
	res := h.poll(t)
	if res.flows != 1200 || res.behind {
		t.Fatalf("flows = %d behind = %v", res.flows, res.behind)
	}
	evs := h.events()
	for i := 1; i < len(evs); i++ {
		if evs[i].Timestamp.Before(evs[i-1].Timestamp) {
			t.Fatal("not stored oldest first")
		}
	}
	// A new poller on the same store resumes from the saved cursor.
	p2 := New(h.p.st, h.p.log, h.p.ingest)
	p2.newClient, p2.now = h.p.newClient, h.p.now
	if err := p2.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.fake.addFlow(ts(base.Add(1300*time.Second)), nil)
	res2, err := p2.poll(context.Background(), p2.settings())
	if err != nil {
		t.Fatal(err)
	}
	if res2.flows != 1 {
		t.Fatalf("after restart flows = %d", res2.flows)
	}
}

func TestFallsBehind(t *testing.T) {
	h := newHarness(t)
	h.poll(t)
	base := h.now
	h.now = h.now.Add(24 * time.Hour)
	n := pageSize*maxPages + 10
	for i := 0; i < n; i++ {
		h.fake.addFlow(ts(base.Add(time.Duration(i+1)*time.Second)), nil)
	}
	res := h.poll(t)
	if !res.behind || res.flows != pageSize*maxPages {
		t.Fatalf("behind = %v flows = %d", res.behind, res.flows)
	}
	if res := h.poll(t); res.flows != 0 {
		t.Fatalf("skipped burst re-read: %d", res.flows)
	}
}

func TestBadTokenAndErrors(t *testing.T) {
	h := newHarness(t)
	set := h.p.settings()
	set.Token = "wrong"
	_, err := h.p.poll(context.Background(), set)
	if err != ErrAuth {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatal("token in error")
	}
	res, err := h.p.Test(context.Background(), Input{Settings: Settings{URL: "https://mydomain.firewalla.net", Token: "wrong"}})
	if err != nil || res.OK || !strings.Contains(res.Message, "refused") {
		t.Fatalf("test with a bad token: %+v %v", res, err)
	}
	res, err = h.p.Test(context.Background(), Input{})
	if err != nil || !res.OK || len(res.Boxes) != 1 {
		t.Fatalf("test with the saved token: %+v %v", res, err)
	}
	h.poll(t)
	h.now = h.now.Add(time.Minute)
	h.fake.mu.Lock()
	h.fake.failNext = http.StatusTooManyRequests
	h.fake.mu.Unlock()
	h.fake.addFlow(ts(h.now.Add(-30*time.Second)), nil)
	if _, err := h.p.poll(context.Background(), h.p.settings()); err == nil || !strings.Contains(err.Error(), "rate limiting") {
		t.Fatalf("429: %v", err)
	}
	if res := h.poll(t); res.flows != 1 {
		t.Fatalf("after a failed poll the flow should still be read: %d", res.flows)
	}
}

func TestSettingsValidation(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	cases := []struct {
		in   Input
		want string
	}{
		{Input{Settings: Settings{Enabled: true, URL: "http://mydomain.firewalla.net", Token: "x"}}, "https://"},
		{Input{Settings: Settings{Enabled: true, URL: "https://evil.example.com", Token: "x"}}, "firewalla.net"},
		{Input{Settings: Settings{Enabled: true, URL: "https://firewalla.net.evil.example", Token: "x"}}, "firewalla.net"},
		{Input{Settings: Settings{Enabled: true, URL: "https://mydomain.firewalla.net:8443", Token: "x"}}, "port"},
		{Input{Settings: Settings{Enabled: true, URL: "https://other.firewalla.net"}}, "token again"},
		{Input{Settings: Settings{Enabled: true, URL: "https://mydomain.firewalla.net", IntervalSec: 5}}, "30 to 3600"},
		{Input{Settings: Settings{Enabled: true, URL: "https://mydomain.firewalla.net", SkipFlows: true, SkipAlarms: true}}, "flows, alarms"},
		{Input{Settings: Settings{Enabled: true, URL: "https://mydomain.firewalla.net"}, ClearToken: true}, "enter a Firewalla"},
	}
	for _, c := range cases {
		_, err := h.p.Save(ctx, c.in)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: err = %v, want %q", c.in, err, c.want)
		}
	}
	// The saved token is kept for the same address and never returned.
	v, err := h.p.Save(ctx, Input{Settings: Settings{Enabled: true, URL: "https://mydomain.firewalla.net/api/"}})
	if err != nil || !v.TokenSet {
		t.Fatalf("keep token: %+v %v", v, err)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), testToken) {
		t.Fatal("view leaks the token")
	}
}

func TestFlowMapping(t *testing.T) {
	var f Flow
	if err := json.Unmarshal([]byte(docFlow), &f); err != nil {
		t.Fatal(err)
	}
	var box Box
	_ = json.Unmarshal([]byte(docBox), &box)
	ev := f.Event(&box)
	if ev == nil {
		t.Fatal("nil event")
	}
	if ev.Event.Module != event.ModuleFirewall || ev.Event.Dataset != DatasetFlow || ev.Event.Action != "pass" {
		t.Fatalf("meta = %+v", ev.Event)
	}
	if ev.Source.IP != "192.168.1.110" || ev.Source.Port != 55664 || ev.Source.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("source = %+v", ev.Source)
	}
	if ev.Destination.IP != "198.51.100.32" || ev.Destination.Domain != "firewalla.com" {
		t.Fatalf("destination = %+v", ev.Destination)
	}
	if ev.Network.Direction != event.DirectionOutbound || ev.Network.Transport != "tcp" || ev.Network.Bytes != 1500 {
		t.Fatalf("network = %+v", ev.Network)
	}
	if ev.Source.Bytes != 500 || ev.Destination.Bytes != 1000 {
		t.Fatalf("bytes src=%d dst=%d", ev.Source.Bytes, ev.Destination.Bytes)
	}
	if ev.Observer.Vendor != Vendor || ev.Observer.Hostname != "My Firewalla" || ev.Observer.Product != "Firewalla gold" {
		t.Fatalf("observer = %+v", ev.Observer)
	}
	if !ev.Timestamp.Equal(time.UnixMilli(1647550615011)) {
		t.Fatalf("ts = %v", ev.Timestamp)
	}
	if ev.Data["category"] != "shopping" || ev.Data["country"] != "CN" || ev.Data["network"] != "Home Office" || ev.Data["device_name"] != "My iPhone" {
		t.Fatalf("data = %v", ev.Data)
	}
	if ev.Event.Duration != int64(0.77*float64(time.Second)) {
		t.Fatalf("duration = %d", ev.Event.Duration)
	}
	if ev.Network.CommunityID == "" {
		t.Fatal("no community id")
	}

	// Inbound, blocked, without source/destination objects.
	f2 := Flow{TS: 1, Protocol: "udp", Direction: "inbound", Block: true, BlockType: "ip",
		Device: &Host{ID: "AA:BB:CC:DD:EE:FF", IP: "192.168.1.5"}}
	if f2.Event(nil) != nil {
		t.Fatal("inbound flow without a remote address should be dropped")
	}
	f2.Source = &Host{IP: "203.0.113.50", ID: "203.0.113.50"}
	ev2 := f2.Event(nil)
	if ev2 == nil || ev2.Event.Action != "block" || ev2.Source.IP != "203.0.113.50" || ev2.Destination.IP != "192.168.1.5" ||
		ev2.Network.Direction != event.DirectionInbound || ev2.Data["block_type"] != "ip" || ev2.Observer.Hostname != "" {
		t.Fatalf("inbound blocked: %+v", ev2)
	}
	// Unusable addresses are dropped.
	f3 := Flow{TS: 1, Direction: "outbound", Device: &Host{IP: "not-an-ip"}, Destination: &Host{IP: "198.51.100.1"}}
	if f3.Event(nil) != nil {
		t.Fatal("bad address kept")
	}
}

func TestAlarmMapping(t *testing.T) {
	var a Alarm
	if err := json.Unmarshal([]byte(docAlarm), &a); err != nil {
		t.Fatal(err)
	}
	ev := a.Event(nil)
	if ev.Event.Kind != event.KindEvent || ev.Rule != nil || ev.Data["alarm_name"] != "New Device" || ev.Data["alarm_id"] != "1" {
		t.Fatalf("new device alarm: %+v %v", ev.Event, ev.Data)
	}
	if ev.Message != "Found a new device iPhone connected to your network." {
		t.Fatalf("message = %q", ev.Message)
	}
	for typ, wantSev := range map[int]int{1: 75, 2: 50, 14: 50, 16: 50} {
		b := Alarm{TS: 1, GID: "g", AID: "9", Type: typ, Direction: "inbound", Protocol: "TCP",
			Device: &AlarmDevice{ID: "AA:BB:CC:DD:EE:FF", IP: "192.168.1.5", Name: "nas"},
			Remote: &Remote{IP: "203.0.113.7", Domain: "Scanner.Example.net", Port: 22}}
		ev := b.Event(nil)
		if ev.Event.Kind != event.KindAlert || ev.Event.Severity != wantSev || ev.Rule == nil || ev.Rule.ID != RulePrefix+strconv.Itoa(typ) {
			t.Fatalf("type %d: %+v rule=%+v", typ, ev.Event, ev.Rule)
		}
		if ev.Source.IP != "203.0.113.7" || ev.Source.Domain != "scanner.example.net" || ev.Destination.MAC != "aa:bb:cc:dd:ee:ff" || ev.Network.Transport != "tcp" {
			t.Fatalf("type %d endpoints: src=%+v dst=%+v", typ, ev.Source, ev.Destination)
		}
	}
	for typ := 3; typ <= 15; typ++ {
		if typ == 14 {
			continue
		}
		if ev := (&Alarm{Type: typ}).Event(nil); ev.Event.Kind != event.KindEvent {
			t.Fatalf("type %d should not be an alert", typ)
		}
	}
	// Unknown types and odd id encodings do not break decoding.
	var u Alarm
	if err := json.Unmarshal([]byte(`{"aid":"abc","type":99,"ts":1.5,"gid":"g","remote":{"port":"8080"}}`), &u); err != nil {
		t.Fatal(err)
	}
	if ev := u.Event(nil); ev.Data["alarm_name"] != "Alarm type 99" || ev.Destination == nil || ev.Destination.Port != 8080 {
		t.Fatalf("unknown alarm: %+v", ev)
	}
}

func TestParseURL(t *testing.T) {
	for _, ok := range []string{"https://mydomain.firewalla.net", "https://firewalla.net/api", "https://MyDomain.Firewalla.net/"} {
		if _, err := ParseURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "mydomain.firewalla.net", "https://x.firewalla.net/v2/flows", "https://u:p@x.firewalla.net", "https://x.firewalla.net?a=1", "https://notfirewalla.net"} {
		if _, err := ParseURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
