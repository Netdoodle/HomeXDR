package firewalla

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/event"
)

const (
	settingsKey = "firewalla_settings"
	stateKey    = "firewalla_state"

	defaultInterval = 60
	pageSize        = 500
	// maxPages bounds one poll per stream. Beyond it HomeXDR has fallen behind and skips
	// the older part of the burst rather than reading it late.
	maxPages   = 20
	ingestSize = 500
)

// Settings is the stored configuration. Token is write-only: it is never returned.
type Settings struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`
	Token       string `json:"token,omitempty"`
	IntervalSec int    `json:"interval_sec"`
	// SkipFlows and SkipAlarms turn off one of the two streams (both are read by default).
	SkipFlows  bool `json:"skip_flows,omitempty"`
	SkipAlarms bool `json:"skip_alarms,omitempty"`
}

// Input is a settings update from the console. An empty Token keeps the stored one
// unless ClearToken is set.
type Input struct {
	Settings
	ClearToken bool `json:"clear_token,omitempty"`
}

// View is the settings as the console sees them, with the poller's status.
type View struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`
	TokenSet    bool   `json:"token_set"`
	IntervalSec int    `json:"interval_sec"`
	SkipFlows   bool   `json:"skip_flows"`
	SkipAlarms  bool   `json:"skip_alarms"`
	Status      Stats  `json:"status"`
}

// Stats is how polling is going.
type Stats struct {
	State       string     `json:"state"` // off, waiting, ok, error
	LastPoll    *time.Time `json:"last_poll,omitempty"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	Boxes       []string   `json:"boxes,omitempty"`
	Flows       int64      `json:"flows"`  // flows stored since the server started
	Alarms      int64      `json:"alarms"` // alarms stored since the server started
	LastBatch   int        `json:"last_batch"`
	FellBehind  int64      `json:"fell_behind"`
	Since       *time.Time `json:"since,omitempty"`
}

// stream is where one endpoint's reading resumes. Cursor is the newest ts read, in
// milliseconds; Seen are the keys read at exactly that instant.
type stream struct {
	Cursor int64    `json:"cursor"`
	Seen   []string `json:"seen,omitempty"`
}

// state is kept across restarts.
type state struct {
	Flows  stream `json:"flows"`
	Alarms stream `json:"alarms"`
	// Since is when importing started; older history is not imported.
	Since time.Time `json:"since"`
}

// Ingest stores a batch of events from one box (gid; box is nil when the account no
// longer lists it).
type Ingest func(ctx context.Context, gid string, box *Box, evs []*event.Event) error

// Poller reads new flows and alarms on a timer.
type Poller struct {
	st     *store.Store
	log    *slog.Logger
	ingest Ingest
	// newClient builds the API client; tests point it at a fake server.
	newClient func(Settings) (*Client, error)
	now       func() time.Time

	mu    sync.Mutex
	set   Settings
	stats Stats
	wake  chan struct{}
}

// New returns a poller. Call Load before Run.
func New(st *store.Store, log *slog.Logger, ingest Ingest) *Poller {
	return &Poller{st: st, log: log, ingest: ingest, newClient: NewClient, now: time.Now, wake: make(chan struct{}, 1)}
}

// Load reads the stored settings.
func (p *Poller) Load(ctx context.Context) error {
	set := Settings{IntervalSec: defaultInterval}
	if err := p.st.GetKV(ctx, settingsKey, &set); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	p.mu.Lock()
	p.set = set
	p.mu.Unlock()
	return nil
}

func (p *Poller) settings() Settings {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.set
}

// View returns the settings without the token, and the status.
func (p *Poller) View() View {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.stats
	if !p.set.Enabled {
		st.State = "off"
	} else if st.State == "" {
		st.State = "waiting"
	}
	return View{
		Enabled: p.set.Enabled, URL: p.set.URL, TokenSet: p.set.Token != "", IntervalSec: p.set.IntervalSec,
		SkipFlows: p.set.SkipFlows, SkipAlarms: p.set.SkipAlarms, Status: st,
	}
}

// InputError is a settings mistake to show the owner.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

func sameHost(a, b string) bool {
	ua, errA := ParseURL(a)
	ub, errB := ParseURL(b)
	return errA == nil && errB == nil && strings.EqualFold(ua.Host, ub.Host)
}

// merge applies an input to the stored settings and validates the result.
func (p *Poller) merge(in Input) (Settings, error) {
	cur := p.settings()
	set := in.Settings
	set.URL = strings.TrimSpace(set.URL)
	set.Token = strings.TrimSpace(set.Token)
	switch {
	case in.ClearToken:
		set.Token = ""
	case set.Token == "":
		// The token is never sent to a different address than the one it was saved for.
		if cur.Token != "" && set.URL != "" && !sameHost(cur.URL, set.URL) {
			return set, &InputError{"the address changed, so enter the API token again"}
		}
		set.Token = cur.Token
	}
	if set.IntervalSec == 0 {
		set.IntervalSec = defaultInterval
	}
	if set.IntervalSec < 30 || set.IntervalSec > 3600 {
		return set, &InputError{"check every 30 to 3600 seconds"}
	}
	if set.URL == "" && !set.Enabled {
		return set, nil
	}
	u, err := ParseURL(set.URL)
	if err != nil {
		return set, &InputError{err.Error()}
	}
	set.URL = u.String()
	if set.Enabled && set.Token == "" {
		return set, &InputError{"enter a Firewalla MSP API token"}
	}
	if set.Enabled && set.SkipFlows && set.SkipAlarms {
		return set, &InputError{"read flows, alarms or both"}
	}
	return set, nil
}

// Save stores new settings. Changing the address starts reading afresh from now.
func (p *Poller) Save(ctx context.Context, in Input) (View, error) {
	set, err := p.merge(in)
	if err != nil {
		return View{}, err
	}
	cur := p.settings()
	if err := p.st.SetKV(ctx, settingsKey, set); err != nil {
		return View{}, err
	}
	if !sameHost(set.URL, cur.URL) {
		if err := p.st.SetKV(ctx, stateKey, state{}); err != nil {
			return View{}, err
		}
	}
	p.mu.Lock()
	p.set = set
	p.stats = Stats{}
	p.mu.Unlock()
	p.poke()
	return p.View(), nil
}

// TestResult is the outcome of a connection test.
type TestResult struct {
	OK      bool     `json:"ok"`
	Message string   `json:"message"`
	Boxes   []string `json:"boxes,omitempty"`
}

// Test tries the given settings (the stored token when none is given) without saving.
func (p *Poller) Test(ctx context.Context, in Input) (TestResult, error) {
	if strings.TrimSpace(in.URL) == "" {
		in.Settings = p.settings()
	}
	in.Enabled = true
	if in.SkipFlows && in.SkipAlarms {
		in.SkipFlows, in.SkipAlarms = false, false
	}
	set, err := p.merge(in)
	if err != nil {
		return TestResult{}, err
	}
	c, err := p.newClient(set)
	if err != nil {
		return TestResult{}, &InputError{err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	boxes, err := c.Boxes(ctx)
	if err != nil {
		return TestResult{Message: err.Error()}, nil
	}
	names := boxNames(boxes)
	msg := fmt.Sprintf("Connected to Firewalla MSP: %d box(es)", len(boxes))
	if len(names) > 0 {
		msg += " (" + strings.Join(names, ", ") + ")"
	}
	msg += "."
	if !set.SkipFlows {
		if _, err := c.Flows(ctx, "", "", 1); err != nil {
			return TestResult{Message: msg + " Reading flows failed: " + err.Error(), Boxes: names}, nil
		}
	}
	if !set.SkipAlarms {
		if _, err := c.Alarms(ctx, "", "", 1); err != nil {
			return TestResult{Message: msg + " Reading alarms failed: " + err.Error(), Boxes: names}, nil
		}
	}
	if len(boxes) == 0 {
		msg += " The account has no boxes yet, so there is nothing to read."
	} else {
		msg += " Flows and alarms are readable."
	}
	return TestResult{OK: true, Message: msg, Boxes: names}, nil
}

func boxNames(boxes []Box) []string {
	var out []string
	for _, b := range boxes {
		n := b.Name
		if n == "" {
			n = b.GID
		}
		if !b.Online {
			n += " (offline)"
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (p *Poller) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Run polls until ctx ends.
func (p *Poller) Run(ctx context.Context) {
	for {
		set := p.settings()
		wait := time.Duration(set.IntervalSec) * time.Second
		if set.Enabled {
			p.pollOnce(ctx, set)
		} else {
			wait = time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-time.After(wait):
		}
	}
}

func (p *Poller) pollOnce(ctx context.Context, set Settings) {
	now := p.now().UTC()
	res, err := p.poll(ctx, set)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.set != set {
		return // settings changed meanwhile; the next poll reports
	}
	p.stats.LastPoll = &now
	if res.behind {
		p.stats.FellBehind++
	}
	if !res.since.IsZero() {
		p.stats.Since = &res.since
	}
	if res.boxes != nil {
		p.stats.Boxes = res.boxes
	}
	p.stats.Flows += int64(res.flows)
	p.stats.Alarms += int64(res.alarms)
	if err != nil {
		if p.stats.State != "error" || p.stats.LastError != err.Error() {
			p.log.Warn("firewalla: poll failed", "err", err)
		}
		p.stats.State, p.stats.LastError = "error", err.Error()
		return
	}
	p.stats.State, p.stats.LastError = "ok", ""
	p.stats.LastSuccess = &now
	p.stats.LastBatch = res.flows + res.alarms
}

type pollResult struct {
	flows, alarms int
	behind        bool
	since         time.Time
	boxes         []string
}

// poll reads everything newer than each stream's cursor and stores it.
func (p *Poller) poll(ctx context.Context, set Settings) (res pollResult, err error) {
	c, err := p.newClient(set)
	if err != nil {
		return res, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	boxes, err := c.Boxes(ctx)
	if err != nil {
		return res, err
	}
	res.boxes = boxNames(boxes)
	byGID := make(map[string]*Box, len(boxes))
	for i := range boxes {
		byGID[boxes[i].GID] = &boxes[i]
	}

	var stt state
	if err := p.st.GetKV(ctx, stateKey, &stt); err != nil && !errors.Is(err, store.ErrNotFound) {
		return res, err
	}
	nowMS := p.now().UnixMilli()
	if stt.Since.IsZero() {
		// First poll: start from now; older history is not imported.
		stt = state{Flows: stream{Cursor: nowMS}, Alarms: stream{Cursor: nowMS}, Since: p.now().UTC()}
		res.since = stt.Since
		return res, p.st.SetKV(ctx, stateKey, stt)
	}
	res.since = stt.Since
	save := func() error { return p.st.SetKV(ctx, stateKey, stt) }

	if !set.SkipFlows {
		n, behind, err := readStream(ctx, p, &stt.Flows, nowMS, save,
			func(q, cur string) ([]Flow, *string, error) {
				pg, err := c.Flows(ctx, q, cur, pageSize)
				if err != nil {
					return nil, nil, err
				}
				return pg.Results, pg.NextCursor, nil
			},
			func(f *Flow) (int64, string, string) { return tsMS(f.TS), f.key(), f.GID },
			func(f *Flow) *event.Event { return f.Event(byGID[f.GID]) },
			byGID)
		res.flows, res.behind = n, behind
		if err != nil {
			return res, fmt.Errorf("flows: %w", err)
		}
	}
	if !set.SkipAlarms {
		n, behind, err := readStream(ctx, p, &stt.Alarms, nowMS, save,
			func(q, cur string) ([]Alarm, *string, error) {
				pg, err := c.Alarms(ctx, q, cur, pageSize)
				if err != nil {
					return nil, nil, err
				}
				return pg.Results, pg.NextCursor, nil
			},
			func(a *Alarm) (int64, string, string) { return tsMS(a.TS), a.key(), a.GID },
			func(a *Alarm) *event.Event { return a.Event(byGID[a.GID]) },
			byGID)
		res.alarms = n
		res.behind = res.behind || behind
		if err != nil {
			return res, fmt.Errorf("alarms: %w", err)
		}
	}
	return res, nil
}

func tsMS(ts float64) int64 { return int64(math.Round(ts * 1000)) }

func msQuery(ms int64) string { return fmt.Sprintf("%d.%03d", ms/1000, ms%1000) }

// readStream pages one endpoint from its cursor to now, newest first, and stores what
// is new oldest first, saving the cursor after each stored chunk so a failure part-way
// resumes where it stopped.
func readStream[T any](ctx context.Context, p *Poller, s *stream, nowMS int64, save func() error,
	fetch func(query, cursor string) ([]T, *string, error),
	meta func(*T) (ms int64, key, gid string),
	toEvent func(*T) *event.Event,
	boxes map[string]*Box,
) (n int, behind bool, err error) {
	seen := make(map[string]bool, len(s.Seen))
	for _, k := range s.Seen {
		seen[k] = true
	}
	// A minute of slack past now covers a box clock slightly ahead of this server's.
	query := "ts:" + msQuery(s.Cursor) + "-" + msQuery(nowMS+60_000)
	var fresh []T
	got := map[string]bool{}
	cursor, reached := "", false
	for page := 0; page < maxPages && !reached; page++ {
		items, next, err := fetch(query, cursor)
		if err != nil {
			return 0, false, err
		}
		for i := range items {
			ms, key, _ := meta(&items[i])
			if ms < s.Cursor || (ms == s.Cursor && seen[key]) {
				continue
			}
			if !got[key] {
				got[key] = true
				fresh = append(fresh, items[i])
			}
		}
		if next == nil || *next == "" || len(items) == 0 {
			reached = true
		} else {
			cursor = *next
		}
	}
	if !reached {
		p.log.Warn("firewalla: more new entries than one poll reads; older ones skipped", "read", len(fresh))
	}
	if len(fresh) == 0 {
		return 0, !reached, nil
	}
	// Oldest first.
	sort.SliceStable(fresh, func(i, j int) bool {
		a, _, _ := meta(&fresh[i])
		b, _, _ := meta(&fresh[j])
		return a < b
	})
	for start := 0; start < len(fresh); start += ingestSize {
		chunk := fresh[start:min(start+ingestSize, len(fresh))]
		byBox := map[string][]*event.Event{}
		var order []string
		for i := range chunk {
			_, _, gid := meta(&chunk[i])
			if ev := toEvent(&chunk[i]); ev != nil {
				if _, ok := byBox[gid]; !ok {
					order = append(order, gid)
				}
				byBox[gid] = append(byBox[gid], ev)
			}
		}
		for _, gid := range order {
			if err := p.ingest(ctx, gid, boxes[gid], byBox[gid]); err != nil {
				return n, !reached, err
			}
			n += len(byBox[gid])
		}
		lastMS, _, _ := meta(&chunk[len(chunk)-1])
		if lastMS != s.Cursor {
			s.Cursor, s.Seen = lastMS, nil
		}
		for i := range chunk {
			if ms, key, _ := meta(&chunk[i]); ms == s.Cursor {
				s.Seen = append(s.Seen, key)
			}
		}
		if err := save(); err != nil {
			return n, !reached, err
		}
	}
	return n, !reached, nil
}
