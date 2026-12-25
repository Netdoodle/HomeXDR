// Package core holds the server's business logic shared by the agent API, the console
// API and the syslog listener: ingest and detection, commands, hunts and rule management.
package core

import (
	"context"
	"encoding/json"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/adguard"
	"github.com/Netdoodle/homexdr/server/internal/av"
	"github.com/Netdoodle/homexdr/server/internal/backup"
	"github.com/Netdoodle/homexdr/server/internal/behavior"
	"github.com/Netdoodle/homexdr/server/internal/config"
	"github.com/Netdoodle/homexdr/server/internal/detect"
	"github.com/Netdoodle/homexdr/server/internal/enrich"
	"github.com/Netdoodle/homexdr/server/internal/events"
	"github.com/Netdoodle/homexdr/server/internal/firewalla"
	"github.com/Netdoodle/homexdr/server/internal/intel"
	"github.com/Netdoodle/homexdr/server/internal/notify"
	"github.com/Netdoodle/homexdr/server/internal/pki"
	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/server/internal/triage"
	"github.com/Netdoodle/homexdr/shared/api"
)

// Core wires the server's components together.
type Core struct {
	Cfg       config.Config
	Log       *slog.Logger
	State     *store.Store
	Events    events.Store
	retention retentionState
	PKI       *pki.PKI
	Engine    *detect.Engine
	Rules     *RuleSet
	// RuleRepos downloads and updates rule repositories (rulerepos.go).
	RuleRepos *RuleRepos
	Broker    *Broker
	Syslog    *SyslogStats
	// Release is the signed agent release offered to agents (release.go).
	Release *Release
	// Triage is the AI analyst; new alerts are handed to it (it decides whether to run).
	Triage *triage.Service
	// Intel looks up indicators of compromise in threat intelligence services.
	Intel *intel.Service
	// Enrich answers offline questions about domains, addresses and MAC addresses.
	Enrich enrich.Lookup
	// Suppress decides whether a hit is suppressed (suppressions.go).
	Suppress *Suppressor
	// Maint labels maintenance work: SSH key sessions, container updates (maintenance.go).
	Maint *maintTracker
	// Notify tells the owner about new alerts and sends the daily digest.
	Notify *notify.Service
	// Flow counts NetFlow and IPFIX intake (flowstats.go).
	Flow *FlowStats
	// Refused counts refused connections on the internet agent listener (refused.go).
	Refused *RefusedCounter
	// Inventory keeps track of the devices on the home network (inventory.go).
	Inventory *Inventory
	// Behavior runs the behaviour detectors (feature_network.go).
	Behavior *behavior.Runner
	// AdGuard reads AdGuard Home's query log (feature_network.go).
	AdGuard *adguard.Poller
	// Firewalla reads flows and alarms from Firewalla's MSP API (feature_network.go).
	Firewalla *firewalla.Poller
	// AV is the antivirus (feature_av.go).
	AV *av.Service
	// groups caches the host group tree (groups.go).
	groups groupCache
	// firewall is host firewall control's runtime state (firewall.go).
	firewall firewallRuntime
	// Backup archives events to object storage (feature_backup.go).
	Backup *backup.Service
	// Health is feed health, the offline lists and vulnerability matching.
	Health *Health
}

// New builds a Core and loads rules.
func New(ctx context.Context, cfg config.Config, log *slog.Logger, st *store.Store, ev events.Store, p *pki.PKI) (*Core, error) {
	c := &Core{
		Cfg: cfg, Log: log, State: st, Events: ev, PKI: p,
		Engine: detect.NewEngine(),
		Broker: NewBroker(),
		Syslog: NewSyslogStats(),
		Enrich: enrich.Nop{},
		Flow:   NewFlowStats(),
		// Refused counts handshakes the internet agent listener refused.
		Refused: NewRefusedCounter(),
	}
	c.Release = NewRelease(cfg.DownloadsDir, cfg.SignaturesDir, log)
	if cfg.ReleasesDir != "" {
		c.Release.SetArchive(cfg.ReleasesDir, cfg.ReleasesKeep, c.pinnedVersions)
	}
	c.Triage = triage.New(st, ev, log)
	c.Triage.SetHostFilter(c.aiAutoForHost)
	c.Intel = intel.New(st, ev, log)
	c.Triage.SetIndicatorLookup(c.Intel.ForAI)
	c.Rules = NewRuleSet(c)
	c.RuleRepos = NewRuleRepos(c)
	if err := c.Rules.Reload(ctx); err != nil {
		return nil, err
	}
	c.initRetention(ctx)
	c.initNoise(ctx)
	c.initHealth(ctx)
	c.initNetwork(ctx)
	c.initAV(ctx)
	if err := c.ReloadGroups(ctx); err != nil {
		c.Log.Error("load host groups", "err", err)
	}
	c.initBackup(ctx)
	return c, nil
}

const agentConfigKey = "agent_config"

// AgentConfig returns the current default agent config.
func (c *Core) AgentConfig(ctx context.Context) api.AgentConfig {
	var raw json.RawMessage
	if err := c.State.GetKV(ctx, agentConfigKey, &raw); err != nil {
		return api.DefaultAgentConfig()
	}
	return ParseAgentConfig(raw)
}

// ParseAgentConfig decodes a stored default agent config. A config saved before decoy
// files existed has no "decoys" section: it gets the default (on). One saved before decoy
// paths were configurable has no "decoys.files": it gets the default paths plus its old
// "extra" paths (see api.DecoyConfig.UnmarshalJSON), which also drops the Desktop decoys.
// One saved before Sysmon management existed has no "sysmon" section: it gets the default
// (on), and likewise one without "sensors.applog". Either way it is served with a version one higher than the stored one, so agents
// already running that config pick the change up on their next heartbeat. Saving the
// config stores the new fields, and the version keeps rising from there.
func ParseAgentConfig(raw []byte) api.AgentConfig {
	var cfg api.AgentConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.Version == 0 {
		return api.DefaultAgentConfig()
	}
	var probe struct {
		Decoys *struct {
			Files json.RawMessage `json:"files"`
		} `json:"decoys"`
		Sysmon  json.RawMessage `json:"sysmon"`
		Sensors struct {
			AppLog json.RawMessage `json:"applog"`
		} `json:"sensors"`
	}
	if json.Unmarshal(raw, &probe) == nil {
		bumped := false
		switch {
		case probe.Decoys == nil:
			cfg.Decoys = api.DefaultAgentConfig().Decoys
			bumped = true
		case len(probe.Decoys.Files) == 0 || string(probe.Decoys.Files) == "null":
			bumped = true // UnmarshalJSON filled in the default paths
		}
		if len(probe.Sysmon) == 0 || string(probe.Sysmon) == "null" {
			cfg.Sysmon = api.DefaultAgentConfig().Sysmon
			bumped = true
		}
		if len(probe.Sensors.AppLog) == 0 || string(probe.Sensors.AppLog) == "null" {
			cfg.Sensors.AppLog = api.DefaultAgentConfig().Sensors.AppLog
			// A config saved before the app log also predates the Application channel
			// in the defaults, so nobody removed it on purpose: add it.
			if cfg.Sensors.EventLog.Enabled && !hasChannel(cfg.Sensors.EventLog.Channels, "Application") {
				cfg.Sensors.EventLog.Channels = append(cfg.Sensors.EventLog.Channels, "Application")
			}
			bumped = true
		}
		if bumped {
			cfg.Version++
		}
	}
	return cfg
}

// SetAgentConfig stores a new default agent config, bumping its version.
func (c *Core) SetAgentConfig(ctx context.Context, cfg api.AgentConfig) (api.AgentConfig, error) {
	cur := c.AgentConfig(ctx)
	cfg.Version = cur.Version + 1
	if cfg.HeartbeatIntervalSec < 5 {
		cfg.HeartbeatIntervalSec = 5
	}
	if cfg.Batch.MaxEvents <= 0 {
		cfg.Batch.MaxEvents = 500
	}
	if cfg.Batch.FlushIntervalMs < 100 {
		cfg.Batch.FlushIntervalMs = 100
	}
	if cfg.SpoolMaxBytes <= 0 {
		cfg.SpoolMaxBytes = 512 << 20
	}
	if cfg.Decoys.CheckIntervalSec <= 0 {
		cfg.Decoys.CheckIntervalSec = api.DecoyDefaultIntervalSec
	}
	cfg.Decoys.CheckIntervalSec = max(api.DecoyMinIntervalSec, min(cfg.Decoys.CheckIntervalSec, api.DecoyMaxIntervalSec))
	files, err := api.ValidateDecoyFiles(cfg.Decoys.Files)
	if err != nil {
		return cfg, invalid("%s", err.Error())
	}
	cfg.Decoys.Files = files
	if err := validateAppLog(cfg.Sensors.AppLog); err != nil {
		return cfg, err
	}
	return cfg, c.State.SetKV(ctx, agentConfigKey, cfg)
}

// hasChannel reports whether an Event Log channel is in the list, ignoring case.
func hasChannel(list []string, name string) bool {
	for _, c := range list {
		if strings.EqualFold(strings.TrimSpace(c), name) {
			return true
		}
	}
	return false
}

// The bounds of the app log settings. Names are subsystems ("com.example.app") or
// process names; the agent puts them into a log query.
var appLogName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

const (
	appLogMaxNames     = 64
	appLogMaxPerMinute = 10000
)

func validateAppLog(a api.AppLogConfig) error {
	switch a.Level {
	case "", "fault", "error", "default":
	default:
		return invalid("app log level must be fault, error or default")
	}
	for _, list := range [][]string{a.Subsystems, a.Exclude} {
		if len(list) > appLogMaxNames {
			return invalid("app log: at most %d entries in a list", appLogMaxNames)
		}
		for _, n := range list {
			if !appLogName.MatchString(n) {
				return invalid("app log: %q is not a subsystem or process name (letters, digits, . _ -)", n)
			}
		}
	}
	if a.MaxPerMinute < 0 || a.MaxPerMinute > appLogMaxPerMinute {
		return invalid("app log: max per minute must be 0 to %d", appLogMaxPerMinute)
	}
	return nil
}

// Audit writes an audit record, logging failures.
func (c *Core) Audit(ctx context.Context, user, action, target, details string) {
	if err := c.State.Audit(ctx, user, action, target, details); err != nil {
		c.Log.Error("audit write failed", "err", err, "action", action)
	}
}

// RunMaintenance runs periodic jobs until ctx ends: command expiry, session cleanup and
// event retention (by age and by size).
func (c *Core) RunMaintenance(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	lastPurge, lastTrim, lastDecommission := time.Time{}, time.Time{}, time.Time{}
	for {
		if n, err := c.State.ExpireCommands(ctx); err != nil {
			c.Log.Warn("expire commands", "err", err)
		} else if n > 0 {
			c.Log.Info("expired commands", "count", n)
		}
		if err := c.State.PurgeExpired(ctx); err != nil {
			c.Log.Warn("purge sessions", "err", err)
		}
		// Pick up rule files added or changed in the rules folder without a restart.
		if _, err := c.Rules.ReloadIfChanged(ctx); err != nil {
			c.Log.Warn("reload rules", "err", err)
		}
		if ret := c.Retention(); ret.Days > 0 && time.Since(lastPurge) > 6*time.Hour {
			before := time.Now().AddDate(0, 0, -ret.Days)
			if err := c.Events.Purge(ctx, before); err != nil {
				c.Log.Warn("event retention purge", "err", err)
			}
			lastPurge = time.Now()
		}
		if time.Since(lastDecommission) > time.Hour {
			c.decommissionInactive(ctx)
			lastDecommission = time.Now()
		}
		if c.Retention().MaxBytes > 0 && time.Since(lastTrim) > 10*time.Minute {
			c.trimEvents(ctx)
			lastTrim = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// trimEvents enforces the event store's size cap.
func (c *Core) trimEvents(ctx context.Context) {
	maxBytes := c.Retention().MaxBytes
	cutoff, err := c.Events.TrimToSize(ctx, maxBytes)
	if !cutoff.IsZero() {
		c.Log.Info("event store reached its size cap; removed the oldest events",
			"cap_bytes", maxBytes, "removed_before", cutoff.Format(time.RFC3339))
	}
	if err != nil {
		c.Log.Warn("event retention size cap", "err", err)
	}
}

// Broker wakes long-polling agents when commands are queued for them.
type Broker struct {
	mu      sync.Mutex
	waiters map[string]chan struct{}
}

// NewBroker returns an empty broker.
func NewBroker() *Broker { return &Broker{waiters: map[string]chan struct{}{}} }

// Wait returns a channel that is closed the next time Notify(agentID) is called.
func (b *Broker) Wait(agentID string) <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch, ok := b.waiters[agentID]
	if !ok {
		ch = make(chan struct{})
		b.waiters[agentID] = ch
	}
	return ch
}

// Notify wakes everyone waiting on agentID.
func (b *Broker) Notify(agentID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.waiters[agentID]; ok {
		close(ch)
		delete(b.waiters, agentID)
	}
}

// SyslogStats tracks syslog intake for the integrations page.
type SyslogStats struct {
	Listening atomic.Bool
	Addr      atomic.Value // string
	Received  atomic.Uint64
	Parsed    atomic.Uint64
	Failed    atomic.Uint64
	// Unparsed counts lines with no valid <PRI> header, kept as syslog.unparsed events.
	Unparsed atomic.Uint64

	mu       sync.Mutex
	sources  map[string]*SyslogSource
	bindings map[string]string // sender IP -> parser kind, see syslogbind.go
	zones    map[string]string // sender IP -> IANA time zone, as saved
	locs     map[string]*time.Location
}

// SyslogSource is one device sending syslog.
type SyslogSource struct {
	IP       string    `json:"ip"`
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	LastSeen time.Time `json:"last_seen"`
	Count    uint64    `json:"count"`
	// Parser is the decoder an admin bound this sender to, "" when auto-detected.
	Parser string `json:"parser"`
	// Timezone is the zone an admin said the sender logs in, "" for the server's own.
	Timezone string `json:"timezone"`
	// Recognised and Unrecognised count lines a decoder read and lines kept as plain
	// syslog, since the server started (see syslogdrift.go).
	Recognised   uint64 `json:"recognised"`
	Unrecognised uint64 `json:"unrecognised"`

	drift senderDrift
}

// NewSyslogStats returns empty stats.
func NewSyslogStats() *SyslogStats {
	s := &SyslogStats{sources: map[string]*SyslogSource{}}
	s.Addr.Store("")
	return s
}

// Seen records a message from a source.
func (s *SyslogStats) Seen(ip, name, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src, ok := s.sources[ip]
	if !ok {
		src = &SyslogSource{IP: ip}
		s.sources[ip] = src
	}
	if name != "" {
		src.Name = name
	}
	if kind != "" {
		src.Kind = kind
	}
	src.LastSeen = time.Now().UTC()
	src.Count++
}

// Sources returns a snapshot of known sources.
func (s *SyslogStats) Sources() []SyslogSource {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SyslogSource, 0, len(s.sources))
	for _, src := range s.sources {
		v := *src
		v.Parser = s.bindings[src.IP]
		v.Timezone = s.zones[src.IP]
		out = append(out, v)
	}
	return out
}
