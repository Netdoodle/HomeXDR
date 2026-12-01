package core

import (
	"context"
	"strings"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/detect"
	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/communityid"
	"github.com/Netdoodle/homexdr/shared/event"
)

// maxClockSkew is how far in the future an event timestamp may be before it is clamped.
const maxClockSkew = 5 * time.Minute

// Ingest normalizes events from a host, stores them, then runs detection. It returns an
// error only if storing fails, so the sender can retry.
func (c *Core) Ingest(ctx context.Context, host *store.Host, evs []*event.Event) error {
	if len(evs) == 0 {
		return nil
	}
	now := time.Now().UTC()
	for _, e := range evs {
		c.normalize(e, host, now)
	}
	if err := c.Events.Insert(ctx, evs); err != nil {
		return err
	}
	for _, e := range evs {
		c.detect(ctx, e)
	}
	// Firewalla alarms become alerts, but only from a box the MSP poller filed them
	// under: no syslog sender or agent can name such a host.
	if strings.HasPrefix(host.SourceIP, firewallaHostPrefix) {
		for _, e := range evs {
			c.raiseFirewallaAlarm(ctx, e)
		}
	}
	c.observeHealth(ctx, host, evs)
	c.observeNetwork(ctx, host, evs)
	c.observeAV(host, evs)
	c.observeDefender(ctx, host, evs)
	return nil
}

func (c *Core) normalize(e *event.Event, h *store.Host, now time.Time) {
	if e.ID == "" || len(e.ID) > 64 {
		e.ID = event.NewID()
	}
	if e.Timestamp.IsZero() || e.Timestamp.After(now.Add(maxClockSkew)) {
		e.Timestamp = now
	}
	e.Timestamp = e.Timestamp.UTC()
	e.Agent.ID = h.ID
	if h.Kind == store.HostNetwork {
		e.Agent.Type = event.AgentTypeSyslog
	} else {
		e.Agent.Type = event.AgentTypeEndpoint
	}
	os := h.OS
	e.Host.ID = h.ID
	e.Host.Name = h.Hostname
	e.Host.OS = &os
	if len(e.Host.IP) == 0 {
		e.Host.IP = h.IPs
	}
	if e.Host.Arch == "" {
		e.Host.Arch = h.Arch
	}
	// Roles come only from the host record, never from the event, so an agent cannot
	// claim a role (and the rules scoped to it) through event data.
	e.Host.Roles = append([]string(nil), h.Roles...)
	e.Event.Ingested = &now
	if e.Event.Kind == "" {
		e.Event.Kind = event.KindEvent
	}
	if e.Network != nil && e.Network.CommunityID == "" && e.Source != nil && e.Destination != nil {
		e.Network.CommunityID = communityid.ComputeStrings(
			e.Source.IP, e.Destination.IP, e.Network.Transport, e.Source.Port, e.Destination.Port)
	}
	if c.Maint != nil {
		c.Maint.label(e, h.ID, now)
	}
}

func (c *Core) detect(ctx context.Context, e *event.Event) {
	// A Defender detection folds with HomeXDR's antivirus alert for the same file, and
	// detections of different files on one host stay apart.
	link := defenderLinkKey(e)
	res := c.Engine.Detect(e)
	for _, r := range res.Rules {
		in := store.AlertInput{
			Rule: store.AlertRule{
				ID: r.ID, Title: r.Title, Description: r.Description, Level: r.Level,
				Tags: r.Tags, References: r.References, FalsePositives: r.FalsePositives,
			},
			Mitre:    toStoreMitre(detect.MitreFromTags(r.Tags)),
			Severity: r.Level,
			Event:    e,
		}
		if link != "" {
			in.LinkKey, in.LinkSource, in.DedupEntity = link, linkSourceDefender, link
		}
		c.recordAlert(ctx, in)
	}
	for i := range res.Correlations {
		c.recordAlert(ctx, correlationAlert(&res.Correlations[i], e))
	}
	// IDS alerts (Suricata) become alerts directly.
	if e.Event.Kind == event.KindAlert && e.Rule != nil && e.Event.Module == event.ModuleSuricata {
		sev := store.SevLow
		switch {
		case e.Event.Severity >= 73:
			sev = store.SevHigh
		case e.Event.Severity >= 47:
			sev = store.SevMedium
		}
		tags := []string{"suricata"}
		if e.Rule.Category != "" {
			tags = append(tags, strings.ToLower(strings.ReplaceAll(e.Rule.Category, " ", "_")))
		}
		c.recordAlert(ctx, store.AlertInput{
			Rule: store.AlertRule{
				ID: "suricata:" + e.Rule.ID, Title: e.Rule.Name, Description: e.Rule.Category,
				Level: sev, Tags: tags,
			},
			Severity: sev,
			Event:    e,
		})
	}
}

func (c *Core) recordAlert(ctx context.Context, in store.AlertInput) {
	in.Suppression = c.Suppress.Check(ctx, in)
	a, isNew, err := c.State.RecordAlert(ctx, in)
	if err != nil {
		c.Log.Error("record alert", "err", err, "rule", in.Rule.ID)
		return
	}
	if sup := in.Suppression; sup != nil {
		if err := c.State.RecordSuppressionHit(ctx, sup.ID, sup.Overridden); err != nil {
			c.Log.Warn("count suppression hit", "err", err, "suppression", sup.ID)
		}
		if !sup.Overridden {
			return // never sent to the AI analyst or notifications
		}
		if isNew {
			c.Log.Warn("suppression overridden: alert kept", "alert", a.ID, "rule", in.Rule.ID, "suppression", sup.ID, "why", sup.Why)
			c.Audit(ctx, "system", "suppression.override", sup.ID, "alert "+a.ID+" kept: "+sup.Why)
		}
	}
	if isNew {
		c.Log.Info("alert", "id", a.ID, "rule", in.Rule.Title, "severity", a.Severity, "host", a.Hostname)
		c.Triage.AlertCreated(ctx, a)
		// Only an outbox write. The agent hanging up must not lose the notification.
		c.Notify.AlertCreated(context.WithoutCancel(ctx), a)
	}
}

// correlationAlert turns a met correlation or threshold rule into an alert on the event
// that completed it. The summary (count, window, group) leads the description, and each
// group gets its own alert.
func correlationAlert(m *detect.CorrelationMatch, e *event.Event) store.AlertInput {
	r := m.Rule
	desc := m.Summary
	if d := strings.TrimSpace(r.Description); d != "" {
		desc += "\n\n" + d
	}
	entity := "correlation"
	if g := m.GroupLabel(); g != "" {
		entity += "|" + g
	}
	return store.AlertInput{
		Rule: store.AlertRule{
			ID: r.ID, Title: r.Title, Description: desc, Level: m.Level,
			Tags: r.Tags, References: r.References, FalsePositives: r.FalsePositives,
		},
		Mitre:       toStoreMitre(detect.MitreFromTags(r.Tags)),
		Severity:    m.Level,
		Event:       e,
		DedupEntity: entity,
	}
}

func toStoreMitre(m []detect.Mitre) []store.Mitre {
	out := make([]store.Mitre, len(m))
	for i, v := range m {
		out[i] = store.Mitre{Tactic: v.Tactic, TechniqueID: v.TechniqueID, Technique: v.Technique}
	}
	return out
}
