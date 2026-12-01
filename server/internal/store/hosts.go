package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
)

// Host kinds.
const (
	HostEndpoint = "endpoint"
	HostNetwork  = "network"
)

// Online windows: an endpoint is online if it heartbeated recently; a network device if
// it sent a log recently.
const (
	EndpointOnlineWindow = 2 * time.Minute
	NetworkOnlineWindow  = 15 * time.Minute
)

// Host is a host record in API shape.
type Host struct {
	ID           string     `json:"id"`
	Hostname     string     `json:"hostname"`
	Kind         string     `json:"kind"`
	OS           event.OS   `json:"os"`
	Arch         string     `json:"arch,omitempty"`
	IPs          []string   `json:"ips"`
	MACs         []string   `json:"macs,omitempty"`
	AgentVersion string     `json:"agent_version,omitempty"`
	Status       string     `json:"status"`
	Isolated     bool       `json:"isolated"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	EnrolledAt   time.Time  `json:"enrolled_at"`
	Labels       []string   `json:"labels"`
	// GroupID is the host group (store.HostGroup) the host belongs to; "" is the
	// organisation itself (Global).
	GroupID        string             `json:"group_id"`
	Sensors        []api.SensorStatus `json:"sensors,omitempty"`
	QueueEvents    int64              `json:"queue_events,omitempty"`
	AllowedActions []string           `json:"allowed_actions,omitempty"`
	OpenAlerts     int                `json:"open_alerts"`
	BootTime       *time.Time         `json:"boot_time,omitempty"`
	CPUs           int                `json:"cpus,omitempty"`
	MemoryBytes    uint64             `json:"memory_bytes,omitempty"`
	// Roles are server roles the agent detected ("domain_controller", "certificate_authority").
	Roles []string `json:"roles,omitempty"`
	// DCAuditGaps are the audit subcategories a domain controller or CA still lacks.
	DCAuditGaps []api.AuditGap `json:"dc_audit_gaps,omitempty"`
	// DCAuditError is set when the domain controller or CA could not read its audit policy.
	DCAuditError string `json:"dc_audit_error,omitempty"`
	// DCSACLGaps are directory objects whose SACL lacks the auditing the detections need.
	DCSACLGaps []api.SACLGap `json:"dc_sacl_gaps,omitempty"`
	// DCSACLError is set when the domain controller could not read a SACL.
	DCSACLError string `json:"dc_sacl_error,omitempty"`
	// CertExpires is when the agent's client certificate expires (agents renew it).
	CertExpires *time.Time `json:"cert_expires,omitempty"`
	// DecommissionedAt is set while the agent is decommissioned (hidden after being
	// offline too long); it is cleared when the agent reconnects.
	DecommissionedAt *time.Time `json:"decommissioned_at,omitempty"`
	// UpdateNowAt is set when an analyst asked for this agent to update immediately.
	UpdateNowAt *time.Time `json:"update_now_at,omitempty"`
	// UpdateOffered is the agent version last offered, and when.
	UpdateOffered   string     `json:"update_offered,omitempty"`
	UpdateOfferedAt *time.Time `json:"update_offered_at,omitempty"`
	// UpdateError is the agent's last failed update attempt, as it reported.
	UpdateError string `json:"update_error,omitempty"`
	// LastIP is the address the agent last connected from, and LastExternal whether that
	// was through the internet-facing listener.
	LastIP       string `json:"last_ip,omitempty"`
	LastExternal bool   `json:"last_external"`

	Revoked           bool   `json:"-"`
	CertSerial        string `json:"-"`
	PendingCertSerial string `json:"-"`
	SourceIP          string `json:"-"`
	ConfigVer         int64  `json:"-"`
}

const hostCols = `h.id, h.kind, h.hostname, h.info, h.status, h.labels, h.enrolled_at, h.last_seen,
	h.revoked, h.isolated, h.cert_serial, h.source_ip, h.pending_cert_serial, h.cert_expires,
	h.decommissioned_at, h.update_now_at, h.update_offered, h.update_offered_at, h.group_id,
	h.last_ip, h.last_external,
	(SELECT COUNT(*) FROM alerts a WHERE a.host_id = h.id AND a.status IN ('new','in_progress'))`

func scanHost(row interface{ Scan(...any) error }) (*Host, error) {
	var h Host
	var info, status, labels, enrolled string
	var last, certExpires, decommissioned, updateNow, offeredAt sql.NullString
	var revoked, isolated, lastExternal int
	if err := row.Scan(&h.ID, &h.Kind, &h.Hostname, &info, &status, &labels, &enrolled, &last,
		&revoked, &isolated, &h.CertSerial, &h.SourceIP, &h.PendingCertSerial, &certExpires,
		&decommissioned, &updateNow, &h.UpdateOffered, &offeredAt, &h.GroupID, &h.LastIP, &lastExternal, &h.OpenAlerts); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var hi api.HostInfo
	var st api.AgentStatus
	unmarshalJSON(info, &hi)
	unmarshalJSON(status, &st)
	unmarshalJSON(labels, &h.Labels)
	if h.Labels == nil {
		h.Labels = []string{}
	}
	h.OS = hi.OS
	h.Arch = hi.Arch
	h.IPs = hi.IPs
	if h.IPs == nil {
		h.IPs = []string{}
	}
	h.MACs = hi.MACs
	h.BootTime = hi.BootTime
	h.CPUs = hi.CPUs
	h.MemoryBytes = hi.MemoryBytes
	h.Roles = hi.Roles
	h.DCAuditGaps = hi.DCAuditGaps
	h.DCAuditError = hi.DCAuditError
	h.DCSACLGaps = hi.DCSACLGaps
	h.DCSACLError = hi.DCSACLError
	h.AgentVersion = st.Version
	h.Sensors = st.Sensors
	h.QueueEvents = st.QueueEvents
	h.AllowedActions = st.AllowedActions
	h.ConfigVer = st.ConfigVersion
	h.UpdateError = st.UpdateError
	h.EnrolledAt = parseTS(enrolled)
	h.LastSeen = parseNullTS(last)
	h.CertExpires = parseNullTS(certExpires)
	h.DecommissionedAt = parseNullTS(decommissioned)
	h.UpdateNowAt = parseNullTS(updateNow)
	h.UpdateOfferedAt = parseNullTS(offeredAt)
	h.Revoked = revoked != 0
	h.Isolated = isolated != 0
	h.LastExternal = lastExternal != 0
	h.Status = hostStatus(&h)
	return &h, nil
}

func hostStatus(h *Host) string {
	switch {
	case h.Revoked:
		return "revoked"
	case h.DecommissionedAt != nil:
		return "decommissioned"
	case h.Isolated:
		return "isolated"
	}
	window := EndpointOnlineWindow
	if h.Kind == HostNetwork {
		window = NetworkOnlineWindow
	}
	if h.LastSeen != nil && time.Since(*h.LastSeen) < window {
		return "online"
	}
	return "offline"
}

// CreateEndpoint registers a newly enrolled agent.
func (s *Store) CreateEndpoint(ctx context.Context, id string, info api.HostInfo, labels []string, certSerial string) (*Host, error) {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO hosts(id, kind, hostname, platform, info, labels, enrolled_at, last_seen, cert_serial)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		id, HostEndpoint, info.Hostname, info.OS.Platform, mustJSON(info), mustJSON(cleanLabels(labels)), ts(now), ts(now), certSerial)
	if err != nil {
		return nil, err
	}
	return s.GetHost(ctx, id)
}

// GetHost returns a host by ID.
func (s *Store) GetHost(ctx context.Context, id string) (*Host, error) {
	return scanHost(s.db.QueryRowContext(ctx, `SELECT `+hostCols+` FROM hosts h WHERE h.id = ?`, id))
}

// HostFilter selects hosts.
type HostFilter struct {
	Q        string // hostname or IP substring
	Status   string
	Label    string
	Platform string
	Kind     string
	IDs      []string
	Labels   []string // any of
	// GroupIDs: hosts in any of these groups ("" for hosts in no group).
	GroupIDs []string
	// IncludeDecommissioned also returns decommissioned agents (always true when
	// Status is "decommissioned").
	IncludeDecommissioned bool
}

// ListHosts returns hosts matching f, ordered by hostname.
func (s *Store) ListHosts(ctx context.Context, f HostFilter) ([]*Host, error) {
	q := `SELECT ` + hostCols + ` FROM hosts h WHERE 1=1`
	var args []any
	if f.Q != "" {
		q += ` AND (h.hostname LIKE ? ESCAPE '\' OR h.info LIKE ? ESCAPE '\')`
		like := "%" + escapeLike(f.Q) + "%"
		args = append(args, like, like)
	}
	if f.Platform != "" {
		q += ` AND h.platform = ?`
		args = append(args, f.Platform)
	}
	if f.Kind != "" {
		q += ` AND h.kind = ?`
		args = append(args, f.Kind)
	}
	if !f.IncludeDecommissioned && f.Status != "decommissioned" {
		q += ` AND h.decommissioned_at IS NULL`
	}
	if len(f.GroupIDs) > 0 {
		q += ` AND h.group_id IN (` + placeholders(len(f.GroupIDs)) + `)`
		for _, id := range f.GroupIDs {
			args = append(args, id)
		}
	}
	if len(f.IDs) > 0 {
		q += ` AND h.id IN (` + placeholders(len(f.IDs)) + `)`
		for _, id := range f.IDs {
			args = append(args, id)
		}
	}
	q += ` ORDER BY h.hostname COLLATE NOCASE`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Host{}
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		if f.Status != "" && h.Status != f.Status {
			continue
		}
		if f.Label != "" && !containsFold(h.Labels, f.Label) {
			continue
		}
		if len(f.Labels) > 0 && !anyFold(h.Labels, f.Labels) {
			continue
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Heartbeat records host info and agent status, and returns the updated host.
func (s *Store) Heartbeat(ctx context.Context, id string, info api.HostInfo, st api.AgentStatus) (*Host, error) {
	_, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET hostname = ?, platform = ?, info = ?, status = ?, last_seen = ? WHERE id = ?`,
		info.Hostname, info.OS.Platform, mustJSON(info), mustJSON(st), ts(time.Now()), id)
	if err != nil {
		return nil, err
	}
	return s.GetHost(ctx, id)
}

type hostAddr struct {
	ip       string
	external bool
}

// RecordAddress is SetLastAddress for every heartbeat: it writes only when the address or
// the listener differs from what was last recorded for the host (kept in memory; the
// host record read at authentication seeds it after a restart).
func (s *Store) RecordAddress(ctx context.Context, h *Host, ip string, external bool) error {
	cur := hostAddr{ip, external}
	s.addrMu.Lock()
	last, ok := s.addrs[h.ID]
	s.addrMu.Unlock()
	if !ok {
		last = hostAddr{h.LastIP, h.LastExternal}
	}
	if last != cur {
		if err := s.SetLastAddress(ctx, h.ID, ip, external); err != nil {
			return err
		}
	}
	s.addrMu.Lock()
	if s.addrs == nil {
		s.addrs = map[string]hostAddr{}
	}
	s.addrs[h.ID] = cur
	s.addrMu.Unlock()
	return nil
}

// SetLastAddress records the address an agent last connected from and whether it came
// through the internet-facing listener.
func (s *Store) SetLastAddress(ctx context.Context, id, ip string, external bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET last_ip = ?, last_external = ? WHERE id = ?`, ip, boolInt(external), id)
	return err
}

// TouchHost updates last_seen.
func (s *Store) TouchHost(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET last_seen = ? WHERE id = ?`, ts(time.Now()), id)
	return err
}

// cleanLabels trims labels and drops empty, overlong and case-insensitive duplicates.
func cleanLabels(labels []string) []string {
	clean := []string{}
	for _, l := range labels {
		l = strings.TrimSpace(l)
		if l != "" && len(l) <= 64 && !containsFold(clean, l) {
			clean = append(clean, l)
		}
	}
	return clean
}

// SetLabels replaces a host's labels.
func (s *Store) SetLabels(ctx context.Context, id string, labels []string) (*Host, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE hosts SET labels = ? WHERE id = ?`, mustJSON(cleanLabels(labels)), id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetHost(ctx, id)
}

// SetIsolated records whether a host is network-isolated.
func (s *Store) SetIsolated(ctx context.Context, id string, isolated bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET isolated = ? WHERE id = ?`, boolInt(isolated), id)
	return err
}

// RevokeHost marks a host revoked; its certificate is no longer accepted.
func (s *Store) RevokeHost(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE hosts SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE commands SET status = 'expired' WHERE host_id = ? AND status = 'queued'`, id)
	return err
}

// MaxNewNetworkHostsPerHour limits how many network devices log and flow sources can add.
const MaxNewNetworkHostsPerHour = 25

// ErrTooManyNewHosts means the limit was reached; the source's events are dropped until
// the hour has passed.
var ErrTooManyNewHosts = errors.New("too many new network devices in the last hour")

// EnsureNetworkHost returns the network-device host for a syslog source IP, creating it
// on first sight, and refreshes last_seen.
func (s *Store) EnsureNetworkHost(ctx context.Context, sourceIP, name, vendor string) (*Host, error) {
	h, err := scanHost(s.db.QueryRowContext(ctx,
		`SELECT `+hostCols+` FROM hosts h WHERE h.kind = 'network' AND h.source_ip = ?`, sourceIP))
	if err == nil {
		// The name comes from the message, which any sender can write (and over UDP from a
		// made-up address), so it only names a host still known by its address: it never
		// renames a device that has a name.
		if name != "" && name != h.Hostname && h.Hostname == sourceIP {
			_, _ = s.db.ExecContext(ctx, `UPDATE hosts SET hostname = ? WHERE id = ?`, name, h.ID)
			h.Hostname = name
		}
		return h, s.TouchHost(ctx, h.ID)
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	// Syslog and flows arrive over UDP, where the sender's address can be made up: without
	// a limit, one sender could fill the console with devices.
	var recent int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE kind = 'network' AND enrolled_at > ?`,
		ts(time.Now().Add(-time.Hour))).Scan(&recent); err != nil {
		return nil, err
	}
	if recent >= MaxNewNetworkHostsPerHour {
		return nil, ErrTooManyNewHosts
	}
	if name == "" {
		name = sourceIP
	}
	info := api.HostInfo{Hostname: name, OS: event.OS{Platform: "network", Name: vendor}, IPs: []string{sourceIP}}
	id := event.NewID()
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO hosts(id, kind, hostname, platform, info, labels, enrolled_at, last_seen, source_ip)
		 VALUES(?,?,?,?,?,?,?,?,?)`,
		id, HostNetwork, name, "network", mustJSON(info), `[]`, ts(now), ts(now), sourceIP)
	if err != nil {
		return nil, err
	}
	return s.GetHost(ctx, id)
}

// HostCounts returns total, online and isolated endpoint+network host counts.
func (s *Store) HostCounts(ctx context.Context) (total, online, isolated int, err error) {
	hosts, err := s.ListHosts(ctx, HostFilter{})
	if err != nil {
		return 0, 0, 0, err
	}
	for _, h := range hosts {
		if h.Revoked {
			continue
		}
		total++
		switch h.Status {
		case "online":
			online++
		case "isolated":
			isolated++
			if h.LastSeen != nil && time.Since(*h.LastSeen) < EndpointOnlineWindow {
				online++
			}
		}
	}
	return total, online, isolated, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func anyFold(have, want []string) bool {
	for _, w := range want {
		if containsFold(have, w) {
			return true
		}
	}
	return false
}

// --- agent certificates ---

// SetPendingCert records a renewed certificate's serial. Until the agent first uses it,
// both the current and the pending certificate are accepted, so an agent that never
// received or saved the new certificate is not locked out.
func (s *Store) SetPendingCert(ctx context.Context, id, serial string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET pending_cert_serial = ? WHERE id = ?`, serial, id)
	return err
}

// UseCert makes serial the host's certificate (promoting a pending one) and records its
// expiry. The previous certificate stops being accepted.
func (s *Store) UseCert(ctx context.Context, id, serial string, expires time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE hosts SET cert_serial = ?, pending_cert_serial = '', cert_expires = ? WHERE id = ?`,
		serial, ts(expires), id)
	return err
}

// --- decommissioning ---

// DecommissionHost hides an endpoint agent: it leaves host lists, counts and hunts until
// it reconnects. Its data is kept. ErrNotFound for unknown, revoked or non-agent hosts.
func (s *Store) DecommissionHost(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE hosts SET decommissioned_at = ?
		WHERE id = ? AND kind = ? AND revoked = 0 AND decommissioned_at IS NULL`, ts(time.Now()), id, HostEndpoint)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// RecommissionHost restores a decommissioned agent. It reports whether it was decommissioned.
func (s *Store) RecommissionHost(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE hosts SET decommissioned_at = NULL WHERE id = ? AND decommissioned_at IS NOT NULL`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DecommissionInactive decommissions endpoint agents last seen before t and returns them.
func (s *Store) DecommissionInactive(ctx context.Context, before time.Time) ([]*Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hostCols+` FROM hosts h
		WHERE h.kind = ? AND h.revoked = 0 AND h.decommissioned_at IS NULL AND h.last_seen < ?`, HostEndpoint, ts(before))
	if err != nil {
		return nil, err
	}
	var stale []*Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		stale = append(stale, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []*Host
	for _, h := range stale {
		if err := s.DecommissionHost(ctx, h.ID); err == nil {
			out = append(out, h)
		} else if !errors.Is(err, ErrNotFound) {
			return out, err
		}
	}
	return out, nil
}

// --- updates ---

// RequestUpdateNow asks for an agent to update as soon as it next checks in, outside the
// maintenance window and staged rollout. A zero time clears the request.
func (s *Store) RequestUpdateNow(ctx context.Context, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE hosts SET update_now_at = ? WHERE id = ? AND kind = ?`, nullTS(&at), id, HostEndpoint)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// NoteUpdateOffer records the version offered to an agent (when it changes).
func (s *Store) NoteUpdateOffer(ctx context.Context, id, version string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hosts SET update_offered = ?, update_offered_at = ?
		WHERE id = ? AND update_offered != ?`, version, ts(time.Now()), id, version)
	return err
}
