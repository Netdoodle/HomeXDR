// Package api defines the wire protocol between HomeXDR agents and the server.
// See docs/protocol.md for the full description; this file is the source of truth for
// the JSON shapes.
package api

import (
	"encoding/json"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

// ProtocolVersion is sent by agents in the X-HomeXDR-Protocol header.
const ProtocolVersion = "1"

// Agent API paths, served on the agent listener (default :8443, TLS).
// Everything except PathEnroll requires a client certificate issued at enrollment.
const (
	PathEnroll = "/v1/enroll"
	// PathRenew issues a new client certificate. It is authenticated with the current
	// certificate, which may have expired: any agent that is not revoked can renew.
	PathRenew     = "/v1/renew"
	PathHeartbeat = "/v1/heartbeat"
	PathEvents    = "/v1/events"
	// PathCommands is long-polled: GET /v1/commands?wait=<seconds> returns 200 with
	// []SignedCommand when commands are pending, or 204 after the wait expires.
	PathCommands = "/v1/commands"
	// Formatted with the command ID.
	PathCommandResultFmt = "/v1/commands/%s/result"
	PathCommandRowsFmt   = "/v1/commands/%s/rows"   // gzip NDJSON of artifact rows (map[string]any)
	PathCommandUploadFmt = "/v1/commands/%s/upload" // raw file body; ?name=<original path>
)

// Header names.
const (
	HeaderProtocol = "X-HomeXDR-Protocol"
	HeaderAgentID  = "X-HomeXDR-Agent" // informational; identity comes from the client cert
)

// Limits.
const (
	MaxEventBatchBytes = 8 << 20 // uncompressed NDJSON per POST /v1/events
	MaxRowsBatchBytes  = 8 << 20
	DefaultLongPoll    = 30 * time.Second
)

// EnrollRequest is POSTed to PathEnroll. The agent generates an ECDSA P-256 key, keeps
// the private key on disk, and sends a CSR. The server ignores the CSR subject and issues
// a certificate whose CommonName is the new agent ID.
//
// The server's TLS handshake presents [server cert, CA cert]. Before enrolling, the agent
// checks that SHA-256 of the CA certificate's DER equals the --ca-pin value and that the
// server cert chains to it with the ServerAuth key usage. Hostname matching is not
// required: the private, pinned CA only ever issues one server certificate.
type EnrollRequest struct {
	Token        string   `json:"token"`
	CSRPEM       string   `json:"csr_pem"`
	AgentVersion string   `json:"agent_version"`
	Host         HostInfo `json:"host"`
	// Labels are added to the token's labels.
	Labels []string `json:"labels,omitempty"`
}

// EnrollResponse is returned on successful enrollment.
type EnrollResponse struct {
	AgentID string `json:"agent_id"`
	CertPEM string `json:"cert_pem"` // client certificate, CN = AgentID
	CAPEM   string `json:"ca_pem"`   // CA that signs both server and client certs
	// CommandKey is the server's Ed25519 public key (base64 std encoding). The agent pins
	// it and rejects any command whose signature does not verify.
	CommandKey string      `json:"command_key"`
	Config     AgentConfig `json:"config"`
}

// HostInfo describes the machine an agent runs on.
type HostInfo struct {
	Hostname    string     `json:"hostname"`
	FQDN        string     `json:"fqdn,omitempty"`
	MachineID   string     `json:"machine_id,omitempty"` // /etc/machine-id, MachineGuid, IOPlatformUUID
	OS          event.OS   `json:"os"`
	Arch        string     `json:"arch"` // amd64, arm64
	IPs         []string   `json:"ips,omitempty"`
	MACs        []string   `json:"macs,omitempty"`
	BootTime    *time.Time `json:"boot_time,omitempty"`
	Timezone    string     `json:"timezone,omitempty"`
	CPUs        int        `json:"cpus,omitempty"`
	MemoryBytes uint64     `json:"memory_bytes,omitempty"`
	Container   bool       `json:"container,omitempty"` // agent runs inside a container
	// Roles lists server roles the agent detected; see the HostRole* constants.
	Roles []string `json:"roles,omitempty"`
	// DCAuditGaps lists the audit policy subcategories (and, on a certificate authority,
	// the CA audit filter) a domain controller or CA still needs turned on. Only those
	// roles report it; empty means no gaps (or neither role).
	DCAuditGaps []AuditGap `json:"dc_audit_gaps,omitempty"`
	// DCAuditError is set when a domain controller or CA could not read its audit
	// policy, so an empty DCAuditGaps is not mistaken for "no gaps".
	DCAuditError string `json:"dc_audit_error,omitempty"`
	// DCSACLGaps lists directory objects whose SACL lacks the auditing the 4662 and 5136
	// detections need. Only domain controllers report it.
	DCSACLGaps []SACLGap `json:"dc_sacl_gaps,omitempty"`
	// DCSACLError is set when a domain controller could not read a SACL, so an empty
	// DCSACLGaps is not mistaken for "no gaps".
	DCSACLError string `json:"dc_sacl_error,omitempty"`
}

// Host roles reported in HostInfo.Roles.
const (
	// HostRoleDomainController marks a Windows host running the Active Directory
	// Domain Services service (NTDS).
	HostRoleDomainController = "domain_controller"
	// HostRoleCertificateAuthority marks a Windows host running Active Directory
	// Certificate Services (the CertSvc service).
	HostRoleCertificateAuthority = "certificate_authority"
)

// SACLGap is a directory object whose SACL has no success audit entry for Everyone or
// Authenticated Users, so the events HomeXDR's detections rely on are never written.
type SACLGap struct {
	Object string `json:"object"` // "Domain root"
	DN     string `json:"dn"`
	Needed string `json:"needed"` // short description of the auditing to add
}

// AuditGap is one advanced audit policy subcategory that lacks auditing HomeXDR's
// directory and Kerberos detections need. HomeXDR only reports it and never changes
// audit policy.
type AuditGap struct {
	Subcategory string `json:"subcategory"` // "Directory Service Changes"
	GUID        string `json:"guid"`        // "{0CCE923C-69AE-11D9-BED3-505054503030}"
	Wanted      string `json:"wanted"`      // "success", "failure" or "success and failure"
	Current     string `json:"current"`     // "none", "success", "failure" or "success and failure"
}

// Heartbeat is POSTed to PathHeartbeat every AgentConfig.HeartbeatIntervalSec.
type Heartbeat struct {
	Host   HostInfo    `json:"host"`
	Status AgentStatus `json:"status"`
}

// AgentStatus reports agent health.
type AgentStatus struct {
	Version       string         `json:"version"`
	StartedAt     time.Time      `json:"started_at"`
	ConfigVersion int64          `json:"config_version"`
	QueueEvents   int64          `json:"queue_events"` // events spooled on disk, not yet sent
	QueueBytes    int64          `json:"queue_bytes"`
	EventsSent    uint64         `json:"events_sent"`
	EventsDropped uint64         `json:"events_dropped"`
	Isolated      bool           `json:"isolated"`
	Sensors       []SensorStatus `json:"sensors,omitempty"`
	// AllowedActions is the agent's local policy (command types it will execute).
	AllowedActions []string `json:"allowed_actions,omitempty"`
	// AutoUpdate reports whether the local config lets the agent install updates.
	AutoUpdate bool `json:"auto_update,omitempty"`
	// UpdateError is the last failed update attempt, cleared when one succeeds.
	UpdateError string `json:"update_error,omitempty"`
}

// Sensor states.
const (
	SensorRunning  = "running"
	SensorDegraded = "degraded" // running with reduced fidelity (e.g. fallback mode)
	SensorFailed   = "failed"
	SensorDisabled = "disabled"
)

// SensorStatus reports one sensor.
type SensorStatus struct {
	Name  string `json:"name"`  // "process", "network", "file", ...
	Impl  string `json:"impl"`  // event.Module* value of the active implementation
	State string `json:"state"` // Sensor* constant
	Error string `json:"error,omitempty"`
	// Message is a short, informational note about a healthy sensor ("3 decoy files").
	Message string `json:"message,omitempty"`
	Events  uint64 `json:"events"`
}

// HeartbeatResponse is the server's reply to a heartbeat.
type HeartbeatResponse struct {
	ServerTime time.Time `json:"server_time"`
	// Config is set when the server has a config newer than Status.ConfigVersion.
	Config          *AgentConfig `json:"config,omitempty"`
	CommandsPending bool         `json:"commands_pending"`
	// Update is set when the server offers a signed agent release with a different
	// version (see release.go). Agents act on it only if their local config allows it.
	Update *AgentUpdate `json:"update,omitempty"`
	// DecoysEnabled is whether decoy files are on for this host: AgentConfig.Decoys.Enabled
	// unless the host's group (or its parent group) overrides it. Sent with every
	// heartbeat; an agent uses Config.Decoys.Enabled when it is missing (older servers).
	DecoysEnabled *bool `json:"decoys_enabled,omitempty"`
	// SysmonEnabled is whether Windows agents set up Sysmon for cross-process events:
	// AgentConfig.Sysmon.Enabled unless the host's group (or its parent group) overrides
	// it. Sent with every heartbeat like DecoysEnabled; see docs/sysmon.md.
	SysmonEnabled *bool `json:"sysmon_enabled,omitempty"`
}

// EventsResponse is the reply to POST /v1/events (body: gzip NDJSON of event.Event,
// Content-Encoding: gzip, Content-Type: application/x-ndjson).
type EventsResponse struct {
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
}

// AgentConfig is centrally managed by the server (per agent, falling back to the default
// config). It never controls which response actions run; that is local policy.
type AgentConfig struct {
	Version              int64         `json:"version"`
	HeartbeatIntervalSec int           `json:"heartbeat_interval_sec"`
	InventoryIntervalSec int           `json:"inventory_interval_sec"`
	Batch                BatchConfig   `json:"batch"`
	Sensors              SensorsConfig `json:"sensors"`
	FIM                  FIMConfig     `json:"fim"`
	Decoys               DecoyConfig   `json:"decoys"`
	Sysmon               SysmonConfig  `json:"sysmon"`
	Logs                 []LogSource   `json:"logs,omitempty"`
	Filters              []EventFilter `json:"filters,omitempty"`
	SpoolMaxBytes        int64         `json:"spool_max_bytes"`
}

// BatchConfig controls event batching.
type BatchConfig struct {
	MaxEvents       int `json:"max_events"`
	FlushIntervalMs int `json:"flush_interval_ms"`
}

// SensorsConfig toggles telemetry sensors.
type SensorsConfig struct {
	Process  ProcessSensorConfig `json:"process"`
	Network  ToggleConfig        `json:"network"`
	File     FileSensorConfig    `json:"file"`
	Registry ToggleConfig        `json:"registry"` // Windows only
	DNS      ToggleConfig        `json:"dns"`
	Library  ToggleConfig        `json:"library"`  // image/DLL loads, noisy
	Auth     ToggleConfig        `json:"auth"`     // logons, sudo, ssh
	EventLog EventLogConfig      `json:"eventlog"` // Windows only
	AppLog   AppLogConfig        `json:"applog"`   // macOS unified log; Windows uses the Application channel
}

// AppLogConfig forwards application log messages: the unified log on macOS.
type AppLogConfig struct {
	Enabled      bool     `json:"enabled"`
	Level        string   `json:"level,omitempty"`          // "fault", "error" (default), "default"
	Subsystems   []string `json:"subsystems,omitempty"`     // only these subsystems; empty = all
	Exclude      []string `json:"exclude,omitempty"`        // subsystems or process names to skip
	MaxPerMinute int      `json:"max_per_minute,omitempty"` // 0 = 600
}

// ToggleConfig is a sensor with only an on/off switch.
type ToggleConfig struct {
	Enabled bool `json:"enabled"`
}

// ProcessSensorConfig configures process telemetry.
type ProcessSensorConfig struct {
	Enabled         bool `json:"enabled"`
	HashExecutables bool `json:"hash_executables"`
}

// FileSensorConfig configures real-time file telemetry.
type FileSensorConfig struct {
	Enabled bool     `json:"enabled"`
	Paths   []string `json:"paths,omitempty"`   // empty = platform defaults
	Exclude []string `json:"exclude,omitempty"` // glob patterns
}

// EventLogConfig lists Windows Event Log channels to subscribe to.
type EventLogConfig struct {
	Enabled  bool     `json:"enabled"`
	Channels []string `json:"channels,omitempty"`
}

// FIMConfig configures periodic file integrity monitoring.
type FIMConfig struct {
	Enabled     bool     `json:"enabled"`
	Paths       []string `json:"paths,omitempty"`
	Exclude     []string `json:"exclude,omitempty"`
	IntervalSec int      `json:"interval_sec"`
	MaxFileSize int64    `json:"max_file_size"` // files larger than this are not hashed
}

// SysmonConfig controls Sysmon management on Windows agents (docs/sysmon.md). When it is
// on, an agent turns on the Windows Sysmon feature where Windows has one, installs Sysmon
// and applies HomeXDR's configuration (process start and exit, remote threads, process
// access, process tampering), unless Sysmon already has rules someone else wrote. Off
// undoes only what HomeXDR changed. Other platforms ignore it.
type SysmonConfig struct {
	Enabled bool `json:"enabled"`
}

// LogSource is a log file the agent tails and forwards.
type LogSource struct {
	Path    string `json:"path"`              // may contain globs
	Format  string `json:"format,omitempty"`  // raw (default), json, syslog
	Dataset string `json:"dataset,omitempty"` // event.dataset to stamp
}

// EventFilter drops matching events on the agent before they are spooled.
type EventFilter struct {
	Category string `json:"category,omitempty"` // only events with this category; "" = any
	Field    string `json:"field"`              // dotted ECS path, e.g. "process.executable"
	Op       string `json:"op"`                 // equals, prefix, suffix, contains (case-insensitive)
	Value    string `json:"value"`
}

// DefaultAgentConfig is the configuration a freshly enrolled agent receives.
func DefaultAgentConfig() AgentConfig {
	return AgentConfig{
		// Raise Version whenever these defaults change, so agents running on the
		// default (no config saved on the server) pick the change up. 2: OpenSSH channel.
		// 3: decoy files. 4: configurable decoy paths, no Desktop decoys. 5: Sysmon.
		// 6: Application channel, app log.
		Version:              6,
		HeartbeatIntervalSec: 30,
		InventoryIntervalSec: 6 * 3600,
		Batch:                BatchConfig{MaxEvents: 500, FlushIntervalMs: 2000},
		Sensors: SensorsConfig{
			Process:  ProcessSensorConfig{Enabled: true, HashExecutables: true},
			Network:  ToggleConfig{Enabled: true},
			File:     FileSensorConfig{Enabled: true},
			Registry: ToggleConfig{Enabled: true},
			DNS:      ToggleConfig{Enabled: true},
			Library:  ToggleConfig{Enabled: false},
			Auth:     ToggleConfig{Enabled: true},
			EventLog: EventLogConfig{Enabled: true, Channels: []string{
				"Security",
				"System",
				"Application",
				"Microsoft-Windows-Sysmon/Operational",
				"Microsoft-Windows-PowerShell/Operational",
				"Windows PowerShell",
				"Microsoft-Windows-Windows Defender/Operational",
				"Microsoft-Windows-TaskScheduler/Operational",
				"Microsoft-Windows-WMI-Activity/Operational",
				"Microsoft-Windows-Bits-Client/Operational",
				"Microsoft-Windows-CodeIntegrity/Operational",
				"OpenSSH/Operational",
			}},
			AppLog: AppLogConfig{Enabled: true, Level: "error", MaxPerMinute: 300}, // ~270 distinct a minute on a busy Mac
		},
		FIM: FIMConfig{
			Enabled:     true,
			IntervalSec: 3600,
			MaxFileSize: 64 << 20,
		},
		Decoys:        DecoyConfig{Enabled: true, CheckIntervalSec: DecoyDefaultIntervalSec, Files: DefaultDecoyFiles()},
		Sysmon:        SysmonConfig{Enabled: true},
		SpoolMaxBytes: 512 << 20,
	}
}

// Command types. Agents advertise the subset their local policy allows in
// AgentStatus.AllowedActions; the server must not queue others.
const (
	CmdProcessKill    = "process.kill"
	CmdHostIsolate    = "host.isolate"
	CmdHostRelease    = "host.release"
	CmdFileQuarantine = "file.quarantine"
	CmdFileRestore    = "file.restore"
	CmdFileGet        = "file.get"
	CmdFileHash       = "file.hash"
	CmdArtifact       = "artifact.collect"
	// CmdDefender drives Microsoft Defender Antivirus on Windows (DefenderParams): a
	// fixed set of operations, not a way to run commands.
	CmdDefender = "defender.action"
	// CmdAppControl applies HomeXDR's Windows App Control (WDAC) block list
	// (AppControlParams): an "allow everything, deny these files" policy, or removes it.
	CmdAppControl = "appcontrol.apply"
)

// App Control modes (AppControlParams.Mode).
const (
	AppControlOff     = "off"     // no HomeXDR policy: remove it if present
	AppControlAudit   = "audit"   // the policy only logs what it would block (CodeIntegrity event 3076)
	AppControlEnforce = "enforce" // Windows refuses to run the listed files (event 3077)
)

// AppControlPolicyID is the fixed ID of HomeXDR's App Control policy, so each update
// replaces the previous one and removal finds it.
const AppControlPolicyID = "{E4AB46CA-CD05-4CB9-8AEB-D62DFD1225F2}"

// AppControlMaxRules caps the files in one policy.
const AppControlMaxRules = 10000

// AppControlParams for CmdAppControl.
type AppControlParams struct {
	Mode string `json:"mode"`
	// Version identifies the rule set; the agent reports it back once applied.
	Version string           `json:"version"`
	Rules   []AppControlRule `json:"rules,omitempty"`
}

// AppControlRule denies one file by its Authenticode hashes (lower-case hex).
type AppControlRule struct {
	Name   string `json:"name,omitempty"` // shown in the policy and in CodeIntegrity events
	SHA256 string `json:"sha256"`         // Authenticode SHA-256
	SHA1   string `json:"sha1,omitempty"` // Authenticode SHA-1
}

// AppControlResult is the output of CmdAppControl.
type AppControlResult struct {
	Mode    string `json:"mode"`
	Version string `json:"version"`
	Rules   int    `json:"rules"`
	Message string `json:"message"`
}

// Defender operations (DefenderParams.Action).
const (
	DefenderStatus        = "status"         // protection state and the threats Defender knows
	DefenderScan          = "scan"           // ScanType quick or full (started, runs on its own), or path (waits for the result)
	DefenderUpdate        = "update"         // signature update now
	DefenderRemoveThreats = "remove_threats" // clean every active threat
	DefenderAllowThreat   = "allow_threat"   // ThreatID: allow it (false positive) and restore it from quarantine
	DefenderBlockThreat   = "block_threat"   // ThreatID: undo an allow, quarantine it again when found
)

// DefenderParams for CmdDefender.
type DefenderParams struct {
	Action   string `json:"action"`
	ScanType string `json:"scan_type,omitempty"` // quick | full | path
	Path     string `json:"path,omitempty"`      // for scan_type path
	ThreatID int64  `json:"threat_id,omitempty"` // Defender's threat ID, from detection events ("Threat ID")
}

// DefenderResult is the output of CmdDefender.
type DefenderResult struct {
	Message string `json:"message"`
	// Found is set by a path scan: true when Defender found a threat in it.
	Found   *bool                `json:"found,omitempty"`
	Status  *DefenderStatusInfo  `json:"status,omitempty"`
	Threats []DefenderThreatInfo `json:"threats,omitempty"`
}

// DefenderStatusInfo is a subset of Get-MpComputerStatus.
type DefenderStatusInfo struct {
	AntivirusEnabled          bool   `json:"antivirus_enabled"`
	RealTimeProtectionEnabled bool   `json:"real_time_protection_enabled"`
	BehaviorMonitorEnabled    bool   `json:"behavior_monitor_enabled"`
	TamperProtected           bool   `json:"tamper_protected"`
	RunningMode               string `json:"running_mode,omitempty"` // Normal, Passive, ...
	SignatureVersion          string `json:"signature_version,omitempty"`
	SignatureUpdated          string `json:"signature_updated,omitempty"`
	SignatureAgeDays          int    `json:"signature_age_days"`
	QuickScanEnd              string `json:"quick_scan_end,omitempty"`
	FullScanEnd               string `json:"full_scan_end,omitempty"`
}

// DefenderThreatInfo is one entry of Get-MpThreat.
type DefenderThreatInfo struct {
	ThreatID   int64    `json:"threat_id"`
	Name       string   `json:"name"`
	SeverityID int      `json:"severity_id"`
	Active     bool     `json:"active"`
	Resources  []string `json:"resources,omitempty"`
	Action     string   `json:"action,omitempty"` // a per-threat default action set on this host, e.g. Allow
}

// There is deliberately no "run arbitrary command" type. Every action is a fixed,
// typed operation, so the server (or anyone who compromises it) cannot turn the agent
// into a remote shell.

// DefaultAllowedActions is the local policy used when the agent config does not set one.
var DefaultAllowedActions = []string{
	CmdProcessKill, CmdHostIsolate, CmdHostRelease, CmdFileQuarantine,
	CmdFileRestore, CmdFileGet, CmdFileHash, CmdArtifact, CmdDefender, CmdAppControl,
	CmdFirewall, // firewall.go
}

// SignedCommand is what the server hands an agent. Payload is the exact JSON encoding of
// a Command; Signature is Ed25519(Payload) with the server's command key. Agents verify
// before decoding, then check AgentID, ExpiresAt and that ID was not seen before.
type SignedCommand struct {
	Payload   []byte `json:"payload"`   // base64 in JSON
	Signature []byte `json:"signature"` // base64 in JSON
}

// Command is a response action or collection request.
type Command struct {
	ID        string          `json:"id"`
	AgentID   string          `json:"agent_id"`
	Type      string          `json:"type"` // Cmd* constant
	Params    json.RawMessage `json:"params,omitempty"`
	IssuedAt  time.Time       `json:"issued_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	IssuedBy  string          `json:"issued_by"` // username, or "rule:<id>" for automated response
	HuntID    string          `json:"hunt_id,omitempty"`
}

// Command statuses.
const (
	StatusQueued    = "queued"    // server-side only: waiting for the agent to pick it up
	StatusDelivered = "delivered" // server-side only: handed to the agent
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusRejected  = "rejected" // signature, expiry, policy or validation failure
	StatusExpired   = "expired"  // server-side only: never delivered before ExpiresAt
)

// CommandResult is POSTed to PathCommandResultFmt. An agent may post StatusRunning first
// and a final status later.
type CommandResult struct {
	CommandID  string          `json:"command_id"`
	Status     string          `json:"status"`
	Error      string          `json:"error,omitempty"`
	Output     json.RawMessage `json:"output,omitempty"` // per-type result struct below
	RowCount   int             `json:"row_count,omitempty"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
}

// KillParams for CmdProcessKill. If EntityID is set the agent must confirm the PID still
// belongs to that entity before killing, so a recycled PID is never hit.
type KillParams struct {
	PID      int64  `json:"pid"`
	EntityID string `json:"entity_id,omitempty"`
	Tree     bool   `json:"tree,omitempty"` // also kill descendants
}

// KillResult lists the PIDs that were terminated.
type KillResult struct {
	Killed []int64 `json:"killed"`
}

// IsolateParams for CmdHostIsolate. The agent always keeps its server connection, DHCP
// and DNS to the configured resolvers working; Allow adds more IPs or CIDRs.
type IsolateParams struct {
	Allow []string `json:"allow,omitempty"`
}

// QuarantineParams for CmdFileQuarantine.
type QuarantineParams struct {
	Path string `json:"path"`
}

// QuarantineResult describes a quarantined file.
type QuarantineResult struct {
	ID           string `json:"id"`
	OriginalPath string `json:"original_path"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	// AuthSHA256 and AuthSHA1 are the Authenticode hashes of a Windows PE file, which
	// App Control rules use.
	AuthSHA256 string `json:"auth_sha256,omitempty"`
	AuthSHA1   string `json:"auth_sha1,omitempty"`
}

// RestoreParams for CmdFileRestore. The result output is the restored file's
// QuarantineResult.
type RestoreParams struct {
	ID string `json:"id"`
}

// FileGetParams for CmdFileGet. The agent uploads the file to PathCommandUploadFmt.
type FileGetParams struct {
	Path     string `json:"path"`
	MaxBytes int64  `json:"max_bytes,omitempty"` // default 100 MiB
}

// FileHashParams for CmdFileHash.
type FileHashParams struct {
	Path string `json:"path"`
}

// FileHashResult is the output of CmdFileHash (and the metadata of CmdFileGet).
type FileHashResult struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

// ArtifactParams for CmdArtifact. Rows are streamed to PathCommandRowsFmt.
type ArtifactParams struct {
	Name   string            `json:"name"` // a name from Artifacts
	Params map[string]string `json:"params,omitempty"`
}

// RenewRequest is POSTed to PathRenew with a CSR for a new key.
type RenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}

// RenewResponse carries the new client certificate. The server accepts both the old and
// the new certificate until the agent first uses the new one.
type RenewResponse struct {
	CertPEM string `json:"cert_pem"`
}
