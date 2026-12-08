# Console REST API

Served by `homexdr-server` on the HTTP listener (default `:8080`) under `/api`. The web
console is served from `/` on the same listener. This document is the contract between
`server/` and `web/`; change both together.

Conventions:

- JSON in and out. Timestamps are RFC 3339 strings in UTC.
- Errors: non-2xx status with `{"error": "human readable message"}`.
- Auth: session cookie `homexdr_session` (HttpOnly, SameSite=Strict). `401` when missing or
  expired. The UI redirects to `/login` on 401.
- CSRF: every non-GET request must send `X-HomeXDR-CSRF: 1`, otherwise `403`.
- Roles: `admin` (everything), `analyst` (triage, search, response actions, hunts),
  `viewer` (read-only). `403` when the role is insufficient.
- Lists take `limit` (default 100, max 1000) and `offset`, and return `total` when cheap.

## Setup and auth

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/setup/status` | | `{"needs_setup": bool, "version": string}` |
| POST | `/api/setup` | `{"username","password"}` | `{"user": User}` (only when no users exist, and only from a private, loopback or link-local address, also behind a reverse proxy; logs in) |
| POST | `/api/auth/login` | `{"username","password"}` | `{"user": User}` + cookie, or `{"mfa_required": true, "mfa_token": string}` and no cookie when the user has two-factor login on (see below) |
| POST | `/api/auth/mfa` | `{"mfa_token","code"}` | `{"user": User}` + cookie |
| POST | `/api/auth/logout` | | `204` |
| GET | `/api/auth/me` | | `{"user": User}` |

```ts
type User = { id: string; username: string; role: "admin" | "analyst" | "viewer"; created_at: string; last_login?: string; totp_enabled: boolean }
```

Passwords must be at least 10 characters. Login is rate limited per username and IP.

### Two-factor login

Optional, per user: authenticator-app codes (TOTP: RFC 6238, SHA-1, 6 digits, 30 second steps). The secret and recovery code hashes are never returned by any route except the one-time `setup` response below.

- When the password is right and the user has two-factor on, `POST /api/auth/login` returns `200 {"mfa_required": true, "mfa_token": "<64 hex characters>"}` and sets no cookie. The token is held in server memory, bound to the user and the client address, valid for 5 minutes, usable once, and allows 5 code attempts.
- `POST /api/auth/mfa` takes the token and either the current 6-digit code (spaces are ignored; the previous and next 30 second steps are also accepted, and a code that was already used is refused) or a recovery code in the form `xxxx-xxxx-xxxx` (each works once). On success it answers like a normal login, with the session cookie. Every failure is `401 {"error": "invalid or expired code"}` and is audited as `auth.mfa_failed`; repeated failures share the login rate limit (`429`). Successes are audited as `auth.mfa`.

Routes for the signed-in user (any role), acting on their own account only:

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/account/totp` | | `{"enabled": bool, "recovery_left": number}` |
| POST | `/api/account/totp/setup` | `{"password"}` | `{"secret": string, "uri": string}`: a new pending secret (base32) and its `otpauth://` URI for a QR code; does not turn it on. `409` if it is already on |
| POST | `/api/account/totp/enable` | `{"code"}` | `{"recovery_codes": string[10]}`: checks the code against the pending secret, turns it on, and returns the recovery codes this one time |
| POST | `/api/account/totp/disable` | `{"password","code"}` | `{"enabled": false}`; `code` may be a recovery code; clears the secret and recovery codes |
| POST | `/api/account/totp/recovery` | `{"password","code"}` | `{"recovery_codes": string[10]}`: a new set; the old codes stop working |
| POST | `/api/users/{id}/totp/reset` | | `{"enabled": false}` (admin): turns two-factor off for another user who is locked out |

A wrong password or code on these routes is `403` and counts toward the login rate limit. All of them are audited (`account.totp.*`, `user.totp.reset`). The command `homexdr-server users reset-2fa <username>` does the same reset from the command line.

## Overview

`GET /api/stats/overview?hours=24`

```ts
type Overview = {
  hosts_total: number; hosts_online: number; hosts_isolated: number;
  alerts_open: number;
  alerts_by_severity: { critical: number; high: number; medium: number; low: number; informational: number };
  events_total: number;                       // in the window
  events_timeline: { t: string; count: number }[];   // hourly buckets
  alerts_timeline: { t: string; count: number }[];
  top_rules: { rule_id: string; title: string; severity: Severity; count: number }[];
  top_hosts: { host_id: string; hostname: string; alerts: number }[];
  events_by_category: { category: string; count: number }[];
}
type Severity = "critical" | "high" | "medium" | "low" | "informational"
```

## Hosts

| Method | Path | Notes |
|---|---|---|
| GET | `/api/hosts?q=&status=&label=&platform=&include_decommissioned=` | `{"hosts": Host[], "total": n}`; `q` matches hostname/IP. Decommissioned agents are left out unless `status=decommissioned` or `include_decommissioned=true` |
| GET | `/api/hosts/{id}` | `Host` |
| PATCH | `/api/hosts/{id}` | `{"labels": string[]}` → `Host` (analyst+) |
| DELETE | `/api/hosts/{id}` | revokes the agent certificate (admin) → `204`. The host stays listed as revoked |
| POST | `/api/hosts/{id}/remove` | `{"totp_code": "123456", "confirm_hostname": "<hostname>"}` → `204` (admin, audited as `host.remove`): deletes the host for good. `403` unless the caller has two-factor on (`set up two-factor authentication first`) and the code is a current authenticator code, never a recovery code. A code works once and wrong codes count against the same limits as the two-factor login (`429` after too many); `400` if `confirm_hostname` is not the host's name (case-insensitive). One transaction deletes the host row (with its labels and group membership), its commands and their rows and uploaded files, its vulnerability findings and its feed-source state. Stored events and alerts stay; alerts keep the hostname. The agent's certificate then names no host: every agent route answers `401 unknown agent`, renewal included, and enrolling again needs a token and creates a host with a new ID. A syslog source that keeps sending is added again as a new network device |
| GET | `/api/hosts/{id}/applications` | `{"applications": Application[], "total": n, "reported_at": string \| null}` (viewer+): the software list from the agent's last inventory (newest within 14 days), sorted by name. `Application` is `{name, version?, type?, source?, vendor?, architecture?, install_path?}`; `type` is the package manager (`deb`, `rpm`, `msi`, `brew`, ...). Empty with `reported_at: null` when there is no list |
| POST | `/api/hosts/{id}/vuln-rescan` | `202` `{"started": bool, "scope": "all"}` (analyst+, audited as `host.vuln_rescan`): starts a vulnerability scan in the background. The scan always covers every host, so `scope` is `all`; `started` is false when one was already running |
| POST | `/api/hosts/{id}/decommission` | → `Host` (admin, audited): hides an endpoint agent until it reconnects |
| POST | `/api/hosts/{id}/recommission` | → `Host` (admin, audited): restores it now |
| POST | `/api/hosts/{id}/update-now` | → `Host` (admin, audited): offer the agent its target release at the next heartbeat, ignoring the maintenance window and staged rollout |
| POST | `/api/hosts/{id}/actions` | `{"type": CommandType, "params": {...}}` → `CommandRecord` (analyst+) |
| GET | `/api/hosts/{id}/commands` | `{"commands": CommandRecord[]}` newest first |
| GET | `/api/hosts/{id}/timeline?from=&to=&category=&limit=` | `{"events": Event[]}` newest first |

```ts
type Host = {
  id: string;                      // agent id
  hostname: string;
  kind: "endpoint" | "network";    // network = syslog source (firewall, IDS)
  os: { platform: "windows" | "linux" | "darwin" | "network"; family?: string; name?: string; version?: string; kernel?: string };
  arch?: string; ips: string[]; macs?: string[];
  agent_version?: string;
  status: "online" | "offline" | "isolated" | "revoked" | "decommissioned";   // online = heartbeat within 3 intervals
  isolated: boolean;
  last_seen?: string; enrolled_at: string;
  cert_expires?: string;           // the agent's client certificate (renewed automatically)
  decommissioned_at?: string;
  update_now_at?: string;          // "Update now" requested and not yet fulfilled
  update_offered?: string; update_offered_at?: string;   // last release offered
  update_error?: string;           // "<version>: <error>" from the agent's last failed install
  update?: HostUpdate;             // endpoint agents only (below)
  labels: string[];
  sensors?: { name: string; impl: string; state: "running" | "degraded" | "failed" | "disabled"; error?: string; message?: string; events: number }[];
  queue_events?: number;
  allowed_actions?: string[];
  open_alerts: number;
  boot_time?: string; cpus?: number; memory_bytes?: number;
}
type UpdateRule = { mode: "latest" | "n-1" | "pinned" | "off"; version?: string };  // version: pinned only
type HostUpdate = {
  rule: UpdateRule;
  source: string;                  // "default" or the label whose rule applies
  target?: string;                 // release version the policy picks
  state: "current" | "pending" | "updating" | "failed" | "ahead" | "off" | "none";
  reason?: string;                 // e.g. "waiting for the maintenance window (02:00-05:00 UTC)"
}
```

## Commands (response actions and collections)

`CommandType` is one of `process.kill`, `host.isolate`, `host.release`,
`file.quarantine`, `file.restore`, `file.get`, `file.hash`, `artifact.collect`,
`defender.action`, `host.reboot`, `host.shutdown`, `agent.restart`, `agent.logs` and
`agent.flush_queue`.
There is no arbitrary-command type. Params match `shared/api/agent.go` (`KillParams`, `IsolateParams`, ...). The
server rejects types not in the host's `allowed_actions` with `409`.
`host.reboot`, `host.shutdown`, `agent.restart`, `agent.logs` and `agent.flush_queue` are
admin only. `host.reboot` and `host.shutdown` take `{"delay_sec": 0..3600 (default 60),
"message"?: string}`; the others take no params. `agent.logs` uploads the agent's recent logs
as a file, shaped like a `file.get` result, and the download is on
`/api/commands/{id}/download`. `agent.flush_queue` drops the events waiting in the agent's
spool. On an Unraid host a shutdown or reboot stops the array first.
`file.get` and the download need the admin role (`403` for analysts): a file pull can read
anything on a host, such as SSH keys or browser data. The antivirus's own uploads are
issued by the server and are not affected.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/commands/{id}` | `CommandRecord` |
| GET | `/api/commands/{id}/rows?limit=&offset=` | `{"rows": object[], "total": n}` (artifact output) |
| GET | `/api/commands/{id}/download` | admin: the uploaded file (`file.get`), as `application/octet-stream` |

```ts
type CommandRecord = {
  id: string; host_id: string; hostname: string; type: string; params: any;
  status: "queued" | "delivered" | "running" | "completed" | "failed" | "rejected" | "expired";
  issued_by: string; issued_at: string; expires_at: string;
  delivered_at?: string; completed_at?: string;
  error?: string; output?: any; row_count?: number;
  hunt_id?: string;
}
```

## Events

`POST /api/events/search`

```ts
// request
{ query: string; from?: string; to?: string; host_id?: string; limit?: number; offset?: number;
  order?: "asc" | "desc"; timeline?: boolean }
// response
{
  mode: "events" | "table";
  events: Event[];                       // events mode (empty for tables)
  extra?: Record<string, unknown>[];     // eval / rex fields, one per event
  total: number;                         // matching events, or table rows
  columns?: { name: string; type: "string" | "number" | "time" | "bool" | "array" }[];
  rows?: unknown[][];                    // table mode; times are RFC 3339 strings
  truncated?: boolean;                   // more than 10,000 rows
  chart?: "timechart";                   // rows are _time, then one column per series
  timeline?: { t: string; count: number }[];  // with timeline: true, the filter's events over time
  timeline_span?: number;                // bucket size in seconds of timeline / the timechart
  took_ms: number;
}
```

`query` is a filter, optionally followed by piped commands
(`index=opnsense | stats count by src`); see [search.md](search.md) for the full language.
It is compiled server-side into a single parameterized SQL query; user values never become
SQL text. `from` defaults to 24 hours ago when neither bound is given. An invalid query, or
one the database rejects (a type error, a resource limit), returns 400 with the reason.

Filter summary:

- `field:value` or `field=value` (case-insensitive), `field!=value`, `field:val*` wildcards,
  `field:"quoted value"` (literal; `\"` and `\\` escape), `field:>10` or `field>10`
- `AND`, `OR`, `NOT` (uppercase), `&&`, `||`, `!`, `-term`, parentheses; adjacent terms are ANDed
- Bare words do a substring match on `message`, `process.command_line` and `file.path`
- Field names are ECS paths from `shared/event`; short names such as `index`, `src`,
  `dest_port` are accepted, and bare unknown names mean `data.<name>`
- An empty query returns the newest events

Example: `event.category:process AND process.name:powershell.exe AND NOT user.name:SYSTEM`

`GET /api/events/{id}` → `Event` (the `shared/event.Event` JSON shape).

## Process trees

`GET /api/process-tree?host_id=&entity_id=&depth=3`

Returns the ancestors of `entity_id` up to the root, the process itself, and descendants
up to `depth` levels.

```ts
type ProcessNode = {
  entity_id: string; pid: number; name: string; executable?: string; command_line?: string;
  user?: string; start?: string; end?: string; exit_code?: number;
  parent_entity_id?: string;
  hash_sha256?: string; signed?: boolean;
  alert_count: number;
  event_counts: { network: number; file: number; registry: number; dns: number; library: number };
  children: ProcessNode[];
  is_target?: boolean;     // the requested entity
}
// response
{ root: ProcessNode }
```

`GET /api/process-events?host_id=&entity_id=&category=&limit=` → `{"events": Event[]}`:
the network/file/registry/dns events attributed to one process.

## Storylines

`GET /api/storyline?host_id=&entity_id=&depth=6` or `GET /api/storyline?alert_id=&depth=6`
(viewer)

The attack-chain graph around a process: its lineage from the root, the root's
descendants, cross-process links, processes launched through a scheduled task, service or
WMI, and the alerts on all of them. How the root and the links are chosen is in
[storyline.md](storyline.md). With `alert_id`, the host and the focus are the alert's
`host_id` and `process_entity_id`. `depth` is the number of descendant levels (default 6,
0 to 10). `400` without `host_id`+`entity_id` or `alert_id`; `404` for an unknown alert, an
alert that is not about a process, or a process with no stored events on that host.

```ts
type StorylineNode = {
  entity_id: string; pid: number; name: string; executable: string; command_line: string;
  user: string; start: string | null; end: string | null; exit_code: number | null;
  signed: boolean | null; integrity_level: string; parent_entity_id: string;
  depth: number;          // 0 = root, -1 = context, larger = further down
  focus: boolean;         // the requested process (the alert's)
  root: boolean;
  context: boolean;       // the system process above the root
  outside: boolean;       // reached only through a cross-process event
  stub: boolean;          // no start/end event: built from other events
  more: boolean;          // children not looked up: request a storyline focused on it
  alert_count: number; max_severity: string;  // "" when no alerts
  tactics: string[];      // ATT&CK tactic slugs: "persistence", "defense-evasion", ...
  event_counts: { network: number; file: number; registry: number; dns: number; library: number };
}
type StorylineEdge = {
  from: string; to: string;  // entity IDs
  kind: "parent" | "remote_thread" | "process_access" | "process_tampering" | "scheduled_task" | "service" | "wmi";
  at: string | null;
  event_id: string;          // evidence: start event, cross-process event or launched process's start
  detail: string;            // granted access, tampering type, thread start, or the creating command
}
type StorylineAlert = {
  id: string; title: string; severity: string; status: string;
  first_seen: string; last_seen: string; entity_id: string; tactics: string[];
}
// response; arrays are never null
{
  host_id: string; hostname: string; focus_entity_id: string; root_entity_id: string;
  truncated: boolean;        // nodes, children or cross-process events were left out
  nodes: StorylineNode[]; edges: StorylineEdge[]; alerts: StorylineAlert[];
}
```

Nodes are ordered by depth, then start time. Repeated cross-process events between the
same pair and of the same kind are one edge (the first). Alerts are newest first, at most
200, suppressed ones left out.

## Alerts

| Method | Path | Notes |
|---|---|---|
| GET | `/api/alerts?status=&severity=&host_id=&rule_id=&q=&limit=&offset=` | `{"alerts": Alert[], "total": n}`; `status` and `severity` accept comma lists. Suppressed alerts appear only when `status` names them |
| GET | `/api/alerts/noise?hours=&limit=` | `{"shapes": RepeatingShape[], "hours": n}`: the noisiest shapes among open alerts (suppressions, below) |
| GET | `/api/alerts/{id}` | `Alert` with `events` (up to 20 matching events) |
| PATCH | `/api/alerts/{id}` | `{"status"?, "assignee"?}` → `Alert` (analyst+). `suppressed` cannot be set by hand, but a suppressed alert can be set back to another status |
| POST | `/api/alerts/bulk` | `{"ids": string[], "status"?, "assignee"?}` → `{"updated": n}` |
| POST | `/api/alerts/{id}/notes` | `{"text"}` → `Alert` |
| GET | `/api/alerts/{id}/triage` | `{"triage": AITriage \| null, "available": bool, "reason"?: string}` (AI analyst, below) |
| POST | `/api/alerts/{id}/triage` | queue an AI investigation → `202 AITriage` (analyst+); `409` if one is queued/running or the analyst is not set up |

```ts
type Alert = {
  id: string; created_at: string; updated_at: string;
  first_seen: string; last_seen: string; count: number;      // de-duplicated hits
  status: "new" | "in_progress" | "resolved" | "false_positive" | "suppressed";
  severity: Severity; risk_score: number;                       // 0-100
  assignee?: string;
  rule: { id: string; title: string; description?: string; level: Severity; tags: string[]; references?: string[]; false_positives?: string[] };
  mitre: { tactic?: string; technique_id?: string; technique?: string }[];
  host_id: string; hostname: string;
  process_entity_id?: string; process_name?: string; command_line?: string; user?: string;
  event_ids: string[];
  event?: Event;                 // the first matching event
  events?: Event[];              // detail view only
  notes: { author: string; text: string; at: string }[];
  ai_triage?: { status: AITriageStatus; verdict?: AIVerdict; confidence?: "low" | "medium" | "high" };
  // The suppression that closed this alert or, with overridden, matched but had to keep it.
  suppression?: { id: string; reason: string; overridden?: boolean; why?: string };
}
```

Risk score from severity: informational 10, low 21, medium 47, high 73, critical 99.

## Suppressions

See [alerts.md](alerts.md). Every write is in the audit log.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/suppressions` | `{"suppressions": Suppression[]}` |
| POST | `/api/suppressions` | `SuppressionSpec` → `201 {"suppression": Suppression, "closed": n, "kept": n}` (admin). `400` for no scope, no reason, or a whole rule on every host without `confirm_broad` |
| POST | `/api/suppressions/preview` | `SuppressionSpec` → `SuppressionPreview` (analyst+). Needs a scope, but no reason or confirmation. Changes nothing |
| PATCH | `/api/suppressions/{id}` | Any of `rule_id`, `host_id`, `conditions`, `reason`, `expires_at`, `never_expires`, `enabled`, `confirm_broad` → `Suppression` (admin) |
| DELETE | `/api/suppressions/{id}` | `204` (admin). Alerts it closed stay closed |
| GET | `/api/settings/noise` | `{"must_alert_rules": string[]}` |
| PUT | `/api/settings/noise` | same → same (admin) |

```ts
type SuppressionSpec = {
  rule_id?: string; host_id?: string;
  conditions?: { field: string; op: "equals" | "contains" | "startswith" | "endswith"; value: string }[];
  reason: string;
  expires_at?: string;     // default: 90 days from now
  never_expires?: boolean; // instead of expires_at
  enabled?: boolean;       // default true
  confirm_broad?: boolean; // accept a whole rule on every host
  apply?: boolean;         // also close the open alerts that match, as suppressed, with a note
};
type Suppression = {
  id: string; rule_id?: string; rule_title?: string; host_id?: string; hostname?: string;
  conditions: SuppressionSpec["conditions"]; reason: string;
  created_by: string; created_at: string; expires_at: string | null; enabled: boolean;
  hit_count: number; last_hit_at: string | null;           // hits it closed
  override_count: number; last_override_at: string | null; // hits it matched but had to keep
};
type SuppressionPreview = {
  matches: number; hits: number; // open alerts it would close, and the hits they hold
  kept: number;                  // more that match, but stay open because of must-alert
  sample: { id: string; rule_title: string; severity: Severity; hostname: string; process_name?: string;
            command_line?: string; count: number; last_seen: string }[]; // up to 5
};
type RepeatingShape = {
  rule_id: string; rule_title: string; severity: Severity; host_id: string; hostname: string;
  process?: string; parent?: string; alerts: number; hits: number; last_seen: string;
  sample_alert_id: string;
};
```

## AI analyst

See [ai-analyst.md](ai-analyst.md). The AI only writes its report; nothing here lets it
change alerts or anything else.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/settings/ai` | `AISettings` (admin) |
| PUT | `/api/settings/ai` | `AISettingsUpdate` → `AISettings` (admin); audited without the key |
| POST | `/api/settings/ai/test` | `AISettingsUpdate` → `{"ok": bool, "model"?: string, "error"?: string}` (admin): a minimal request with the given values |
| POST | `/api/settings/ai/models` | `AISettingsUpdate` → `{"models": string[], "error"?: string}` (admin): the models the selected provider offers |
| GET | `/api/settings/ai/mcp-tokens` | `{"tokens": MCPToken[]}` (admin) |
| POST | `/api/settings/ai/mcp-tokens` | `{"name"}` → `MCPToken` with `token` (`hxm_...`), shown once (admin, audited) |
| DELETE | `/api/settings/ai/mcp-tokens/{id}` | 204 (admin, audited): revokes the token |

The MCP endpoint is outside `/api` and takes `Authorization: Bearer hxm_...` instead of a
session; it answers only while `mcp_enabled` is on:

| Method | Path | |
|---|---|---|
| POST | `/mcp` | MCP Streamable HTTP (JSON responses, no sessions): `initialize`, `ping`, `tools/list`, `tools/call` |
| GET | `/mcp/status` | `{"engine", "auto_trigger", "pending", "run", "ready", "not_ready_reason"}` for the MCP runner; `X-HomeXDR-Runner: <name>` records the runner |

```ts
type AIVerdict = "benign" | "suspicious" | "malicious" | "inconclusive"
type AITriageStatus = "queued" | "running" | "done" | "failed" | "refused" | "skipped"
type AITriage = {
  alert_id: string; status: AITriageStatus; trigger: "auto" | "manual" | "reused"; requested_by?: string;
  reused_from_alert?: string; reused_from_at?: string; // trigger "reused": the alert the AI looked at, and when
  provider?: string; model?: string; verdict?: AIVerdict; confidence?: "low" | "medium" | "high";
  report?: {
    verdict: AIVerdict; confidence: string; severity_assessment: Severity; summary: string; analysis: string;
    evidence: { event_id: string; observation: string }[]; mitre: { technique_id: string; name: string }[];
    recommended_actions: { action: string; reason: string }[]; open_questions: string[];
  };
  transcript?: { tool: string; input: any; output: string; error?: boolean; at: string; ms: number }[];
  error?: string; tool_calls: number;
  usage: { input_tokens: number; output_tokens: number; cache_read_tokens: number };
  created_at: string; started_at?: string; finished_at?: string;
}
type AISettings = {
  enabled: boolean; provider: "anthropic" | "openai" | "gemini" | "local"; model: string; base_url?: string;
  min_severity: Severity; daily_limit: number; max_tool_calls: number;
  key_set: boolean; key_source?: "settings" | "environment"; key_hint?: string;   // selected provider; keys are never returned
  keys: Record<string, { set: boolean; source?: "settings" | "environment"; hint?: string }>;
  ready: boolean; not_ready_reason?: string;
  providers: { id: string; name: string; available: boolean; default_base_url?: string;
               needs_key: boolean; needs_base_url: boolean; key_env: string }[];
  default_model: string; auto_today: number;
  engine: "api" | "mcp";          // who runs investigations: the server (API) or an MCP client
  mcp_enabled: boolean;           // the /mcp endpoint answers MCP tokens
  mcp_auto_trigger: boolean;      // engine mcp: queue new alerts for the MCP runner
  mcp: { pending: number; tokens: number; runner_name?: string; runner_seen_at?: string };
}
type MCPToken = { id: string; name: string; token?: string; created_at: string; created_by: string; last_used_at?: string }
// Alerts' ai_triage records also carry engine: "api" | "mcp".
// AISettingsUpdate: the editable fields of AISettings (including base_url and the engine
// and MCP switches), plus api_key
// (sets the selected provider's key when not empty) and clear_api_key. Other providers'
// keys are kept.
```

## Rules

| Method | Path | Notes |
|---|---|---|
| GET | `/api/rules?q=&enabled=&level=&source=&repo=` | `{"rules": Rule[], "total": n, "load_errors": {path, error}[]}`; `load_errors` lists rule files that could not be loaded; `source` is `builtin`, `custom` or `repo`, `repo` a rule repository ID |
| GET | `/api/rules/{id}` | `Rule` including `yaml` |
| POST | `/api/rules` | `{"yaml"}` → `Rule` (admin); validates and compiles first |
| PUT | `/api/rules/{id}` | `{"yaml"}` → `Rule` (admin, custom rules only) |
| PATCH | `/api/rules/{id}` | `{"enabled": bool}` → `Rule` (admin, any rule; kept by rule ID across reloads and repository updates) |
| DELETE | `/api/rules/{id}` | custom only → `204` |
| POST | `/api/rules/reload` | admin; re-reads the rules folder now → `{"total", "enabled", "load_errors"}` (the folder is also checked every minute) |
| POST | `/api/rules/validate` | `{"yaml"}` → `{"ok": bool, "error"?: string, "rule"?: Rule}` |
| POST | `/api/rules/test` | `{"yaml", "hours"?: number}` → `{"matches": Event[], "scanned": n}`: runs the rule over recent stored events |

```ts
type Rule = {
  id: string; title: string; description?: string; status?: string; level: Severity;
  enabled: boolean; source: "builtin" | "custom" | "repo";
  tags: string[]; author?: string; references?: string[];
  logsource: { product?: string; category?: string; service?: string };
  mitre: { tactic?: string; technique_id?: string; technique?: string }[];
  hits_24h: number; updated_at: string;
  yaml?: string;
  repo?: { id: string; name: string; path: string; url?: string };  // source "repo": file, and link upstream
}
```

## Threat intelligence

See [intel.md](intel.md). A lookup sends the indicator to outside services, so starting one needs
the analyst role; reading results and searching your own events needs only viewer.

| Method | Path | Notes |
|---|---|---|
| POST | `/api/intel/lookup` | `{"indicator", "refresh"?: bool}` → `IntelView` (analyst+, audited when a service is asked). Runs in the background: `running` is true until the sources have answered. Answers younger than the cache time are reused unless `refresh`. `400` if it is not an indicator |
| GET | `/api/intel/lookup?indicator=` | `IntelView`; `404` if never looked up |
| GET | `/api/intel/history?limit=` | `{"lookups": {indicator, kind, score?, verdict, first_at, updated_at, updated_by, lookups}[]}`, newest first (the last 2000 are kept) |
| GET | `/api/intel/sightings?indicator=&days=` | `IntelSightings`: where it appears in stored events; `days` is 1-365, default 30. Nothing leaves the server |
| GET | `/api/settings/intel` | `IntelSettings` (admin) |
| PUT | `/api/settings/intel` | `{"providers"?: {<id>: {"enabled"?, "key"?, "clear_key"?}}, "cache_hours"?, "ai_access"?, "internal_domains"?}` → `IntelSettings` (admin, audited without keys). A key is kept unless replaced or cleared |

```ts
type IntelView = {
  indicator: { value: string; kind: "ip" | "domain" | "url" | "hash"; hash_type?: "md5" | "sha1" | "sha256"; private: boolean };
  running: boolean;
  summary: {
    score?: number;            // 0-100; absent without reputation data
    verdict: "malicious" | "suspicious" | "low" | "clean" | "no_signal" | "unknown" | "internal";
    basis: string;             // what the score rests on
    brief: string[];           // short paragraphs
    geo?: { lat: number; lon: number; city?: string; region?: string; country?: string; country_code?: string; asn?: string; org?: string; isp?: string; timezone?: string };
    whois?: { registrant?: string; registrar?: string; net_name?: string; range?: string; created?: string; updated?: string; expires?: string; abuse?: string; name_servers?: string[] };
    coverage: { checked: number; with_data: number; no_data: number; needs_key: number; failed: number; pending: number };
  };
  results: {                   // disabled services are left out
    source: string; name: string;
    state: "ok" | "no_data" | "needs_key" | "quota" | "error" | "pending";
    message?: string; checked_at: string;
    risk?: number;             // 0-100; absent for context-only sources
    headline?: string; fields?: { label: string; value: string }[]; tags?: string[];
    link?: string;             // the indicator on the service's own site
    benign?: boolean;          // the service vouches for it
  }[];
  updated_at?: string; updated_by?: string; lookups?: number;
}
type IntelSightings = {
  query: string;               // the search, for the Search page
  days: number; events: number; first?: string; last?: string; note?: string;
  hosts: { id?: string; name: string; count: number; last?: string }[];
  processes: { name: string; count: number }[];
  recent: Event[]; alerts: Alert[];
  own_hosts: { id?: string; name: string }[];  // enrolled hosts with this address
}
type IntelSettings = {
  providers: { id: string; name: string; about: string; key_mode: "none" | "optional" | "required";
               key_url?: string; free?: string; kinds: string[]; enabled: boolean; key_set: boolean; key_hint?: string }[];
  cache_hours: number; ai_access: boolean; internal_domains: string[];
}
```

## Rule repositories

Sigma rule collections the server downloads and keeps updated: a public git repository
(GitHub, GitLab, Gitea/Forgejo, Bitbucket) or a `.zip` / `.tar.gz` URL. See
[rules/README.md](../rules/README.md#importing-a-rule-repository).

| Method | Path | Notes |
|---|---|---|
| GET | `/api/rule-repos` | `{"repos": RuleRepo[]}` in precedence order |
| POST | `/api/rule-repos` | `RuleRepoSettings` (only `url` required) → `201 RuleRepo` (admin, audited); starts the first download, `syncing` is true until it finishes |
| GET | `/api/rule-repos/{id}` | `RuleRepo` |
| PATCH | `/api/rule-repos/{id}` | any `RuleRepoSettings` fields → `RuleRepo` (admin, audited). A new `url` or `ref` downloads again; other changes reload the files already downloaded |
| DELETE | `/api/rule-repos/{id}` | `204` (admin); removes its files and rules, keeps enabled/disabled choices |
| POST | `/api/rule-repos/{id}/check` | → `RuleRepo` (admin): looks for a new version without installing it (`update_available`, `latest_version`) |
| POST | `/api/rule-repos/{id}/update` | → `202 RuleRepo` (admin): downloads and installs the newest version in the background |
| GET | `/api/rule-repos/{id}/files` | `{"files": RuleRepoFile[], "skipped": {path, title?, error}[]}`: every rule in the installed download, whichever folders are chosen (for choosing them), and the rules in the chosen folders that are not loaded, with the reason |
| POST | `/api/rule-repos/{id}/rules/enabled` | `{"enabled": bool}` → `{"changed": n}` (admin, audited): enables or disables every loaded rule of the repository, stored per rule like a manual choice |

Check, update and delete answer `409` while the repository is being updated. Download and
network failures are not request errors: they are recorded in `error` and retried within an
hour.

```ts
type RuleRepoSettings = {
  url: string;                 // repository or archive URL; "owner/repo" means GitHub.
                               // A folder link (…/tree/<branch>/<folder>) fills ref and paths.
  name?: string;               // default: from the URL
  ref?: string;                // branch, tag or commit; "" = default branch (ignored for archives)
  paths?: string[];            // folders to load; [] = whole repository
  min_level?: Severity | "";   // skip rules below this level
  statuses?: ("stable" | "test" | "experimental" | "deprecated" | "unsupported")[];
                               // [] = all but deprecated and unsupported
  enable_rules?: boolean;      // rules start enabled (default true)
  auto_update?: boolean;       // install new versions when found (default true);
                               // false = only report them
  interval_hours?: number;     // 1–720, default 24
  enabled?: boolean;           // default true
}
type RuleRepo = Required<RuleRepoSettings> & {
  id: string; kind: "git" | "archive";
  version?: string;            // installed commit, or "sha256:<hex>" of an archive
  latest_version?: string;     // newest version found by the last check
  update_available: boolean; syncing: boolean;
  checked_at?: string; installed_at?: string; next_check_at?: string;
  error?: string;              // last failure
  files: number;               // .yml/.yaml files downloaded
  folders: { path: string; files: number }[];  // up to 3 levels, for choosing paths
  added: number; removed: number;              // rule IDs the last update added and removed
  rules: number; rules_enabled: number;        // loaded from this repository
  filtered: number;            // skipped by min_level or statuses
  duplicates: number;          // skipped because another source has the rule ID
  load_errors: number;         // files that failed to load (listed in GET /api/rules)
  browse_url?: string;         // installed version upstream (git)
  created_at: string; created_by: string;
}
type RuleRepoFile = {
  path: string;                // file in the repository (a file can hold several rules)
  status?: string; level: string; product?: string;
  error?: string;              // why the engine cannot run it
}
```

## Artifacts and hunts

| Method | Path | Notes |
|---|---|---|
| GET | `/api/artifacts` | `{"artifacts": ArtifactDef[]}` (catalog from `shared/api/artifacts.go`) |
| POST | `/api/hunts` | `{"artifact", "params"?, "description"?, "target": {"all"?: bool, "labels"?: string[], "host_ids"?: string[], "platform"?: string}, "expires_hours"?: number}` → `Hunt` (analyst+) |
| GET | `/api/hunts` | `{"hunts": Hunt[]}` |
| GET | `/api/hunts/{id}` | `Hunt` |
| POST | `/api/hunts/{id}/stop` | → `Hunt` |
| GET | `/api/hunts/{id}/results?host_id=&limit=&offset=` | `{"rows": {host_id, hostname, row: object}[], "total": n}` |

```ts
type Hunt = {
  id: string; artifact: string; params: Record<string,string>; description?: string;
  target: { all?: boolean; labels?: string[]; host_ids?: string[]; platform?: string };
  status: "running" | "stopped" | "completed";
  created_by: string; created_at: string; expires_at: string;
  stats: { scheduled: number; completed: number; failed: number; rows: number };
}
```

A hunt queues one `artifact.collect` command per matching host, and also for matching hosts
that enroll or come online before it expires.

## Notifications

See [notifications.md](notifications.md). All admin only. Secrets are write-only.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/settings/notifications` | `NotifySettings` |
| PUT | `/api/settings/notifications` | `NotifySettingsUpdate` → `NotifySettings`. Replaces the settings, and channels left out are removed. `400` with a reason for a bad value |
| POST | `/api/settings/notifications/channels/{id}/test` | Sends a test message now → `{"ok": bool, "error"?: string}` |

```ts
type NotifySettings = {
  channels: {
    id: string; kind: "ntfy" | "discord" | "email" | "webhook"; name: string; enabled: boolean;
    url_set: boolean; url_host?: string; token_set: boolean; password_set: boolean;
    smtp_host?: string; smtp_port?: number; smtp_user?: string; from?: string; to?: string;
  }[];
  severity_routes: Record<Severity, "now" | "digest" | "log">;
  rule_routes: { prefix: string; route: "now" | "digest" | "log" }[];
  rate_per_hour: number;  // 1-1000
  digest_enabled: boolean; digest_time: string /* "07:00" */; timezone: string; heartbeat: boolean;
  console_url: string;
  status: {
    pending: number; sent_24h: number; failed_24h: number; overflow_1h: number;
    last_sent_at: string | null; last_digest_at: string | null; next_digest_at: string | null;
    recent_failures: { id: string; channel_id: string; kind: string; title?: string; status: string;
                       attempts: number; next_attempt_at: string; last_error?: string; created_at: string }[];
  };
};
// The same without status, and channels as: id (blank for a new one), kind, name, enabled, the
// smtp fields, plus url, token and password. A blank secret keeps the stored one; clear_token and
// clear_password remove them.
type NotifySettingsUpdate = Omit<NotifySettings, "status" | "channels"> & { channels: ChannelUpdate[] };
```

## Host firewall

Addresses blocked in every host's own firewall ([firewall.md](firewall.md)). Viewers read;
changes need the admin role and are audited (`firewall.block.add`, `firewall.block.remove`,
`settings.firewall`).

| Method | Path | |
|---|---|---|
| GET | `/api/firewall` | `FirewallView`: `{"settings": {"enabled"}, "blocks": FirewallBlock[], "hosts": FirewallHost[], "server_addrs": string[], "limits": {"max_blocks", "min_prefix_v4", "min_prefix_v6"}}`. A block is `{id, cidr, direction, group_id, note, alert_id?, created_by, created_at, scope, problem?}`; a host `{host_id, hostname, platform, enabled, enabled_from?, status, desired, rules, applied, applied_rules, backend, message, updated_at}` with status `off`, `empty`, `applied`, `pending`, `failed`, `not_allowed` or `offline` |
| POST | `/api/firewall/blocks` | `{"cidr", "direction"?: "both"\|"in"\|"out", "group_id"?: "" (everywhere) or a group ID, "note"?, "alert_id"?}` (admin) → `FirewallView`; `400` for a reserved, too broad or server address, an unknown group, a duplicate in the same scope or more than 1000 entries |
| DELETE | `/api/firewall/blocks/{id}` | (admin) → `FirewallView` |
| PUT | `/api/settings/firewall` | `{"enabled": bool}` (admin) → `FirewallView` |

`firewall.apply` cannot be sent through `POST /api/hosts/{id}/actions`: the server sends
each host its rule set itself.

## Settings and admin

| Method | Path | Notes |
|---|---|---|
| GET | `/api/settings/server` | `ServerSettings` (below) |
| GET | `/api/enrollment-tokens` | `{"tokens": EnrollmentToken[]}` (admin; `token` value omitted) |
| POST | `/api/enrollment-tokens` | `{"name", "expires_hours"?, "max_uses"?, "never_expires"?, "unlimited_uses"?, "allow_agent_labels"?, "labels"?, "group_id"?}` → `EnrollmentToken` with `token` (shown once). Without `never_expires` a token expires after `expires_hours` (default 168, at most a year); without `unlimited_uses` it enrolls `max_uses` hosts (default 1). Labels an agent asks for with `--labels` are ignored unless `allow_agent_labels` |
| DELETE | `/api/enrollment-tokens/{id}` | `204` |
| GET | `/api/agent-config` | `AgentConfig` (default config, `shared/api.AgentConfig` shape) |
| PUT | `/api/agent-config` | `AgentConfig` → `AgentConfig` (admin; bumps `version`). `decoys` is `{"enabled", "check_interval_sec", "files": DecoyFile[]}` with `DecoyFile` = `{"os": "windows"\|"linux"\|"darwin", "path", "hidden"}`; `400` for a bad path (rules in [decoys.md](decoys.md#choosing-where-decoys-go)), a duplicate or more than 64 entries. A body without `decoys` keeps the current decoy settings; a `decoys` without `files` gets the default paths (and its old `extra` paths, converted). `sysmon` is `{"enabled"}` ([sysmon.md](sysmon.md)); a body without it keeps the current value |
| GET | `/api/settings/agent-lifecycle` | `AgentLifecycleView` (admin) |
| PUT | `/api/settings/agent-lifecycle` | `AgentLifecycle` → `AgentLifecycleView` (admin, audited); `400` with the problem when invalid |
| GET | `/api/users` | `{"users": User[]}` (admin) |
| POST | `/api/users` | `{"username","password","role"}` → `User` (admin) |
| PATCH | `/api/users/{id}` | `{"role"?, "password"?, "current_password"?}` → `User` (admin, or self for password). Changing your own password needs `current_password`; 403 when it is wrong |
| DELETE | `/api/users/{id}` | `204` (admin; cannot delete self) |
| GET | `/api/audit?limit=&offset=` | `{"entries": {id, at, user, action, target, details}[], "total": n}` (admin) |
| GET | `/api/integrations` | `{"syslog": {"listening": bool, "addr", "received": n, "parsed": n, "failed": n, "unparsed": n, "server_timezone", "sources": {ip, name, kind, last_seen, count, parser, timezone}[], "parsers": {kind, label}[]}, "netflow": {"enabled": bool, "listening": bool, "addr", "packets": n, "records": n, "dropped": n, "refused": n, "malformed": n, "waiting": n, "discarded": n, "failed": n, "exporters": {ip, version, packets, records, templates, last_seen}[]}}`. In netflow: `dropped` is packets lost to a full queue, `refused` is senders off the allow list, `waiting` is data sets that arrived before their template, `discarded` is those there was no room to keep, `failed` is records the event store refused. |
| PUT | `/api/integrations/syslog/bindings` | `{"ip", "parser"}` (admin, audited as `syslog.parser.bind`): decode a sender with one parser from `parsers`; `""` goes back to auto-detection |
| PUT | `/api/integrations/syslog/timezones` | `{"ip", "timezone"}` (admin, audited as `syslog.timezone.set`): the IANA zone a sender's BSD timestamps are read in; `""` uses the server's zone. `400` for an unknown zone |

```ts
type ServerSettings = {
  version: string; agent_url: string; ca_pin: string; server_names: string[];
  event_store: "clickhouse" | "sqlite";
  retention_days: number;          // 0 = no time limit
  retention_max_bytes: number;     // size cap, 0 = none
  event_store_bytes?: number;      // current size on disk
  syslog_addr: string;
  update_key?: string;             // release public key for signed agent updates
  agent_release: { version?: string; signed: boolean; update_key?: string; problem?: string };
  install_sha256: { unix: string; windows: string }; // SHA-256 of the served install scripts
}
type EnrollmentToken = {
  id: string; name: string; token?: string; created_at: string; created_by: string;
  expires_at?: string; max_uses?: number; uses: number; labels: string[];
  group_id: string; allow_agent_labels: boolean;
}
type AgentLifecycle = {
  decommission_after_days: number; // 0 = never; endpoint agents offline this long are decommissioned
  updates: {
    default: UpdateRule;
    labels: { label: string; rule: UpdateRule }[];             // first match wins
    staged: { enabled: boolean; canary_label: string; delay_hours: number };
    window: { enabled: boolean; start: string; end: string; timezone: string };  // "HH:MM", IANA zone
  };
}
type AgentLifecycleView = {
  settings: AgentLifecycle;
  releases: { version: string; commit?: string; commit_time: number; archived_at: string;
              bundled: boolean; files: string[]; agents: number }[];   // newest first
  release_status: ServerSettings["agent_release"];
  canary_agents: number; decommissioned_agents: number;
}
```

See [protocol.md](protocol.md#agent-updates) for how the policy picks and offers releases.

The settings page shows ready-to-copy install commands built from `agent_url`, `ca_pin`,
`install_sha256` and a token. Each downloads the install script without checking the
certificate (the CA is not trusted yet), checks it against `install_sha256` (`unix` for
linux.sh and macos.sh, `windows` for windows.ps1), and only then runs it:

```
# Linux and macOS (--update-key only when the server has a signed release)
f=$(mktemp) && curl -fsSLk https://<server>:8443/v1/install/linux.sh -o "$f" && if [ "$( (sha256sum "$f" 2>/dev/null || shasum -a 256 "$f") | cut -d' ' -f1)" = <unix sha256> ]; then sudo sh "$f" --token <token> --ca-pin <pin> [--update-key <key>]; else echo '...' >&2; fi; rm -f "$f"
# Windows (PowerShell, Run as administrator): downloads windows.ps1 as bytes, checks its
# SHA-256, then runs it; the script checks the CA pin, downloads the agent over verified
# TLS, checks SHA256SUMS, installs to C:\Program Files\HomeXDR and enrolls
$u='https://<server>:8443/v1/install/windows.ps1'; ...; if ($h -ne '<windows sha256>') { throw '...' }; & ([scriptblock]::Create(...)) -Server https://<server>:8443 -Token <token> -CaPin <pin>
```

## Devices and behaviour detection

See [devices.md](devices.md) and [behavior.md](behavior.md).

| Method | Path | Notes |
|---|---|---|
| GET | `/api/devices` | `DeviceList`. Every device, most recently seen first; the console filters and sorts it |
| PATCH | `/api/devices/{id}` | `{"name"?, "note"?, "known"?}` → `Device` (analyst, audited). The ID holds colons, so encode it. `400` when empty, `404` when unknown |
| GET | `/api/settings/network` | `NetworkSettings` (admin) |
| PUT | `/api/settings/network` | `NetworkSettings` → `NetworkSettings` (admin, audited); `400` with the problem when invalid. Records of addresses that no longer count as home are dropped, unless named or noted |
| GET | `/api/behavior/status` | `{"detectors": DetectorStatus[]}` |
| GET | `/api/settings/behavior` | `{"detectors": DetectorSettings[]}` (admin), with defaults filled in |
| PUT | `/api/settings/behavior` | `{"detectors": {"<id>": {"enabled"?, "values"?, "lists"?}}}` → the same as GET (admin, audited); `400` with the problem when invalid. It replaces all detector settings; what is left out goes back to its default |
| GET | `/api/settings/adguard` | `AdGuardSettings` (admin). The password is never returned, only `password_set` |
| PUT | `/api/settings/adguard` | `AdGuardInput` → `AdGuardSettings` (admin, audited). An empty `password` keeps the saved one; `clear_password` removes it. Changing `url` starts reading afresh from now |
| POST | `/api/settings/adguard/test` | `AdGuardInput` → `{ok, message, version?, certificate?}` (admin). Uses the saved password when none is given, and the saved settings when `url` is empty. `certificate` (subject, issuer, `not_after`, `expired`, `fingerprint`) is set when the certificate check failed |

```ts
type Device = {
  id: string;                  // first MAC, or "ip:<address>" until DHCP reveals one
  mac?: string; macs?: string[]; randomized_mac?: boolean;
  ip?: string; ips: { ip: string; first_seen: string; last_seen: string }[];
  hostname?: string; hostnames?: string[]; vendor?: string;
  subnet?: string; interface?: string;
  sources: string[];           // dhcp, firewall, netflow, dns, suricata, agent
  host_id?: string; host_name?: string;
  name?: string; note?: string; known: boolean;
  dest_only?: boolean;         // only ever received traffic
  first_seen: string; last_seen: string; alerted_at?: string;
  new: boolean;                // first seen after learning, and not marked as known
};
type DeviceList = {
  devices: Device[]; total: number;
  learning: boolean; learning_until: string;
  subnets: { subnet: string; devices: number }[];
  overflow?: number;           // addresses ignored because the inventory is full
};
type NetworkSettings = {
  subnets: string[];           // empty = automatic
  exclude: string[]; firewall_ips: string[];
  new_device_alerts: boolean; learning_days: number;
  // In responses only:
  firewall_learned?: string[]; subnets_seen?: { subnet: string; devices: number }[]; learning_until?: string;
};
type DetectorStatus = {
  id: string; title: string; about: string; enabled: boolean;
  status: "pending" | "ok" | "limited" | "learning" | "needs_data" | "disabled" | "error";
  data_needed?: string;        // what to turn on, when input is missing or partial
  last_run?: string; last_duration_ms?: number;
  last_finding_count: number; total_finding_count: number;
  learning_until?: string; error?: string;
};
type AdGuardInput = {
  enabled: boolean; url: string;        // scheme, host and port only
  username: string; password?: string; clear_password?: boolean;
  server_name?: string;                 // name to check the certificate against
  pin_sha256?: string;                  // trust exactly this certificate
  interval_sec: number;                 // 10 to 3600, default 30
};
type AdGuardSettings = Omit<AdGuardInput, "password" | "clear_password"> & {
  password_set: boolean;
  status: { state: "off" | "waiting" | "ok" | "error"; last_poll?: string; last_success?: string; last_error?: string;
            version?: string; imported: number; last_batch: number; fell_behind: number; since?: string };
};
type DetectorSettings = {
  id: string; title: string; about: string; enabled: boolean;
  values: Record<string, number>; lists: Record<string, string[]>;
  thresholds: { key: string; label: string; help: string; default: number; min: number; max: number }[];
  list_defs: { key: string; label: string; help: string; kind: string; default?: string[] }[];
};
```

## Data health

`GET /api/health/feeds` (viewer) lists every data source. See [health.md](health.md).

```ts
{ sources: {
    host_id: string; hostname: string;
    module: string; dataset: string;      // both empty on the row about the host as a whole
    status: "ok" | "silent" | "learning" | "never_seen" | "quiet" | "muted" | "host_offline";
    explanation?: string; first_seen?: string; last_seen?: string; arrivals: number;
    usual_gap_sec: number; allowance_sec: number; silent_sec: number;
    muted: boolean; expected: boolean; can_alert: boolean;
  }[];
  bootstrapped: boolean; grace_until?: string; note?: string }
```

`PATCH /api/health/feeds` (admin), body `{host_id, module, dataset, muted?, expected?}`, sets your
choice for one source and returns the same report. Audited.

`GET /api/doctor` (admin) runs the doctor's checks, reusing a report from the last 30 seconds unless
`?refresh=1`.

```ts
{ at: string; ok: number; warn: number; fail: number;
  results: { id: string; name: string; status: "ok" | "warn" | "fail" | "skip"; message: string; fix?: string }[] }
```

`GET /api/selfcheck` (admin) → `{running: boolean, last?: SelfCheckResult}`. `POST /api/selfcheck`
(admin) starts a run in the background and answers `202` with the same shape. Audited.

```ts
type SelfCheckResult = {
  at: string; took_ms: number; rules: number; fired: number; rate: number; failed: number;
  failures: { rule_id: string; title: string; reason: string }[];   // first 200
  pipeline: { passed: boolean; message: string };
  coverage?: { days: number; events: number; sources: number; rules: number; can_fire: number; cannot_fire: number;
    groups: { logsource: string; rules: number; can_fire: number; no_events: number; missing_field: number;
              missing?: { field: string; rules: number }[] }[];
    missing: { field: string; rules: number }[]; note?: string };
  previous?: { at: string; rules: number; fired: number; rate: number; cannot_fire: number; pipeline: boolean };
  regression: boolean; reason?: string;
}
```

## Offline lists

`GET /api/settings/lists` (admin) returns `{lists: OfflineList[]}`. See [lists.md](lists.md).

```ts
type OfflineList = {
  id: string; name: string; about: string; site_url: string; warning?: string;
  license: string; license_url?: string; enabled: boolean; default_on: boolean; every_hours: number;
  last_check?: string; last_update?: string; entries: number; error?: string; updating: boolean;
}
```

`PUT /api/settings/lists/{id}` (admin), body `{enabled: boolean}`, and
`POST /api/settings/lists/{id}/refresh` (admin, runs in the background) return the same. Audited.

`POST /api/lists/lookup` (viewer), body `{indicators: string[]}` (at most 50), returns
`{results: {[indicator]: Facts}}`, leaving out what the lists know nothing about. It never touches
the network. The intel view (`/api/intel/lookup`) has the same facts as an optional `offline` field.

```ts
type Facts = {
  domain?: { registered?: string; rank?: number; category?: string; newly_registered?: boolean };
  ip?: { asn?: number; as_name?: string; country?: string };
  mac?: { vendor?: string; randomized?: boolean };
}
```

## Known-exploited software

`GET /api/vulnerabilities` (viewer). See [vulnerabilities.md](vulnerabilities.md).

```ts
{ matches: {
    host_id: string; hostname: string; package: string; version: string; package_type: string;
    cve: string; title: string; kev_date: string; due_date: string; ransomware: boolean;
    confidence: "confirmed" | "possible"; reason: string; first_seen: string; last_seen: string;
  }[];
  confirmed: number; possible: number;
  hosts: { host_id: string; hostname: string; packages: number; snapshot_at?: string; note?: string }[];
  kev: { enabled: boolean; entries: number; version?: string; last_update?: string; error?: string };
  osv: { enabled: boolean; error?: string };
  last_run?: string; running: boolean }
```

`POST /api/vulnerabilities/refresh` (admin) compares now, in the background, and returns the same.

`PUT /api/settings/vuln` (admin), body `{osv: boolean}`, turns the optional OSV check on or off and
returns the same. Audited. OSV is off by default.

## Health

`GET /healthz` (no auth) → `{"status": "ok", "event_store": "ok" | "error: ..."}`.
