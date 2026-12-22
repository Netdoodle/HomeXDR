# homexdr-agent

The HomeXDR endpoint agent. It runs as a normal, visible system service
(`homexdr-agent.service` on Linux, `HomeXDR Agent` on Windows, `com.homexdr.agent` on
macOS), collects telemetry,
runs read-only collectors, and performs a small fixed set of response actions that the
host's owner triggers from their own console. It logs everything it does and uninstalls
cleanly. See [`docs/architecture.md`](../docs/architecture.md) and
[`docs/protocol.md`](../docs/protocol.md) for the system design.

## Layout

| Package | What |
|---|---|
| `cmd/homexdr-agent` | CLI: `enroll`, `install`, `uninstall`, `run`, `status`, `version` |
| `internal/config` | Local config file (the local policy) |
| `internal/identity`, `internal/enroll` | Key, certificates, pinned CA and command key; enrollment with CA pinning |
| `internal/state` | Runtime state: central config, isolation, seen command IDs |
| `internal/transport` | mTLS client for the agent API (pinned CA only) |
| `internal/spool` | Disk queue of events (segment files, size-bounded, survives restarts) |
| `internal/pipeline` | Stamping and central-config filters between sensors and spool |
| `internal/supervisor` | Runs sensors, restarts them with backoff or on config change |
| `internal/commands` | Signed-command verification (signature, agent, expiry, replay, policy) and dispatch |
| `internal/selfupdate` | Signed self-update: verify the release, swap the binary, re-exec, roll back if it keeps crashing |
| `internal/fileops` | Quarantine, restore, hash, file.get |
| `internal/sensors/{fim,logtail,inventory}` | Cross-platform sensors |
| `internal/collect` | Cross-platform collectors (`file.find`) |
| `internal/core` | The runtime that wires it all together |
| `internal/platform` | The core/OS boundary; `linux`, `windows`, `darwin` implement it |
| `internal/filerate` | Per-tree rate limit of the file sensors |

### File event rate limit and executable hashes

The file sensors (Linux and macOS) send at most 200 changes a second, in bursts up to
1000, per tree of the file system: temp folders, each user's home, each user's autostart
files (`.ssh`, shell profiles, `.config/autostart`, `Library/LaunchAgents`), `/var/log`,
`/var/spool`, `/var/lib`, `/var/cache`, `/var/www`, container storage, the rest of `/var`,
application folders and everything else each have their own budget, so a flood in a temp
folder or a build in a home folder cannot hide a change elsewhere. Every tree has a second
budget, shown as "var/lib (root)", for places only root can change (the file and all folders
above it owned by root and not writable by a group or others) and, on Linux, for changes made
by a process with a real UID of root. So a user, or a world-writable folder in a root-owned
tree, cannot use up what root's changes count against. Changes to system paths
(`/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/boot`, `/root/.ssh`,
cron spools; on macOS `/System`, `/Library` except its caches and logs, `/private/etc`),
to decoy files and under the paths of file integrity monitoring are never limited. What
was dropped is shown per tree in the file sensor's status message ("events dropped by the
rate limit: temp 1520, home/alice 3"). The server also gets an event (Linux, macOS, Windows)
(`event.action: file_events_dropped`, with `file_rate.bucket`, `file_rate.dropped` and
`file_rate.dropped_total` in `data`) when a tree starts dropping, and then at most one a
minute per tree. Windows has trees too: `C:\Windows\System32`, `SysWOW64`, `Tasks` and the
all-users Startup folder are never limited; `Windows\Temp`, the rest of `Windows`, each user's
folder (with Startup on its own), `ProgramData` and `Program Files` have their own budgets.
Changes by root (macOS, Linux) or LocalSystem (Windows) use a separate budget per tree.

Executable hashes are cached by file identity, size, modification time and change time
(on Windows: volume and file ID, size, last write and change time, and the file's USN),
so a file rewritten with its size and modification time put back is hashed again. Files
that others can write (group- or world-writable on Linux and macOS; on Windows, owned by
or writable for anyone but SYSTEM, Administrators and TrustedInstaller) are hashed every
time and never cached. On Windows the version resource is read from the same open file as
the cache key, and a program path that is a link by the time it is opened is not followed.

### Linux platform

| Sensor | Primary | Fallback |
|---|---|---|
| process | eBPF `tp_btf/sched_process_exec` + `sched_process_exit` (argv, exit code, parent, uid) | netlink proc connector (`procconn`, initial PID namespace only), then `/proc` polling (`procfs`); both reported as `degraded` |
| network | eBPF `inet_sock_set_state` (outbound) + `inet_csk_accept` return (inbound), with PID | `/proc/net/tcp{,6}` polling |
| file | fanotify filesystem marks (create, delete, rename, close-after-write; with PID) | recursive inotify (no PID) |
| auth | journald (`journalctl -f -o json`, auth/authpriv facilities) | `/var/log/auth.log` or `/var/log/secure` |
| dns | eBPF on `udp_sendmsg`/`udpv6_sendmsg` (queries to port 53) and `udp_recvmsg`/`udpv6_recvmsg` (answers from port 53), with PID; BPF trampolines (fentry/fexit), else kprobes | AF_PACKET capture of UDP port 53 (`afpacket`, no PID, agent's network namespace only), reported as `degraded` |
| library | not implemented on Linux (reported as unavailable) | |

Process entity IDs use the start time in clock ticks (`/proc/<pid>/stat` field 22). The
eBPF programs report `task->group_leader->start_boottime`, which the agent divides by
`1e9 / USER_HZ`, giving the identical value; `TestEBPFStartKeyMatchesProc` checks this
against a live process. PIDs are translated to the agent's own PID namespace in BPF, so
the agent also works inside containers and WSL.

The DNS sensor emits one event per query (`event.category: network`, `event.type:
protocol`, `network.protocol: dns`): it waits up to 5 s for the answer, then reports
`dns.type: answer` with `dns.response_code`, `dns.answers`, `dns.resolved_ip` and
`event.duration`, or `dns.type: query` alone. The eBPF programs copy the first 512
bytes of each message in the context of the process doing the I/O, so a lookup through
a local stub resolver (systemd-resolved on 127.0.0.53) is attributed to the
application, and the stub's upstream query to the stub. Messages are parsed in Go
(`dnsparse.go`; names lowercased, without the trailing dot). Identical queries (same
process, name and type) within 1 s are reported once. The agent's own lookups are not
reported. Not covered: DNS over TCP, DoT and DoH (encrypted, invisible to a port 53
hook), mDNS/LLMNR, and answers to sockets bound to port 53 (DNS servers' own sockets).

Isolation uses a dedicated nftables table `inet homexdr` (or `HOMEXDR-*` iptables chains
when `nft` is missing) that allows loopback, the server's IPs and port, DNS to the
configured resolvers, DHCP, IPv6 neighbour discovery and the allow lists, and drops
everything else, including forwarded traffic. Release deletes the table.

### macOS platform

Intel and Apple silicon, built without cgo (`GOOS=darwin`). Full telemetry needs macOS 13
or later and **Full Disk Access** for `/usr/local/bin/homexdr-agent` (System Settings ›
Privacy & Security › Full Disk Access › +, then Cmd-Shift-G to type the path; restart the
agent with `sudo launchctl kickstart -k system/com.homexdr.agent`).

| Sensor | Primary | Fallback |
|---|---|---|
| process | Endpoint Security through Apple's `eslogger` (`exec` with argv, cwd, TTY and code signing; `exit` with status) | `sysctl kern.proc.all` polling every second (`sysctl`, misses shorter processes, no exit codes), reported as `degraded` |
| network | `lsof -i` polling every 5 s (`lsof`): new TCP connections with PID, direction from the listening ports | |
| file | `eslogger` `create`, `rename`, `unlink` and `close` after a write, with the process | none (FIM still runs) |
| auth | `eslogger`: SSH and console logins/logouts, screen lock/unlock, Screen Sharing, Open Directory/Touch ID authentications; on 14+ also `sudo`, `su` and account and group changes | `log stream` for sshd and sudo messages (`unifiedlog`), parsed like the Linux auth log |
| dns | BPF capture of port 53 on the en, bridge, utun, ppp and lo interfaces (needs root), the shared DNS parser; no process attribution, reported as `degraded`. A Mac that upgrades to encrypted DNS (DoH/DoT, for example when the router advertises it) sends nothing on port 53, so its own lookups are not seen; traffic of other hosts routed or shared through it still is | |
| applog | `log stream` for application error and fault messages (`applog`, `event.dataset: macos.unifiedlog`) with process, subsystem and category. Settings: level (`fault`, `error`, `default`), only some subsystems, subsystems or processes to skip, and a cap per minute (default 300). The same message from the same process is sent once a minute; what the cap drops shows in the sensor status | |
| library | not implemented on macOS yet (reported as unavailable) | |

The process sensor's `eslogger` client also reports the low-volume security events
macOS has no other sensor for: launch items added or removed (`launch_item_added`, with
the plist and program; the usual persistence), XProtect detections and remediations
(`malware_detected`), Gatekeeper overrides (15+), privacy permission (TCC) changes
(15.4+) and configuration profiles (14+). Events a release does not have are left out
(`eslogger --list-events`). The agent's own child processes (`lsof`, `launchctl`) are not
reported. Process entity IDs use the start time in microseconds (`p_starttime`, which
Endpoint Security reports too), so polled and streamed events of one process join.

The `persistence.autoruns` artifact lists launch daemons and agents (system and each
user's), legacy startup items, cron jobs, shell start-up files and `authorized_keys`, and on
macOS 13+ the Background Task Management database behind System Settings › General › Login
Items (`sfltool dumpbtm`): login items, apps' background tasks, and launch agents and daemons
registered from inside an app bundle (`source: btm`, with the developer, team ID and parent
app). A launchd job switched off under Login Items is reported with `enabled: false` and
`login_items_allowed: false`.

`eslogger` is Apple's own Endpoint Security client: it gives the agent ES events without
the Apple-granted entitlement a custom client needs. It prints JSON that the agent decodes
(`internal/platform/darwin/eslog.go`); the environment of executed processes is never
recorded. Without Full Disk Access `eslogger` refuses to start and the sensors fall back,
showing the reason in the host's sensor status. **Full Disk Access survives updates only
when the build is signed with a certificate** (`deploy/macsign`, see
[macOS signing](../deploy/macsign/README.md)): the server image signs the macOS agents
with one fixed certificate and the identifier `com.homexdr.agent`, so every update is the
same program to macOS. Without a certificate, arm64 builds are ad-hoc signed and macOS ties
the grant to that exact build, so **grant Full Disk Access again after each update**.
Intel builds without a certificate are unsigned, so macOS keys the grant on the path and
it survives updates (seen on macOS 15.7). Moving a Mac from ad-hoc to certificate-signed
builds, or to a different certificate, needs one new grant.

Isolation loads pf rules (same allow list as Linux) into the anchor
`com.apple/000.HomeXDR`, which the stock `/etc/pf.conf` evaluates through
`anchor "com.apple/*"`, so pf.conf is not edited. The agent enables pf with a reference
token (`pfctl -E`, released on `host.release`), flushes existing states, and refuses to
isolate if a customised pf.conf has no `com.apple/*` anchor. Kill checks the start time
before signalling, as on Linux (macOS has no pidfd).

The service is a launchd daemon (`/Library/LaunchDaemons/com.homexdr.agent.plist`,
`KeepAlive`), logging to `/Library/Logs/HomeXDR/agent.log` with rotation through
`/etc/newsyslog.d/homexdr.conf`. Config: `/Library/Application Support/HomeXDR/agent.json`;
data: `/Library/Application Support/HomeXDR/data`.

### Windows platform

| Sensor | Primary | Fallback |
|---|---|---|
| process | Sysmon: `Microsoft-Windows-Sysmon/Operational`, events 1 (create) and 5 (terminate), from standalone Sysmon or the Sysmon feature built into Windows | Security log: events 4688 (create) and 4689 (exit); reported as `degraded` while process creation auditing or command lines are off |
| network | Sysmon event 3 (NetworkConnect) | none; `degraded` without Sysmon |
| file | Sysmon events 11 (FileCreate), 2 (creation time changed), 26 (FileDeleteDetected) | none; `degraded` without Sysmon |
| registry | Sysmon events 12, 13, 14 (key and value changes) | none; `degraded` without Sysmon |
| dns | Sysmon event 22 (DnsQuery), while Sysmon runs HomeXDR's configuration | `Microsoft-Windows-DNS-Client/Operational` event 3008, turned on by the sensor |
| library | Sysmon events 7 (ImageLoad, filtered) and 6 (DriverLoad) | none; `degraded` without Sysmon |

Both sources are Windows Event Log channels (`event.module: eventlog`), read in pure Go
through `wevtapi.dll`. Events use the same names as on Linux (`event.action` `exec` and
`exit`, `event.dataset: process`), with `event.provider` and `event.code` set to the
source's provider and event ID and the record's channel and record ID in
`data.winlog.channel` and `data.winlog.record_id`. Reading either log needs SYSTEM or
administrator rights; the service runs as SYSTEM.

What each source needs:

- **Sysmon**: installed, with a configuration that logs events 1 and 5. Sysmon supplies
  the hashes (per its `HashAlgorithms` setting), version resource fields, integrity level,
  working directory and the parent's command line itself. The agent adds the user's SID
  (read from the process while it runs) and, when `hash_executables` is on and Sysmon
  gave no SHA-256, hashes the executable.
- **Security log**: "Audit Process Creation" (success) for 4688, "Audit Process
  Termination" for 4689, and "Include command line in process creation events" for
  command lines. `homexdr-agent install` turns all three on and prints what it changed;
  `uninstall` restores the settings from before the first install (saved in
  `C:\ProgramData\HomeXDR\audit-before-install.json`). To set them by hand, as
  administrator:

  ```bat
  auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030} /success:enable
  auditpol /set /subcategory:{0CCE922C-69AE-11D9-BED3-505054503030} /success:enable
  reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
  ```

  A domain Group Policy that sets these wins at its next refresh. The agent fills in what
  4688 lacks: the version resource of the image (`process.pe.*`, read from the file
  itself rather than its language resource, cached like the hashes above),
  the working directory and session from the live process, the command line from the live
  process when auditing leaves it out (only for processes still running when the event
  is read, which is why the sensor stays `degraded` until command lines are on), the
  SHA-256 when `hash_executables` is on (the same 128 MiB limit as on Linux, computed off
  the event path), and the parent's command line and user from the process table. No
  imphash or code signature on this path.

  For a program started from a network share (a UNC path or a mapped drive) the event
  reader opens nothing: the hash and version resource are read by two workers, and the
  start event waits at most 5 s for them. When the share is slow or the workers are busy
  it is sent without them, tagged `network_path_not_hashed` if a hash was wanted. Such
  files are never cached.

The sensor uses Sysmon when its channel exists and is enabled, and otherwise the
Security log; it notices Sysmon being installed or removed within a minute. With the
Security log it reads the audit policy (`AuditQuerySystemPolicy` and the registry value)
every minute and keeps subscribing whatever it finds, so events flow as soon as the
policy is turned on; its status message says what is missing. The running agent never
changes the policy; only `install` and `uninstall` do (`hostsetup.go`, through the
setters in `audit.go`).

`install` also turns on the Task Scheduler operational log
(`Microsoft-Windows-TaskScheduler/Operational`), which is off by default and which the
event log sensor reads; `uninstall` turns it off again if it was off before the first
install (recorded in the same backup file as `TaskSchedulerLogWasEnabled`). For an
install made before this existed, the service records the log's current state in the
backup file and turns the log on once, the next time it starts as SYSTEM; a failure is
only logged.

`process.user` carries the SID (`user.id`), name and domain. In 4688 the account is the
target account when the process was started for another user (`runas`, services), else
the creator's. LocalSystem, LOCAL SERVICE and NETWORK SERVICE get their canonical names
(`NT AUTHORITY\SYSTEM`; Security events name LocalSystem after the computer account).
`process.integrity_level` is `low`, `medium`, `high` or `system` (`untrusted` below
low). `process.elevated` is true for a full token of a split administrator (4688
`%%1937`), false for a limited one (`%%1938`), and follows the integrity level otherwise
(`%%1936`, which covers SYSTEM, services, standard users and UAC turned off; also for
Sysmon).

Process entity IDs use the creation time as a FILETIME. For a start event the agent reads
it with `GetProcessTimes` when a process with that PID exists and was created within 5 s
before the event; anything else is a different process that reused the PID, and then the
event's time (Sysmon's `UtcTime`, else the record's `TimeCreated`) stands in. The key is
kept in a process table (filled from a snapshot of the running processes at startup,
bounded to 65,536 entries, exited processes kept for a minute) so exit events and
children get the same ID; Sysmon's `ProcessGuid` links children to parents even across
PID reuse. A parent whose creation time is later than its child's is normally a newer
process that reused the PID, but a clock set back after boot (a PC that reads the
hardware clock as local time until NTP corrects it) gives every boot-time process such a
time. So a parent is still accepted when its executable matches the one the event names,
or when its creation time is later than now, which only a clock change can produce.
Like on Linux, processes already running at startup produce no events, and the
exit of a process the sensor never saw and that is gone is dropped. Once a minute, running
entries whose process has disappeared are marked exited, for exits that are never logged.

Each subscription keeps a bookmark in `<data dir>\eventlog\process-<channel>.bookmark`,
saved every 5 s and on stop. After a restart the sensor resumes after the last record it
handled, so records logged while the agent was stopped are still reported. Without a
usable bookmark it starts at new records, with the bookmark set to the newest matching
record already in the log. Switching sources deletes the other source's bookmark, so a
later fallback does not replay an old backlog. The Event Log reader (`evtlog.go`) is
shared by all the Windows sensors.

#### Network, file, registry, DNS and library sensors

These five sensors read Sysmon's telemetry events (`sysmonmap.go`, `sysmonfeed.go`; dns has a
second source, below); which
events HomeXDR's Sysmon configuration logs, and with which filters, is in
[docs/sysmon.md](../docs/sysmon.md). They share one subscription to the Sysmon log, for
the events of the sensors that are on plus process start and exit, with its own bookmark
(`<data dir>\eventlog\telemetry-<channel>.bookmark`); the process events keep the
reader's own process table current, so every event carries the same `process.entity_id`
as the process sensor's (found by Sysmon's `ProcessGuid`, else by PID and start time).
Turning one of the sensors on or off resubscribes with the new set of events. Events use
the shapes of the Linux sensors, with `event.module: eventlog`, `event.provider`
`Microsoft-Windows-Sysmon` and `event.code` the Sysmon event ID:

| Sensor | `event.category` / `type` | `event.action` | Fields |
|---|---|---|---|
| network (3) | `network` / `connection`, `start` | `connection_attempted` (Initiated=true, `network.direction: outbound`), `connection_accepted` (inbound) | `source.*` (the initiator, as in Sysmon), `destination.*` with `ip`, `port` and `domain` (Sysmon's host name), `network.transport`, `network.type` |
| file (11) | `file` / `creation` | `created` (also files overwritten) | `file.path`, `name`, `directory`, `extension`; `data.CreationUtcTime` |
| file (2) | `file` / `change` | `creation-time-changed` | as above, with `data.PreviousCreationUtcTime` |
| file (26) | `file` / `deletion` | `deleted` | as above, with `file.hash.*` and `data.IsExecutable` |
| registry (12-14) | `registry` / `creation`, `deletion`, `change` | Sysmon's EventType: `CreateKey`, `DeleteKey`, `DeleteValue`, `SetValue`, `RenameKey` | `registry.path` (Sysmon's TargetObject, `HKLM\...`), `hive`, `key`, `value`; `registry.data.strings` is Sysmon's Details as written (`DWORD (0x00000001)`); `data.NewName` for renames |
| dns (22) | `network` / `protocol` | `dns_query` | `dns.question.name`, `dns.response_code` (from QueryStatus: 0 NOERROR, 9003 NXDOMAIN, ...), `dns.answers`, `dns.resolved_ip`; `data.QueryStatus`; no record type or server address (Sysmon does not log them) |
| library (7) | `library` / `start` | `image-loaded` | `dll.path`, `name`, `hash`, `pe.*`, `code_signature`; `data.Signed`, `Signature`, `SignatureStatus` |
| library (6) | `driver` / `start` | `driver-loaded` | the driver in `file.*` with `code_signature`; `data.ImageLoaded`, `Signed`, `Signature`, `SignatureStatus`; no process |

Sysmon has no rename event, so Windows reports no file renames. Events the agent itself
causes are dropped. Without Sysmon (or with its log disabled) the network, file,
registry and library sensors are `degraded` and say how to get it; when HomeXDR does not manage the Sysmon configuration they are
`running` with a note that events come only if that configuration logs them. While a
sensor runs, the eventlog sensor leaves its Sysmon events out of the Sysmon channel.
File events are rate limited like on Linux and macOS (200 a second, bursts of 1,000;
decoys and integrity-monitored paths are never limited); the status counts what was
dropped.

**DNS without HomeXDR's Sysmon configuration** (`dnsclient.go`). When Sysmon is off,
missing or has rules someone else wrote, the dns sensor reads event 3008 (query
completed) of `Microsoft-Windows-DNS-Client/Operational` instead, never both, so a query
is reported once. The events have the same shape as Sysmon's (`event.code: 3008`,
`event.provider: Microsoft-Windows-DNS-Client`), plus `dns.question.type`; the process is
the one that logged the record. Reverse lookups and the agent's own queries are left
out. Windows ships that log turned off: the sensor turns it on, records that in
`C:\ProgramData\HomeXDR\dnsclient-before-homexdr.json`, and turns it off again when
the dns sensor is switched off or the agent is uninstalled. A log that was already on is
left on. If it cannot be read the sensor is `degraded`. Lookups that do not go through
the Windows resolver (an application's own DNS or DoH client) are not logged. With the
dns sensor on, the eventlog sensor leaves 3008 out if that channel is listed.

**eventlog sensor.** Forwards every record from the channels listed in the central
config (agent config → Windows Event Log; by default Security, System, Application,
Sysmon, both PowerShell logs, Defender, Task Scheduler, WMI, BITS, Code Integrity and
OpenSSH). Each channel has
its own subscription and bookmark. A channel that is not installed (Sysmon on most PCs)
is noted in the status and checked again every 5 minutes; a disabled or unreadable one
makes the sensor `degraded` and is retried every minute. Records keep their EventData
verbatim in `event.data` under the names Windows uses (`TargetUserName`, `LogonType`,
`ScriptBlockText`, ...), unnamed values go to `data.Data` (the classic "Windows
PowerShell" log), and `data.Channel` names the log, so Sigma rules for Windows logs need
no mapping. `event.dataset` is `windows.<Sigma service>` (`windows.security`,
`windows.powershell-classic`, `windows.windefend`, ...), which is how the server matches
`logsource: service:`; `event.provider` and `event.code` are the provider and event ID.
Logons (4624, 4625, 4634, 4647, 4648) also get ECS `authentication` fields (`user.*`,
`source.ip`, outcome), account and group changes (4720-4742, 4728/4732/4756 member
added, 4729/4733/4757 member removed) `iam` fields, and service installs (7045, 4697)
`service.*`. A 4738 message lists the attributes the change touched (for example
`UserAccountControl`, `AllowedToDelegateTo`, `SidHistory`).

From the Application log (`windows.application`) only critical, error and warning records
are read, plus everything from `Application Error`, `Application Hang`, `Windows Error
Reporting` and `MsiInstaller`, so crashes, hangs and installs arrive without the
information noise. A default config saved in the console keeps its own channel list: add
`Application` to it there.

Left out: 4688/4689 and Sysmon 1/5 while the process sensor runs, Windows Filtering
Platform connections (5156-5158), Credential Manager reads (5379) and PowerShell console
startup notices (40961/40962/53504).

Directory and Kerberos events from a domain controller get fields too. 5136 (directory
object modified), 4662 (directory object accessed) and 4673 (sensitive privilege use)
get `iam` fields and `user.*` for the acting account. A 4662 whose `Properties` names a
directory replication right (the three GUIDs behind DCSync) also gets
`data.ds_replication_right: true`, so a rule can match it without parsing the GUIDs;
`Properties` itself stays verbatim. 4768, 4769, 4771 and 4776 get `authentication`
fields: `user.name`/`user.domain`/`user.id` (the account asking), `source.ip` (the
`::ffff:` prefix is stripped) and `event.outcome`, plus `kerberos.*` for the Kerberos
three: `kerberos.service_name`, `kerberos.ticket_encryption_type` (lowercase hex such
as `0x17`), `kerberos.encryption` (`rc4-hmac`, `aes256-cts-hmac-sha1-96`, ...),
`kerberos.status` (the result or failure code, `0x0` is success),
`kerberos.ticket_options` and `kerberos.pre_auth_type`. These events are only logged
when the matching audit subcategories are on; see the domain controller note below.

**Domain controllers.** When the NTDS service exists, the agent reports the role
`domain_controller` in its host info and the console shows a Domain controller badge.
On a domain controller it also reads the system audit policy (the same Win32 call the
process sensor uses, at the host-info refresh interval) and lists the subcategories
that lack auditing: Credential Validation, Kerberos Authentication Service, Kerberos
Service Ticket Operations, Computer Account Management, Security Group Management,
User Account Management, Directory Service Access, Directory Service Changes, Logon and
Sensitive Privilege Use. The host page shows each gap with an
`auditpol /set /subcategory:{GUID} ...` command. The agent never changes audit policy;
the same settings can be applied by Group Policy under Advanced Audit Policy
Configuration.

Not covered yet on Windows: the artifact collectors and self-update. `process.kill` works: it
checks the entity ID (creation time) through the same handle it terminates with, kills
children before parents with `tree`, and refuses system-critical processes (`csrss.exe`,
`lsass.exe`, `services.exe`, ...). File quarantine, restore, hash and get are
cross-platform.

Host isolation uses the Windows Filtering Platform (WFP), not Windows Firewall rules: a
persistent provider and sublayer named **HomeXDR** (weight 0xFFFF, above Windows
Firewall's) with filters at the ALE connect and receive/accept layers for IPv4 and IPv6.
Loopback, the server's addresses and port, DNS to the adapters' resolvers, DHCP/DHCPv6 and
`isolation_allow` are *hard* permits (the action right is cleared, so a Windows Firewall
block rule cannot cut the agent off); everything else is blocked, and a Windows Firewall
allow rule cannot let it back in. Changing the filters makes Windows re-authorise open
connections, so existing connections to anything not allowed stop too. The filters are
persistent: they stay through an agent restart and a reboot (they load when the Base
Filtering Engine starts, before the agent) until the host is released. To remove them by
hand, run `homexdr-agent uninstall` (it always releases first); `netsh wfp show filters`
lists them under the HomeXDR provider, and `homexdr-agent status` shows whether the host
is isolated.

`homexdr-agent install` (from an elevated prompt) enrolls, sets up auditing as above and
registers the **HomeXDR Agent** service (`HomeXDRAgent`, LocalSystem, automatic start),
which runs `<exe> run`. The Service Control Manager restarts it 5 s after an unexpected
stop. Under the service the log goes to `<data dir>\logs\agent.log` (rotated at 10 MB).
The config file and data directory get a protected ACL that only SYSTEM and
Administrators can open, instead of inheriting `C:\ProgramData`'s, which every user can
read.

Any user may create folders in `C:\ProgramData`, so `install` and `enroll` first make sure
`C:\ProgramData\HomeXDR` itself is HomeXDR's: a missing folder is created owned by
Administrators with the same protected ACL (no inheritance), and an existing one is
checked from a handle that does not follow links:

- a link or junction, a file, a folder owned by anyone but SYSTEM, Administrators,
  TrustedInstaller or a member of the Administrators group, a folder without an ACL, or
  one with an explicit permission that lets anyone else write, change permissions or
  take ownership: install stops and says why (delete the folder after checking it);
- a folder whose only write access for users is inherited from `C:\ProgramData` (what
  versions before this check left) is locked down, and then everything in it must be
  owned by administrators, without links and without user write access, or install
  stops (the folder stays locked);
- a folder that only administrators can change is kept, and its ACL applied again.

The service runs the same check at every start, so agents installed by earlier versions
and updated since are locked down too; there a refusal is only logged. The PowerShell
installer refuses an install folder (`-InstallDir`) that anyone but SYSTEM,
Administrators and TrustedInstaller can change, since the service runs from it as
SYSTEM. `uninstall` stops and deletes the service, restores the audit settings, and with
`--purge` deletes the config and data.

## Build

Requires Go 1.26+. The eBPF objects are committed, so no clang is needed:

```sh
cd agent
go build -o homexdr-agent ./cmd/homexdr-agent                       # current OS
GOOS=linux GOARCH=arm64 go build -o homexdr-agent-linux-arm64 ./cmd/homexdr-agent
GOOS=windows go build -o homexdr-agent.exe ./cmd/homexdr-agent
GOOS=darwin GOARCH=arm64 go build -o homexdr-agent-darwin-arm64 ./cmd/homexdr-agent
```

The Go linker ad-hoc signs darwin/arm64 binaries, which Apple silicon requires; Intel
binaries run unsigned. The server image replaces that with a certificate signature when
the build has one ([deploy/macsign](../deploy/macsign/README.md)).

Set the version with
`-ldflags "-X github.com/Netdoodle/homexdr/shared/version.Version=v0.1.0"`.

### Regenerating the eBPF programs

The C sources are in `internal/platform/linux/bpf/` (`process.bpf.c`, `network.bpf.c`,
`dns.bpf.c`).
They use CO-RE against a small hand-written header (`hx_vmlinux.h`) instead of a full
`vmlinux.h`. After editing them, rebuild the objects and Go bindings on Linux with
clang, llvm-strip and the libbpf headers installed (`apt install clang llvm libbpf-dev`):

```sh
cd agent/internal/platform/linux/bpf
go generate ./...
```

This runs `bpf2go` (cilium/ebpf v0.22.0) for amd64 and arm64 and rewrites the
`*_bpfel.go` / `*_bpfel.o` files. Commit them.

The eBPF path needs kernel BTF (`/sys/kernel/btf/vmlinux`), Linux 5.8+ (ring buffer)
and root (or CAP_BPF + CAP_PERFMON). The DNS programs need 5.14+ (they read
`iov_iter.iter_type`); they use BPF trampolines where the kernel has them (x86-64,
arm64 6.0+) and kprobes otherwise. Otherwise the agent falls back as described above.

### Tests

```sh
go test ./...                                           # any OS
sudo go test ./internal/platform/linux/                 # also runs the live eBPF, DNS, fanotify, kill and journald tests
sudo HOMEXDR_NETNS_TEST=1 go test -run NFTRulesetInNetns ./internal/platform/linux/
go test -fuzz FuzzParseDNS -fuzztime 1m ./internal/platform/linux/
go test ./internal/platform/windows/                    # on Windows: Event Log parsing, process mapping and live Application log tests
go test ./internal/platform/darwin/                     # on macOS: also the live process table, lsof, plist, collector and eslogger tests
sudo go test -run TestLiveDNSCapture ./internal/platform/darwin/   # live BPF DNS capture (skipped without root)
```

The macOS parsers and the eslogger event mapping are tested on every OS; CI runs the live
tests on Apple silicon and Intel runners.

The tests of the label and link checks (`internal/safefile`, `internal/tail`,
`internal/sensors/fim`, the `lineage` and `container` tests in `internal/platform/linux`)
behave differently as root and as an ordinary user, and check both; run them both ways
when you change those checks.

The Windows live tests write records to the Application log as a normal user and check
that a subscription receives them and that a saved bookmark resumes without duplicates or
gaps. Run them from an elevated prompt to also run the sensor against the Security log or
Sysmon; unelevated, those are skipped. No test changes the audit policy.

The live DNS tests answer their own queries with a throwaway server on 127.0.0.77:53
(and `[::1]:53`); `TestDNSSensorGetent` also resolves example.com with `getent` through
the host's resolver.

The last one loads the generated isolation ruleset with the real `nft` binary into a
throwaway network namespace (never the host's own) and removes it again.

## Install

The console's settings page shows the CA pin and creates enrollment tokens. On Linux the
server's install script downloads the binary over a pinned connection and runs
`homexdr-agent install`. Manually, as root:

```sh
install -m 0755 homexdr-agent /usr/local/bin/homexdr-agent
homexdr-agent install --server https://xdr.example.lan:8443 \
  --token <enrollment token> --ca-pin sha256:<hex> [--labels lab,linux]
```

`--labels` are only kept when the token was created with "Keep labels the agent asks
for"; otherwise the host gets the token's labels alone.

`install` enrolls (unless already enrolled), writes `/etc/systemd/system/homexdr-agent.service`
(`Restart=always`) and runs `systemctl enable --now`. On Windows the console's command (PowerShell, Run as
administrator) runs `/v1/install/windows.ps1`, which checks the CA pin, downloads the
agent over the pinned connection, checks `SHA256SUMS`, copies it to
`C:\Program Files\HomeXDR\homexdr-agent.exe` and runs `install` from there, which
registers the `HomeXDRAgent` service; manually, run the same `install` command from an
elevated PowerShell in the folder that holds the binary (`.\homexdr-agent.exe install ...`).
On macOS the console's command runs the same script
(`/v1/install/macos.sh`), which installs `/usr/local/bin/homexdr-agent` and loads the
launchd job; then grant Full Disk Access (above).

Add `--update-key ed25519:<base64>` (shown on the console's settings page once the server
has a signed release) to let the agent update itself; see [Automatic updates](#automatic-updates).

On Unraid, which has no systemd and keeps its root file system in RAM, use the plugin in
[`deploy/unraid`](../deploy/unraid/README.md) instead of `install`.

`enroll` refuses to run without `--ca-pin` unless you pass `--insecure-tofu`, in which
case it prints the pin it trusted so you can compare it with the console. After
enrollment the stored CA is the only trusted root.

Other commands:

```sh
homexdr-agent run        # foreground (what the service runs); --config <path> for a non-default file
homexdr-agent status     # enrollment, service, isolation, queue and sensor status
homexdr-agent version
```

## Config file and local policy

`/etc/homexdr/agent.json` (Linux), `/Library/Application Support/HomeXDR/agent.json`
(macOS) or `%ProgramData%\HomeXDR\agent.json` (Windows), mode 0600:

```json
{
  "server_url": "https://xdr.example.lan:8443",
  "ca_pin": "sha256:9c9f...",
  "allowed_actions": ["process.kill", "host.isolate", "host.release", "file.quarantine",
                      "file.restore", "file.get", "file.hash", "artifact.collect"],
  "isolation_allow": ["192.168.1.10", "10.0.0.0/24"],
  "log_level": "info",
  "data_dir": "/var/lib/homexdr",
  "auto_update": true,
  "update_key": "ed25519:<release public key, base64>"
}
```

- **`allowed_actions` is the local policy.** Only these command types run; anything else
  is rejected and reported as `rejected`. Leaving the key out means all of the above; an
  empty list (`[]`) allows nothing (telemetry only). The server cannot change this file;
  it only learns the list from heartbeats so the console can hide disallowed actions.
  Restart the agent after editing it.
- `isolation_allow` lists IPs/CIDRs that stay reachable while the host is isolated, in
  addition to the server, DNS, DHCP and loopback (e.g. your admin workstation).
- `auto_update` and `update_key` let the agent install new versions the server offers,
  but only releases signed with that key, a release key kept on the host that builds the
  server, not in the server. Leave them out to update by hand.
- Everything else (sensors, filters, FIM paths, log files, batching, spool size) is the
  central config, set in the console and delivered with heartbeats.

Log files and FIM paths are read without following a link that a user could have made.
On Linux and macOS each folder on the way is opened without following links; a symbolic
link is followed only when the folder it sits in is owned by root and writable by no one
else, and a file with more than one hard link is not read in a folder others can write.
On Windows a junction, mount point or symbolic link is followed only when SYSTEM,
Administrators or TrustedInstaller owns it (hard links are not checked there). Normal files
read as before. A log file refused this way is skipped and named in the `logs` sensor's
status (degraded) until it is a plain file again; FIM records such a file without a hash and
says how many it skipped in the `fim` sensor's status. This only matters when a log file or
FIM path is in a folder a user can write.

Every command is checked before it runs: Ed25519 signature with the command key pinned
at enrollment, addressed to this agent, not expired, not seen before (the last 1000 IDs
are persisted), and allowed by the local policy. There is no command that runs arbitrary
programs.

The data dir (`/var/lib/homexdr`, mode 0700) holds the agent key and certificates,
`state.json`, the event spool, the FIM baseline, read offsets, `status.json` and the
quarantine (`quarantine/<id>/file` with permissions removed, plus `meta.json`).

Quarantine refuses the agent's own files, files on network shares, and operating-system
files, so one command cannot leave a host unbootable: `%SystemRoot%` (except its `Temp`
folder) and the boot files on Windows; `/bin`, `/sbin`, `/lib*`, `/usr`, `/boot` and
`/etc` on Linux; `/System`, `/bin`, `/sbin`, `/usr` and `/etc` on macOS. `/usr/local`
and the usual persistence places under `/etc` (cron, systemd units, `init.d`,
`rc.local`, `profile.d`, XDG autostart, `ld.so.preload`) stay allowed. Links in the
path are resolved before the check. The check runs on the agent, so the server cannot
skip it; malware hidden among system files is still stopped and must be removed by hand.

## Host power and agent management commands

Five more command types, all subject to the local policy (`allowed_actions`) and admin-only
in the console:

| Command | What it does |
|---|---|
| `host.reboot`, `host.shutdown` | Schedule a reboot or power-off. Params: `delay_sec` (0..3600, default 60 when left out) and an optional `message` (at most 200 printable characters). Linux and macOS run `shutdown -r\|-h +M "msg"` (M = delay in minutes, rounded up; `now` for 0), Windows runs `shutdown.exe /r\|/s /t SEC /c "msg"`. The command completes once the OS accepted the request; the default delay lets the result reach the server first. Output: `{"scheduled_for": <RFC 3339>, "delay_sec": n}`. |
| `agent.restart` | Reports `completed`, then about 2 s later stops the agent the way a self-update does (spool closed, sensors stopped). Linux, Unraid and macOS re-exec the binary with the same PID; on Windows the service exits with an error code so the Service Control Manager's recovery action restarts it. |
| `agent.logs` | Uploads a zip of the agent's own logs (like `file.get`): the agent log file(s) including the rotated one, `status.json`, and where the log only goes to the journal or syslog, `journalctl -u homexdr-agent.service -n 20000` or the agent's syslog lines. At most 50 MB uncompressed; the config file, keys and certificates are never included. |
| `agent.flush_queue` | Deletes every event waiting in the local spool. Output: `{"events_dropped": n, "bytes_dropped": n}`. |

Log locations: `<data dir>\logs\agent.log` and `agent.log.1` (Windows, rotated at 10 MB),
`/Library/Logs/HomeXDR/agent.log` (macOS, rotated by newsyslog), the journal of
`homexdr-agent.service` (Linux with systemd), the syslog with tag `homexdr-agent` (Unraid
and other systems without systemd).

**Local policy default.** These five are part of the default policy, so an agent whose
config leaves out `allowed_actions` accepts them. An agent whose config already lists
`allowed_actions` (for example one the Unraid plugin wrote from `ALLOWED_ACTIONS`) keeps its list and refuses them until
they are added. To turn them off on a host, remove them from `allowed_actions`; a host
that must never be rebooted remotely should not list `host.reboot` or `host.shutdown`.

## Automatic updates

With `auto_update` on, the agent checks each heartbeat for an update offer. It then
verifies the release manifest's Ed25519 signature with its own `update_key`, refuses
anything not newer than its own build, downloads the binary over the pinned connection,
checks its SHA-256, runs `<new binary> version`, keeps the current binary as
`homexdr-agent.prev` and re-executes itself with the same PID. If the new version keeps
restarting without reaching the server (more than three starts), the agent puts the
previous binary back and skips that version for a day. `homexdr-agent status` shows
whether automatic updates are on and whether an update is waiting for confirmation.
Details: [docs/protocol.md](../docs/protocol.md#agent-updates). Windows agents do not
update themselves yet. Full Disk Access is kept across updates when the release is
certificate-signed; otherwise grant it again after an update on Apple silicon (see
[macOS platform](#macos-platform)).

## Uninstall

```sh
homexdr-agent uninstall           # stop and remove the service, keep identity and data
homexdr-agent uninstall --purge   # also delete the config file and the data directory
```

Uninstall always removes isolation rules first, so a host is never left cut off.
`--purge` also deletes quarantined files. Remove the binary afterwards
(`rm /usr/local/bin/homexdr-agent`) and revoke the host in the console.
