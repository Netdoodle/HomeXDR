# HomeXDR

Self-hosted EDR/XDR with a built-in SIEM, built for homelabs.

**[Try the live demo](https://netdoodle.github.io/HomeXDR/)**: the full console in your browser, running on
sample data. Nothing to install, and nothing you do there leaves your browser.

![The HomeXDR dashboard](docs/images/dashboard.png)

- **Endpoint detection and response without a kernel driver.** Windows telemetry from ETW
  and the Event Log; Linux telemetry from eBPF with netlink/procfs fallbacks; macOS (Intel and Apple
  silicon) telemetry from Endpoint Security through `eslogger`, with polling fallbacks.
- **Sigma detections.** Built-in rules plus any SigmaHQ rule, mapped onto an ECS-style schema.
  Import a rule repository such as SigmaHQ from the console (a git repository or a release
  archive) and choose per repository whether new versions install automatically or wait
  for you to click Update ([rules/README.md](rules/README.md)).
- **Process trees, timelines and search** across every host. Search uses a piped query
  language: `field=value` filters piped into `stats`, `timechart`, `top`, `table`, `eval`, `where`,
  `rex` and more, with a histogram, statistics and charts ([docs/search.md](docs/search.md)).
- **IOC investigation.** Paste an IP, domain, URL or hash to get a score and brief from
  VirusTotal, AbuseIPDB, abuse.ch, GreyNoise, Shodan and others, next to where it appears in
  your own events ([docs/intel.md](docs/intel.md)).
- **Response actions:** kill process trees (pick from the host's live process list or enter
  a PID), isolate hosts, quarantine and fetch files, run built-in collection artifacts and
  fleet-wide hunts.
- **Per-host Actions menu.** The Actions button on each host (in the host list and on its
  page) is a searchable menu of everything you can do to it: Response (isolate, kill, files,
  artifacts, Defender), Endpoint (reboot, shut down, move to group, search its events, its
  Applications list, rescan vulnerabilities) and Agent (restart, fetch logs, flush the event
  queue, update, decommission, revoke). Recently used and starred items sit on top. Items you
  cannot use are greyed out with the reason. **Remove host** deletes a host for good; it needs
  your authenticator code, so turn on two-factor login first (Settings, My account). Stored
  events and alerts are kept, and the removed agent's certificate stops working. The
  **Applications** tab lists the software the agent reported ([docs/api.md](docs/api.md)).
- **Network correlation.** Ingests OPNsense `filterlog` and Suricata EVE over syslog and
  joins them to endpoint processes by Community ID. Firewalla flows and alarms can be read
  from its MSP API (experimental: [docs/network-visibility.md](docs/network-visibility.md#firewalla-experimental)).
- **Network visibility.** Optional NetFlow/IPFIX, Unbound and DHCP intake name each device behind
  NAT. A device inventory alerts on new devices, and behaviour detectors look for beaconing, DNS
  tunnelling, upload spikes, scans and more, with no agent on the device.
- **Docker-first backend.** `docker compose up` runs the server and ClickHouse. A single
  container "lite" mode uses SQLite. Retention by age, by size, or both.
- **AI analyst.** New alerts above a chosen severity are triaged by an AI model through
  read-only tools: verdict, confidence, evidence and recommended next steps, written next
  to the alert. It annotates only. Claude by default; OpenAI, Gemini, or a local model
  through any OpenAI-compatible server (Ollama, LM Studio, vLLM). Or skip the API key:
  HomeXDR is also an MCP server, so any MCP client (Claude Code, Gemini CLI, Codex CLI,
  Cursor) can investigate under its own subscription, and an optional runner starts one
  for new alerts.
- **Automatic updates.** A cron job on the Docker host rebuilds and redeploys the server
  when the git branch moves, with health checks and rollback. Agents that opt in update
  themselves to releases signed with a key the server never holds, following an update
  policy: latest, N-1 or a pinned version per label, a maintenance window, and staged
  rollout to canary agents first.
- **Hands-off agents.** Agent certificates renew themselves, even after an agent was off
  past its expiry. Agents offline for a set number of days are decommissioned (hidden from
  lists) and come back on their own when they reconnect.

> Status: beta, starting with v0.1.0. Meant for homelabs that can live with rough edges;
> not for production. See the [release notes](https://github.com/Netdoodle/HomeXDR/releases)
> for known limitations.

## Screenshots

| | |
|---|---|
| ![An alert with its rule, MITRE mapping and response buttons](docs/images/alert.png) | ![The storyline graph of an alert's process chain](docs/images/storyline.png) |
| **Alert detail:** triage, rule context, MITRE ATT&CK and one-click response. | **Storyline:** the process chain behind an alert, with alerts and tactics on each node. |
| ![A process tree with the selected process's details](docs/images/process-tree.png) | ![The response actions on a Windows host](docs/images/host-actions.png) |
| **Process tree:** ancestors and children, with per-process network, file and registry activity. | **Response actions:** isolate, kill, quarantine, fetch files, Defender scans and more. |
| ![Network devices seen through DHCP, DNS, NetFlow and the firewall](docs/images/devices.png) | |
| **Devices:** every device on the network, from DHCP, DNS, NetFlow and firewall logs, with behaviour detection. | |

## Why this was built

There is no simple, single deployment for EDR in a homelab.

- **Commercial EDR is hard to license for a few hosts.** The large vendors sell to businesses, and small asset counts are often not offered at all, or not at a price a homelab can justify.
- **Open-source options fall short in other ways.** Some are not updated regularly. Others are hard to deploy, or take constant upkeep once they are running.

HomeXDR is meant to close that gap:

- **One deployment.** `docker compose up` starts the server, event store and console, and each host installs its agent with one command copied from the console.
- **Low maintenance.** The server rebuilds itself from git with health checks and rollback, agents update themselves from signed releases, and certificates renew on their own.
- **Free for any fleet size.** Apache-2.0, with no seat minimums or license keys.

## Quick start

```bash
git clone https://github.com/Netdoodle/HomeXDR.git && cd HomeXDR/deploy
cp .env.example .env    # set HOMEXDR_SERVER_NAMES to the name/IP agents will use
docker compose up -d
```

This pulls the release images named in `.env` (`HOMEXDR_VERSION`). Releases, their notes
and the agent binaries are on the [releases page](https://github.com/Netdoodle/HomeXDR/releases).
HomeXDR is in beta: read the release notes' known limitations before relying on it.

Open `http://<server>:8080`, create the admin account, then create an enrollment token
under **Settings** and copy the install command for each host.

To keep the server and agents updated from git, see [deploy/update](deploy/update/README.md).
For Unraid hosts, see [deploy/unraid](deploy/unraid/README.md).

## Docs

- [Architecture](docs/architecture.md)
- [Agent protocol](docs/protocol.md)
- [Agents away from home](docs/away-from-home.md)
- [HTTPS for the web console](docs/console-https.md)
- [Console REST API](docs/api.md)
- [AI analyst](docs/ai-analyst.md)
- [Alert grouping and suppressions](docs/alerts.md)
- [Alert storylines](docs/storyline.md)
- [Notifications and the daily digest](docs/notifications.md)
- [Network visibility](docs/network-visibility.md), [device inventory](docs/devices.md) and [behaviour detection](docs/behavior.md)
- [Data health, doctor and self-check](docs/health.md)
- [Offline lists](docs/lists.md)
- [Vulnerabilities and risk scores](docs/vulnerabilities.md)
- [Decoy files](docs/decoys.md)
- [Sysmon on Windows agents](docs/sysmon.md)

## Building from source

Requires Go 1.25+ and Node 20+.

```bash
cd agent && go build ./cmd/homexdr-agent
cd server && go build ./cmd/homexdr-server
cd web && npm ci && npm run build
```

## License

Apache-2.0. See [LICENSE](LICENSE).
