# Behaviour detection

Sigma rules look at one event at a time. Behaviour detectors look across many: a device checking in on a timer, an upload far
above its normal, a sweep across a subnet.

Their findings are alerts like any other, so suppressions, notifications and the AI analyst treat them alike. All are low or medium
severity: they should earn your trust first. Each explains itself in plain words, with the numbers behind it.

**The Devices page** shows each detector's status. **Settings → Network** has a toggle and thresholds for each.

Thresholds and benign service lists are starting points taken from measurements on one home network. They have not
yet been measured on yours, so tune them in **Settings → Network** as findings come in.

## Detectors

| Detector | Rule | Severity | Needs | Learning |
|---|---|---|---|---|
| Beaconing | `net:beaconing` | Medium, or low if the domain is popular | NetFlow; partial on firewall rows | None |
| DNS tunnelling | `net:dns-tunnel` | Medium | Unbound logs, the AdGuard Home query log or Suricata DNS | None |
| DNS bypass | `net:dns-bypass` | Low | NetFlow; partial on firewall rows | 3 days |
| Upload spike | `net:upload-spike` | Medium | NetFlow only | 7 days |
| Unusual port | `net:unusual-port` | Low | NetFlow; partial on firewall rows | 7 days |
| Internal scan | `net:internal-scan` | Medium | Firewall rows or NetFlow | None |
| Rogue DHCP server | `net:rogue-dhcp` | Medium | Firewall rows or NetFlow | 3 days |
| Exposed service | `net:exposure` | Medium | Firewall rows or NetFlow | 3 days |
| Service ticket without a TGT | `ad:service-ticket-without-tgt` | High | The Security log of each domain controller, from the HomeXDR agent | Until 10 hours of DC Kerberos events exist |
| Kerberoasting sweep | `ad:kerberoast-sweep`; decoy accounts `ad:kerberoast-decoy` | High; decoy critical | The Security log of each domain controller, from the HomeXDR agent | Until a day of DC service tickets exists (decoys: none) |

### Status

| Status | Meaning |
|---|---|
| Running | It has what it needs |
| Running, partial data | It runs on firewall rows, which rarely name the device behind NAT. Most traffic is invisible to it until NetFlow is on |
| Learning | It is recording what is normal and reports nothing until the date shown |
| Needs data | Its input does not exist yet. The page says what to turn on |
| Off / Error / Not run yet | As they say. An error shows the message and tries again next run |

Learning starts when a detector first has its input. It starts again when NetFlow first arrives, since flows are a far wider view than firewall
rows and would otherwise flood it with things it had never seen.

Anything seen while learning counts as normal, **including anything bad that was already there**.

### Beaconing

The same device, address and port, at very even gaps. Defaults: at least 10 check-ins, over at least 600 seconds, spread of gaps at most 15% of
their average, average gap at least 5 seconds, reported once in 7 days. Looks back 12 hours once an hour, so a check-in slower than about an hour is not seen.

Left out because they are regular by design: UDP on NTP, STUN and Tailscale ports; TCP 5223 and 5228 (phone push); destinations whose name is a known push
service, endpoint security agent, time service or relay. Names come from Suricata TLS and HTTP events, when those exist. Without a name, a port or
address is all it has, so more ordinary services get through.

Also left out: a popular domain that a second device also uses; any destination three or more devices use; and one long connection cut into equal parts by
the exporter's timers, which keeps one source port where real check-ins use many. A popular domain used by one device stays, at low severity, because popular
services get used for control channels too. At most 3 reports per device and port a day.

### DNS tunnelling

Per device and domain over the last hour: 20 different names with a label of 30 or more characters, or 100 different names of which half look random (a label of
12 or more characters, 3.5 bits of entropy per character or more). Left out: domains on the popularity list, a built-in list of CDNs that number their hosts, and local
names (`.arpa`, `.local`, `.lan` and so on). Some security and anti-spam products look up names like this; add them under **Domains to leave out**.

### DNS bypass

A device using port 53 or 853 to anything but the firewall or an approved resolver. Blocked attempts count, and the alert shows how many were allowed and blocked. Encrypted DNS over HTTPS on
port 443 looks like any other web traffic and is not seen.

### Upload spike

Compares each complete clock hour, 30 minutes after it ends, with the same hour of day on earlier days. Reports at 10 times the device's own normal and at least 500 MB, once
it has 5 samples for that hour and has finished learning. Hours are UTC. Keeps the last 14 samples per hour of day, in the database.

### Unusual port

An internet connection on a TCP or low UDP port no device here has used. Web, DNS and NTP ports are normal from the start. Left out: UDP at or above 1024, since games and calls open new ports
constantly, and replies from a service on your network, recognised by the source port being lower than the destination port. A port becomes part of normal once reported, so the next device on it stays quiet.

### Internal scan

Reaching 30 other home addresses, or 30 ports on one address, in 30 minutes. Traffic on discovery ports is left out, and so are replies. A reply is recognised by the source port being lower than the destination port and, with NetFlow, also by the conversation itself: when both directions of a TCP connection are recorded, a record carrying an ACK from a port that answers several of its peers' ports is a service replying, such as a printer or a game server on a high port. A bare SYN always counts, so SYN scans are still seen when the target answers with resets, and so are connect scans, which use a new source port for each probe. **Traffic inside one VLAN never reaches the firewall, so only
scans crossing VLANs are seen**, unless an agent runs on the scanning device. Add monitoring tools under **Devices to leave out**.

### Rogue DHCP server

A home address sending from port 67 to port 68, other than the firewall or an approved server. It relies on the firewall or a flow exporter seeing the reply. A rogue server reaching clients on its own switch, without the
firewall seeing the broadcast, is not visible here.

### Exposed service

An allowed connection from a public address to a home address and port. Firewall rows are reliable for this, since they log the packet that opens a connection, but only for rules with logging on. With NetFlow,
replies look the same as new connections, so only TCP to a port below 1024 from a higher port counts. Services on the firewall itself, such as a reverse proxy, are not internal and do not count. List yours under
**Expected services**, or let the learning period pick them up.

### Service ticket without a TGT

A domain controller issued a Kerberos service ticket (4769) to a user account that got no
ticket-granting ticket (4768) or renewal (4770) from any domain controller in the 10 hours
before. That is what a golden ticket forged with the krbtgt AES key looks like: the forger
skips the TGT request and goes straight to service tickets. The ticket itself looks normal
in the DC's log, so a Sigma rule cannot catch it. Computer accounts and delegated (S4U)
tickets are skipped. "Hours a TGT lasts" should match the domain's maximum user ticket
lifetime. False positives: a TGT issued by a domain controller without the agent (including
one in a trusted domain), or an account whose logon name differs from its UPN prefix. It
cannot see a forged ticket for an account that also got a real TGT in the window.

Nothing is reported until the domain controller's Kerberos events reach back further than
the lookback window (10 hours by default), because a missing TGT could otherwise only mean
the agent was not there yet. On a newly added domain controller the detector stays quiet
for about that long, and tickets seen during that time are not reported afterwards. The
[AD test lab](ad-lab.md#results-from-a-test-run) confirmed that a forged AES ticket shows
up as a 4769 with no 4768; the alert itself has not yet been confirmed on a live domain
controller.

### Kerberoasting sweep

One account getting service tickets (4769) for 3 or more user service accounts it had not
used in the 14 days before, all within 10 minutes. Kerberoasting tools ask for a ticket for
every user account with a service principal name and crack the tickets offline. The Sigma
rules catch RC4 tickets, but a domain that only allows AES issues AES tickets, which look
like any other request one at a time. This detector counts tickets of every encryption type,
so an RC4 sweep can also fire One Account Requested RC4 Tickets For Many Services.

What counts, and why the defaults keep false positives low:

- **Only user service accounts.** Almost every ticket is for a computer account (`cifs`,
  `ldap`, `host` on a server or DC), so services ending in `$` and krbtgt never count, and
  neither do requests by computer accounts or krbtgt. A ticket an account asks for itself
  (S4U2self), tickets got on another account's behalf (delegation, S4U2proxy) and failed
  requests are left out too.
- **New to that account.** A service account the requesting account got a ticket for in the
  14 days before the window is routine and does not count, so a user who opens the same three
  SQL-backed apps every morning stays quiet. Raise "Days of history" to cover services used
  less often than every two weeks.
- **3 within 10 minutes.** A tool asks for all of them within seconds. A person starting to
  use a new application rarely touches three user service accounts in ten minutes, and small
  domains often have only a handful of them. With only one or two service accounts, lower
  "New service accounts" to 2, or use a decoy account.
- **Accounts to leave out.** Inventory, monitoring or vulnerability scanning accounts that
  ask for tickets for many services belong under **Requesting accounts to leave out**.

Each run reads the tickets since the last run plus one window before them, so a sweep split
between two runs is still seen. Reported once a day per requesting account. Nothing is
reported until domain controller service tickets reach back a day before the window, since
without history every service looks new. It cannot see a sweep by an account that already
used those service accounts, a sweep spread out over more than the window, or one split
across several requesting accounts.

**Decoy service accounts.** List under **Decoy service accounts** one or more user accounts
that have a service principal name and that nothing uses, for example an enabled
`svc_backup_old` with an SPN on a host name that does not exist. Give it a long random
password nobody will crack: asking for its ticket is the alert. Any 4769 naming one, issued
or refused and whoever asked (computer accounts too), is a critical alert under
`ad:kerberoast-decoy`. It needs no history, so it works from the first run, and it catches a
sweep in a domain with a single real service account.

Neither has been confirmed against a live domain controller yet; the
[AD test lab](ad-lab.md#run-the-attacks) shows how to run an AES Kerberoast.

## Limits on load

Detectors run one at a time, one every 90 seconds at most, each no more than every 15 minutes (beaconing, hourly). So a slow one delays the next detector and never ingest. Searches use the event store's memory caps, over
bounded windows, with at most 10,000 result rows. Each run stops after 3 minutes and raises at most 20 findings; the rest wait for the next run. What a detector has learned is kept in SQLite (`behavior_state`), at most 20,000 entries each.

One new event store method exists for this, `ConnTimes`, on both backends: the beaconing detector needs raw times between connections, which a table result cannot give.

NetFlow events are checked against your Sigma rules like everything else.
