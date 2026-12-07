# Active Directory test lab

How to run a deliberately vulnerable Active Directory lab with HomeXDR agents installed, then
attack it from a Linux box and check which HomeXDR rules fire. This is AD roadmap Phase 3. The
rules and the audit setup it exercises are described in [active-directory.md](active-directory.md).

Only attack a lab you built for this. Keep it on an isolated network with no route to your
real devices, and never point these tools at a domain you do not own.

## The lab

[GOAD](https://github.com/Orange-Cyberdefense/GOAD) (Game Of Active Directory) builds a
vulnerable multi-domain lab from scripts. Its README lists these variants:

| Variant | VMs | Forests | Domains |
|---|---|---|---|
| GOAD | 5 | 2 | 3 |
| GOAD-Light | 3 | 1 | 2 |
| MINILAB (Mini) | 2 | 1 | 1 |

It also lists SCCM, NHA and DRACARYS variants, which this walkthrough does not use. The README
says GOAD-Light is meant for machines with less capacity. It gives no RAM or disk figures
that this page can quote, so check the README for your provider and add up the VMs yourself.

Which to pick for a home server:

- **GOAD-Light or Mini** is enough for every attack below except anything that needs a second
  forest. Start here. One DC is all that Kerberoasting, AS-REP roasting, spraying, DCSync,
  golden ticket, delegation, group and GPO changes need.
- **Full GOAD** adds a second forest and a trust. Use it when you want to test trust and
  SID history attacks, and have the memory for five Windows VMs.

For installation, providers (VirtualBox, VMware, Proxmox, Ludus and others), and the commands
that build and provision the lab, follow the GOAD README. This page does not repeat them,
because they change between GOAD releases. The domain names GOAD uses (for example
`sevenkingdoms.local`) appear below as examples; yours may differ.

## Install the HomeXDR agent

Do this after GOAD has finished provisioning, on every domain controller and every member
server you want to watch. The lab needs a HomeXDR server that the VMs can reach over the lab
network.

1. In the console, open the settings page and create an enrollment token. Give the lab hosts
   a label such as `ad-lab` so you can find and clean them up later.
2. On each Windows VM, open PowerShell as administrator and paste the Windows install command
   from the settings page. It checks the install script's SHA-256 and the CA pin, installs
   the agent to `C:\Program Files\HomeXDR` and enrolls. See
   [api.md](api.md) for what the command does, and
   [../agent/README.md](../agent/README.md) for `homexdr-agent install` run by hand
   (`--server`, `--token`, `--ca-pin`).
3. The server in the example below is `https://192.0.2.10:8443`; use the address your lab VMs
   reach your server on.

The install also turns on process creation auditing and Sysmon where the host allows it. It
does not change the directory audit policy. That part is yours, below.

### Confirm the domain controller tag

Open each DC's host page. It should show the **Domain controller** badge. The tag appears
after the host's first heartbeat with the new agent, and events carry `host.roles` from then
on. If a DC has no badge, the agent has not seen the NTDS service: check that the agent
service is running and wait a minute. The own AD rules read `host.roles: domain_controller`,
so an untagged DC means they stay quiet.

### Fix the audit gaps

A fresh GOAD DC is a default Windows Server DC, so expect gaps. On the DC's host page, open
**Audit policy gaps**.

1. For each missing subcategory, run the `auditpol` command shown there in an elevated prompt
   on that DC. The page is the source of truth; the subcategories it can ask for are listed
   in [the audit-gap check](active-directory.md#the-audit-gap-check). Reload the host page
   after a minute and confirm the list shrinks.
2. Directory Service Access (4662) and Directory Service Changes (5136) only log for objects
   whose SACL asks for it. The page also lists the domain root, `CN=AdminSDHolder` and
   `CN=Policies,CN=System` when they lack a success audit entry for Everyone or Authenticated
   Users. Add the missing entries in Active Directory Users and Computers (Advanced Features
   on, then the object's Properties, Security, Advanced, Auditing), or with your own script.
   The check is coarse, so after adding them confirm with the DCSync test below.
3. A new Windows Server 2025 domain already has these entries. Older GOAD images may not.
4. The default policy does not audit user objects. Rules that watch changes to users need a
   SACL you add yourself on the user objects you attack.
5. If you run a certificate authority in the lab, install the agent there too, turn on
   Certification Services auditing and set `certutil -setreg CA\AuditFilter 127`, then
   restart the Certificate Services service.

Sensible check before attacking: **Data health > Self-check** shows which enabled rules can
fire on the events your hosts really send.

## Run the attacks

Use a separate Linux machine on the lab network (Kali, or any box with
[Impacket](https://github.com/fortra/impacket) installed). Names below use the Impacket
package's `impacket-*` commands; the older `GetUserSPNs.py` names work the same way. Replace
the domain, addresses and accounts with those of your lab. `192.0.2.20` is the example DC.

For each attack, open **Alerts** (or Search for the rule title) on the console and give the
event a minute to arrive. The Kerberos rules read the DC's Security log, so the attack must
hit a DC running the agent.

| Attack | Run | HomeXDR rule that should fire |
|---|---|---|
| Kerberoasting | `impacket-GetUserSPNs -request -dc-ip 192.0.2.20 sevenkingdoms.local/lowuser:'Passw0rd!'` | Kerberos Service Ticket Requested With Weak Encryption; with 5 or more SPNs in 10 minutes, One Account Requested RC4 Tickets For Many Services. Whatever the encryption, with 3 or more SPNs new to that account in 10 minutes: Kerberoasting: One Account Requested Tickets For Many Service Accounts |
| Kerberoasting, decoy | list a decoy service account in the Kerberoasting sweep settings, then run the same `impacket-GetUserSPNs -request` | Kerberos Service Ticket Requested For A Decoy Account |
| AS-REP roasting | `impacket-GetNPUsers -dc-ip 192.0.2.20 -usersfile users.txt -no-pass sevenkingdoms.local/` | Kerberos TGT Issued Without Pre-Authentication |
| Password spraying | `kerbrute passwordspray --dc 192.0.2.20 -d sevenkingdoms.local users.txt 'Passw0rd!'` (or `netexec smb 192.0.2.20 -u users.txt -p 'Passw0rd!'`) | One Address Failed Authentication For Many Different Users (needs 10 or more users in 10 minutes) |
| DCSync | `impacket-secretsdump -just-dc sevenkingdoms.local/adminuser:'Passw0rd!'@192.0.2.20` | Directory Replication Requested By A Non-Computer Account |
| Golden ticket, RC4 | `impacket-ticketer -nthash <krbtgt NT hash> -domain-sid <sid> -domain sevenkingdoms.local fakeuser`, then use the ticket | Service Ticket For krbtgt Encrypted With RC4 |
| Golden ticket, AES | `impacket-ticketer -aesKey <krbtgt AES256 key> -domain-sid <sid> -domain sevenkingdoms.local -user-id 500 Administrator`, then use the ticket | Kerberos Service Ticket Without A Ticket-Granting Ticket |
| Unconstrained delegation | set TRUSTED_FOR_DELEGATION on an account, for example `bloodyAD --host 192.0.2.20 -d sevenkingdoms.local -u adminuser -p 'Passw0rd!' add uac targetacct -f TRUSTED_FOR_DELEGATION` | Unconstrained Delegation Enabled On An Account |
| Constrained delegation targets | `impacket-findDelegation` to list, then set `msDS-AllowedToDelegateTo` with `bloodyAD ... set object targetacct msDS-AllowedToDelegateTo -v cifs/server.sevenkingdoms.local` | Delegation Targets Set On An Account |
| RBCD | `impacket-rbcd -delegate-from FAKE01$ -delegate-to targethost$ -action write -dc-ip 192.0.2.20 sevenkingdoms.local/adminuser:'Passw0rd!'` | Resource-Based Constrained Delegation Configured On An Object (adding the fake machine with `impacket-addcomputer` also fires Computer Account Created By A User Account) |
| Privileged group change | `net rpc group addmem "Domain Admins" targetuser -U sevenkingdoms.local/adminuser%'Passw0rd!' -S 192.0.2.20` | Member Added To A Privileged Active Directory Group |
| GPO change | edit any GPO from a domain-joined Windows host (GPMC), or with `pyGPOAbuse` | Group Policy Object Modified |
| Log cleared | on a DC or member server, `wevtutil cl Security` (as administrator) | Windows Event Log Cleared |

Notes per row:

- **Kerberoasting.** GOAD seeds accounts with SPNs. If the accounts use AES only, the ticket
  is not RC4 and the RC4 rules stay quiet; that is correct behavior, not a miss. The
  [Kerberoasting sweep](behavior.md#kerberoasting-sweep) detector covers AES: it needs at
  least 3 user accounts with an SPN (lower "New service accounts" to 2 in a smaller lab), a
  day of DC service tickets after installing the agent, and a requesting account that has not
  asked for those tickets in the 14 days before, so use a fresh lab account for each run (the
  same account is also reported at most once a day). It runs on the server every 15 minutes
  or so, so allow that long for the alert. To try a decoy, create a user account,
  give it an SPN (`setspn -S http/decoy-host.sevenkingdoms.local svc_decoy`) and a long random
  password, and list `svc_decoy` under Decoy service accounts.
- **AS-REP roasting.** The rule needs an account with pre-authentication turned off. GOAD
  sets this on at least one account. If nothing fires, check that account's flags first.
- **Spraying.** Keep the password list to one password per run, or the lockout policy will
  lock the accounts. Failures reach the DC as 4625 or 4771.
- **DCSync.** It needs the SACL on the domain root from the audit step. Run it as an account
  that has the replication rights. Permissions Changed On The Domain Root Object fires when
  you grant those rights first, for example with `impacket-dacledit`.
- **Golden ticket, AES.** A ticket made with the AES key looks like a normal ticket in the
  DC's log. HomeXDR flags the service ticket that follows, because the account never got a
  TGT from a DC. The check needs 10 hours of DC history first, so wait that long after
  installing the agent. Forge the ticket for a real account: current Windows refuses tickets
  for accounts that do not exist.
- **Delegation and RBCD.** These are writes to directory objects (5136) or account changes
  (4738, 4742). Confirm Directory Service Changes and User Account Management auditing are on.
  RBCD also needs the "Computer objects (delegation)" SACL the audit check asks for.
- **Group change.** Matching is by SID, so the group name or language does not matter.
- **GPO change.** The rule is `low` because every admin GPO edit fires it.
- **Log cleared.** This one fires on any Windows host with the agent, not only a DC.

Some public SigmaHQ rules will fire alongside these (for example for Kerberoasting or
DCSync). That is expected if you imported them; see
[Public Sigma AD rules](active-directory.md#public-sigma-ad-rules).

## Results from a test run

The table below comes from a run on 30 November 2026 against a single Windows Server 2025
domain controller with default settings and the HomeXDR agent installed, not a full GOAD
build. The attacks ran with Impacket from a separate machine through an SSH tunnel, so the
DC saw them come from its own network address. Directory changes that need LDAP signing ran
as PowerShell on the DC, because the lab had no certificate authority and so no LDAPS.

| Technique | What happened on the DC | HomeXDR alert |
|---|---|---|
| Kerberoasting, RC4 | Service ticket issued with RC4 (4769, `0x17`) | Kerberos Service Ticket Requested With Weak Encryption |
| Kerberoasting, AES | Service ticket issued with AES (4769, `0x12`) | None: looks like a normal ticket request (Kerberoasting sweep added after this run) |
| AS-REP roasting | TGT issued without pre-authentication (4768) | Kerberos TGT Issued Without Pre-Authentication |
| Password spraying | 12 failed SMB logons and 6 failed Kerberos pre-authentications from one address | One Address Failed Authentication For Many Different Users |
| Privileged group change | Lab account added to Domain Admins (4728) | Member Added To A Privileged Active Directory Group |
| DCSync of krbtgt | Replication rights used by a user account (4662) | Directory Replication Requested By A Non-Computer Account |
| Golden ticket, RC4 | Refused: `KDC_ERR_ETYPE_NOSUPP`, the DC does not accept RC4 | None needed: the attack failed |
| Golden ticket, AES, made-up user | Refused: `KDC_ERR_TGT_REVOKED` (4769 failure `0x14`) | None from the HomeXDR rules (the public Sigma rule Kerberos Manipulation fired) |
| Golden ticket, AES, real Administrator | Accepted; the forged ticket listed the DC's shares. A service ticket (4769) and a logon (4624) for Administrator, with no TGT (4768) for Administrator before them | Kerberos Service Ticket Without A Ticket-Granting Ticket (added after this run) |
| Computer account created by a user | `addcomputer` over SAMR as a normal user (4741) | Computer Account Created By A User Account |
| Grant DCSync rights on the domain root | WRITE_DAC on the domain object (4662, 5136) | Permissions Changed On The Domain Root Object |
| RBCD | Only 4742 without detail, until a SACL on computer objects audited the attribute; then 5136 | None by default. With the SACL: Resource-Based Constrained Delegation Configured On An Object |
| Unconstrained delegation | Flag set on a computer account (4742) | Unconstrained Delegation Enabled On An Account |
| GPO change | New GPO created and edited (5136) | Group Policy Object Modified |

Not run: log cleared, SID history, AdminSDHolder changes, AD CS abuse (no CA in the lab),
NTLM relay and coercion (needs a second host), and constrained delegation targets.

### Gaps found and what changed

- **AES golden ticket.** The DC logs nothing unusual about the ticket itself; the only trace
  is a service ticket for an account that never got a TGT. HomeXDR now checks for that on
  the server (Kerberos Service Ticket Without A Ticket-Granting Ticket).
- **RBCD needs a SACL.** A default domain does not audit writes to
  `msDS-AllowedToActOnBehalfOfOtherIdentity`, so the RBCD rule could not fire. The DC audit
  check now reports "Computer objects (delegation)" when the domain root has no inherited
  audit entry for that attribute on computer objects. This was checked on the same DC in both
  directions.
- **AES Kerberoasting was not flagged.** An AES service ticket request looks like any other,
  and the rules only catch RC4 requests. HomeXDR now flags the sweep on the server, by one
  account getting tickets for several service accounts it never used before within minutes
  (Kerberoasting sweep), and any ticket request for a decoy account the owner lists. This
  has been tested against stored events, not yet re-run on the lab DC.
- **RC4 on Windows Server 2025.** The DC refused the RC4 golden ticket, and Impacket's RC4
  Kerberoast failed with `KDC_ERR_ETYPE_NOSUPP` even though the DC logged one RC4 ticket. The
  RC4 rules still matter on older domain controllers and domains that allow RC4.
- **A forged ticket for a made-up user** is refused by current Windows (the KDC checks that
  the account exists), so that variant needs no rule of its own on patched DCs.

## Clean up and reset

- **Between runs.** Take a hypervisor snapshot of each VM after GOAD finishes provisioning and
  after the agent and audit setup, then revert to it after destructive tests. Reverting a DC
  alone breaks replication in a multi-DC lab; revert the whole lab together.
- **Alerts.** Mark the lab alerts resolved, or filter on the `ad-lab` label, so they do not
  mix with real alerts.
- **A reverted VM and its agent.** A reverted VM comes back with the agent identity from the
  snapshot, which is fine if you took the snapshot after enrolling. If you reverted to a
  snapshot from before enrolling, enroll again with a new token.
- **Tear down.** Run `homexdr-agent uninstall` on each VM (it restores the audit settings from
  before the first install; add `--purge` to delete config and data), then remove the hosts
  from the console and delete the enrollment token. Destroy the VMs with the GOAD or
  provider tooling, per the GOAD README.
- **Credentials.** The lab uses weak, published passwords. Do not reuse any of them, and do
  not reuse a lab VM's hostname or address for a real machine.
