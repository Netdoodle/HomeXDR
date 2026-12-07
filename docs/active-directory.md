# Active Directory

How HomeXDR sees an Active Directory domain: what the Windows agent collects on a domain
controller (DC), how it checks that the DC logs enough, and how to bring in the public Sigma
rules for AD, along with HomeXDR's own AD rules.

To test the rules against real attacks, see [ad-lab.md](ad-lab.md).

## What the agent collects on a domain controller

The agent tags a host as a domain controller (`roles: ["domain_controller"]`, shown as a
**Domain controller** badge on the host page), and a host running Active Directory Certificate
Services as a certificate authority (`certificate_authority`). The server copies the host's
roles onto every event it receives from that host as `host.roles`, so a rule can be limited
to domain controllers with `host.roles: domain_controller`. Roles come only from the host
record, never from the event, and reach events after the host's first heartbeat with the new
agent. On every Windows host the Windows Event Log
sensor reads the Security log and keeps each event's EventData verbatim under `data.<Name>`,
with the names Windows gives them (`TargetUserName`, `ServiceName`, `TicketEncryptionType`,
`Properties`, `ObjectDN`, `AttributeLDAPDisplayName`, ...). It leaves out only a few noisy or
duplicated events (5156 to 5158, 5379, and 4688/4689 when the process sensor is on). That is
why Sigma rules written for Windows logs read the fields unchanged.

Some events also get search fields, so the console and HomeXDR's own rules do not have to read
raw EventData:

| Events | What the agent adds |
|---|---|
| 4768, 4769, 4771 (Kerberos) | `kerberos.service_name`, `.ticket_encryption_type` and a readable `.encryption` (for example `rc4-hmac`), `.status`, `.ticket_options`, `.pre_auth_type`; the client address as `source.ip`; the account as `user.name` |
| 4776 (credential validation) | the account and the workstation; outcome from the status |
| 4720 to 4726, 4740, 4738 | actor as `user.name`, the account acted on as `user.target.*`; 4738 lists which attributes changed |
| 4741, 4742 (computer accounts) | created or changed, with the computer account as the target |
| 4728, 4729, 4732, 4733, 4756, 4757 (group membership) | added or removed, the member as `user.target.*`, the group in the message |
| 4662 (directory object access) | a flag when `Properties` holds a DS-Replication right, for DCSync detection |
| 5136 (directory object modified) | the object and attribute in the message |

The field names for 4662, 4720, 4738, 4741, 4742, 4728, 4729, 4732, 4733, 4756, 4757, 4768,
4769, 4771, 4776 and 5136 were checked against a real Windows Server 2025 domain controller.
On the same DC, the values the rules depend on were checked too: group membership events
carry the group's SID in `TargetSid` (Domain Admins ends in `-512`); 4738 and 4742 log
`OldUacValue` and `NewUacValue` as SAM account flags in hex, where "Trusted For Delegation"
is `0x2000` (not the LDAP `0x80000`); and a permission change on the domain root logs 4662
with `AccessMask` `0x40000` and `ObjectType` `%{19195a5b-6da0-11d0-afd3-00c04fd930c9}`.

## The audit-gap check

Windows only writes these events when the matching audit subcategory is on, and a default DC
leaves several off. The agent reads the audit policy (it never changes it) and reports the
subcategories that lack auditing. The host page shows them under **Audit policy gaps**, each
with the `auditpol` command that turns it on; run it in an elevated prompt on
the DC. The subcategories HomeXDR asks for are Credential Validation, Kerberos Authentication
Service, Kerberos Service Ticket Operations, Computer Account Management, Security Group
Management, User Account Management, Directory Service Access, Directory Service Changes,
Logon, Sensitive Privilege Use, DPAPI Activity (4692), Authentication Policy Change (4706),
Authorization Policy Change (4704), Registry (4657) and Detailed File Share (5145). Detailed
File Share is noisy on a busy file server; some sites leave it off and accept that the rules
reading 5145 stay quiet.

On a certificate authority the check asks for Certification Services (4882 to 4899) and for
the CA's own audit filter, which must be 127 (all events) as well:
`certutil -setreg CA\AuditFilter 127`, then restart the Certificate Services service.

Directory Service Access (4662) and Directory Service Changes (5136) log only for objects
whose system access control list (SACL) asks for it, so the subcategory being on is not
enough. On a DC the agent also reads the SACLs of the domain root, `CN=AdminSDHolder` and the
Group Policy container (`CN=Policies,CN=System`) and lists any that have no success audit
entry for Everyone or Authenticated Users. The check is coarse: it confirms an audit entry
exists, not that it covers the exact rights a rule needs. A new Windows Server 2025 domain
already has such entries on all three objects: Everyone for writes and permission changes,
and Domain Users and Administrators for extended rights, which covers the replication rights
DCSync uses. The default policy does not audit
user objects, so rules that watch changes to users (shadow credentials, for example) need a
SACL you add yourself.

Computer objects are not audited for resource-based constrained delegation (RBCD) by
default either: a write to `msDS-AllowedToActOnBehalfOfOtherIdentity` logs only a 4742 with
no detail, so the RBCD rule cannot fire. The agent therefore also checks the domain root for
an audit entry that computers inherit and that covers writes to that attribute (or all
properties), and lists "Computer objects (delegation)" when there is none. To add it: on the
domain root, Auditing, add Everyone, Success, applies to "Descendant Computer objects", and
tick Write msDS-AllowedToActOnBehalfOfOtherIdentity.

## Public Sigma AD rules

[SigmaHQ](https://github.com/SigmaHQ/sigma) publishes Sigma rules for AD events under
`rules/windows/builtin/security/`. HomeXDR runs them unchanged; nothing is bundled, because
the rules are under the Detection Rule License (DRL) 1.1, which requires attribution (the
console shows each rule's author and links to its file upstream).

### Import them

You need an admin account.

1. Open **Rules** and click **Import rules** (or go to **Rules > Repositories** and click
   **Add repository**).
2. Pick **SigmaHQ: Windows and Linux** to follow SigmaHQ's default branch, or **SigmaHQ Core
   release** for its curated release package. The first preset loads `rules/windows` and
   `rules/linux` at medium level and above. To load the Windows rules only, remove
   `rules/linux` from **Folders**.
3. Optional: under **Folders**, narrow it to `rules/windows/builtin/security` (and
   `rules/windows/builtin/system` for service and event-log rules). To pick folders from a tree
   instead, leave **Folders** empty, add the repository, and tick them in the tree that opens
   when the first download finishes. Set **Minimum level**, the **statuses** you accept, and
   whether new rules start enabled.
4. Choose **Automatic** or **Manual** updates and a check interval, then add the repository.
   The server downloads the repository's newest commit (no git needed) and loads the rules it
   can run.
5. Check the result on the repository card. **Why ... not loaded** lists each rule HomeXDR
   skipped and the reason (an unsupported feature, or a duplicate rule ID). Open **Data
   health > Self-check** and run it: "Can they fire on your data?" counts, by log source, the
   enabled rules that could fire on the events your hosts really send, and names the fields
   the others lack.

Rules in the repository are read-only. Use **Copy as custom** on a rule to edit a copy. Every
enabled rule runs on every event, so import the folders for the platforms you collect.

The importer also takes any other public git repository or a `.zip`/`.tar.gz` of Sigma rules;
see [rules/README.md](../rules/README.md#importing-a-rule-repository) for every setting.

### Which rules work

The engine tests a set of 45 SigmaHQ rules for AD in
`server/internal/detect/testdata/sigmahq_ad/` (copies pinned to one SigmaHQ commit; see the
README there), run by `server/internal/detect/sigmahq_ad_test.go`. Each rule is checked
against events shaped like the ones the agent sends from a DC: the rule has to load, fire on
an event built from its own intended match, and stay quiet on near misses. The result:

- **Works (41).** The rule loads and every field it reads is in what the agent emits.
  Whether it fires on a real DC also depends on audit policy; the table names the
  subcategory and any caveat.
- **Needs fields HomeXDR does not map (1).** `Potential Active Directory
  Reconnaissance/Enumeration Via LDAP` reads the LDAP client's ETW trace
  (Microsoft-Windows-LDAP-Client/Debug, event 30: `SearchFilter`, `DistinguishedName`), which no
  HomeXDR sensor collects. It loads and shows as unable to fire in the self-check.
- **Unsupported Sigma feature (3).** Three rules from SigmaHQ's `rules-placeholder` folder use
  `|expand` with `%placeholder%` values (a list of your DC names or IPs). The engine does not
  implement `|expand`, so the import skips them and lists them under **Why ... not loaded**. The
  default presets do not reach that folder, and no `rules/windows/builtin` rule uses `|expand`.
  A custom rule that lists your DC accounts in a `filter` selection gives the same effect.

One rule is worth knowing about: `AD Object WriteDAC Access` compares the 4662 `ObjectType`
exactly with the bare GUID, but a real DC logs it as `%{guid}`, so on real events it does not
fire (the engine behaves correctly; the upstream rule is the limit). HomeXDR's own
`Permissions Changed On The Domain Root Object` rule covers the same case and matches both forms.

All three classes are asserted by the test, so a change to the engine or a SigmaHQ update
that moves a rule between them shows up as a failing test when the copies are refreshed.

| Rule | Event IDs | Audit subcategory | Verdict |
|---|---|---|---|
| Powerview Add-DomainObjectAcl DCSync AD Extend Right | 5136 | Directory Service Changes | works, but noisy: on a real DC it fired on an unrelated permission change to the domain root, because the domain root's full descriptor always lists the replication rights of the DC groups |
| AD Object WriteDAC Access | 4662 | Directory Service Access | works: upstream compares ObjectType exactly; a real DC logs it as %{guid}, which does not match, so only the bare form fires |
| Suspicious Machine Account Replication - DcSync Indicator | 4662 | Directory Service Access | works: needs a SACL on the domain root object |
| Active Directory Replication from Non Machine Account - DcSync Indicator | 4662 | Directory Service Access | works: needs a SACL on the domain root object |
| Potential AD User Enumeration From Non-Machine Account | 4662 | Directory Service Access | works: needs Read all properties audited for Everyone on user objects; noisy |
| ADCS Certificate Template Configuration Vulnerability | 4898, 4899 | Certification Services (on the CA) | works: logged on the certification authority server, not the DC |
| ADCS Certificate Template Configuration Vulnerability with Risky EKU | 4898, 4899 | Certification Services (on the CA) | works: logged on the certification authority server, not the DC |
| Add or Remove Computer from DC | 4741, 4743 | Computer Account Management | works |
| Enabled User Right in AD to Control User Objects | 4704 | Authorization Policy Change | works |
| Active Directory User Backdoors | 4738, 5136 | User Account Management, Directory Service Changes | works |
| Weak Encryption Enabled and Kerberoast | 4738 | User Account Management | works |
| Security Eventlog Cleared | 1102, 517 | always logged | works: 1102 comes from provider Microsoft-Windows-Eventlog in the Security channel; the rule's service filter accepts it by channel |
| Windows Default Domain GPO Modification | 5136 | Directory Service Changes | works |
| DPAPI Domain Backup Key Extraction | 4662 | Directory Service Access | works |
| DPAPI Domain Master Key Backup Attempt | 4692 | DPAPI Activity | works: DPAPI Activity is not in the audit set the DC audit check asks for |
| Hidden Local User Creation | 4720 | User Account Management | works |
| Kerberoasting Activity - Initial Query | 4769 | Kerberos Service Ticket Operations | works |
| Potential AS-REP Roasting via Kerberos TGT Requests | 4768 | Kerberos Authentication Service | works |
| Potential Kerberos Coercion by Spoofing SPNs via DNS Manipulation | 5136, 5137, 4662 | Directory Service Changes, Directory Service Access | works: MicrosoftDNS objects are not audited by default |
| A Member Was Added to a Security-Enabled Global Group | 4728 | Security Group Management | works |
| NetNTLM Downgrade Attack | 4657 | Registry (object access, not in the DC audit set) | works: needs a SACL on the Lsa registry key |
| New or Renamed User Account with '$' Character | 4720, 4781 | User Account Management | works |
| PetitPotam Suspicious Kerberos TGT Request | 4768 | Kerberos Authentication Service | works |
| Possible DC Shadow Attack | 4742, 5136 | Computer Account Management, Directory Service Changes | works |
| Replay Attack Detected | 4649 | Logon | works |
| A Security-Enabled Global Group Was Deleted | 4730 | Security Group Management | works |
| A New Trust Was Created To A Domain | 4706 | Authentication Policy Change | works: Authentication Policy Change is not in the audit set the DC audit check asks for |
| Addition of SID History to Active Directory Object | 4765, 4766, 4738 | User Account Management | works |
| Password Change on Directory Service Restore Mode (DSRM) Account | 4794 | User Account Management | works |
| Account Tampering - Suspicious Failed Logon Reasons | 4625, 4776 | Logon, Credential Validation | works |
| Failed Logon From Public IP | 4625 | Logon | works: a DC exposed to the internet is the case it exists for; behind NAT every source is private |
| Group Policy Abuse for Privilege Addition | 5136 | Directory Service Changes | works |
| Startup/Logon Script Added to Group Policy Object | 5136, 5145 | Directory Service Changes, Detailed File Share | works: the 5145 branch needs Detailed File Share auditing, which is very noisy on a DC; the 5136 branch does not |
| Kerberos Manipulation | 4768, 4769, 4771 | Kerberos Authentication Service, Kerberos Service Ticket Operations | works |
| Suspicious LDAP-Attributes Used | 5136 | Directory Service Changes | works |
| Possible Shadow Credentials Added | 5136 | Directory Service Changes | works: needs a SACL on the object; the default policy does not audit user objects |
| Potential Privilege Escalation via Local Kerberos Relay over LDAP | 4624 | Logon | works |
| Suspicious Kerberos RC4 Ticket Encryption | 4769 | Kerberos Service Ticket Operations | works |
| User Added to Local Administrator Group | 4732 | Security Group Management | works |
| Local User Creation | 4720 | User Account Management | works: upstream intends it for member servers; on a DC every new account fires it |
| Potentially Suspicious Explicit Credential Local Logon | 4648 | Logon | works: uses \|fieldref |
| Potential Active Directory Reconnaissance/Enumeration Via LDAP | 30 (LDAP client) | n/a (ETW) | needs fields: reads SearchFilter and DistinguishedName from Microsoft-Windows-LDAP-Client/Debug (ETW) event 30, which no HomeXDR sensor collects |
| DC Machine Account TGS Request from Non-DC Source IP | 4769 | Kerberos Service Ticket Operations | unsupported: \|expand with %dc_machine_accounts% and %dc_ip_addresses% placeholders |
| Potential KDS Root Key Access on Windows System | 4662 | Directory Service Access | unsupported: \|expand with a %Domain_Controller% placeholder |
| Potential Zerologon (CVE-2020-1472) Exploitation | 4742 | Computer Account Management | unsupported: \|expand with a %DC-MACHINE-NAME% placeholder |

The audit check asks for every subcategory these rules use: DPAPI Activity (4692),
Authentication Policy Change (4706), Authorization Policy Change (4704), Registry (4657) and
Detailed File Share (5145) on DCs, and Certification Services (4898, 4899) on certificate
authorities. HomeXDR does not change audit policy.

## HomeXDR's AD rules

HomeXDR ships its own AD rules in `rules/homexdr/windows/` (files `ad_cred_*.yml` and
`ad_dir_*.yml`, `ad_ca_*.yml`). They load with the server, need no import, and read the Security log of a
domain controller running the agent. Each has a false-positive note and ATT&CK tags. All are
`experimental`: they are tested against events shaped like the ones the agent sends, and the
event field names were checked on a real DC, but not every rule has yet been fired by a real
attack (that is the test lab in roadmap Phase 3).

**Credential and ticket abuse**

| Rule | Level | Fires on |
|---|---|---|
| Kerberos Service Ticket Requested With Weak Encryption | medium | an RC4 (0x17) service ticket for a service that is not a computer account or krbtgt: Kerberoasting |
| One Account Requested RC4 Tickets For Many Services | high | one account getting RC4 tickets for 5 or more different services within 10 minutes |
| Kerberos TGT Issued Without Pre-Authentication | medium | a TGT issued with no pre-authentication (4768): AS-REP roasting |
| Directory Replication Requested By A Non-Computer Account | high | a replication right used (4662) by an account that is not a computer account: DCSync |
| One Address Failed Authentication For Many Different Users | medium | one address failing logons (4625) or Kerberos pre-auth (4771) for 10 or more users within 10 minutes: password spraying |
| Service Ticket For krbtgt Encrypted With RC4 | medium | an RC4 ticket for krbtgt, a weak golden ticket indicator |
| Computer Account Logged On Over The Network With NTLM | medium | a computer account logging on over the network with NTLM to a domain controller or certificate authority: possible relay or coercion |

**Directory changes**

| Rule | Level | Fires on |
|---|---|---|
| Member Added To A Privileged Active Directory Group | high | an account added to Domain, Enterprise or Schema Admins, Administrators, the Operators groups, DnsAdmins, Group Policy Creator Owners or Key Admins (matched by SID, so it works in any language), or removed from Protected Users |
| AdminSDHolder Object Modified | high | a change (5136) to `CN=AdminSDHolder,CN=System` |
| Computer Account Created By A User Account | medium | a computer account (4741) created by a user: machine account quota abuse, or an admin joining a device |
| Computer Account Renamed Or Given An SPN By A User | high | a computer account renamed without its trailing `$` (noPac), or a user setting a computer's SPN or DNS host name |
| Resource-Based Constrained Delegation Configured On An Object | high | a write to `msDS-AllowedToActOnBehalfOfOtherIdentity` |
| Group Policy Object Modified | low | any change to a Group Policy container (every admin GPO edit fires too) |
| SID History Added To An Account | high | 4765/4766, or a 4738 that sets SID history |
| Unconstrained Delegation Enabled On An Account | high | 4738/4742 newly setting TRUSTED_FOR_DELEGATION |
| Delegation Targets Set On An Account | medium | `msDS-AllowedToDelegateTo` set on an account |
| Certificate Template Allows The Enrollee To Supply The Subject | high | a certificate template changed to let the requester name the subject (ESC1) |
| Windows Event Log Cleared | high | the Security (1102) or System (104) log cleared, on any Windows host |
| Permissions Changed On The Domain Root Object | high | WRITE_DAC (4662) on the domain root by an account that is not a computer account, a usual step before granting someone DCSync rights |

**Certificate authority** (these read the CA's Security log, so the agent must run on the CA)

| Rule | Level | Fires on |
|---|---|---|
| Certificate Requested With A Subject Alternative Name In The Request Attributes | high | a request (4886) or issued certificate (4887) whose attributes carry `SAN:`, which lets the requester name another user when the CA allows it (ESC6) |
| Certification Authority Permissions Or Audit Filter Changed | medium | the CA's permissions (4882) or audit filter (4885) changed: a CA takeover step (ESC7), or turning off CA auditing |

Known limits:

- The log-cleared rule fires on any Windows host on purpose. The NTLM rule fires only on
  domain controllers and certificate authorities, so relay to a member server is not covered.
- A golden ticket made with the AES key looks like a normal ticket in the DC's log. The
  rules flag only the RC4 case; the server-side detector
  [Service ticket without a TGT](behavior.md#service-ticket-without-a-tgt) flags the AES case
  by the TGT that is missing, as long as every DC runs the agent.
- Kerberoasting with AES tickets is not flagged by the rules; only RC4 requests are. The
  server-side detector [Kerberoasting sweep](behavior.md#kerberoasting-sweep) flags a sweep
  of any encryption type, and any ticket request for a decoy service account you list.
- The NTLM rule cannot check that a computer account's address belongs to that computer,
  because Sigma cannot compare two fields. Check the address in the alert.
- A certificate requested for another user through a template that lets the enrollee supply
  the subject (ESC1) puts the name in the request itself, not in the attributes, so the SAN
  rule does not see it. The template change that enables it is flagged.
- Rules on 4662 and 5136 need a SACL on the objects, not only the audit subcategory. The audit
  check reports the three objects above when they lack one.
