# Maintenance tuning

Maintenance work looks like an attack. An automation account edits files under `/etc`, a container
update downloads into `/tmp`, and a backup job stops every service. **Settings → Maintenance** names that
work and quiets the alerts it raises, without hiding the same behaviour from anything else.

## How it works

Agents label every process start with where it came from:

| Label | Set by | Meaning |
|---|---|---|
| `labels.ssh_session` | Linux and Windows agents | PID of the SSH session the process descends from |
| `labels.ssh_key` | Agents, completed by the server | SHA256 fingerprint of the key that session logged in with |
| `labels.ssh_key_name` | Server | The name you gave that key |
| `labels.maintenance` | Agents | `docker-update` (Unraid's Docker manager, CA Auto Update) or `appdata-backup` (appdata backup plugin) |
| `labels.maintenance` | Server | `container-start`: anything a container runs in its first minutes after HomeXDR first sees it |

The agent walks each new process's ancestry once and caches it, so every command a session or an update
script starts carries the label, however deep it runs. The SSH key comes from the login record:

- **Linux:** sshd's `Accepted publickey ... ssh2: ED25519 SHA256:...` line, from journald, `/var/log/auth.log`
  or `/var/log/secure`. On systems that log sshd only to `/var/log/syslog` (Unraid), the agent reads that.
  The fingerprint is in the line with OpenSSH 9 and later, or with `LogLevel VERBOSE`.
  A session's first commands often start before that line is written, so the agent holds their start
  events for up to 1.5 seconds of a new session (off its event-reading path) until the line appears.
- **Windows:** OpenSSH Server's `OpenSSH/Operational` channel, event 4. It is in the default Event Log
  channel list; add it under **Settings → Agent config** if your config lists channels explicitly.

Logins show up as `event.action:ssh_login` with the key under `labels.ssh_key`.

### What the labels trust

Suppressions act on these labels, so a local user must not be able to set them. A process's name,
command line and cgroup, and the text of a syslog line, are all under the user's control, so none of
them decides a label alone:

- **`ssh_session`, Linux:** a process counts as sshd only when its real user is root and it runs a
  root-owned `sshd`, `sshd-session` or `sshd-auth` program from folders only root can change (checked
  through `/proc/<pid>/exe`). A user's program called `sshd`, or the real sshd started by a user, starts
  no session.
- **`ssh_session`, Windows:** `sshd.exe`, `sshd-session.exe` (OpenSSH 9.8 and later) or `sshd-auth.exe`
  from `C:\Windows\System32\OpenSSH` or `C:\Program Files\OpenSSH`, not running as an ordinary user.
  OpenSSH installed anywhere else (for example a zip unpacked to `OpenSSH-Win64`) is not recognised.
- **`ssh_key`, Linux with journald:** only records journald says root's sshd program sent (`_UID` and
  `_EXE`, which the sender cannot set). `logger -t sshd` gives no key. The rsyslog copies in
  `/var/log` are not read on such hosts.
- **`ssh_key`, Linux without journald (Unraid):** log files owned by root (or `syslog`) and not writable
  by others, reached without links, and only lines naming a running root sshd, logged during the
  session's lifetime. Any local user can write lines into syslog, so two different logins logged for
  one session cancel each other: the session gets no key. A user who writes a fake line can at most
  remove a key, or win a race against sshd for their own session (see below).
- **`ssh_key`, Windows:** only records Windows says OpenSSH's server process wrote.
- **`maintenance`:** a process running as root whose first arguments name the update or backup script
  by its full path. The script and the program running it must be owned by root and not writable by any
  group or by others, and so must every folder above them. A user running the same script, or a command
  line that merely mentions the path, gets no label. What the script starts gets the label too, unless a
  child runs a program or a script that fails the same check (a backup hook with mode 0777, say) or the
  agent cannot tell what it runs; its own children then have none either. That means more alerts, never
  a blocked process.
- **macOS:** the unified log fallback reads sshd, sudo and su records only from the system's own
  programs (`/usr/sbin`, `/usr/bin`, `/usr/libexec`).

## Quieting it

Each SSH key seen in the last 30 days is listed with its logins, users, hosts and source addresses. Name a key,
then turn on maintenance, until turned off or for a while (1 hour to 7 days). The three container sources work
the same way.

Turning maintenance on creates an ordinary suppression on the label, such as `labels.ssh_key equals SHA256:...`.
It appears on **Settings → Suppressions** with its hit count, and the events are still stored and searchable.
Must-alert rules and critical alerts are never suppressed. Deleting or disabling the suppression there turns
maintenance off here.

## What it does not cover

- Commands run through a password login are labelled with their session, but have no key to name.
- On Linux hosts without journald, a user logged in over SSH who watches for their own session's sshd
  and writes a fake login line before sshd writes the real one could have the first commands of that
  session labelled with a key of their choice. The second line makes the session keyless from then on.
  Hosts with journald are not affected.
- A container's start-up window begins when HomeXDR first sees the container. Containers already running when
  the server starts are not treated as new.
- Container start-up covers every container, including a newly installed one you do not trust yet. Prefer the
  Docker update source, and turn on start-up only for an update window.
