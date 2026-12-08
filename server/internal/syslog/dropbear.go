package syslog

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/Netdoodle/homexdr/shared/event"
)

// Dropbear is the SSH server on most embedded Linux: consumer routers, OpenWrt, NAS boxes.
// Its messages differ from OpenSSH's, so sshd rules only see them once they carry the same
// event.action values: ssh-login and ssh-login-failed.
var (
	dbPubkeyOK   = regexp.MustCompile(`^Pubkey auth succeeded for '([^']*)' with (\S+) key (\S+) from (\S+)$`)
	dbPasswordOK = regexp.MustCompile(`^(PAM )?[Pp]assword auth succeeded for '([^']*)' from (\S+)$`)
	dbBadPass    = regexp.MustCompile(`^Bad (PAM )?password attempt for '([^']*)' from (\S+)$`)
	dbNoUser     = regexp.MustCompile(`^Login attempt for nonexistent user(?: '([^']*)')? from (\S+)$`)
	dbChild      = regexp.MustCompile(`^Child connection from (\S+)$`)
	dbExit       = regexp.MustCompile(`^Exit \(([^)]*)\)(?: from (<[^>]*>))?: (.*)$`)
	dbExitPre    = regexp.MustCompile(`^Exit before auth(?: from (<[^>]*>))?: (?:\(user '([^']*)', (\d+) fails\): )?(.*)$`)
)

func isDropbear(m *Message) bool {
	return m.AppName == "dropbear" || strings.HasPrefix(m.AppName, "dropbear-")
}

func decodeDropbear(m *Message) *event.Event {
	msg := strings.TrimSpace(m.Msg)
	var (
		user, addr, method, outcome, action, typ string
		data                                     = map[string]any{}
	)
	category := event.CategoryAuthentication
	switch {
	case dbPubkeyOK.MatchString(msg):
		s := dbPubkeyOK.FindStringSubmatch(msg)
		user, addr, method = s[1], s[4], "publickey"
		data["key_type"], data["key_fingerprint"] = s[2], s[3]
		action, outcome, typ = "ssh-login", event.OutcomeSuccess, event.TypeStart
	case dbPasswordOK.MatchString(msg):
		s := dbPasswordOK.FindStringSubmatch(msg)
		user, addr, method = s[2], s[3], "password"
		action, outcome, typ = "ssh-login", event.OutcomeSuccess, event.TypeStart
	case dbBadPass.MatchString(msg):
		s := dbBadPass.FindStringSubmatch(msg)
		user, addr, method = s[2], s[3], "password"
		action, outcome, typ = "ssh-login-failed", event.OutcomeFailure, event.TypeStart
	case dbNoUser.MatchString(msg):
		s := dbNoUser.FindStringSubmatch(msg)
		user, addr = s[1], s[2]
		action, outcome, typ = "ssh-login-failed", event.OutcomeFailure, event.TypeStart
		data["invalid_user"] = true
	case dbChild.MatchString(msg):
		addr = dbChild.FindStringSubmatch(msg)[1]
		category = event.CategoryNetwork
		action, typ = "ssh-connection", event.TypeConnection
	case dbExitPre.MatchString(msg):
		s := dbExitPre.FindStringSubmatch(msg)
		addr, user = s[1], s[2]
		if s[3] != "" {
			data["failed_attempts"], _ = strconv.Atoi(s[3])
		}
		data["reason"] = s[4]
		category = event.CategorySession
		action, typ = "ssh-session-end", event.TypeEnd
	case dbExit.MatchString(msg):
		s := dbExit.FindStringSubmatch(msg)
		user, addr = s[1], s[2]
		data["reason"] = s[3]
		category = event.CategorySession
		action, typ = "ssh-session-end", event.TypeEnd
	default:
		return nil
	}

	ev := base(m, event.ModuleSyslog, "syslog.dropbear")
	ev.Event.Category = []string{category}
	ev.Event.Type = []string{typ}
	ev.Event.Action = action
	ev.Event.Outcome = outcome
	ev.Message = msg
	ev.Event.Original = truncate(m.Raw, 16<<10)
	if user != "" {
		ev.User = &event.User{Name: user}
	}
	if ip, port, ok := dropbearAddr(addr); ok {
		ev.Source = &event.Endpoint{IP: ip, Port: port}
	}
	if method != "" {
		data["method"] = method
	}
	if len(data) > 0 {
		ev.Data = data
	}
	if pid, err := strconv.ParseInt(m.ProcID, 10, 64); err == nil {
		ev.Process = &event.Process{PID: pid, Name: "dropbear"}
	}
	return ev
}

// dropbearAddr splits Dropbear's "host:port", "<host:port>" or "[v6]:port". Dropbear
// writes IPv6 without brackets, so the port is whatever follows the last colon.
func dropbearAddr(s string) (string, int, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(s, "<"), ">")
	i := strings.LastIndexByte(s, ':')
	if i <= 0 {
		return "", 0, false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]")
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port < 0 || port > 65535 {
		return "", 0, false
	}
	return a.Unmap().WithZone("").String(), port, true
}
