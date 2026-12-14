package syslog

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/Netdoodle/homexdr/shared/event"
)

// Zyxel access points and firewalls (NWA/WAX/WBE, USG, ATP, VPN) send one shape for every
// message in their "VRPT/Syslog" format:
//
//	src="192.0.2.10:0" dst="0.0.0.0:0" msg="..." note="Account: admin" user="admin" devID="001122334455" cat="User"
//
// Firewalls add more key=value pairs after cat for traffic logs. Interface and system
// statistics and web logouts were checked against a real access point. The login, Wi-Fi
// client and firewall wordings come from published samples, and differ between firmware
// versions. Text that is not recognized keeps its fields and is stored as syslog.zyxel.
//
// msg and note can hold text a stranger chose (an SSID, a user name), so msg is matched
// greedily: quotes inside it cannot introduce a false user or cat.
var (
	zyLineRe    = regexp.MustCompile(`src="([^"]*)" dst="([^"]*)" msg="(.*)" note="(.*)" user="([^"]*)" devID="([^"]*)" cat="([^"]*)"(.*)$`)
	zyPolicyRe  = regexp.MustCompile(`(?i)\bfrom (\S+) to ([^\s,]+), ([^\s,]+), service ([^,]+), (\w+)`)
	zyPrioRe    = regexp.MustCompile(`(?i)\bpriority:\s*(\d+)`)
	zyServiceRe = regexp.MustCompile(`(?i)(?:\bfrom|\)) (http/https|https?|ssh|telnet|ftp|console|eap-cfg|[a-z0-9/_-]*vpn|l2tp)\b`)
	zyMsgIPRe   = regexp.MustCompile(`\bIP: ?([0-9A-Fa-f.:]+)`)
	zyStationRe = regexp.MustCompile(`(?i)^(?:station\b|sta )`)
	zyMACRe     = regexp.MustCompile(`\b[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b`)
	zySSIDRe    = regexp.MustCompile(`SSID: ?(.*?)(?:, ?(?:[0-9.]+ ?GHz|Signal|Interface|Band|Channel|Security|Download)|$)`)
	zySignalRe  = regexp.MustCompile(`(?i)\bSignal: ?(-?\d+)`)
	zyChannelRe = regexp.MustCompile(`(?i)\bChannel: ?(\d+)`)
	zyIfaceRe   = regexp.MustCompile(`(?i)\binterface: ?([A-Za-z0-9_-]+)`)
	zyReasonRe  = regexp.MustCompile(`(?i)\bby ([^.,]+)`)
	zyStatRe    = regexp.MustCompile(`(?:^|,) ?([A-Za-z][A-Za-z_/.]*)[:=]`)
)

// matchZyxel looks at the raw line: with a space in "0.0.0.0: 0", which some firmware
// writes, the start of the message reads as a syslog tag.
func matchZyxel(m *Message) bool {
	return strings.Contains(m.Raw, `src="`) && strings.Contains(m.Raw, `" devID="`) && strings.Contains(m.Raw, `" cat="`)
}

func decodeZyxel(m *Message) *event.Event {
	g := zyLineRe.FindStringSubmatch(strings.TrimRight(m.Raw, "\r\n\x00 "))
	if g == nil {
		return nil
	}
	if strings.Contains(m.AppName, `src="`) {
		c := *m
		c.AppName = ""
		m = &c
	}
	srcIP, srcPort := zyxelAddr(g[1])
	dstIP, dstPort := zyxelAddr(g[2])
	msg, note, user, cat := strings.TrimSpace(g[3]), strings.TrimSpace(g[4]), g[5], g[7]
	if user == "unknown" {
		user = ""
	}
	if ev := zyxelFirewall(m, msg, note, user, cat, g[8], srcIP, dstIP, srcPort, dstPort); ev != nil {
		return ev
	}

	ev := base(m, event.ModuleSyslog, "syslog.zyxel")
	ev.Observer = &event.Observer{Vendor: "Zyxel", Hostname: m.Hostname}
	ev.Event.Category = []string{event.CategoryHost}
	ev.Event.Type = []string{event.TypeInfo}
	ev.Event.Original = truncate(m.Raw, 16<<10)
	ev.Message = msg
	ev.Data = map[string]any{"zyxel_category": cat, "device_id": g[6]}
	if note != "" && note != cat {
		ev.Data["note"] = note
	}

	low := strings.ToLower(msg)
	switch {
	case strings.EqualFold(cat, "User") || strings.HasPrefix(low, "failed login attempt"):
		if user == "" {
			user = strings.TrimSpace(strings.TrimPrefix(note, "Account:"))
			if user == note { // no "Account:" in front, so it is not a name
				user = ""
			}
		}
		if srcIP == "" {
			if s := zyMsgIPRe.FindStringSubmatch(msg); s != nil {
				srcIP = cleanIP(s[1])
			}
		}
		zyxelLogin(ev, msg, low)
	case zyStationRe.MatchString(msg):
		zyxelStation(ev, msg, low)
	case note == "SYSTEM STATUS", note == "INTERFACE STATISTICS", cat == "INTERFACE STATISTICS":
		ev.Event.Action = "system-status"
		if cat == "INTERFACE STATISTICS" || note == "INTERFACE STATISTICS" {
			ev.Event.Action = "interface-statistics"
		}
		for k, v := range zyxelStats(msg) {
			ev.Data[k] = v
		}
	}
	if user != "" {
		ev.User = &event.User{Name: user}
	}
	if srcIP != "" {
		if ev.Source == nil {
			ev.Source = &event.Endpoint{}
		}
		ev.Source.IP, ev.Source.Port = srcIP, srcPort
	}
	if dstIP != "" {
		ev.Destination = &event.Endpoint{IP: dstIP, Port: dstPort}
	}
	return ev
}

// zyxelLogin reads logins to the device itself (web, SSH, console) and to its user portal
// or VPN. SSH gets the same actions as sshd, so the SSH rules see it.
func zyxelLogin(ev *event.Event, msg, low string) {
	service := ""
	if s := zyServiceRe.FindStringSubmatch(msg); s != nil {
		service = strings.ToLower(s[1])
		ev.Data["service"] = service
	}
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(low, w) {
				return true
			}
		}
		return false
	}
	action, end := "device-login", "device-logout"
	if service == "ssh" {
		action, end = "ssh-login", "ssh-session-end"
	}
	switch {
	case has("failed login", "login failed", "login failure", "incorrect password"):
		ev.Event.Category = []string{event.CategoryAuthentication}
		ev.Event.Type = []string{event.TypeStart}
		ev.Event.Action, ev.Event.Outcome = action+"-failed", event.OutcomeFailure
	case has("logout", "logged out"):
		ev.Event.Category = []string{event.CategorySession}
		ev.Event.Type = []string{event.TypeEnd}
		ev.Event.Action = end
	case has("logged in", ") "+service+" login"):
		ev.Event.Category = []string{event.CategoryAuthentication}
		ev.Event.Type = []string{event.TypeStart}
		ev.Event.Action, ev.Event.Outcome = action, event.OutcomeSuccess
	}
}

// zyxelStation reads a Wi-Fi client joining, leaving or being refused.
func zyxelStation(ev *event.Event, msg, low string) {
	mac := cleanMAC(zyMACRe.FindString(msg))
	if mac == "" {
		return
	}
	ev.Event.Category = []string{event.CategoryNetwork}
	switch {
	case strings.Contains(low, "blocked"):
		ev.Event.Action, ev.Event.Outcome = "wifi-blocked", event.OutcomeFailure
		ev.Event.Type = []string{event.TypeConnection, event.TypeDenied}
	case strings.Contains(low, "disassoc"), strings.Contains(low, "deauth"), strings.Contains(low, " left"), strings.Contains(low, "disconnected"):
		ev.Event.Action = "wifi-disconnected"
		ev.Event.Type = []string{event.TypeConnection, event.TypeEnd}
	case strings.Contains(low, "associat"), strings.Contains(low, "connected"):
		ev.Event.Action, ev.Event.Outcome = "wifi-connected", event.OutcomeSuccess
		ev.Event.Type = []string{event.TypeConnection, event.TypeStart}
	}
	ev.Source = &event.Endpoint{MAC: mac}
	for key, re := range map[string]*regexp.Regexp{"ssid": zySSIDRe, "interface": zyIfaceRe, "reason": zyReasonRe} {
		if s := re.FindStringSubmatch(msg); s != nil && strings.TrimSpace(s[1]) != "" {
			ev.Data[key] = strings.TrimSpace(s[1])
		}
	}
	for key, re := range map[string]*regexp.Regexp{"signal_dbm": zySignalRe, "channel": zyChannelRe} {
		if s := re.FindStringSubmatch(msg); s != nil {
			ev.Data[key] = atoi(s[1])
		}
	}
}

// zyxelFirewall reads a firewall's policy hits and session (traffic) logs:
//
//	msg="priority:1, from LAN to WAN, TCP, service others, ACCEPT" note="ACCESS FORWARD"
//	msg="Traffic Log" ... cat="Traffic Log" duration=5 sent=100 rcvd=200 dir="lan1:wan1" protoID=6
func zyxelFirewall(m *Message, msg, note, user, cat, tail, srcIP, dstIP string, srcPort, dstPort int) *event.Event {
	if srcIP == "" || dstIP == "" {
		return nil
	}
	r := fwRecord{
		Vendor: "Zyxel", Product: "ZLD", Dataset: "zyxel",
		SrcIP: srcIP, DstIP: dstIP, SrcPort: srcPort, DstPort: dstPort,
		Data: map[string]any{"zyxel_category": cat},
	}
	if g := zyPolicyRe.FindStringSubmatch(msg); g != nil {
		r.Interface, r.Proto, r.RawAction = g[1], g[3], g[5]
		r.Denied = isDeniedAction(g[5]) || strings.EqualFold(note, "ACCESS BLOCK")
		r.Data["dst_interface"], r.Data["service"] = g[2], g[4]
		if p := zyPrioRe.FindStringSubmatch(msg); p != nil {
			r.Rule = p[1]
		}
	} else if strings.EqualFold(cat, "Traffic Log") {
		kv := parseKV(tail)
		r.Proto = kv["protoid"]
		if r.Proto == "" {
			r.Proto = kv["proto"]
		}
		in, out, _ := strings.Cut(kv["dir"], ":")
		r.Interface = in
		r.Data["dst_interface"] = out
		r.Bytes = atoi64(kv["sent"]) + atoi64(kv["rcvd"])
		r.Data["duration_s"] = kv["duration"]
	} else {
		return nil
	}
	ev := newFirewallEvent(m, r)
	if ev != nil && user != "" {
		ev.User = &event.User{Name: user}
	}
	return ev
}

// zyxelStats splits "cpu:2,memory:44,uptime:7 days, 04:22:48". A comma only starts a new
// field when a name and ":" or "=" follow it, since an uptime can hold commas.
func zyxelStats(msg string) map[string]any {
	out := map[string]any{}
	at := zyStatRe.FindAllStringSubmatchIndex(msg, -1)
	for i, p := range at {
		end := len(msg)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		key := strings.ToLower(strings.TrimSuffix(msg[p[2]:p[3]], "."))
		val := strings.TrimSpace(msg[p[1]:end])
		if n, err := strconv.ParseInt(val, 10, 64); err == nil {
			out[key] = n
		} else {
			out[key] = val
		}
	}
	return out
}

// zyxelAddr splits "ip:port". The device writes 0.0.0.0:0 when there is no address.
func zyxelAddr(s string) (string, int) {
	ip, port, ok := dropbearAddr(strings.ReplaceAll(s, " ", ""))
	if !ok {
		return "", 0
	}
	if a, err := netip.ParseAddr(ip); err != nil || a.IsUnspecified() {
		return "", 0
	}
	return ip, port
}
