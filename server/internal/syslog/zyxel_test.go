package syslog

import (
	"testing"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

const zyTail = ` devID="001122334455" cat=`

func zyxelEvent(t *testing.T, line string) *event.Event {
	t.Helper()
	m, err := Parse(line, now)
	if err != nil {
		t.Fatal(err)
	}
	ev, kind := Decode(m)
	if kind != "zyxel" {
		t.Fatalf("%s: kind %q", line, kind)
	}
	return ev
}

// The first two and the statistics lines are as an access point logs them (addresses and
// ids replaced); the others use published wordings.
func TestZyxelLogins(t *testing.T) {
	cases := []struct{ line, action, outcome, user, ip, service string }{
		{`<141>Dec 14 00:10:00 ap-1 :src="192.0.2.10:0" dst="0.0.0.0:0" msg="Administrator admin (MAC: N/A, IP: 192.0.2.10) http/https logout (re-auth timeout)." note="Account: admin" user="admin"` + zyTail + `"User"`,
			"device-logout", "", "admin", "192.0.2.10", "http/https"},
		{`<141>Dec 14 00:10:00 ap-1 :src="0.0.0.0:0" dst="0.0.0.0:0" msg="Administrator admin (MAC: N/A, IP: 192.0.2.10) http/https login." note="Account: admin" user="unknown"` + zyTail + `"User"`,
			"device-login", event.OutcomeSuccess, "admin", "192.0.2.10", "http/https"},
		{`<141>Dec 14 00:10:00 ap-1 src="192.0.2.10:0" dst="192.0.2.1:0" msg="Administrator admin(MAC=) from ssh has logged in Device" note="Account: admin" user="admin"` + zyTail + `"User"`,
			"ssh-login", event.OutcomeSuccess, "admin", "192.0.2.10", "ssh"},
		{`<137>Dec 14 00:10:00 ap-1 src="198.51.100.7:0" dst="192.0.2.1:0" msg="Failed login attempt to Device from http/https (incorrect password or inexistent username)" note="Account: root" user="unknown"` + zyTail + `"User"`,
			"device-login-failed", event.OutcomeFailure, "root", "198.51.100.7", "http/https"},
		{`<137>Dec 14 00:10:00 ap-1 src="198.51.100.7:0" dst="192.0.2.1:0" msg="Failed login attempt to Device from ssh (incorrect password or inexistent username)" note="Account: root" user="unknown"` + zyTail + `"User"`,
			"ssh-login-failed", event.OutcomeFailure, "root", "198.51.100.7", "ssh"},
		{`<141>Dec 14 00:10:00 ap-1 src="192.0.2.10:0" dst="0.0.0.0:0" msg="Limited-Admin admin(MAC:) from eap-cfg has logged out Device" note="Account: admin" user="admin"` + zyTail + `"User"`,
			"device-logout", "", "admin", "192.0.2.10", "eap-cfg"},
	}
	for _, c := range cases {
		ev := zyxelEvent(t, c.line)
		if ev.Event.Action != c.action || ev.Event.Outcome != c.outcome {
			t.Errorf("%s: action %q outcome %q", c.line, ev.Event.Action, ev.Event.Outcome)
		}
		if ev.User == nil || ev.User.Name != c.user {
			t.Errorf("%s: user %+v", c.line, ev.User)
		}
		if ev.Source == nil || ev.Source.IP != c.ip {
			t.Errorf("%s: source %+v", c.line, ev.Source)
		}
		if ev.Data["service"] != c.service {
			t.Errorf("%s: service %v", c.line, ev.Data["service"])
		}
	}
}

func TestZyxelStations(t *testing.T) {
	const mac = "00:11:22:aa:bb:cc"
	cases := []struct {
		msg, action string
		data        map[string]any
	}{
		{`Station: 00:11:22:AA:BB:CC has associated on Channel: 36, SSID: home, net, 5GHz, Signal: -62dBm, Interface: wlan-2-1`, "wifi-connected",
			map[string]any{"ssid": "home, net", "channel": 36, "signal_dbm": -62, "interface": "wlan-2-1"}},
		{`Station: 00:11:22:aa:bb:cc connected on Channel: 6, SSID: home`, "wifi-connected", map[string]any{"ssid": "home", "channel": 6}},
		{`Station: 00:11:22:aa:bb:cc left on Channel: 6, SSID: home`, "wifi-disconnected", nil},
		{`Station: 00:11:22:AA:BB:CC has disassociated by STA Logout.`, "wifi-disconnected", map[string]any{"reason": "STA Logout"}},
		{`Station has deauth. reason 3, event by STA Leave(L2UPFrame). Interface:wlan-1-1: Station: 00:11:22:AA:BB:CC`, "wifi-disconnected",
			map[string]any{"reason": "STA Leave(L2UPFrame)", "interface": "wlan-1-1"}},
		{`STA left. MAC 00:11:22:AA:BB:CC, AP:ap-1, interface:wlan-2-1, SSID: home, Signal: -70dBm, Download/Upload:3203594/190180 Bytes`, "wifi-disconnected",
			map[string]any{"ssid": "home", "signal_dbm": -70}},
		{`Station: 00:11:22:AA:BB:CC has blocked by Hostapd3 and has blocked by prev-Auth Failed.`, "wifi-blocked", nil},
	}
	for _, c := range cases {
		ev := zyxelEvent(t, `<142>Dec 14 00:10:00 ap-1 :src="0.0.0.0:0" dst="0.0.0.0:0" msg="`+c.msg+`" note="" user="unknown"`+zyTail+`"Wlan Station Info"`)
		if ev.Event.Action != c.action || ev.Source == nil || ev.Source.MAC != mac || ev.Source.IP != "" || ev.User != nil {
			t.Errorf("%s: action %q source %+v user %+v", c.msg, ev.Event.Action, ev.Source, ev.User)
		}
		for k, v := range c.data {
			if ev.Data[k] != v {
				t.Errorf("%s: %s = %v, want %v", c.msg, k, ev.Data[k], v)
			}
		}
	}
}

func TestZyxelStatistics(t *testing.T) {
	ev := zyxelEvent(t, `<141>Dec 14 00:19:50 ap-1 :src="0.0.0.0:0" dst="0.0.0.0:0" msg="interface_name:PORT1,status:1000M/Full,TxPkts:521709,RxPkts:1139780,Collision:0,TxB/s:729,RxB/s:3270,UpTime:04:26:02" note="INTERFACE STATISTICS" user="unknown"`+zyTail+`"INTERFACE STATISTICS"`)
	if ev.Event.Dataset != "syslog.zyxel" || ev.Event.Action != "interface-statistics" || ev.Source != nil || ev.Destination != nil || ev.User != nil {
		t.Fatalf("event %+v", ev)
	}
	for k, v := range map[string]any{"interface_name": "PORT1", "status": "1000M/Full", "txpkts": int64(521709), "rxb/s": int64(3270), "uptime": "04:26:02"} {
		if ev.Data[k] != v {
			t.Errorf("%s = %v (%T)", k, ev.Data[k], ev.Data[k])
		}
	}
	// A space before the port makes the start of the message look like a syslog tag.
	ev = zyxelEvent(t, `<141>Dec 14 00:19:50 ap-1 :src="0.0.0.0: 0" dst="0.0.0.0:0" msg="cpu:2,memory:44,sessions:44,uptime:7 days, 04:22:48" note="SYSTEM STATUS" user="unknown"`+zyTail+`"System Monitoring"`)
	if ev.Event.Action != "system-status" || ev.Data["cpu"] != int64(2) || ev.Data["uptime"] != "7 days, 04:22:48" || ev.Log.AppName != "" {
		t.Fatalf("data %+v app %q", ev.Data, ev.Log.AppName)
	}
	// Anything else keeps its text.
	ev = zyxelEvent(t, `<143>Dec 14 00:19:50 ap-1 :src="0.0.0.0:0" dst="0.0.0.0:0" msg="init_user_aware: entered: (null), (null)" note="" user="unknown"`+zyTail+`"Zysh"`)
	if ev.Message != "init_user_aware: entered: (null), (null)" || ev.Event.Action != "" || ev.Data["zyxel_category"] != "Zysh" {
		t.Fatalf("event %+v", ev)
	}
}

func TestZyxelFirewall(t *testing.T) {
	ev := zyxelEvent(t, `<140>Dec 14 00:10:00 fw-1 src="203.0.113.9:40000" dst="192.0.2.1:23" msg="priority:4, from WAN to ZyWALL, TCP, service others, DROP" note="ACCESS BLOCK" user="unknown"`+zyTail+`"Security Policy Control"`)
	if ev.Event.Module != event.ModuleFirewall || ev.Event.Action != "block" || ev.Network.Transport != "tcp" || ev.Destination.Port != 23 || ev.Data["rule_number"] != "4" {
		t.Fatalf("event %+v data %+v", ev, ev.Data)
	}
	ev = zyxelEvent(t, `<142>Dec 14 00:10:00 fw-1 src="192.168.1.34:52000" dst="203.0.113.9:443" msg="Traffic Log" note="Traffic Log" user="bob"`+zyTail+`"Traffic Log" duration=5 sent=100 rcvd=200 dir="lan1:wan1" protoID=6 proto="https"`)
	if ev.Event.Action != "pass" || ev.Network.Bytes != 300 || ev.Network.Direction != event.DirectionOutbound || ev.Data["interface"] != "lan1" || ev.User.Name != "bob" {
		t.Fatalf("event %+v data %+v", ev, ev.Data)
	}
}

// Text inside msg that looks like more fields must not change who or what the line is about.
func TestZyxelQuotedText(t *testing.T) {
	ev := zyxelEvent(t, `<142>Dec 14 00:10:00 ap-1 src="0.0.0.0:0" dst="0.0.0.0:0" msg="Station: 00:11:22:aa:bb:cc connected on Channel: 6, SSID: x" note="" user="admin" devID="1" cat="User" note="" user="unknown"`+zyTail+`"Wlan Station Info"`)
	if ev.User != nil || ev.Event.Action != "wifi-connected" || ev.Data["device_id"] != "001122334455" {
		t.Fatalf("event %+v user %+v", ev.Event, ev.User)
	}
}

func TestYearAfterTimestamp(t *testing.T) {
	m, err := ParseIn(`<141>Jul 18 22:00:02 2024 ap-1 src="0.0.0.0:0" dst="0.0.0.0:0" msg="x" note="" user="unknown"`+zyTail+`"Default"`, now, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if m.Hostname != "ap-1" || !m.Timestamp.Equal(time.Date(2024, 7, 18, 22, 0, 2, 0, time.UTC)) {
		t.Fatalf("host %q time %v", m.Hostname, m.Timestamp)
	}
}
