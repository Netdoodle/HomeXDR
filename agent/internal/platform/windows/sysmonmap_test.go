//go:build windows

package windows

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/event"
)

// Telemetry fixtures use the processes of crossMapper: PowerShell 8692 is the actor.
const psGUID = "{504dde96-3c95-6afd-470c-000000000500}"

func psFields(extra ...[2]string) [][2]string {
	return append([][2]string{
		{"RuleName", "-"}, {"UtcTime", "2026-11-07 10:31:00.120"}, {"ProcessGuid", psGUID}, {"ProcessId", "8692"},
		{"Image", psExe}, {"User", `WIN-EXAMPLE01\hxadmin`},
	}, extra...)
}

func telemetryRecord(t *testing.T, id int, data [][2]string) *Record {
	t.Helper()
	return mustParse(t, sysmonXML(id, 30000+id, "2026-11-07T10:31:00.1234567Z", data))
}

func checkTelemetry(t *testing.T, ev *event.Event, category, typ, action, dataset, code string) {
	t.Helper()
	if ev == nil {
		t.Fatal("no event")
	}
	m := ev.Event
	if m.Kind != event.KindEvent || !slices.Equal(m.Category, []string{category}) || len(m.Type) == 0 || m.Type[0] != typ ||
		m.Action != action || m.Module != event.ModuleEventLog || m.Dataset != dataset ||
		m.Provider != "Microsoft-Windows-Sysmon" || m.Code != code {
		t.Errorf("event meta = %+v", m)
	}
	if ev.Data["winlog.channel"] != sysmonChannel {
		t.Errorf("data = %v", ev.Data)
	}
}

// checkActor checks that the event's process is PowerShell 8692 with the entity ID the
// process sensor gave it.
func checkActor(t *testing.T, ev *event.Event, ids map[int64]string) {
	t.Helper()
	p := ev.Process
	if p == nil || p.PID != 8692 || p.EntityID != ids[8692] || p.Name != "powershell.exe" || p.Executable != psExe {
		t.Fatalf("process = %+v", p)
	}
	if p.Parent == nil || p.Parent.PID != 6620 {
		t.Errorf("parent = %+v", p.Parent)
	}
	checkUser(t, "user", p.User, aliceSID, "hxadmin", "WIN-EXAMPLE01")
}

func TestSysmonNetworkOutbound(t *testing.T) {
	m, ids := crossMapper(t)
	ev := m.telemetry(telemetryRecord(t, 3, psFields(
		[2]string{"Protocol", "tcp"}, [2]string{"Initiated", "true"}, [2]string{"SourceIsIpv6", "false"},
		[2]string{"SourceIp", "192.168.1.50"}, [2]string{"SourceHostname", "desktop-hx01.example.com"}, [2]string{"SourcePort", "50123"},
		[2]string{"SourcePortName", "-"}, [2]string{"DestinationIsIpv6", "false"}, [2]string{"DestinationIp", "203.0.113.10"},
		[2]string{"DestinationHostname", "-"}, [2]string{"DestinationPort", "443"}, [2]string{"DestinationPortName", "https"},
	)))
	checkTelemetry(t, ev, event.CategoryNetwork, event.TypeConnection, "connection_attempted", "network", "3")
	checkActor(t, ev, ids)
	if !slices.Equal(ev.Event.Type, []string{event.TypeConnection, event.TypeStart}) || ev.Event.Outcome != event.OutcomeSuccess {
		t.Errorf("type %v outcome %q", ev.Event.Type, ev.Event.Outcome)
	}
	if n := ev.Network; n == nil || n.Transport != "tcp" || n.Type != "ipv4" || n.Direction != event.DirectionOutbound {
		t.Errorf("network = %+v", ev.Network)
	}
	if s := ev.Source; s == nil || s.IP != "192.168.1.50" || s.Port != 50123 || s.Domain != "desktop-hx01.example.com" {
		t.Errorf("source = %+v", ev.Source)
	}
	if d := ev.Destination; d == nil || d.IP != "203.0.113.10" || d.Port != 443 || d.Domain != "" {
		t.Errorf("destination = %+v", ev.Destination)
	}
	if ev.Message != "tcp connection_attempted 192.168.1.50:50123 -> 203.0.113.10:443 (powershell.exe)" {
		t.Errorf("message = %q", ev.Message)
	}
}

// Inbound: Sysmon's Source is the remote initiator, as in ECS.
func TestSysmonNetworkInboundIPv6(t *testing.T) {
	m, _ := crossMapper(t)
	ev := m.telemetry(telemetryRecord(t, 3, psFields(
		[2]string{"Protocol", "tcp"}, [2]string{"Initiated", "false"}, [2]string{"SourceIsIpv6", "true"},
		[2]string{"SourceIp", "fe80::1"}, [2]string{"SourcePort", "61000"},
		[2]string{"DestinationIsIpv6", "true"}, [2]string{"DestinationIp", "fe80::2"}, [2]string{"DestinationPort", "22"},
	)))
	checkTelemetry(t, ev, event.CategoryNetwork, event.TypeConnection, "connection_accepted", "network", "3")
	if ev.Network.Direction != event.DirectionInbound || ev.Network.Type != "ipv6" {
		t.Errorf("network = %+v", ev.Network)
	}
	if ev.Source.IP != "fe80::1" || ev.Destination.Port != 22 {
		t.Errorf("source %+v destination %+v", ev.Source, ev.Destination)
	}
}

func TestSysmonNetworkMappedIPv4AndBadAddress(t *testing.T) {
	m, _ := crossMapper(t)
	ev := m.telemetry(telemetryRecord(t, 3, psFields(
		[2]string{"Protocol", "udp"}, [2]string{"Initiated", "true"},
		[2]string{"SourceIp", "::ffff:10.0.0.5"}, [2]string{"SourcePort", "5353"},
		[2]string{"DestinationIp", "::ffff:10.0.0.1"}, [2]string{"DestinationPort", "53"},
	)))
	if ev == nil || ev.Source.IP != "10.0.0.5" || ev.Destination.IP != "10.0.0.1" || ev.Network.Type != "ipv4" || ev.Network.Transport != "udp" {
		t.Fatalf("event = %+v", ev)
	}
	if ev := m.telemetry(telemetryRecord(t, 3, psFields([2]string{"SourceIp", "-"}, [2]string{"DestinationIp", "1.2.3.4"}))); ev != nil {
		t.Errorf("event without a source address: %+v", ev)
	}
}

func TestSysmonFileCreate(t *testing.T) {
	m, ids := crossMapper(t)
	path := `C:\Users\alice\AppData\Local\Temp\payload.PS1`
	ev := m.telemetry(telemetryRecord(t, 11, psFields(
		[2]string{"TargetFilename", path}, [2]string{"CreationUtcTime", "2026-11-07 10:31:00.118"},
	)))
	checkTelemetry(t, ev, event.CategoryFile, event.TypeCreation, "created", "file", "11")
	checkActor(t, ev, ids)
	f := ev.File
	if f == nil || f.Path != path || f.Name != "payload.PS1" || f.Directory != `C:\Users\alice\AppData\Local\Temp` || f.Extension != "ps1" {
		t.Errorf("file = %+v", f)
	}
	if ev.Data["CreationUtcTime"] != "2026-11-07 10:31:00.118" {
		t.Errorf("data = %v", ev.Data)
	}
	if ev.Message != "file created: "+path+" (powershell.exe)" {
		t.Errorf("message = %q", ev.Message)
	}
}

func TestSysmonFileCreateTimeAndDelete(t *testing.T) {
	m, _ := crossMapper(t)
	ev := m.telemetry(telemetryRecord(t, 2, psFields(
		[2]string{"TargetFilename", `C:\ProgramData\evil.dll`}, [2]string{"CreationUtcTime", "2019-01-01 00:00:00.000"},
		[2]string{"PreviousCreationUtcTime", "2026-11-07 10:30:59.000"},
	)))
	checkTelemetry(t, ev, event.CategoryFile, event.TypeChange, "creation-time-changed", "file", "2")
	if ev.Data["PreviousCreationUtcTime"] != "2026-11-07 10:30:59.000" || ev.File.Extension != "dll" {
		t.Errorf("event = %+v", ev)
	}
	ev = m.telemetry(telemetryRecord(t, 26, psFields(
		[2]string{"TargetFilename", `C:\Users\alice\Downloads\tool.exe`},
		[2]string{"Hashes", "SHA256=ABCDEF0123,IMPHASH=00FF"}, [2]string{"IsExecutable", "true"},
	)))
	checkTelemetry(t, ev, event.CategoryFile, event.TypeDeletion, "deleted", "file", "26")
	if ev.File.Hash == nil || ev.File.Hash.SHA256 != "abcdef0123" || ev.Data["IsExecutable"] != "true" {
		t.Errorf("file %+v data %v", ev.File, ev.Data)
	}
	if ev := m.telemetry(telemetryRecord(t, 11, psFields([2]string{"TargetFilename", "-"}))); ev != nil {
		t.Errorf("event without a path: %+v", ev)
	}
}

func TestSysmonRegistrySetValue(t *testing.T) {
	m, ids := crossMapper(t)
	obj := `HKU\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Updater`
	ev := m.telemetry(telemetryRecord(t, 13, psFields(
		[2]string{"EventType", "SetValue"}, [2]string{"TargetObject", obj}, [2]string{"Details", `C:\Users\Public\up.exe`},
	)))
	checkTelemetry(t, ev, event.CategoryRegistry, event.TypeChange, "SetValue", "registry", "13")
	checkActor(t, ev, ids)
	r := ev.Registry
	if r == nil || r.Path != obj || r.Hive != "HKU" || r.Key != `S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` || r.Value != "Updater" {
		t.Fatalf("registry = %+v", r)
	}
	if r.Data == nil || !slices.Equal(r.Data.Strings, []string{`C:\Users\Public\up.exe`}) || r.Data.Type != "" {
		t.Errorf("data = %+v", r.Data)
	}
	if ev.Message != "registry SetValue: "+obj+` = C:\Users\Public\up.exe (powershell.exe)` {
		t.Errorf("message = %q", ev.Message)
	}

	ev = m.telemetry(telemetryRecord(t, 13, psFields(
		[2]string{"EventType", "SetValue"}, [2]string{"TargetObject", `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware`},
		[2]string{"Details", "DWORD (0x00000001)"},
	)))
	if ev.Registry.Hive != "HKLM" || ev.Registry.Value != "DisableAntiSpyware" ||
		ev.Registry.Data.Type != "REG_DWORD" || ev.Registry.Data.Strings[0] != "DWORD (0x00000001)" {
		t.Errorf("registry = %+v data %+v", ev.Registry, ev.Registry.Data)
	}
}

func TestSysmonRegistryKeys(t *testing.T) {
	m, _ := crossMapper(t)
	for _, c := range []struct {
		id      int
		et, typ string
	}{
		{12, "CreateKey", event.TypeCreation},
		{12, "DeleteKey", event.TypeDeletion},
		{14, "RenameKey", event.TypeChange},
	} {
		ev := m.telemetry(telemetryRecord(t, c.id, psFields(
			[2]string{"EventType", c.et}, [2]string{"TargetObject", `HKLM\System\CurrentControlSet\Services\EvilSvc`},
			[2]string{"NewName", `HKLM\System\CurrentControlSet\Services\EvilSvc2`},
		)))
		checkTelemetry(t, ev, event.CategoryRegistry, c.typ, c.et, "registry", strconv.Itoa(c.id))
		if ev.Registry.Key != `System\CurrentControlSet\Services\EvilSvc` || ev.Registry.Value != "" || ev.Registry.Data != nil {
			t.Errorf("%s: registry = %+v", c.et, ev.Registry)
		}
		if c.id == 14 && ev.Data["NewName"] != `HKLM\System\CurrentControlSet\Services\EvilSvc2` {
			t.Errorf("rename data = %v", ev.Data)
		}
	}
	// DeleteValue names a value.
	ev := m.telemetry(telemetryRecord(t, 12, psFields([2]string{"EventType", "DeleteValue"}, [2]string{"TargetObject", `HKLM\SOFTWARE\X\Y`})))
	if ev.Event.Type[0] != event.TypeDeletion || ev.Registry.Key != `SOFTWARE\X` || ev.Registry.Value != "Y" {
		t.Errorf("DeleteValue: %+v %+v", ev.Event, ev.Registry)
	}
}

func TestSysmonDNS(t *testing.T) {
	m, ids := crossMapper(t)
	ev := m.telemetry(telemetryRecord(t, 22, psFields(
		[2]string{"QueryName", "www.example.com"}, [2]string{"QueryStatus", "0"},
		[2]string{"QueryResults", "type:  5 www.example.com-v4.edgesuite.net;::ffff:203.0.113.10;2606:2800:21f:cb07::1;"},
	)))
	checkTelemetry(t, ev, event.CategoryNetwork, event.TypeProtocol, "dns_query", "dns", "22")
	checkActor(t, ev, ids)
	d := ev.DNS
	if d == nil || d.Question.Name != "www.example.com" || d.ResponseCode != "NOERROR" || d.Type != "answer" {
		t.Fatalf("dns = %+v", d)
	}
	if !slices.Equal(d.ResolvedIP, []string{"203.0.113.10", "2606:2800:21f:cb07::1"}) {
		t.Errorf("resolved = %v", d.ResolvedIP)
	}
	want := []event.DNSAnswer{{Type: "CNAME", Data: "www.example.com-v4.edgesuite.net"}, {Type: "A", Data: "203.0.113.10"}, {Type: "AAAA", Data: "2606:2800:21f:cb07::1"}}
	if !slices.Equal(d.Answers, want) {
		t.Errorf("answers = %+v", d.Answers)
	}
	if ev.Network == nil || ev.Network.Protocol != "dns" || ev.Network.Direction != event.DirectionOutbound || ev.Event.Outcome != event.OutcomeSuccess {
		t.Errorf("network %+v outcome %q", ev.Network, ev.Event.Outcome)
	}
	if ev.Message != "dns answer www.example.com -> 203.0.113.10, 2606:2800:21f:cb07::1 (powershell.exe)" {
		t.Errorf("message = %q", ev.Message)
	}
}

func TestSysmonDNSFailures(t *testing.T) {
	m, _ := crossMapper(t)
	ev := m.telemetry(telemetryRecord(t, 22, psFields([2]string{"QueryName", "nope.invalid"}, [2]string{"QueryStatus", "9003"}, [2]string{"QueryResults", "-"})))
	if ev.DNS.ResponseCode != "NXDOMAIN" || ev.Event.Outcome != event.OutcomeFailure || len(ev.DNS.Answers) != 0 ||
		ev.Data["QueryStatus"] != "9003" || ev.Message != "dns answer nope.invalid [NXDOMAIN] (powershell.exe)" {
		t.Errorf("NXDOMAIN: %+v %+v %q", ev.Event, ev.DNS, ev.Message)
	}
	ev = m.telemetry(telemetryRecord(t, 22, psFields([2]string{"QueryName", "slow.example"}, [2]string{"QueryStatus", "1460"})))
	if ev.DNS.ResponseCode != "" || ev.Event.Outcome != event.OutcomeFailure || !strings.Contains(ev.Message, "[status 1460]") {
		t.Errorf("timeout: %+v %q", ev.DNS, ev.Message)
	}
	ev = m.telemetry(telemetryRecord(t, 22, psFields([2]string{"QueryName", "v4only.example"}, [2]string{"QueryStatus", "9501"})))
	if ev.DNS.ResponseCode != "NOERROR" || ev.Event.Outcome != event.OutcomeSuccess {
		t.Errorf("no records: %+v", ev.DNS)
	}
}

func TestSysmonImageLoad(t *testing.T) {
	m, ids := crossMapper(t)
	dll := `C:\Users\alice\AppData\Local\Temp\x\version.dll`
	ev := m.telemetry(telemetryRecord(t, 7, psFields(
		[2]string{"ImageLoaded", dll}, [2]string{"FileVersion", "?"}, [2]string{"Description", "?"}, [2]string{"Product", "?"},
		[2]string{"Company", "?"}, [2]string{"OriginalFileName", "?"}, [2]string{"Hashes", "SHA256=00AA,IMPHASH=11BB"},
		[2]string{"Signed", "false"}, [2]string{"Signature", "-"}, [2]string{"SignatureStatus", "Unavailable"},
	)))
	checkTelemetry(t, ev, event.CategoryLibrary, event.TypeStart, "image-loaded", "library", "7")
	checkActor(t, ev, ids)
	d := ev.DLL
	if d == nil || d.Path != dll || d.Name != "version.dll" || d.Hash == nil || d.Hash.SHA256 != "00aa" {
		t.Fatalf("dll = %+v", d)
	}
	if d.PE == nil || d.PE.Imphash != "11bb" || d.PE.Company != "" {
		t.Errorf("pe = %+v", d.PE)
	}
	if cs := d.CodeSignature; cs == nil || cs.Exists || cs.Valid == nil || *cs.Valid || cs.Status != "Unavailable" {
		t.Errorf("signature = %+v", d.CodeSignature)
	}
	if ev.Data["Signed"] != "false" || ev.Data["SignatureStatus"] != "Unavailable" {
		t.Errorf("data = %v", ev.Data)
	}
}

func TestSysmonDriverLoad(t *testing.T) {
	m, _ := crossMapper(t)
	ev := m.telemetry(mustParse(t, sysmonXML(6, 30006, "2026-11-07T10:31:00.1234567Z", [][2]string{
		{"RuleName", "-"}, {"UtcTime", "2026-11-07 10:31:00.120"}, {"ImageLoaded", `C:\Windows\System32\drivers\evil.sys`},
		{"Hashes", "SHA256=DEADBEEF"}, {"Signed", "true"}, {"Signature", "Some Vendor"}, {"SignatureStatus", "Expired"},
	})))
	checkTelemetry(t, ev, event.CategoryDriver, event.TypeStart, "driver-loaded", "driver", "6")
	f := ev.File
	if f == nil || f.Path != `C:\Windows\System32\drivers\evil.sys` || f.Name != "evil.sys" || f.Extension != "sys" || f.Hash.SHA256 != "deadbeef" {
		t.Fatalf("file = %+v", f)
	}
	if cs := f.CodeSignature; cs == nil || !cs.Exists || *cs.Valid || cs.SubjectName != "Some Vendor" {
		t.Errorf("signature = %+v", f.CodeSignature)
	}
	if ev.Process != nil || ev.Data["ImageLoaded"] != f.Path || ev.Data["Signed"] != "true" {
		t.Errorf("process %+v data %v", ev.Process, ev.Data)
	}
}

// The agent's own activity is dropped; a process that cannot be placed keeps its PID and
// image without an entity ID; other events are not telemetry.
func TestSysmonTelemetryEdges(t *testing.T) {
	m, _ := crossMapper(t)
	m.selfPID = 8692
	if ev := m.telemetry(telemetryRecord(t, 22, psFields([2]string{"QueryName", "server.example"}))); ev != nil {
		t.Errorf("agent's own query: %+v", ev)
	}
	m.selfPID = 1
	x := sysmonXML(22, 1, "2026-11-07T10:31:00Z", [][2]string{{"ProcessId", "7777"}, {"ProcessGuid", "{504dde96-0000-6afd-ffff-000000000500}"},
		{"Image", `C:\Temp\gone.exe`}, {"QueryName", "c2.example"}, {"QueryStatus", "0"}})
	ev := m.telemetry(mustParse(t, x))
	if ev == nil || ev.Process.PID != 7777 || ev.Process.EntityID != "" || ev.Process.Name != "gone.exe" {
		t.Errorf("unknown process: %+v", ev)
	}
	if ev := m.telemetry(mustParse(t, sysmonAccessXML)); ev != nil {
		t.Errorf("event 10 mapped as telemetry: %+v", ev)
	}
	if ev := m.telemetry(mustParse(t, securityXML(4688, 1, "2026-11-07T10:31:00Z", nil))); ev != nil {
		t.Errorf("Security record mapped as telemetry: %+v", ev)
	}
}

func TestSysmonKinds(t *testing.T) {
	for id, kind := range map[uint32]string{3: "network", 2: "file", 11: "file", 26: "file", 12: "registry", 13: "registry",
		14: "registry", 22: "dns", 6: "library", 7: "library", 1: "", 10: "", 23: ""} {
		if got := sysmonKindOf(id); got != kind {
			t.Errorf("kind of %d = %q, want %q", id, got, kind)
		}
	}
	if q := feedQuery([]uint32{3, 22}); q != "*[System[(EventID=1 or EventID=5 or EventID=3 or EventID=22)]]" {
		t.Errorf("feed query = %q", q)
	}
	if s := sysmonIDsText([]uint32{3}); s != "event 3" {
		t.Errorf("ids text = %q", s)
	}
	if s := sysmonIDsText([]uint32{2, 11, 26}); s != "events 2, 11 and 26" {
		t.Errorf("ids text = %q", s)
	}
	all := platform.SysmonEvents{Network: true, File: true, Registry: true, DNS: true, Library: true}
	if got := sysmonEventIDs(all, "4.91"); !slices.Equal(got, []uint32{1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 14, 22, 25, 26}) {
		t.Errorf("all events = %v", got)
	}
	if got := sysmonEventIDs(platform.SysmonEvents{File: true}, "4.50"); slices.Contains(got, 26) {
		t.Errorf("event 26 with schema 4.50: %v", got)
	}
}
