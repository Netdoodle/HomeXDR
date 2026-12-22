//go:build windows

package windows

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Netdoodle/homexdr/shared/event"
)

// Turning Sysmon's telemetry events into the ECS shapes the Linux and macOS sensors emit
// (docs/sysmon.md):
//
//	3          network connection   → network (connection/start), with direction
//	2, 11, 26  file                 → file (change / creation / deletion)
//	12, 13, 14 registry             → registry (creation, deletion / change / change)
//	22         DNS query            → network (protocol) with dns
//	6          driver loaded        → driver (start), the driver in file
//	7          image loaded         → library (start), the module in dll
//
// The process is the one the event names, found by its Sysmon process GUID (or PID) in
// the process table, so it carries the same entity ID as the process sensor's events.
// Sysmon fields that have no ECS home and that Sigma rules read (Signed, QueryStatus,
// NewName, ...) are kept under data.* by their Sysmon names. Events the agent itself
// causes are dropped.

// Sysmon event IDs the telemetry sensors read, by sensor kind.
var sysmonKindIDs = map[string][]uint32{
	"network":  {3},
	"file":     {2, 11, 26},
	"registry": {12, 13, 14},
	"dns":      {22},
	"library":  {6, 7},
}

// sysmonKindOf returns the sensor kind that reports a Sysmon event ID, "" for none.
func sysmonKindOf(id uint32) string {
	for kind, ids := range sysmonKindIDs {
		for _, x := range ids {
			if x == id {
				return kind
			}
		}
	}
	return ""
}

// telemetry maps one of the Sysmon telemetry events; it returns nil for anything else,
// for records it cannot use, and for the agent's own activity.
func (m *procMapper) telemetry(r *Record) *event.Event {
	if !isSysmon(r) {
		return nil
	}
	switch r.EventID {
	case 3:
		return m.sysmonNetwork(r)
	case 2, 11, 26:
		return m.sysmonFile(r)
	case 12, 13, 14:
		return m.sysmonRegistry(r)
	case 22:
		return m.sysmonDNS(r)
	case 6:
		return m.sysmonDriver(r)
	case 7:
		return m.sysmonImageLoad(r)
	}
	return nil
}

// actor is the process an event names (ProcessId, ProcessGuid, Image, User). ok is false
// when that process is the agent.
func (m *procMapper) actor(r *Record) (p *event.Process, ok bool) {
	d := r.Data
	pid := parsePID(d["ProcessId"])
	image := clean(d["Image"])
	if m.isSelf(pid, image) {
		return nil, false
	}
	return m.crossProcess(pid, clean(d["ProcessGuid"]), sysmonEventTime(r), image, d["User"]), true
}

func sysmonEventTime(r *Record) time.Time {
	if t := parseSysmonTime(r.Data["UtcTime"]); !t.IsZero() {
		return t
	}
	return recordTime(r)
}

func telemetryEvent(r *Record, category string, types []string, action, dataset, msg string, p *event.Process) *event.Event {
	return &event.Event{
		Timestamp: recordTime(r),
		Event: event.Meta{
			Kind: event.KindEvent, Category: []string{category}, Type: types,
			Action: action, Outcome: event.OutcomeSuccess, Module: event.ModuleEventLog, Dataset: dataset,
			Provider: r.Provider, Code: strconv.FormatUint(uint64(r.EventID), 10),
		},
		Message: msg,
		Process: p,
		Data:    winlogData(r, ""),
	}
}

// keepRaw copies Sysmon fields under data.* by their own names, when set.
func keepRaw(ev *event.Event, d map[string]string, names ...string) {
	for _, n := range names {
		if v := clean(d[n]); v != "" {
			ev.Data[n] = v
		}
	}
}

func withProcName(msg string, p *event.Process) string {
	if p != nil && p.Name != "" {
		return msg + " (" + p.Name + ")"
	}
	return msg
}

// sysmonNetwork maps event 3 (NetworkConnect). Sysmon names the initiator Source, as ECS
// does: Initiated=true is an outbound connection from this host, false an inbound one.
func (m *procMapper) sysmonNetwork(r *Record) *event.Event {
	p, ok := m.actor(r)
	if !ok {
		return nil
	}
	d := r.Data
	src, sa := sysmonEndpoint(d["SourceIp"], d["SourcePort"], d["SourceHostname"])
	dst, da := sysmonEndpoint(d["DestinationIp"], d["DestinationPort"], d["DestinationHostname"])
	if src == nil || dst == nil {
		return nil
	}
	dir, action := event.DirectionOutbound, "connection_attempted"
	if !strings.EqualFold(clean(d["Initiated"]), "true") {
		dir, action = event.DirectionInbound, "connection_accepted"
	}
	transport := strings.ToLower(clean(d["Protocol"]))
	typ := "ipv4"
	if sa.Addr().Is6() || da.Addr().Is6() {
		typ = "ipv6"
	}
	msg := withProcName(fmt.Sprintf("%s %s %s -> %s", transport, action, sa, da), p)
	ev := telemetryEvent(r, event.CategoryNetwork, []string{event.TypeConnection, event.TypeStart}, action, "network", msg, p)
	ev.Network = &event.Network{Transport: transport, Type: typ, Direction: dir}
	ev.Source, ev.Destination = src, dst
	return ev
}

// sysmonEndpoint parses one side of a connection. IPv4-mapped IPv6 addresses are
// reported as IPv4.
func sysmonEndpoint(ip, port, host string) (*event.Endpoint, netip.AddrPort) {
	a, err := netip.ParseAddr(clean(ip))
	if err != nil {
		return nil, netip.AddrPort{}
	}
	a = a.Unmap()
	n, _ := strconv.ParseUint(clean(port), 10, 16)
	ap := netip.AddrPortFrom(a, uint16(n))
	return &event.Endpoint{IP: a.String(), Port: int(n), Domain: clean(host)}, ap
}

// sysmonFile maps events 11 (FileCreate: created or overwritten), 2 (FileCreateTime: a
// file's creation time was changed) and 26 (FileDeleteDetected). Sysmon has no rename
// event.
func (m *procMapper) sysmonFile(r *Record) *event.Event {
	p, ok := m.actor(r)
	if !ok {
		return nil
	}
	d := r.Data
	path := clean(d["TargetFilename"])
	if path == "" {
		return nil
	}
	f := fileOf(path)
	var typ, action string
	switch r.EventID {
	case 11:
		typ, action = event.TypeCreation, "created"
	case 2:
		typ, action = event.TypeChange, "creation-time-changed"
	default:
		typ, action = event.TypeDeletion, "deleted"
		f.Hash, _ = parseHashes(d["Hashes"])
	}
	ev := telemetryEvent(r, event.CategoryFile, []string{typ}, action, "file", withProcName("file "+action+": "+path, p), p)
	ev.File = f
	keepRaw(ev, d, "CreationUtcTime", "PreviousCreationUtcTime", "IsExecutable")
	return ev
}

func fileOf(path string) *event.File {
	f := &event.File{Path: path, Name: filepath.Base(path), Directory: filepath.Dir(path)}
	if ext := filepath.Ext(path); len(ext) > 1 {
		f.Extension = strings.ToLower(ext[1:])
	}
	return f
}

// sysmonRegistry maps events 12 (CreateKey, DeleteKey, DeleteValue), 13 (SetValue) and
// 14 (RenameKey). registry.path is Sysmon's TargetObject as it is ("HKLM\SOFTWARE\..."),
// which is what Sigma's TargetObject means; for value events the last part is the value
// name. Details keeps Sysmon's spelling ("DWORD (0x00000001)"), which rules match on.
func (m *procMapper) sysmonRegistry(r *Record) *event.Event {
	p, ok := m.actor(r)
	if !ok {
		return nil
	}
	d := r.Data
	obj := clean(d["TargetObject"])
	if obj == "" {
		return nil
	}
	et := clean(d["EventType"])
	if et == "" {
		et = map[uint32]string{12: "CreateKey", 13: "SetValue", 14: "RenameKey"}[r.EventID]
	}
	reg := &event.Registry{Path: obj}
	hive, rest, _ := strings.Cut(obj, `\`)
	reg.Hive = strings.ToUpper(hive)
	switch strings.ToLower(et) {
	case "setvalue", "deletevalue", "createvalue":
		if i := strings.LastIndex(rest, `\`); i >= 0 {
			reg.Key, reg.Value = rest[:i], rest[i+1:]
		} else {
			reg.Value = rest
		}
	default:
		reg.Key = rest
	}
	typ := event.TypeChange
	switch strings.ToLower(et) {
	case "createkey", "createvalue":
		typ = event.TypeCreation
	case "deletekey", "deletevalue":
		typ = event.TypeDeletion
	}
	msg := "registry " + et + ": " + obj
	if details := strings.TrimSpace(d["Details"]); details != "" && r.EventID == 13 {
		reg.Data = &event.RegistryData{Type: registryType(details), Strings: []string{details}}
		msg += " = " + details
	}
	ev := telemetryEvent(r, event.CategoryRegistry, []string{typ}, et, "registry", withProcName(msg, p), p)
	ev.Registry = reg
	keepRaw(ev, d, "NewName")
	return ev
}

// registryType guesses the value type from Sysmon's Details; Sysmon writes strings of
// every kind as they are, so only numbers and binary data are recognised.
func registryType(details string) string {
	switch {
	case strings.HasPrefix(details, "DWORD ("):
		return "REG_DWORD"
	case strings.HasPrefix(details, "QWORD ("):
		return "REG_QWORD"
	case details == "Binary Data":
		return "REG_BINARY"
	}
	return ""
}

// sysmonDNS maps event 22 (DnsQuery), which Sysmon logs when the query completes. Sysmon
// gives no record type for the question and no server address.
func (m *procMapper) sysmonDNS(r *Record) *event.Event {
	p, ok := m.actor(r)
	if !ok {
		return nil
	}
	d := r.Data
	name := strings.TrimSuffix(clean(d["QueryName"]), ".")
	if name == "" {
		return nil
	}
	status := clean(d["QueryStatus"])
	dns := &event.DNS{Type: "answer", Question: event.DNSQuestion{Name: name}}
	dns.Answers, dns.ResolvedIP = parseQueryResults(d["QueryResults"])
	rcode, success := dnsStatus(status)
	dns.ResponseCode = rcode
	msg := "dns answer " + name
	if len(dns.ResolvedIP) > 0 {
		msg += " -> " + strings.Join(dns.ResolvedIP, ", ")
	}
	if !success {
		label := rcode
		if label == "" {
			label = "status " + status
		}
		msg += " [" + label + "]"
	}
	ev := telemetryEvent(r, event.CategoryNetwork, []string{event.TypeProtocol}, "dns_query", "dns", withProcName(msg, p), p)
	if !success {
		ev.Event.Outcome = event.OutcomeFailure
	}
	ev.Network = &event.Network{Protocol: "dns", Direction: event.DirectionOutbound}
	ev.DNS = dns
	keepRaw(ev, d, "QueryStatus")
	return ev
}

// dnsMaxAnswers caps the answers kept per event, as on Linux.
const dnsMaxAnswers = 32

// parseQueryResults parses Sysmon's QueryResults: answers separated by ";", addresses as
// they are (IPv4 as "::ffff:a.b.c.d") and other records as "type:  5 name".
func parseQueryResults(s string) ([]event.DNSAnswer, []string) {
	var answers []event.DNSAnswer
	var ips []string
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" || part == "-" || len(answers) >= dnsMaxAnswers {
			continue
		}
		if rest, ok := strings.CutPrefix(part, "type:"); ok {
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				continue
			}
			n, err := strconv.ParseUint(fields[0], 10, 16)
			if err != nil {
				continue
			}
			answers = append(answers, event.DNSAnswer{Type: dnsTypeName(uint16(n)), Data: strings.Join(fields[1:], " ")})
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			continue
		}
		a = a.Unmap()
		typ := "AAAA"
		if a.Is4() {
			typ = "A"
		}
		answers = append(answers, event.DNSAnswer{Type: typ, Data: a.String()})
		ips = append(ips, a.String())
	}
	return answers, ips
}

var dnsTypeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
	33: "SRV", 64: "SVCB", 65: "HTTPS",
}

func dnsTypeName(t uint16) string {
	if n, ok := dnsTypeNames[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// dnsStatus maps Sysmon's QueryStatus (a Win32 error code) to a DNS response code and
// whether the query succeeded. 9501 (DNS_INFO_NO_RECORDS) is a name with no records of
// the asked type: NOERROR with no answers. Codes that are not DNS responses (timeouts,
// cancelled queries) have no response code.
func dnsStatus(status string) (string, bool) {
	switch status {
	case "0", "":
		return "NOERROR", true
	case "9501":
		return "NOERROR", true
	case "9001":
		return "FORMERR", false
	case "9002":
		return "SERVFAIL", false
	case "9003":
		return "NXDOMAIN", false
	case "9004":
		return "NOTIMP", false
	case "9005":
		return "REFUSED", false
	}
	return "", false
}

// sysmonDriver maps event 6 (DriverLoad). The driver is described in file.*, and
// ImageLoaded, Signed, Signature and SignatureStatus are kept as Sysmon wrote them.
func (m *procMapper) sysmonDriver(r *Record) *event.Event {
	d := r.Data
	path := clean(d["ImageLoaded"])
	if path == "" {
		return nil
	}
	f := fileOf(path)
	f.Hash, _ = parseHashes(d["Hashes"])
	f.CodeSignature = sysmonSignature(d)
	msg := "driver loaded: " + path
	if st := clean(d["SignatureStatus"]); st != "" {
		msg += " (signature: " + st + ")"
	}
	ev := telemetryEvent(r, event.CategoryDriver, []string{event.TypeStart}, "driver-loaded", "driver", msg, nil)
	ev.File = f
	keepRaw(ev, d, "ImageLoaded", "Signed", "Signature", "SignatureStatus")
	return ev
}

// sysmonImageLoad maps event 7 (ImageLoad): the loading process and the module in dll.*.
func (m *procMapper) sysmonImageLoad(r *Record) *event.Event {
	p, ok := m.actor(r)
	if !ok {
		return nil
	}
	d := r.Data
	path := clean(d["ImageLoaded"])
	if path == "" {
		return nil
	}
	dll := &event.DLL{Path: path, Name: filepath.Base(path), CodeSignature: sysmonSignature(d)}
	hash, imphash := parseHashes(d["Hashes"])
	dll.Hash = hash
	pe := event.PE{
		OriginalFileName: cleanPE(d["OriginalFileName"]),
		Company:          cleanPE(d["Company"]),
		Product:          cleanPE(d["Product"]),
		Description:      cleanPE(d["Description"]),
		FileVersion:      cleanPE(d["FileVersion"]),
		Imphash:          imphash,
	}
	if pe != (event.PE{}) {
		dll.PE = &pe
	}
	msg := "image loaded: " + path
	ev := telemetryEvent(r, event.CategoryLibrary, []string{event.TypeStart}, "image-loaded", "library", withProcName(msg, p), p)
	ev.DLL = dll
	keepRaw(ev, d, "Signed", "Signature", "SignatureStatus")
	return ev
}

// sysmonSignature describes the Authenticode signature Sysmon checked.
func sysmonSignature(d map[string]string) *event.CodeSignature {
	signed, status := clean(d["Signed"]), clean(d["SignatureStatus"])
	if signed == "" && status == "" {
		return nil
	}
	cs := &event.CodeSignature{Exists: strings.EqualFold(signed, "true"), SubjectName: clean(d["Signature"]), Status: status}
	if status != "" {
		valid := strings.EqualFold(status, "Valid")
		cs.Valid = &valid
	}
	return cs
}
