package firewalla

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Netdoodle/homexdr/shared/communityid"
	"github.com/Netdoodle/homexdr/shared/event"
)

const (
	// Vendor names Firewalla on observer.vendor; the server keys its alert handling on it.
	Vendor        = "Firewalla"
	DatasetFlow   = "firewall.firewalla"
	DatasetAlarm  = "firewall.firewalla_alarm"
	RulePrefix    = "firewalla:"
	maxMessageLen = 1024
)

// Box is one Firewalla box in the MSP account.
type Box struct {
	GID      string `json:"gid"`
	Name     string `json:"name"`
	Model    string `json:"model"`
	Mode     string `json:"mode"`
	Version  string `json:"version"`
	Online   bool   `json:"online"`
	PublicIP string `json:"publicIP"`
}

// Host is a flow endpoint or device.
type Host struct {
	ID   string `json:"id"`
	IP   string `json:"ip"`
	Name string `json:"name"`
	// Port is in the docs' example for the device, not in its data model.
	Port FlexInt `json:"port"`
}

// Named is a network or device group.
type Named struct {
	ID   FlexString `json:"id"`
	Name string     `json:"name"`
}

// Flow is one entry of /v2/flows.
type Flow struct {
	TS          float64 `json:"ts"`
	GID         string  `json:"gid"`
	Protocol    string  `json:"protocol"`
	Direction   string  `json:"direction"`
	Block       bool    `json:"block"`
	BlockType   string  `json:"blockType"`
	Download    int64   `json:"download"`
	Upload      int64   `json:"upload"`
	Duration    float64 `json:"duration"`
	Count       int64   `json:"count"`
	Device      *Host   `json:"device"`
	Source      *Host   `json:"source"`
	Destination *Host   `json:"destination"`
	Region      string  `json:"region"`
	Category    string  `json:"category"`
	Network     *Named  `json:"network"`
	Group       *Named  `json:"group"`
}

// Remote is the far end of an alarm.
type Remote struct {
	IP         string     `json:"ip"`
	Domain     string     `json:"domain"`
	RootDomain string     `json:"rootDomain"`
	Region     string     `json:"region"`
	Category   string     `json:"category"`
	Port       FlexInt    `json:"port"`
	Name       string     `json:"name"`
	ID         FlexString `json:"id"`
}

// AlarmDevice is the local device an alarm is about.
type AlarmDevice struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Name    string `json:"name"`
	Network *Named `json:"network"`
	Group   *Named `json:"group"`
}

// Alarm is one entry of /v2/alarms.
type Alarm struct {
	TS        float64        `json:"ts"`
	GID       string         `json:"gid"`
	AID       FlexString     `json:"aid"`
	Type      int            `json:"type"`
	Status    int            `json:"status"`
	Message   string         `json:"message"`
	Direction string         `json:"direction"`
	Protocol  string         `json:"protocol"`
	Device    *AlarmDevice   `json:"device"`
	Remote    *Remote        `json:"remote"`
	Transfer  map[string]any `json:"transfer"`
	Port      map[string]any `json:"port"`
	VPN       map[string]any `json:"vpn"`
	WAN       map[string]any `json:"wan"`
}

// FlexInt reads a number sent as a JSON number or a string ("55664").
type FlexInt int

func (f *FlexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil {
		*f = 0 // an unexpected port is dropped, not fatal to the page
		return nil
	}
	*f = FlexInt(n)
	return nil
}

// FlexString reads an id sent as a JSON string or number.
type FlexString string

func (f *FlexString) UnmarshalJSON(b []byte) error {
	s := string(b)
	if s == "null" {
		*f = ""
		return nil
	}
	*f = FlexString(strings.Trim(s, `"`))
	return nil
}

// AlarmTypes names Firewalla's alarm types.
var AlarmTypes = map[int]string{
	1: "Security Activity", 2: "Abnormal Upload", 3: "Large Bandwidth Usage", 4: "Monthly Data Plan",
	5: "New Device", 6: "Device Back Online", 7: "Device Offline", 8: "Video Activity",
	9: "Gaming Activity", 10: "Porn Activity", 11: "VPN Activity", 12: "VPN Connection Restored",
	13: "VPN Connection Error", 14: "Open Port", 15: "Internet Connectivity Update", 16: "Large Upload",
}

// alarmSeverity is the event severity (0..100) of the alarm types that become HomeXDR
// alerts. The others are kept as events only: they are activity reports, not threats.
var alarmSeverity = map[int]int{1: 75, 2: 50, 14: 50, 16: 50}

// tsTime turns Firewalla's fractional Unix seconds into a time.
func tsTime(ts float64) time.Time {
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(math.Round(frac*1e3))*int64(time.Millisecond)).UTC()
}

// tsString is ts as Firewalla writes it, for queries and the resume cursor.
func tsString(ts float64) string { return strconv.FormatFloat(ts, 'f', 3, 64) }

func validIP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func isMAC(s string) bool {
	_, err := net.ParseMAC(s)
	return err == nil && strings.Count(s, ":") == 5
}

// key identifies a flow within its second, to skip ones already read at the cursor.
func (f *Flow) key() string {
	var dev, src, dst string
	if f.Device != nil {
		dev = f.Device.ID + "/" + f.Device.IP + "/" + strconv.Itoa(int(f.Device.Port))
	}
	if f.Source != nil {
		src = f.Source.IP
	}
	if f.Destination != nil {
		dst = f.Destination.IP + "/" + f.Destination.ID
	}
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s|%t|%d", tsString(f.TS), f.GID, f.Protocol, dev, src, dst, f.Block, f.Count)
}

func (a *Alarm) key() string { return a.GID + "/" + string(a.AID) }

// Event turns a flow into a firewall event shaped like the syslog firewall decoders'
// (pass/block, source, destination, firewall.* dataset), so the firewall views and
// detections work on it unchanged. box names the observer; it may be nil.
func (f *Flow) Event(box *Box) *event.Event {
	srcHost, dstHost := f.Source, f.Destination
	if srcHost == nil && f.Direction != "inbound" {
		srcHost = f.Device
	}
	if dstHost == nil && f.Direction == "inbound" {
		dstHost = f.Device
	}
	if srcHost == nil || dstHost == nil {
		return nil
	}
	src, ok1 := validIP(srcHost.IP)
	dst, ok2 := validIP(dstHost.IP)
	if !ok1 || !ok2 {
		return nil
	}
	proto := strings.ToLower(f.Protocol)
	ev := &event.Event{
		ID:        event.NewID(),
		Timestamp: tsTime(f.TS),
		Event:     event.Meta{Kind: event.KindEvent, Module: event.ModuleFirewall, Dataset: DatasetFlow, Category: []string{event.CategoryNetwork}},
		Observer:  observer(box, f.GID),
	}
	if f.Block {
		ev.Event.Action = "block"
		ev.Event.Type = []string{event.TypeConnection, event.TypeDenied}
		ev.Event.Outcome = event.OutcomeFailure
	} else {
		ev.Event.Action = "pass"
		ev.Event.Type = []string{event.TypeConnection, event.TypeAllowed}
		ev.Event.Outcome = event.OutcomeSuccess
	}
	if f.Duration > 0 {
		ev.Event.Duration = int64(f.Duration * float64(time.Second))
	}
	dir := event.DirectionUnknown
	switch f.Direction {
	case "inbound":
		dir = event.DirectionInbound
	case "outbound":
		dir = event.DirectionOutbound
	case "local":
		dir = event.DirectionInternal
	}
	ev.Network = &event.Network{Direction: dir, Transport: proto, Bytes: f.Download + f.Upload}
	if src.Is4() {
		ev.Network.Type = "ipv4"
	} else {
		ev.Network.Type = "ipv6"
	}
	ev.Source = &event.Endpoint{IP: src.String(), Port: f.portOf(srcHost)}
	ev.Destination = &event.Endpoint{IP: dst.String(), Port: f.portOf(dstHost)}
	// Upload is what the local device sent, download what it received.
	if dir == event.DirectionInbound {
		ev.Source.Bytes, ev.Destination.Bytes = f.Download, f.Upload
	} else {
		ev.Source.Bytes, ev.Destination.Bytes = f.Upload, f.Download
	}
	if isMAC(srcHost.ID) {
		ev.Source.MAC = strings.ToLower(srcHost.ID)
	}
	if isMAC(dstHost.ID) {
		ev.Destination.MAC = strings.ToLower(dstHost.ID)
	}
	if d := domainOf(dstHost); d != "" {
		ev.Destination.Domain = d
	}
	if d := domainOf(srcHost); d != "" {
		ev.Source.Domain = d
	}
	ev.Data = map[string]any{"vendor_action": map[bool]string{true: "block", false: "allow"}[f.Block]}
	set := func(k string, v any) {
		switch x := v.(type) {
		case string:
			if x == "" {
				return
			}
		case int64:
			if x == 0 {
				return
			}
		}
		ev.Data[k] = v
	}
	set("block_type", f.BlockType)
	set("category", f.Category)
	set("country", f.Region)
	set("flow_count", f.Count)
	if f.Device != nil {
		set("device_name", f.Device.Name)
		if isMAC(f.Device.ID) {
			set("device_mac", strings.ToLower(f.Device.ID))
		}
	}
	if f.Network != nil {
		set("network", f.Network.Name)
	}
	if f.Group != nil {
		set("device_group", f.Group.Name)
	}
	if srcHost.Name != "" && srcHost.Name != srcHost.IP {
		set("src_name", srcHost.Name)
	}
	if dstHost.Name != "" && dstHost.Name != dstHost.IP {
		set("dst_name", dstHost.Name)
	}
	ev.Network.CommunityID = communityid.ComputeStrings(ev.Source.IP, ev.Destination.IP, proto, ev.Source.Port, ev.Destination.Port)
	verdict := ev.Event.Action
	ev.Message = verdict + " " + proto + " " + hostPort(ev.Source.IP, ev.Source.Port) + " -> " + hostPort(ev.Destination.IP, ev.Destination.Port)
	if ev.Destination.Domain != "" {
		ev.Message += " (" + ev.Destination.Domain + ")"
	}
	return ev
}

// portOf is the host's port, or the device's when the host is the device (the docs'
// example puts the port on device only).
func (f *Flow) portOf(h *Host) int {
	if h.Port != 0 {
		return int(h.Port)
	}
	if d := f.Device; d != nil && d != h && d.IP == h.IP {
		return int(d.Port)
	}
	return 0
}

// domainOf is the host's name when it is a domain (Firewalla puts the domain in id and
// name for remote hosts), not a device name or an address.
func domainOf(h *Host) string {
	for _, s := range []string{h.ID, h.Name} {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || isMAC(s) || strings.ContainsAny(s, " /") || !strings.Contains(s, ".") {
			continue
		}
		if _, err := netip.ParseAddr(s); err == nil {
			continue
		}
		return s
	}
	return ""
}

func hostPort(ip string, port int) string {
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(port))
}

func observer(box *Box, gid string) *event.Observer {
	o := &event.Observer{Type: "firewall", Vendor: Vendor, Product: "Firewalla", Name: gid}
	if box != nil {
		o.Hostname = box.Name
		if box.Model != "" {
			o.Product = "Firewalla " + box.Model
		}
	}
	return o
}

// Event turns an alarm into an event. Security activity, abnormal or large uploads and
// open ports are alerts (Kind alert with a rule), which the server raises as HomeXDR
// alerts; the rest are informational events.
func (a *Alarm) Event(box *Box) *event.Event {
	name := AlarmTypes[a.Type]
	if name == "" {
		name = "Alarm type " + strconv.Itoa(a.Type)
	}
	msg := strings.TrimSpace(a.Message)
	if len(msg) > maxMessageLen {
		msg = msg[:maxMessageLen]
	}
	if msg == "" {
		msg = name
	}
	ev := &event.Event{
		ID:        event.NewID(),
		Timestamp: tsTime(a.TS),
		Event: event.Meta{
			Kind: event.KindEvent, Module: event.ModuleFirewall, Dataset: DatasetAlarm,
			Category: []string{event.CategoryNetwork}, Type: []string{event.TypeInfo},
		},
		Observer: observer(box, a.GID),
		Message:  msg,
		Data:     map[string]any{"alarm_type": a.Type, "alarm_name": name, "alarm_id": string(a.AID)},
	}
	if a.Status != 0 {
		ev.Data["alarm_status"] = map[int]string{1: "active", 2: "archived"}[a.Status]
	}
	if sev, ok := alarmSeverity[a.Type]; ok {
		ev.Event.Kind = event.KindAlert
		ev.Event.Severity = sev
		ev.Rule = &event.Rule{ID: RulePrefix + strconv.Itoa(a.Type), Name: "Firewalla: " + name, Category: name}
	}
	var local, remote *event.Endpoint
	if d := a.Device; d != nil {
		local = &event.Endpoint{}
		if ip, ok := validIP(d.IP); ok {
			local.IP = ip.String()
		}
		if isMAC(d.ID) {
			local.MAC = strings.ToLower(d.ID)
		}
		if d.Name != "" {
			ev.Data["device_name"] = d.Name
		}
		if d.Network != nil && d.Network.Name != "" {
			ev.Data["network"] = d.Network.Name
		}
	}
	if r := a.Remote; r != nil {
		remote = &event.Endpoint{Port: int(r.Port)}
		if ip, ok := validIP(r.IP); ok {
			remote.IP = ip.String()
		}
		remote.Domain = strings.ToLower(firstNonEmpty(r.Domain, r.RootDomain))
		if r.Region != "" {
			ev.Data["country"] = r.Region
		}
		if r.Category != "" {
			ev.Data["category"] = r.Category
		}
	}
	if a.Direction == "inbound" {
		ev.Source, ev.Destination = remote, local
	} else {
		ev.Source, ev.Destination = local, remote
	}
	if ev.Source != nil || ev.Destination != nil {
		ev.Network = &event.Network{Transport: strings.ToLower(a.Protocol)}
		switch a.Direction {
		case "inbound":
			ev.Network.Direction = event.DirectionInbound
		case "outbound":
			ev.Network.Direction = event.DirectionOutbound
		case "local":
			ev.Network.Direction = event.DirectionInternal
		}
	}
	for k, v := range map[string]map[string]any{"transfer": a.Transfer, "port": a.Port, "vpn": a.VPN, "wan": a.WAN} {
		if len(v) > 0 {
			ev.Data[k] = v
		}
	}
	return ev
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}
