//go:build windows

package windows

import (
	"strconv"
	"strings"

	"github.com/Netdoodle/homexdr/shared/event"
)

const (
	dnsClientChannel = "Microsoft-Windows-DNS-Client/Operational"
	// dnsClientQueryDone is "DNS query is completed".
	dnsClientQueryDone = 3008
)

// dnsClient maps DNS-Client event 3008 into the shape Sysmon's event 22 gets
// (sysmonDNS). The process is System/Execution ProcessID: the channel logs in the
// process that called the resolver. It returns nil for other records, reverse lookups
// (left out of Sysmon's events too) and the agent's own queries.
func (m *procMapper) dnsClient(r *Record) *event.Event {
	if r.EventID != dnsClientQueryDone || !strings.EqualFold(r.Channel, dnsClientChannel) {
		return nil
	}
	d := r.Data
	name := strings.TrimSuffix(clean(d["QueryName"]), ".")
	if name == "" || strings.HasSuffix(strings.ToLower(name), ".arpa") {
		return nil
	}
	p := m.dnsActor(r)
	if p != nil && m.isSelf(p.PID, p.Executable) {
		return nil
	}
	status := clean(d["QueryStatus"])
	dns := &event.DNS{Type: "answer", Question: event.DNSQuestion{Name: name}}
	if t, err := strconv.ParseUint(clean(d["QueryType"]), 10, 16); err == nil && t != 0 {
		dns.Question.Type = dnsTypeName(uint16(t))
	}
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

// dnsActor describes the process that logged a DNS-Client record. Nothing keeps the
// process table current on this path, so an entry whose PID now belongs to another
// process is retired before the lookup.
func (m *procMapper) dnsActor(r *Record) *event.Process {
	pid := int64(r.ProcessID)
	if pid <= 0 {
		return nil
	}
	if e := m.table.getRunning(pid); e != nil {
		if lp, ok := m.src.open(pid, 0); ok && filetimeKey(lp.Created) != e.Key {
			m.table.exit(e, m.now())
		}
	}
	p := m.crossProcess(pid, "", recordTime(r), "", "")
	if p.User == nil && r.UserSID != "" {
		p.User = m.users.user(r.UserSID)
	}
	return p
}
