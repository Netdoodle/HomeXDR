package behavior

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/event"
)

// --- Kerberos service ticket without a ticket-granting ticket ------------------------------
//
// A client asks a domain controller for a ticket-granting ticket (TGT, event 4768) and then
// uses it for service tickets (4769), renewing it now and then (4770). A TGT forged with
// the krbtgt key (a golden ticket) never passed through a domain controller, so its
// service tickets have no TGT before them. Sigma cannot say "B without an earlier A", so
// this detector looks for it across the event store.

const (
	// defaultTGTLookbackHours is how long before a service ticket its TGT (or a renewal)
	// may have been issued: 10 hours, Active Directory's default maximum lifetime for a
	// user ticket. Owners with a longer policy raise the lookback_hours setting.
	defaultTGTLookbackHours = 10
	// ticketSettle holds back the newest service tickets for a little, so a TGT logged by
	// another domain controller, whose agent may send a moment later, is stored first.
	ticketSettle = 2 * time.Minute
	// tgtSkew lets a TGT be stamped a little after its service ticket, for domain
	// controllers whose clocks differ slightly.
	tgtSkew = time.Minute
	// dcHistory is how far before the lookback window domain controller Kerberos events
	// must reach before anything is reported. Without them, a missing TGT may only mean
	// the agent was not there yet, or retention removed it.
	dcHistory = 24 * time.Hour
	// tgtAccountsPerQuery bounds the accounts named in one TGT search.
	tgtAccountsPerQuery = 40
	// maxTicketAccounts bounds the accounts one run looks at.
	maxTicketAccounts = 500

	dcKerberos = `event.module:eventlog host.roles:*domain_controller*`
	// serviceTicketFilter is a successful service ticket logged by a domain controller.
	serviceTicketFilter = dcKerberos + ` event.code:4769 event.outcome:success`
	// tgtFilter is a TGT issued, or renewed, by any host. The agent leaves 4770 unmapped,
	// so it has no outcome; Windows only logs it for renewals that succeeded.
	tgtFilter = `event.module:eventlog ((event.code:4768 event.outcome:success) OR event.code:4770)`

	ticketTitle = "Kerberos Service Ticket Without A Ticket-Granting Ticket"
)

// ticketUse is one account's service tickets in a run.
type ticketUse struct {
	account          string // normalAccount
	name             string // as the first ticket names it
	first            time.Time
	count            int
	dcID, dcName     string
	sources, service map[string]bool
}

func runKerberosNoTGT(rc *runCtx) error {
	lookback := time.Duration(rc.value("lookback_hours") * float64(time.Hour))
	wm, _ := rc.get("watermark")
	from, to, ok := ticketRange(rc.now, rc.s.Every, wm, lookback)
	if !ok {
		return nil
	}
	uses, err := rc.serviceTickets(from, to)
	if err != nil {
		return err
	}
	done := func() { rc.put("watermark", to.Format(time.RFC3339Nano)) }
	if len(uses) == 0 {
		done()
		return nil
	}
	// History must cover the lookback window of the earliest ticket (uses are oldest
	// first), and so of all of them.
	start := uses[0].first.Add(-lookback)
	rows, err := rc.table("("+dcKerberos+" (event.code:4768 OR event.code:4769)) | stats count as n", start.Add(-dcHistory), start)
	if err != nil {
		return err
	}
	if len(rows) == 0 || rows[0].num("n") == 0 {
		rc.warmingUp = true
		done()
		return nil
	}
	seen, err := rc.tgtSeen(uses, lookback)
	if err != nil {
		return err
	}
	for _, u := range uses {
		if !seen[u.account] {
			rc.raise(ticketFinding(u, lookback))
		}
	}
	done()
	return nil
}

// ticketRange is the range of service tickets a run reads: from the watermark, or one run
// interval back on the first run, up to the settle time before now. It starts at most
// maxBack before its end; ok is false when there is nothing new to read.
func ticketRange(now time.Time, every time.Duration, watermark string, maxBack time.Duration) (from, to time.Time, ok bool) {
	if every == 0 {
		every = defaultEvery
	}
	to = now.Add(-ticketSettle)
	from = to.Add(-every)
	if t, err := time.Parse(time.RFC3339Nano, watermark); err == nil {
		from = t
	}
	if from.Before(to.Add(-maxBack)) {
		from = to.Add(-maxBack)
	}
	return from, to, from.Before(to)
}

// serviceTickets returns the accounts that got service tickets in [from, to), oldest
// first. Computer accounts, krbtgt and tickets got on another account's behalf (S4U and
// delegation, which name the transmitted services) are left out.
func (rc *runCtx) serviceTickets(from, to time.Time) ([]*ticketUse, error) {
	rows, err := rc.table(serviceTicketFilter+` NOT data.TargetUserName:*$ NOT data.TargetUserName:*$@*`+
		` | stats min(@timestamp) as first, count as n, values(source.ip) as sources, values(data.ServiceName) as services`+
		` by data.TargetUserName, data.TransmittedServices, host.id, host.name`, from, to)
	if err != nil {
		return nil, err
	}
	return ticketUses(rows), nil
}

// ticketUses merges service ticket rows, one per account, delegation field and domain
// controller, into one use per account, oldest first.
func ticketUses(rows []row) []*ticketUse {
	byAccount := map[string]*ticketUse{}
	for _, r := range rows {
		name := strings.TrimSpace(r.str("data.TargetUserName"))
		acct := normalAccount(name)
		if acct == "" || strings.HasSuffix(acct, "$") || acct == "krbtgt" {
			continue
		}
		if ts := strings.TrimSpace(r.str("data.TransmittedServices")); ts != "" && ts != "-" {
			continue
		}
		first, err := time.Parse(time.RFC3339Nano, r.str("first"))
		if err != nil {
			continue
		}
		u := byAccount[acct]
		if u == nil {
			if len(byAccount) >= maxTicketAccounts {
				continue
			}
			u = &ticketUse{account: acct, sources: map[string]bool{}, service: map[string]bool{}}
			byAccount[acct] = u
		}
		if u.first.IsZero() || first.Before(u.first) {
			u.first, u.name, u.dcID, u.dcName = first, name, r.str("host.id"), r.str("host.name")
		}
		u.count += int(r.num("n"))
		for _, s := range r.strs("sources") {
			u.sources[s] = true
		}
		for _, s := range r.strs("services") {
			u.service[s] = true
		}
	}
	out := make([]*ticketUse, 0, len(byAccount))
	for _, u := range byAccount {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].first.Equal(out[j].first) {
			return out[i].first.Before(out[j].first)
		}
		return out[i].account < out[j].account
	})
	return out
}

// tgtSeen reports, per account, whether a TGT was issued or renewed for it in the
// lookback window before its first service ticket of the run.
func (rc *runCtx) tgtSeen(uses []*ticketUse, lookback time.Duration) (map[string]bool, error) {
	seen := map[string]bool{}
	for i := 0; i < len(uses); i += tgtAccountsPerQuery {
		batch := uses[i:min(i+tgtAccountsPerQuery, len(uses))]
		lo, hi := batch[0].first, batch[0].first
		names := make([]string, len(batch))
		for j, u := range batch {
			lo, hi = minTime(lo, u.first), maxTime(hi, u.first)
			names[j] = u.account
		}
		rows, err := rc.table(tgtFilter+" "+accountTerms(names)+
			" | stats min(@timestamp) as first, max(@timestamp) as last by data.TargetUserName", lo.Add(-lookback), hi.Add(tgtSkew))
		if err != nil {
			return nil, err
		}
		spans := map[string][]tgtSpan{}
		for _, r := range rows {
			f, err1 := time.Parse(time.RFC3339Nano, r.str("first"))
			l, err2 := time.Parse(time.RFC3339Nano, r.str("last"))
			if err1 != nil || err2 != nil {
				continue
			}
			acct := normalAccount(r.str("data.TargetUserName"))
			spans[acct] = append(spans[acct], tgtSpan{f, l})
		}
		for _, u := range batch {
			wFrom, wTo := u.first.Add(-lookback), u.first.Add(tgtSkew)
			var unsure bool
			seen[u.account], unsure = tgtCovers(spans[u.account], wFrom, wTo)
			if seen[u.account] || !unsure {
				continue
			}
			rows, err := rc.table(tgtFilter+" "+accountTerms([]string{u.account})+" | stats count as n", wFrom, wTo)
			if err != nil {
				return nil, err
			}
			seen[u.account] = len(rows) > 0 && rows[0].num("n") > 0
		}
	}
	return seen, nil
}

// tgtSpan is the earliest and latest TGT an account got in one search's range.
type tgtSpan struct{ first, last time.Time }

// tgtCovers says whether the spans show a TGT in [wFrom, wTo). It is sure when the earliest
// or latest TGT of a span falls inside. It is unsure when a span starts before the window
// and ends after it, since the TGTs in between are not known; the caller then searches the
// window itself.
func tgtCovers(spans []tgtSpan, wFrom, wTo time.Time) (seen, unsure bool) {
	in := func(t time.Time) bool { return !t.Before(wFrom) && t.Before(wTo) }
	for _, s := range spans {
		if in(s.first) || in(s.last) {
			return true, false
		}
		if s.first.Before(wFrom) && !s.last.Before(wTo) {
			unsure = true
		}
	}
	return false, unsure
}

func ticketFinding(u *ticketUse, lookback time.Duration) Finding {
	sources, services := sortedKeys(u.sources), sortedKeys(u.service)
	from := "from an unknown address"
	if len(sources) > 0 {
		from = "from " + strings.Join(sources, ", ")
	}
	svc := "a service"
	if len(services) > 0 {
		svc = strings.Join(services, ", ")
	}
	dc := u.dcName
	if dc == "" {
		dc = "A domain controller"
	}
	hours := humanHours(lookback)
	text := fmt.Sprintf("%s issued %d Kerberos service ticket(s) to the account %s (%s) for %s, requested %s, starting at %s. "+
		"No domain controller logged a ticket-granting ticket (event 4768) or a ticket renewal (event 4770) for that account in the %s before. "+
		"A client normally gets a ticket-granting ticket first, so this is what a forged ticket-granting ticket, a golden ticket made with the krbtgt account's key, looks like. "+
		"Check whether this account should be used from that address, and look for recent DCSync or credential dumping alerts. "+
		"If the ticket is not explained, treat the domain as compromised: reset the krbtgt account's password twice, letting the first change replicate (and ideally waiting out the maximum ticket lifetime) before the second. "+
		"It can be a false positive when the ticket-granting ticket came from a domain controller without the HomeXDR agent, including one of a trusted domain, "+
		"or when a ticket-granting ticket older than %s is still valid under a very long ticket lifetime or renewal policy.",
		dc, u.count, u.account, u.name, svc, from, u.first.UTC().Format(time.RFC3339), hours, hours)
	f := Finding{
		Title: ticketTitle, Description: text, Severity: store.SevHigh, Entity: u.account,
		Tags:   []string{"behavior", "active_directory", "attack.credential_access", "attack.t1558.001"},
		HostID: u.dcID, Hostname: u.dcName,
		Data: map[string]any{
			"account": u.account, "target_user_name": u.name, "source_ips": sources, "services": services,
			"domain_controller": u.dcName, "first_ticket": u.first.UTC().Format(time.RFC3339Nano),
			"service_tickets": u.count, "lookback_hours": lookback.Hours(),
		},
	}
	if len(sources) > 0 {
		f.Source = &event.Endpoint{IP: sources[0]}
	}
	return f
}

// normalAccount is an account name as the TGT and service ticket events can both match
// it: without its realm ("@AD.EXAMPLE") or domain ("EXAMPLE\"), in lower case.
func normalAccount(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// accountTerms matches events whose data.TargetUserName is one of the accounts, alone or
// with a realm. Matching ignores case.
func accountTerms(accounts []string) string {
	return fieldAccountTerms("data.TargetUserName", accounts)
}

// fieldAccountTerms matches events whose field holds one of the accounts, alone or with a
// realm.
func fieldAccountTerms(field string, accounts []string) string {
	terms := make([]string, 0, 2*len(accounts))
	for _, a := range accounts {
		e := escapeTerm(a)
		terms = append(terms, field+":"+e, field+":"+e+"@*")
	}
	return "(" + strings.Join(terms, " OR ") + ")"
}

// escapeTerm escapes every character but ASCII letters and digits, so a value is one
// literal search term.
func escapeTerm(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('\\')
		b.WriteRune(r)
	}
	return b.String()
}

func (x row) strs(k string) []string {
	switch v := x[k].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if s, ok := s.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if v != "" {
			return []string{v}
		}
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func humanHours(d time.Duration) string {
	if d == time.Hour {
		return "1 hour"
	}
	return fmt.Sprintf("%g hours", d.Hours())
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
