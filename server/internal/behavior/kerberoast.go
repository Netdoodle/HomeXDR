package behavior

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Netdoodle/homexdr/server/internal/store"
	"github.com/Netdoodle/homexdr/shared/event"
)

// --- Kerberoasting sweeps, whatever the encryption -----------------------------------------
//
// Kerberoasting asks a domain controller for a service ticket for each user account that
// has a service principal name (SPN), then cracks the tickets offline. The Sigma rules catch
// it when the tickets are RC4, but a domain that only allows AES issues AES tickets, and
// those look like any other service ticket. What still gives a sweep away is its shape: one
// account getting tickets, within minutes, for several service accounts it never used
// before. Computer accounts are the services almost every ticket is for, so they are left
// out, and a service the account already used in the history window counts as routine.
//
// Decoy accounts go further: an owner can list user accounts with an SPN that nothing uses.
// Any service ticket for one of them means someone went looking.

const (
	defaultSweepServices    = 3
	defaultSweepMinutes     = 10
	defaultSweepHistoryDays = 14
	// sweepWarmUp is how far before the window domain controller service tickets must reach
	// before a sweep is reported. Without any history every service looks new.
	sweepWarmUp = 24 * time.Hour
	// sweepCatchUp bounds how far back a run reads after the server was down.
	sweepCatchUp = 24 * time.Hour
	// maxSweepAccounts bounds the requesting accounts one run checks history for.
	maxSweepAccounts = 200

	// userServiceTickets is a successful service ticket for a service that is not a computer
	// account, requested by an account that is not one either. krbtgt is left out in code.
	userServiceTickets = serviceTicketFilter + ` NOT data.TargetUserName:*$ NOT data.TargetUserName:*$@*` +
		` NOT data.ServiceName:*$ NOT data.ServiceName:*$@*`

	sweepTitle = "Kerberoasting: One Account Requested Tickets For Many Service Accounts"
	decoyTitle = "Kerberos Service Ticket Requested For A Decoy Account"
	decoyRule  = "ad:kerberoast-decoy"
)

// spnUse is what one account requested in a run's range.
type spnUse struct {
	account, name string
	// services maps a service account to its first ticket in the range.
	services          map[string]time.Time
	count             int
	dcID, dcName      string
	first             time.Time
	sources, encTypes map[string]bool
}

func runKerberoastSweep(rc *runCtx) error {
	wm, _ := rc.get("watermark")
	from, to, ok := ticketRange(rc.now, rc.s.Every, wm, sweepCatchUp)
	if !ok {
		return nil
	}
	if err := rc.decoyTickets(from, to); err != nil {
		return err
	}
	done := func() { rc.put("watermark", to.Format(time.RFC3339Nano)) }

	minServices := int(rc.value("min_services"))
	window := time.Duration(rc.value("window_minutes") * float64(time.Minute))
	history := time.Duration(rc.value("history_days") * float64(24*time.Hour))
	// Reading one window before the watermark catches a sweep that two runs split.
	start := from.Add(-window)
	rows, err := rc.table(userServiceTickets+
		` | stats min(@timestamp) as first, count as n, values(source.ip) as sources, values(data.TicketEncryptionType) as etypes`+
		` by data.TargetUserName, data.ServiceName, data.TransmittedServices, host.id, host.name`, start, to)
	if err != nil {
		return err
	}
	uses := spnUses(rows, accountSet(rc.listOf("ignore_accounts")))
	cands := make([]*spnUse, 0, len(uses))
	for _, u := range uses {
		if len(u.services) >= minServices && len(cands) < maxSweepAccounts {
			cands = append(cands, u)
		}
	}
	if len(cands) == 0 {
		done()
		return nil
	}
	// Domain controller service tickets must reach back a day before the window.
	hist, err := rc.table("("+serviceTicketFilter+") | stats count as n", start.Add(-history), start.Add(-sweepWarmUp))
	if err != nil {
		return err
	}
	if len(hist) == 0 || hist[0].num("n") == 0 {
		rc.warmingUp = true
		done()
		return nil
	}
	known, err := rc.knownServices(cands, start.Add(-history), start)
	if err != nil {
		return err
	}
	for _, u := range cands {
		if svc, first, last := sweep(u.services, known[u.account], window); len(svc) >= minServices {
			rc.raise(sweepFinding(u, svc, first, last, window, history))
		}
	}
	done()
	return nil
}

// spnUses merges service ticket rows into one use per requesting account, ordered by
// account. Rows for krbtgt, computer accounts, the account itself (S4U2self), tickets got
// on another account's behalf, and accounts in ignore are left out.
func spnUses(rows []row, ignore map[string]bool) []*spnUse {
	by := map[string]*spnUse{}
	for _, r := range rows {
		name := strings.TrimSpace(r.str("data.TargetUserName"))
		acct, svc := normalAccount(name), normalAccount(r.str("data.ServiceName"))
		if !userAccount(acct) || !userAccount(svc) || acct == svc || ignore[acct] {
			continue
		}
		if ts := strings.TrimSpace(r.str("data.TransmittedServices")); ts != "" && ts != "-" {
			continue
		}
		first, err := time.Parse(time.RFC3339Nano, r.str("first"))
		if err != nil {
			continue
		}
		u := by[acct]
		if u == nil {
			u = &spnUse{account: acct, services: map[string]time.Time{}, sources: map[string]bool{}, encTypes: map[string]bool{}}
			by[acct] = u
		}
		if t, ok := u.services[svc]; !ok || first.Before(t) {
			u.services[svc] = first
		}
		if u.first.IsZero() || first.Before(u.first) {
			u.first, u.name, u.dcID, u.dcName = first, name, r.str("host.id"), r.str("host.name")
		}
		u.count += int(r.num("n"))
		for _, s := range r.strs("sources") {
			u.sources[s] = true
		}
		for _, s := range r.strs("etypes") {
			u.encTypes[strings.ToLower(s)] = true
		}
	}
	out := make([]*spnUse, 0, len(by))
	for _, u := range by {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].account < out[j].account })
	return out
}

// userAccount is a normalised account name that is not empty, a computer account or krbtgt.
func userAccount(a string) bool {
	return a != "" && !strings.HasSuffix(a, "$") && a != "krbtgt"
}

// knownServices returns, per account, the service accounts it got tickets for in [from, to).
func (rc *runCtx) knownServices(uses []*spnUse, from, to time.Time) (map[string]map[string]bool, error) {
	known := map[string]map[string]bool{}
	for i := 0; i < len(uses); i += tgtAccountsPerQuery {
		batch := uses[i:min(i+tgtAccountsPerQuery, len(uses))]
		names := make([]string, len(batch))
		for j, u := range batch {
			names[j] = u.account
		}
		rows, err := rc.table(userServiceTickets+" "+accountTerms(names)+
			" | stats count as n by data.TargetUserName, data.ServiceName", from, to)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			acct, svc := normalAccount(r.str("data.TargetUserName")), normalAccount(r.str("data.ServiceName"))
			if known[acct] == nil {
				known[acct] = map[string]bool{}
			}
			known[acct][svc] = true
		}
	}
	return known, nil
}

// sweep finds the most service accounts, not in known, whose first ticket falls within one
// window. It returns them in order of first ticket, with the first and last time; on a tie
// the earliest window wins.
func sweep(services map[string]time.Time, known map[string]bool, window time.Duration) (names []string, first, last time.Time) {
	type svc struct {
		name string
		t    time.Time
	}
	var fresh []svc
	for n, t := range services {
		if !known[n] {
			fresh = append(fresh, svc{n, t})
		}
	}
	sort.Slice(fresh, func(i, j int) bool {
		if !fresh[i].t.Equal(fresh[j].t) {
			return fresh[i].t.Before(fresh[j].t)
		}
		return fresh[i].name < fresh[j].name
	})
	bestLo, bestHi := 0, 0
	for lo, hi := 0, 0; hi < len(fresh); hi++ {
		for fresh[hi].t.Sub(fresh[lo].t) > window {
			lo++
		}
		if hi+1-lo > bestHi-bestLo {
			bestLo, bestHi = lo, hi+1
		}
	}
	if bestHi == bestLo {
		return nil, time.Time{}, time.Time{}
	}
	for _, s := range fresh[bestLo:bestHi] {
		names = append(names, s.name)
	}
	return names, fresh[bestLo].t, fresh[bestHi-1].t
}

func sweepFinding(u *spnUse, services []string, first, last time.Time, window, history time.Duration) Finding {
	sources := sortedKeys(u.sources)
	from := "from an unknown address"
	if len(sources) > 0 {
		from = "from " + strings.Join(sources, ", ")
	}
	dc := u.dcName
	if dc == "" {
		dc = "A domain controller"
	}
	etypes := encryptionNames(sortedKeys(u.encTypes))
	enc := "an unknown encryption type"
	if len(etypes) > 0 {
		enc = strings.Join(etypes, ", ")
	}
	text := fmt.Sprintf("%s issued Kerberos service tickets to the account %s (%s), requested %s, for %d service accounts it had not used in the %g days before, "+
		"within %s between %s and %s: %s. The tickets used %s. "+
		"Kerberoasting tools ask for a ticket for every user account with a service principal name and crack them offline to recover those accounts' passwords; "+
		"AES tickets take longer to crack than RC4 ones, but a weak password still falls. "+
		"Check whether this account should be used from that address and whether a person or tool there was listing service accounts. "+
		"If it is not explained, reset the passwords of the service accounts named to long random ones, or move them to group managed service accounts, and treat the requesting account as compromised. "+
		"It can be a false positive for an inventory or monitoring tool, an administrator testing services, or a new application that uses several service accounts; "+
		"add such an account under Requesting accounts to leave out.",
		dc, u.account, u.name, from, len(services), history.Hours()/24,
		humanMinutes(window), first.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339), strings.Join(services, ", "), enc)
	f := Finding{
		Title: sweepTitle, Description: text, Severity: store.SevHigh, Entity: u.account,
		Tags:   []string{"behavior", "active_directory", "attack.credential_access", "attack.t1558.003"},
		HostID: u.dcID, Hostname: u.dcName,
		Data: map[string]any{
			"account": u.account, "target_user_name": u.name, "services": services, "service_count": len(services),
			"source_ips": sources, "encryption_types": etypes, "domain_controller": u.dcName,
			"first_ticket": first.UTC().Format(time.RFC3339Nano), "last_ticket": last.UTC().Format(time.RFC3339Nano),
			"window_minutes": window.Minutes(), "history_days": history.Hours() / 24,
		},
	}
	if len(sources) > 0 {
		f.Source = &event.Endpoint{IP: sources[0]}
	}
	return f
}

// decoyTickets raises a critical finding for every account that asked for a service ticket
// for a decoy account in [from, to), whether or not the ticket was issued.
func (rc *runCtx) decoyTickets(from, to time.Time) error {
	var decoys []string
	for _, d := range rc.listOf("decoy_accounts") {
		if a := normalAccount(d); userAccount(a) {
			decoys = append(decoys, a)
		}
	}
	if len(decoys) == 0 {
		return nil
	}
	rows, err := rc.table(dcKerberos+" event.code:4769 "+fieldAccountTerms("data.ServiceName", decoys)+
		" | stats min(@timestamp) as first, count as n, values(source.ip) as sources, values(data.ServiceName) as services, values(event.outcome) as outcomes"+
		" by data.TargetUserName, host.id, host.name", from, to)
	if err != nil {
		return err
	}
	for _, u := range decoyUses(rows) {
		rc.raise(decoyFinding(u))
	}
	return nil
}

// decoyUse is one account's requests for decoy accounts' tickets.
type decoyUse struct {
	account, name               string
	first                       time.Time
	count                       int
	dcID, dcName                string
	sources, services, outcomes map[string]bool
}

// decoyUses merges decoy ticket rows into one use per requesting account, oldest first.
func decoyUses(rows []row) []*decoyUse {
	by := map[string]*decoyUse{}
	for _, r := range rows {
		name := strings.TrimSpace(r.str("data.TargetUserName"))
		acct := normalAccount(name)
		first, err := time.Parse(time.RFC3339Nano, r.str("first"))
		if err != nil {
			continue
		}
		if acct == "" {
			acct = "unknown"
		}
		u := by[acct]
		if u == nil {
			u = &decoyUse{account: acct, sources: map[string]bool{}, services: map[string]bool{}, outcomes: map[string]bool{}}
			by[acct] = u
		}
		if u.first.IsZero() || first.Before(u.first) {
			u.first, u.name, u.dcID, u.dcName = first, name, r.str("host.id"), r.str("host.name")
		}
		u.count += int(r.num("n"))
		for _, s := range r.strs("sources") {
			u.sources[s] = true
		}
		for _, s := range r.strs("services") {
			u.services[normalAccount(s)] = true
		}
		for _, s := range r.strs("outcomes") {
			u.outcomes[s] = true
		}
	}
	out := make([]*decoyUse, 0, len(by))
	for _, u := range by {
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

func decoyFinding(u *decoyUse) Finding {
	sources, services := sortedKeys(u.sources), sortedKeys(u.services)
	from := "from an unknown address"
	if len(sources) > 0 {
		from = "from " + strings.Join(sources, ", ")
	}
	dc := u.dcName
	if dc == "" {
		dc = "A domain controller"
	}
	issued := "The domain controller issued the ticket."
	if !u.outcomes[event.OutcomeSuccess] {
		issued = "The domain controller refused the request, but asking for it is the signal."
	} else if len(u.outcomes) > 1 {
		issued = "The domain controller issued at least one of these tickets."
	}
	text := fmt.Sprintf("%s received %d request(s) for a Kerberos service ticket for the decoy account %s, from the account %s (%s), %s, starting at %s. %s "+
		"Nothing uses a decoy account, so a ticket request for it comes from someone listing accounts with a service principal name, which is the first step of Kerberoasting. "+
		"Find the host behind that address and what ran there, treat the requesting account as compromised, "+
		"and check whether the real service accounts' tickets were requested at the same time.",
		dc, u.count, strings.Join(services, ", "), u.account, u.name, from, u.first.UTC().Format(time.RFC3339), issued)
	f := Finding{
		Rule: decoyRule, Title: decoyTitle, Description: text, Severity: store.SevCritical, Entity: "decoy|" + u.account,
		Tags:   []string{"behavior", "active_directory", "attack.credential_access", "attack.t1558.003"},
		HostID: u.dcID, Hostname: u.dcName,
		Data: map[string]any{
			"account": u.account, "target_user_name": u.name, "decoy_accounts": services, "source_ips": sources,
			"domain_controller": u.dcName, "first_ticket": u.first.UTC().Format(time.RFC3339Nano), "requests": u.count,
		},
	}
	if len(sources) > 0 {
		f.Source = &event.Endpoint{IP: sources[0]}
	}
	return f
}

// encryptionNames names Kerberos ticket encryption types such as 0x12.
func encryptionNames(codes []string) []string {
	names := map[string]string{
		"0x1": "DES-CBC-CRC (0x1)", "0x3": "DES-CBC-MD5 (0x3)", "0x11": "AES128 (0x11)", "0x12": "AES256 (0x12)",
		"0x17": "RC4 (0x17)", "0x18": "RC4-EXP (0x18)",
	}
	out := make([]string, 0, len(codes))
	for _, c := range codes {
		if n, ok := names[strings.ToLower(c)]; ok {
			out = append(out, n)
		} else if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func humanMinutes(d time.Duration) string {
	if d == time.Minute {
		return "1 minute"
	}
	return fmt.Sprintf("%g minutes", d.Minutes())
}

func accountSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[normalAccount(s)] = true
	}
	return m
}
