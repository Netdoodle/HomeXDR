# Syslog parser coverage, drift and sample lines

## Coverage

Settings → Integrations → Syslog intake lists every sender. The **Unrecognised** column
counts the lines no decoder read, with their share of the sender's lines. Those lines are
not lost: they are stored as plain syslog (`event.dataset: syslog.<app>`), the same as
before. The counts start again when the server restarts.

## Drift alert

When a sender whose lines used to be recognised stops being recognised, HomeXDR raises a
low-severity alert, `health:syslog-parser-drift`. The usual cause is a firmware update
that changed the log format. The alert fires when all of these hold:

- the sender had at least 200 recognised lines, and at least 80% of its lines were
  recognised before the change, so a host that sends mostly plain syslog never alerts
- at least 50 lines since the last recognised one, and at least 30 minutes
- the sender is not bound to **Plain syslog (no decoding)**

There is one alert per episode. If parsing comes back and then stops again, a new alert
can fire after six hours.

## Contributing sample lines

Sample lines from real devices make the decoders better and keep them working: each sample
is a regression test. Add a JSON file under `server/internal/syslog/testdata/samples/`:

```json
{
  "vendor": "Zyxel",
  "product": "ZLD access points and firewalls",
  "source": "firmware version, or where the line came from",
  "samples": [
    {
      "name": "security policy drop from WAN",
      "line": "<140>Dec 14 00:10:00 fw-1 src=\"203.0.113.9:40000\" ...",
      "kind": "zyxel",
      "recognised": true,
      "fields": { "event.action": "block", "source.ip": "203.0.113.9" }
    }
  ]
}
```

- `kind` is the decoder that must read the line (`syslog` for a line kept as plain
  syslog, with `recognised: false`). `parser` (optional) tests a line with a bound parser.
- `fields` lists dotted ECS fields and the values they must have. List only the fields
  that matter; the others are not checked.
- Run `cd server && go test ./internal/syslog -run TestSamples`.

**Sanitise every line before you submit it.** Replace public and private addresses with
the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and
replace host names, user names, MAC addresses, serial numbers and domains with made-up
values (`fw-1`, `admin`, `001122334455`, `example.com`). Keep the structure of the line
exactly as the device sent it.
