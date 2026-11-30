// Settings → Network → Firewalla: read flows and alarms from Firewalla's MSP API.
// Experimental: built from Firewalla's API docs, not tested against a real box.

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent, type ReactNode } from 'react'
import { errorMessage } from '../api/client'
import {
  firewallaKeys,
  getFirewallaSettings,
  putFirewallaSettings,
  testFirewallaSettings,
  type FirewallaInput,
  type FirewallaSettings,
  type FirewallaTestResult,
} from '../api/firewalla'
import { KV, RelTime, Toggle } from '../components/Misc'
import { ErrorState, Loading, Spinner } from '../components/States'
import { useToast } from '../components/Toast'
import { formatNumber } from '../lib/format'
import { formatDateTime } from '../lib/time'

export function FirewallaPanel() {
  const q = useQuery({ queryKey: firewallaKeys.settings, queryFn: getFirewallaSettings, refetchInterval: 30_000 })
  if (q.isPending) return <Loading />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => q.refetch()} />
  return <FirewallaForm key={q.data.url} settings={q.data} />
}

const STATE_LABEL: Record<FirewallaSettings['status']['state'], string> = {
  off: 'Off',
  waiting: 'Waiting for the first read',
  ok: 'Reading',
  error: 'Failing',
}

function FirewallaForm({ settings }: { settings: FirewallaSettings }) {
  const qc = useQueryClient()
  const toast = useToast()
  const [enabled, setEnabled] = useState(settings.enabled)
  const [url, setUrl] = useState(settings.url)
  const [token, setToken] = useState('')
  const [interval, setIntervalSec] = useState(settings.interval_sec)
  const [flows, setFlows] = useState(!settings.skip_flows)
  const [alarms, setAlarms] = useState(!settings.skip_alarms)
  const [result, setResult] = useState<FirewallaTestResult | null>(null)

  const input = (): FirewallaInput => ({
    enabled,
    url: url.trim(),
    token: token.trim() || undefined,
    interval_sec: interval,
    skip_flows: !flows,
    skip_alarms: !alarms,
  })
  const save = useMutation({
    mutationFn: putFirewallaSettings,
    onSuccess: (s) => {
      qc.setQueryData(firewallaKeys.settings, s)
      setToken('')
      toast.success(s.enabled ? 'Firewalla settings saved. Reading starts within a minute.' : 'Firewalla settings saved')
    },
  })
  const test = useMutation({ mutationFn: testFirewallaSettings, onSuccess: setResult, onError: () => setResult(null) })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate(input())
  }
  const st = settings.status

  return (
    <form className="panel" onSubmit={submit}>
      <div className="panel-header">
        <h2>
          Firewalla <span className="badge warn">Experimental</span>
        </h2>
      </div>
      <div className="panel-body stack" style={{ gap: 14 }}>
        <p className="small muted" style={{ margin: 0 }}>
          Firewalla boxes have no syslog export, so HomeXDR reads their flows and alarms from Firewalla's MSP API instead. This needs a Firewalla MSP
          subscription (the trial includes the API). Flows become firewall events; security activity, abnormal and large uploads and open-port alarms also
          become alerts. History from before you turn this on is not imported.
        </p>
        <div className="callout warn small">
          This integration was built from Firewalla's API documentation and has not been tested against a real box. If something looks wrong, a sanitised
          example of the API's answer in an issue helps a lot.
        </div>
        <label className="row small" style={{ gap: 8 }}>
          <Toggle checked={enabled} onChange={setEnabled} label="Read flows and alarms from Firewalla MSP" />
          Read flows and alarms from Firewalla MSP
        </label>
        <label className="field">
          <span className="label">MSP address</span>
          <input className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://mydomain.firewalla.net" spellCheck={false} />
          <span className="help">Your MSP domain on firewalla.net, over https.</span>
        </label>
        <label className="field">
          <span className="label">API token</span>
          <input
            className="input"
            type="password"
            autoComplete="new-password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder={settings.token_set ? 'Saved; type to replace' : ''}
          />
          <span className="help">
            A personal access token from your MSP account's API settings. HomeXDR only reads boxes, flows and alarms, and never shows the token again.
          </span>
        </label>
        <div className="row" style={{ gap: 18, flexWrap: 'wrap' }}>
          <label className="row small" style={{ gap: 8 }}>
            <Toggle checked={flows} onChange={setFlows} label="Read flows" />
            Flows
          </label>
          <label className="row small" style={{ gap: 8 }}>
            <Toggle checked={alarms} onChange={setAlarms} label="Read alarms" />
            Alarms
          </label>
        </div>
        <label className="field" style={{ maxWidth: 260 }}>
          <span className="label">Check every (seconds)</span>
          <input className="input" type="number" min={30} max={3600} value={interval} onChange={(e) => setIntervalSec(Number(e.target.value))} />
        </label>

        {result ? <div className={`callout small ${result.ok ? 'ok' : 'danger'}`}>{result.message}</div> : null}
        {test.isError ? <div className="callout danger small">{errorMessage(test.error)}</div> : null}
        {save.isError ? <div className="callout danger small">{errorMessage(save.error)}</div> : null}

        <div className="row" style={{ gap: 8 }}>
          <button type="submit" className="btn primary" disabled={save.isPending}>
            {save.isPending ? <Spinner /> : null} Save
          </button>
          <button type="button" className="btn" onClick={() => test.mutate(input())} disabled={test.isPending || !url.trim()}>
            {test.isPending ? <Spinner /> : null} Test connection
          </button>
        </div>

        <KV
          items={[
            ['Status', STATE_LABEL[st.state]],
            ...(st.boxes?.length ? ([['Boxes', st.boxes.join(', ')]] as [string, ReactNode][]) : []),
            ...(st.last_success
              ? ([['Last read', <span key="lr"><RelTime iso={st.last_success} />, {formatNumber(st.last_batch)} new entries</span>]] as [string, ReactNode][])
              : []),
            ...(st.flows || st.alarms
              ? ([['Stored since start', `${formatNumber(st.flows)} flows, ${formatNumber(st.alarms)} alarms`]] as [string, ReactNode][])
              : []),
            ...(st.since ? ([['Importing since', formatDateTime(st.since)]] as [string, ReactNode][]) : []),
            ...(st.fell_behind
              ? ([['Fell behind', `${formatNumber(st.fell_behind)} times; the oldest part of those bursts was skipped. Check more often.`]] as [string, ReactNode][])
              : []),
            ...(st.last_error ? ([['Last error', <span key="le" className="danger-text">{st.last_error}</span>]] as [string, ReactNode][]) : []),
          ]}
        />
        <p className="xsmall muted" style={{ margin: 0 }}>
          Flows appear in search as <code>event.dataset:firewall.firewalla</code> and alarms as <code>event.dataset:firewall.firewalla_alarm</code>. Each box
          shows up as a network device.
        </p>
      </div>
    </form>
  )
}
