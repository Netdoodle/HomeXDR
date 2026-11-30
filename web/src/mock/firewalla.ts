// Mock Firewalla MSP integration: off until turned on, like a fresh install.

import type { FirewallaInput, FirewallaSettings, FirewallaTestResult } from '../api/firewalla'
import type { Role } from '../api/types'

type Ctx = { params: Record<string, string>; body: unknown }
type Route = (method: string, path: string, handler: (c: Ctx) => unknown, opts?: { role?: Role }) => void

let token = ''
const settings: FirewallaSettings = {
  enabled: false,
  url: '',
  token_set: false,
  interval_sec: 60,
  skip_flows: false,
  skip_alarms: false,
  status: { state: 'off', flows: 0, alarms: 0, last_batch: 0, fell_behind: 0 },
}

const urlOK = (u: string) => /^https:\/\/([a-z0-9-]+\.)?firewalla\.net(\/api)?\/?$/i.test(u)

/** Registers the Firewalla routes on the mock server. */
export function firewallaRoutes(route: Route, fail: (status: number, message: string) => never) {
  route('GET', '/api/settings/firewalla', () => settings, { role: 'admin' })
  route(
    'PUT',
    '/api/settings/firewalla',
    ({ body }) => {
      const s = body as FirewallaInput
      if ((s.enabled || s.url) && !urlOK(s.url)) fail(400, 'the MSP address must be on firewalla.net, such as https://mydomain.firewalla.net')
      if (s.clear_token) token = ''
      else if (s.token) token = s.token
      if (s.enabled && !token) fail(400, 'enter a Firewalla MSP API token')
      if (s.enabled && s.skip_flows && s.skip_alarms) fail(400, 'read flows, alarms or both')
      const now = new Date().toISOString()
      Object.assign(settings, {
        enabled: s.enabled,
        url: s.url,
        token_set: token !== '',
        interval_sec: s.interval_sec || 60,
        skip_flows: s.skip_flows,
        skip_alarms: s.skip_alarms,
        status: s.enabled
          ? { state: 'ok', last_poll: now, last_success: now, boxes: ['Example Firewalla'], flows: 0, alarms: 0, last_batch: 0, fell_behind: 0, since: now }
          : { state: 'off', flows: 0, alarms: 0, last_batch: 0, fell_behind: 0 },
      })
      return settings
    },
    { role: 'admin' },
  )
  route(
    'POST',
    '/api/settings/firewalla/test',
    ({ body }): FirewallaTestResult => {
      const s = body as FirewallaInput
      if (!urlOK(s.url)) fail(400, 'the MSP address must be on firewalla.net, such as https://mydomain.firewalla.net')
      if (!s.token && !token) return { ok: false, message: 'Firewalla MSP refused the API token' }
      return { ok: true, message: 'Connected to Firewalla MSP: 1 box(es) (Example Firewalla). Flows and alarms are readable.', boxes: ['Example Firewalla'] }
    },
    { role: 'admin' },
  )
}
