// Firewalla MSP integration (Settings → Network): flows and alarms read from Firewalla's
// MSP API. Experimental: built from Firewalla's API docs, not tested against a real box.

import { http } from './client'

export interface FirewallaStatus {
  state: 'off' | 'waiting' | 'ok' | 'error'
  last_poll?: string
  last_success?: string
  last_error?: string
  boxes?: string[]
  flows: number
  alarms: number
  last_batch: number
  fell_behind: number
  since?: string
}

export interface FirewallaSettings {
  enabled: boolean
  url: string
  token_set: boolean
  interval_sec: number
  skip_flows: boolean
  skip_alarms: boolean
  status: FirewallaStatus
}

/** What the console sends. An empty token keeps the saved one unless clear_token is set. */
export interface FirewallaInput {
  enabled: boolean
  url: string
  token?: string
  clear_token?: boolean
  interval_sec: number
  skip_flows: boolean
  skip_alarms: boolean
}

export interface FirewallaTestResult {
  ok: boolean
  message: string
  boxes?: string[]
}

export const firewallaKeys = { settings: ['settings', 'firewalla'] as const }

export const getFirewallaSettings = () => http.get<FirewallaSettings>('/api/settings/firewalla')
export const putFirewallaSettings = (s: FirewallaInput) => http.put<FirewallaSettings>('/api/settings/firewalla', s)
export const testFirewallaSettings = (s: FirewallaInput) => http.post<FirewallaTestResult>('/api/settings/firewalla/test', s)
