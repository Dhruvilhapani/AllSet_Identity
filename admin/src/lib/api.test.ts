import { afterEach, describe, expect, it, vi } from 'vitest'

import { api, apiBase, errorMessage } from './api'

describe('apiBase', () => {
  it('follows the path the console was served from', () => {
    expect(apiBase('/admin/')).toBe('/v1')
    expect(apiBase('/identity/admin/')).toBe('/identity/v1')
  })
})

describe('errorMessage', () => {
  it('shows the API detail', () => {
    expect(errorMessage(400, { detail: 'unknown role: nope' })).toBe('unknown role: nope')
  })

  it('flattens validation errors', () => {
    const body = { detail: [{ loc: ['body', 'key'], msg: 'String should match pattern' }] }
    expect(errorMessage(422, body)).toBe('key: String should match pattern')
  })

  it('explains an outage', () => {
    expect(errorMessage(503, null)).toContain('unavailable')
  })
})

describe('requests', () => {
  afterEach(() => vi.unstubAllGlobals())

  function stub(stored: Record<string, string>) {
    const store = new Map(Object.entries(stored))
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => store.set(key, value),
      removeItem: (key: string) => store.delete(key),
    })
    const fetchMock = vi.fn().mockResolvedValue(new Response('{}', { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    return () => fetchMock.mock.calls[0][1].headers as Record<string, string>
  }

  it('act in the stored organisation', async () => {
    const headers = stub({ allset_access_token: 't', allset_active_org: 'org-1' })
    await api.get('/admin/me')
    expect(headers()['X-AllSet-Org']).toBe('org-1')
  })

  it('leave the organisation to Identity when none is stored', async () => {
    const headers = stub({ allset_access_token: 't' })
    await api.get('/admin/me')
    expect(headers()).not.toHaveProperty('X-AllSet-Org')
  })
})
