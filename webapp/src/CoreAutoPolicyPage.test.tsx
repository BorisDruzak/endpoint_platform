import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, expect, it, vi } from 'vitest'

import { getSession } from './api'
import { UpdatesPage } from './UpdatesPage'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

const release = {
  id: 'release-1', build_identifier: 'win-330', version: '3.3.0', platform: 'windows_amd64',
  channel: 'canary', artifact_name: 'core.zip', size: 2048,
}

async function setup(canWrite: boolean) {
  const submitted: object[] = []
  const response = (data: unknown) => ({ ok: true, status: 200, json: async () => data })
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    if (url.endsWith('/console/session')) return response({ csrf_token: 'test-csrf' })
    if (url.includes('/updates/rollouts')) return response({ data: [], total: 0 })
    if (url.includes('/updates/builds')) return response({ data: [release], total: 1 })
    if (url.includes('/console/devices')) return response({ data: [
      { id: 'device-1', display_name: 'First PC', device_identifier: 'verified', online: true },
    ] })
    if (url.endsWith('/updates/automatic')) {
      if (init?.method === 'POST') {
        expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('test-csrf')
        submitted.push(JSON.parse(String(init.body)))
        return response({ revision: submitted.length })
      }
      return response({ data: submitted.length === 0 ? [] : [{
        ...release, build_id: release.id, enabled: true, stage: 'pilot', max_parallel: 2, revision: 1,
      }] })
    }
    throw new Error('unexpected request')
  }))
  vi.spyOn(window, 'confirm').mockReturnValue(true)
  await getSession()
  render(<MemoryRouter><UpdatesPage canWrite={canWrite} /></MemoryRouter>)
  fireEvent.click(screen.getByRole('button', { name: 'Автообновление Core' }))
  await screen.findByText('Windows · Вручную')
  return submitted
}

it('only enables automatic admission on explicit submission and pauses the current revision', async () => {
  const submitted = await setup(true)
  fireEvent.change(screen.getByLabelText('Целевая сборка'), { target: { value: release.id } })
  await screen.findByText('First PC · verified')
  fireEvent.change(screen.getByLabelText('Пилотное устройство'), { target: { value: 'device-1' } })
  fireEvent.change(screen.getByLabelText('Одновременных обновлений'), { target: { value: '2' } })
  expect(submitted).toHaveLength(0)
  fireEvent.click(screen.getByRole('button', { name: 'Включить автообновление' }))
  const pause = await screen.findByRole('button', { name: 'Приостановить назначения' })
  expect(submitted).toEqual([{
    build_id: release.id, platform: release.platform, enabled: true, max_parallel: 2,
    expected_revision: 0, pilot_device_id: 'device-1',
  }])
  fireEvent.click(pause)
  await waitFor(() => expect(submitted[1]).toMatchObject({
    build_id: release.id, enabled: false, expected_revision: 1, pilot_device_id: null,
  }))
})

it('does not expose policy controls to readers', async () => {
  await setup(false)
  expect(screen.queryByLabelText('Целевая сборка')).toBeNull()
  expect(screen.queryByText('Включить автообновление')).toBeNull()
})
