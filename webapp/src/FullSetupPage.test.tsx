import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { cleanup } from '@testing-library/react'
import { FullSetupPage } from './FullSetupPage'
import { ApiError, request } from './api'
vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn() }))
afterEach(() => { cleanup(); vi.clearAllMocks() })
function fixtures() {
  vi.mocked(request).mockImplementation(async path => {
    if (path.endsWith('/fleet')) return { data: { revision: 0, enabled: false, release_id: null, scope: 'all_active', device_ids: [], max_parallel: 1, reason: '', safe_code: null }, qualifications: {}, active_chains: 0, decisions: [] }
    if (path.endsWith('/releases')) return { data: [
      { id: 'release', version: '3.2.158', artifact_name: 'EndpointAgentSetup-3.2.158-r3-x64.exe' },
      { id: 'older', version: '3.2.158', artifact_name: 'EndpointAgentSetup-3.2.158-r2-x64.exe' },
    ] }
    if (path.includes('/console/devices?')) return { data: [{ id: 'device', display_name: 'Test120' }] }
    if (path.endsWith('/devices/device')) return { client: null, data: [] }
    return { data: { id: 'job', status: 'preparing_client' } }
  })
}
it('assigns full Setup even when legacy client needs automatic preparation', async () => {
  fixtures(); render(<FullSetupPage canWrite initialDevice="device" revision={0} />)
  expect(await screen.findByText(/Клиент будет подготовлен автоматически/)).toBeTruthy()
  expect(screen.getByRole('option', { name: /3.2.158 · EndpointAgentSetup-3.2.158-r3-x64.exe/ })).toBeTruthy()
  expect(screen.getByRole('option', { name: /3.2.158 · EndpointAgentSetup-3.2.158-r2-x64.exe/ })).toBeTruthy()
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'release' } })
  fireEvent.change(screen.getByLabelText('Причина'), { target: { value: 'Canary test120' } })
  fireEvent.click(screen.getByRole('button', { name: 'Обновить полным Setup' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/assignments', expect.objectContaining({ method: 'POST', body: JSON.stringify({ release_id: 'release', device_id: 'device', reason: 'Canary test120' }) })))
})
it('keeps read-only role read-only', async () => {
  fixtures(); render(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  await screen.findByText(/Клиент будет подготовлен автоматически/)
  expect(screen.queryByRole('button', { name: 'Обновить полным Setup' })).toBeNull()
  expect(screen.queryByText('Регистрация выпуска Full Setup')).toBeNull()
  expect(vi.mocked(request).mock.calls.some(([path]) => path.endsWith('/releases/verified'))).toBe(false)
})

it.each([
  ['blocked', 'windows_profile_qualification_changed', /Setup заблокирован до запуска MSI/],
  ['blocked', 'platform_unsupported', /Windows Setup недоступен для платформы, указанной агентом/],
  ['cancelled', 'windows_profile_source_missing', /Setup отменён до запуска MSI/],
  ['blocked', 'setup_observer_destination_conflict', /содержимое и права доступа к каталогу Setup Observer/],
  ['blocked', 'setup_observer_archive_invalid', /В подписанном пакете повреждён или отсутствует Setup Observer/],
  ['blocked', 'setup_legacy_browser_active', /Закройте Chrome и Яндекс Браузер во всех сеансах/],
  ['blocked', 'setup_legacy_browser_state_unknown', /Не удалось проверить состояние браузеров/],
  ['blocked', 'setup_source_not_supported', /Клиент отклонил исходное состояние/],
  ['blocked', 'artifact_file_busy', /Файл установщика занят другим процессом/],
  ['blocked', 'artifact_security_blocked', /Windows сообщила о блокировке файла установщика защитным ПО/],
] as const)('explains a %s automated start before MSI', async (status, safeCode, reason) => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/devices/device')
    ? Promise.resolve({ client: null, data: [{
      id: 'job', release_id: 'release', status, reason: 'Fleet fixture',
      safe_code: safeCode, updated_at: new Date().toISOString(),
    }] })
    : implementation(path, options))
  render(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  expect(await screen.findByText(reason)).toBeTruthy()
})

it('does not present sensor CPU zero as measured telemetry when no sensor was observed', async () => {
  fixtures(); const implementation = vi.mocked(request).getMockImplementation()!
  vi.mocked(request).mockImplementation(path => path.endsWith('/devices/device') ? Promise.resolve({ client: null, data: [{ id: 'job', release_id: 'release', status: 'applied', reason: 'Native accepted', updated_at: new Date().toISOString(), last_report: { proof: { soak: { sensor_count: 0, sensor_cpu_percent_max: 0, duration_seconds: 180 } } } }] }) : implementation(path))
  render(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  await screen.findByText('Native accepted')
  expect(screen.queryByText(/CPU датчика, максимум 0/)).toBeNull()
  expect(screen.getByText(/Датчик не наблюдался/)).toBeTruthy()
})

const sourceHash = 'e'.repeat(64)
const appliedSoak = { duration_seconds: 181, sensor_count: 1, sensor_cpu_percent_max: 0, services_stable: true, companions_stable: true, connected: true }
const appliedReport = { phase: 'applied', proof: { exit_code: 0, soak: appliedSoak } }

it('uses one exact target for canary, qualification and fleet and clears proof when target changes', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  let qualified = false
  vi.mocked(request).mockImplementation(async (path, options) => {
    if (path.endsWith('/qualifications')) { qualified = true; return { data: { evidence_assignment_id: 'accepted' } } }
    if (path.endsWith('/fleet')) return { data: { revision: 0, enabled: false, release_id: null, scope: 'all_active', device_ids: [], max_parallel: 2, reason: '', safe_code: null }, qualifications: { release: qualified ? [{ source_foundation: '3.2.158', source_core: '3.2.157', source_msi_sha256: sourceHash, qualified_at: '2000-01-01T00:00:00+00:00', expires_at: '2099-12-01T00:00:00+00:00', windows_edition: 'EnterpriseEval', windows_build: '19045.6456', evidence_assignment_id: 'accepted' }] : [] }, active_chains: 0, decisions: [] }
    if (path.endsWith('/devices/device')) return { client: null, data: [
      { id: 'accepted', release_id: 'release', status: 'applied', windows_edition: 'EnterpriseEval', windows_build: '19045.6456', reason: 'Actual native acceptance', updated_at: new Date().toISOString(), finished_at: new Date().toISOString(), source_foundation_version: '3.2.156', source_core_version: '3.2.157', source_msi_sha256: sourceHash, last_report: appliedReport },
      { id: 'foreign', release_id: 'older', status: 'applied', reason: 'Another artifact', updated_at: new Date().toISOString() },
      { id: 'failed', release_id: 'release', status: 'failed', reason: 'Failed native', updated_at: new Date().toISOString() },
    ] }
    return implementation(path, options)
  })
  render(<FullSetupPage canWrite initialDevice="device" revision={0} />)
  await screen.findByText('Actual native acceptance')
  expect(screen.getAllByRole('combobox').filter(e => [...(e as HTMLSelectElement).options].some(o => o.value === 'release'))).toHaveLength(1)
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'release' } })
  expect(screen.getByText(sourceHash).parentElement?.textContent).toContain('Исходная Foundation 3.2.156 · Core 3.2.157')
  fireEvent.click(screen.getByRole('button', { name: 'Квалифицировать этот результат' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/fleet/qualifications', expect.objectContaining({ method: 'POST', body: JSON.stringify({ release_id: 'release', evidence_assignment_id: 'accepted' }) })))
  await waitFor(() => expect((screen.getByLabelText('Включить автоматическое обновление') as HTMLInputElement).disabled).toBe(false))
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'older' } })
  expect((screen.getByLabelText('Включить автоматическое обновление') as HTMLInputElement).checked).toBe(false)
  expect((screen.getByLabelText('Включить автоматическое обновление') as HTMLInputElement).disabled).toBe(true)
  fireEvent.change(screen.getByLabelText('Причина'), { target: { value: 'Older exact canary' } })
  fireEvent.click(screen.getByRole('button', { name: 'Обновить полным Setup' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/assignments', expect.objectContaining({ body: JSON.stringify({ release_id: 'older', device_id: 'device', reason: 'Older exact canary' }) })))
  expect(screen.getByRole('heading', { name: /1\. Выберите/ })).toBeTruthy()
  expect(screen.getByRole('heading', { name: /6\. Контроль/ })).toBeTruthy()
  expect(document.querySelector('form form')).toBeNull()
})

it('does not submit a retained canary draft after write permission is removed', async () => {
  fixtures()
  const { rerender } = render(<FullSetupPage canWrite initialDevice="device" revision={0} />)
  await screen.findByText(/Клиент будет подготовлен автоматически/)
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'release' } })
  fireEvent.change(screen.getByLabelText('Причина'), { target: { value: 'Retained draft' } })
  rerender(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  fireEvent.submit(screen.getByLabelText('Устройство').closest('form')!)
  expect(vi.mocked(request).mock.calls.some(([, options]) => options?.method === 'POST')).toBe(false)
})

it('pins an edited canary to its exact EXE while another administrator changes the policy', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  let changed = false
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/fleet')
    ? Promise.resolve({ data: { revision: changed ? 2 : 1, enabled: false, release_id: changed ? 'older' : 'release', scope: 'all_active', device_ids: [], max_parallel: 1, reason: '', safe_code: null }, qualifications: {}, active_chains: 0, decisions: [] })
    : implementation(path, options))
  const { rerender } = render(<FullSetupPage canWrite initialDevice="device" revision={0} />)
  await screen.findByText(/Версия политики: 1/)
  await screen.findByText(/Клиент будет подготовлен автоматически/)
  fireEvent.change(screen.getByLabelText('Причина'), { target: { value: 'Test only A.exe' } })
  changed = true
  rerender(<FullSetupPage canWrite initialDevice="device" revision={1} />)
  await screen.findByText(/Версия политики: 2/)
  await screen.findByText(/Клиент будет подготовлен автоматически/)
  expect((screen.getByLabelText('Целевой полный Setup') as HTMLSelectElement).value).toBe('release')
  fireEvent.click(screen.getByRole('button', { name: 'Обновить полным Setup' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/assignments', expect.objectContaining({ method: 'POST', body: JSON.stringify({ release_id: 'release', device_id: 'device', reason: 'Test only A.exe' }) })))
})

it('distinguishes canary computers with the same enrollment name by hostname', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  vi.mocked(request).mockImplementation((path, options) => path.includes('/console/devices?')
    ? Promise.resolve({ data: [{ id: 'device', display_name: 'Windows AUTO', hostname: 'DESKTOP-9ST5HO2' }, { id: 'other-device', display_name: 'Windows AUTO', hostname: 'OTHER-HOST' }] })
    : implementation(path, options))
  render(<FullSetupPage canWrite revision={0} />)
  expect(await screen.findByRole('option', { name: 'DESKTOP-9ST5HO2 · Windows AUTO' })).toBeTruthy()
  expect(screen.getByRole('option', { name: 'OTHER-HOST · Windows AUTO' })).toBeTruthy()
})

it('shows UUIDs for duplicate device labels and assigns the chosen duplicate', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  const first = '1657e7a9-54ef-4052-b23e-8fea1fa36fa2'
  const second = 'e59d42bb-97ee-4d5b-af15-55c07ef8439d'
  const devices = [
    { id: first, display_name: 'Windows AUTO', hostname: 'SAME-HOST' },
    { id: second, display_name: 'Windows auto', hostname: 'same-host' },
    { id: 'unnamed-1', display_name: 'No hostname' },
    { id: 'unnamed-2', display_name: 'No   hostname', hostname: null },
    { id: 'unique', display_name: 'Windows AUTO', hostname: 'UNIQUE-HOST' },
  ]
  vi.mocked(request).mockImplementation((path, options) => {
    if (path.includes('/console/devices?')) return Promise.resolve({ data: devices })
    if (path.endsWith('/devices/' + second)) return Promise.resolve({ client: null, data: [] })
    return implementation(path, options)
  })
  render(<FullSetupPage canWrite revision={0} />)

  expect(await screen.findByRole('option', { name: 'SAME-HOST · Windows AUTO · ' + first })).toBeTruthy()
  const target = screen.getByRole('option', { name: 'same-host · Windows auto · ' + second }) as HTMLOptionElement
  expect(screen.getByRole('option', { name: 'No hostname · unnamed-1' })).toBeTruthy()
  expect(screen.getByRole('option', { name: 'No hostname · unnamed-2' })).toBeTruthy()
  expect(screen.getByRole('option', { name: 'UNIQUE-HOST · Windows AUTO' })).toBeTruthy()

  fireEvent.change(target.closest('select')!, { target: { value: second } })
  expect(screen.getByText(second, { selector: 'code' })).toBeTruthy()
  await screen.findByText('Обновления полным Setup ещё не назначены.')
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'release' } })
  fireEvent.change(screen.getByLabelText('Причина'), { target: { value: 'Verified duplicate target' } })
  fireEvent.click(screen.getByRole('button', { name: 'Обновить полным Setup' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/assignments',
    expect.objectContaining({ method: 'POST', body: JSON.stringify({
      release_id: 'release', device_id: second, reason: 'Verified duplicate target',
    }) })))
})

it('shows the retained canary hostname and UUID when search filters it out', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  const selected = { id: '1657e7a9-54ef-4052-b23e-8fea1fa36fa2', display_name: 'Windows AUTO', hostname: 'A1-OBGR-S4' }
  const other = { id: 'e59d42bb-97ee-4d5b-af15-55c07ef8439d', display_name: 'Windows AUTO', hostname: 'OTHER-HOST' }
  vi.mocked(request).mockImplementation(async (path, options) => {
    if (path.includes('/console/devices?')) {
      const search = new URLSearchParams(path.split('?')[1]).get('search')
      return { data: search === 'OTHER-HOST' ? [other] : [selected, other] }
    }
    if (path.endsWith('/devices/' + selected.id)) return { client: null, data: [] }
    return implementation(path, options)
  })
  render(<FullSetupPage canWrite initialDevice={selected.id} revision={0} />)
  await screen.findByRole('option', { name: 'A1-OBGR-S4 · Windows AUTO' })
  fireEvent.change(screen.getByLabelText('Поиск устройства'), { target: { value: 'OTHER-HOST' } })
  const retained = await screen.findByRole('option', { name: /A1-OBGR-S4 .*вне результатов/ })
  expect((retained as HTMLOptionElement).selected).toBe(true)
  expect(screen.getByText(selected.id)).toBeTruthy()
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'release' } })
  fireEvent.change(screen.getByLabelText('Причина'), { target: { value: 'Verified retained device' } })
  fireEvent.click(screen.getByRole('button', { name: 'Обновить полным Setup' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/assignments', expect.objectContaining({
    body: JSON.stringify({ release_id: 'release', device_id: selected.id, reason: 'Verified retained device' }),
  })))
})

it('shows the authenticated local Setup hold and observation time without an assignment', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  const observed = '2026-11-27T09:14:00.000Z'
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/devices/device')
    ? Promise.resolve({ client: { client_version: '1.0.14', core_version: '3.2.205', foundation_version: '3.2.205',
      ready: false, safe_code: 'local_native_outcome_unconfirmed', last_seen_at: observed }, data: [] })
    : implementation(path, options))
  render(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  const advisory = await screen.findByText(/Локальная установка Setup требует внимания/)
  expect(advisory.closest('[role="status"]')?.querySelector('time')?.dateTime).toBe(observed)
  expect(screen.getByText('Обновления полным Setup ещё не назначены.')).toBeTruthy()
})

it('shows a Support servicing result separately from a ready Setup Observer', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  const observed = '2026-12-02T12:42:07.251Z'
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/devices/device')
    ? Promise.resolve({ client: { client_version: '1.0.17', core_version: '3.2.295', foundation_version: '3.2.295',
      ready: true, safe_code: null, last_seen_at: new Date().toISOString() }, data: [],
      support_setup: { installed: false, reason: 'worker_lock_missing', observed_at: observed } })
    : implementation(path, options))
  render(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  const advisory = await screen.findByText(/Отсутствует блокировка прежнего процесса обслуживания OpenSSH/)
  expect(advisory.closest('[role="status"]')?.querySelector('time')?.dateTime).toBe(observed)
  expect(screen.getByText(/Core 3.2.295 .* клиент готов/)).toBeTruthy()
})

it('shows a Support activation failure with its own code and receipt time', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  const observed = '2026-12-02T12:42:07.251Z'
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/devices/device')
    ? Promise.resolve({ client: { client_version: '1.0.17', core_version: '3.2.295', foundation_version: '3.2.295',
      ready: true, safe_code: null, last_seen_at: new Date().toISOString() }, data: [],
      support_setup: { installed: false, error_code: 'support_install_failed', reason: null, observed_at: observed } })
    : implementation(path, options))
  render(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  const code = await screen.findByText('support_install_failed')
  expect(code.closest('[role="status"]')?.querySelector('time')?.dateTime).toBe(observed)
  expect(screen.getByText(/Core 3.2.295 .* клиент готов/)).toBeTruthy()
  expect(screen.queryByText(/требуется восстановление OpenSSH/)).toBeNull()
})

it('shows a verified TLS diagnostic received without a Setup hello', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  const observed = '2026-12-02T12:42:07.251Z'
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/devices/device')
    ? Promise.resolve({ client: null, data: [],
      observer_tls: { client_version: '1.0.17', safe_code: 'endpoint_tls_trust_failed', observed_at: observed } })
    : implementation(path, options))
  render(<FullSetupPage canWrite={false} initialDevice="device" revision={0} />)
  const advisory = await screen.findByText(/Setup Observer не подтвердил сертификат сервера/)
  expect(advisory.closest('[role="status"]')?.querySelector('time')?.dateTime).toBe(observed)
  expect(screen.getByText('Обновления полным Setup ещё не назначены.')).toBeTruthy()
})

it.each([
  ['без хеша MSI', { source_msi_sha256: null }],
  ['без Core', { source_core_version: null }],
  ['без полного профиля Windows', { windows_build: null }],
  ['со старой квитанцией', { finished_at: '2020-01-01T00:00:00Z' }],
  ['с нулём датчиков', { last_report: { ...appliedReport, proof: { exit_code: 0, soak: { ...appliedSoak, sensor_count: 0 } } } }],
  ['без нативного отчёта', { last_report: null }],
])('keeps qualification disabled %s without changing the manual pilot', async (_name, missing) => {
  fixtures()
  const api = vi.mocked(request).getMockImplementation()!
  const finished_at = new Date().toISOString()
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/devices/device')
    ? Promise.resolve({ client: null, data: [{
      id: 'legacy-result', release_id: 'release', status: 'applied', reason: 'Исторический результат',
      finished_at, updated_at: finished_at, windows_edition: 'Professional', windows_build: '19045.6456',
      source_foundation_version: '3.2.156', source_core_version: '3.2.157', source_msi_sha256: sourceHash, last_report: appliedReport,
      ...missing,
    }] })
    : api(path, options))
  render(<FullSetupPage canWrite initialDevice="device" revision={0} />)
  await screen.findByText('Исторический результат')
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'release' } })
  const action = screen.getByRole<HTMLButtonElement>('button', { name: 'Квалифицировать этот результат' })
  expect(action.disabled).toBe(true)
  fireEvent.click(action)
  expect(vi.mocked(request).mock.calls.some(([path]) => path.endsWith('/qualifications'))).toBe(false)
  fireEvent.change(screen.getByLabelText('Причина'), { target: { value: 'Ручной пилот' } })
  expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Обновить полным Setup' }).disabled).toBe(false)
})

const signedManifest = {
  schema_version: 'windows_setup_release_v1',
  release_identifier: 'win-x64-setup-3.2.290',
  version: '3.2.290',
  artifact_name: 'EndpointAgentSetup-3.2.290-x64.exe',
  sha256: 'a'.repeat(64),
  size: 194800712,
  source_revision: 'b'.repeat(40),
  msi_sha256: 'c'.repeat(64),
  tray_sha256: 'd'.repeat(64),
  sensor_sha256: 'e'.repeat(64),
}

const verifiedPath = '/api/admin/setup-updates/releases/verified'

it('reviews the trusted manifest, registers its identifier only, and refreshes the target list', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  const releasesPath = '/api/admin/setup-updates/releases'
  let registered = false
  vi.mocked(request).mockImplementation(async (path, options) => {
    if (path === verifiedPath && options?.method === 'POST') {
      registered = true
      return { data: { id: 'new-release', ...signedManifest } }
    }
    if (path === verifiedPath) return { data: [signedManifest] }
    if (path === releasesPath && registered) return { data: [{ id: 'new-release', ...signedManifest }] }
    return implementation(path, options)
  })
  render(<FullSetupPage canWrite initialDevice="device" revision={0} />)
  await screen.findByRole('option', { name: /3.2.158.*r3/ })
  fireEvent.click(await screen.findByText('Регистрация выпуска Full Setup'))
  for (const value of Object.values(signedManifest)) {
    expect(screen.getAllByText(String(value), { exact: true }).length).toBeGreaterThan(0)
  }
  expect(vi.mocked(request).mock.calls.filter(([, options]) => options?.method === 'POST')).toHaveLength(0)
  fireEvent.click(screen.getByRole('button', { name: 'Зарегистрировать выпуск' }))
  expect(await screen.findByRole('option', { name: /3.2.290.*EndpointAgentSetup-3.2.290-x64.exe/ })).toBeTruthy()
  expect(vi.mocked(request).mock.calls.filter(([, options]) => options?.method === 'POST')).toEqual([
    [verifiedPath, { method: 'POST', body: JSON.stringify({ release_identifier: signedManifest.release_identifier }) }],
  ])
  expect(vi.mocked(request).mock.calls.filter(([path, options]) => path === releasesPath && !options?.method)).toHaveLength(2)
})

it('withholds registration when the provider has no reviewed candidates', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  vi.mocked(request).mockImplementation((path, options) => path === verifiedPath
    ? Promise.resolve({ data: [] })
    : implementation(path, options))
  render(<FullSetupPage canWrite revision={0} />)
  await screen.findByRole('option', { name: /3.2.158.*r3/ })
  expect(screen.queryByText('Регистрация выпуска Full Setup')).toBeNull()
  expect(vi.mocked(request).mock.calls.some(([, options]) => options?.method === 'POST')).toBe(false)
})

it('withdraws the registration control when server-side verification finds changed evidence', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  vi.mocked(request).mockImplementation((path, options) => path === verifiedPath
    ? options?.method === 'POST'
      ? Promise.reject(new ApiError(409, 'Проверка файла не пройдена'))
      : Promise.resolve({ data: [signedManifest] })
    : implementation(path, options))
  render(<FullSetupPage canWrite revision={0} />)
  fireEvent.click(await screen.findByText('Регистрация выпуска Full Setup'))
  const register = screen.getByRole('button', { name: 'Зарегистрировать выпуск' }) as HTMLButtonElement
  fireEvent.click(register)
  expect(await screen.findByText(/Сервер не подтвердил соответствие выпуску/)).toBeTruthy()
  expect(screen.queryByRole('button', { name: 'Зарегистрировать выпуск' })).toBeNull()
})
