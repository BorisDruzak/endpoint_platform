import { fireEvent, render, screen, waitFor, cleanup } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { SetupFleetPolicy } from './SetupFleetPolicy'
import { request, ApiError } from './api'
vi.mock('./api', async original => ({ ...await original<typeof import('./api')>(), request: vi.fn() }))
afterEach(() => { cleanup(); vi.clearAllMocks() })
const releases = [{ id: 'release', version: '3.2.158', artifact_name: 'Setup158-r3.exe' }]
const devices = [{ id: 'one', display_name: 'Windows one' }, { id: 'two', display_name: 'Windows two' }]
const policy = { revision: 4, enabled: false, release_id: 'release', scope: 'all_active', device_ids: [], max_parallel: 1, reason: 'Canary passed', safe_code: null }
const qualification = { source_foundation: '3.2.156', source_core: '3.2.157', source_msi_sha256: 'a'.repeat(64), qualified_at: '2000-01-01T00:00:00+00:00', expires_at: '2099-12-01T00:00:00+00:00', windows_edition: 'EnterpriseEval', windows_build: '19045.6456', evidence_assignment_id: 'accepted' }
function fixtures(qualified = true) {
  vi.mocked(request).mockImplementation(async (path, options) => {
    if (path.endsWith('/preview')) return { read_only: true, counts: { eligible: 1, already_current: 1 }, active_chains: 0, available_slots: 1, evaluated_count: 2, truncated: false, data: [] }
    if (options?.method === 'PUT') return { data: { ...policy, ...JSON.parse(String(options.body)), revision: 5 } }
    return { data: policy, qualifications: { release: qualified ? [qualification] : [] }, active_chains: 0, decisions: [] }
  })
}
it('previews without saving, then enables exact release with expected revision and bounded parallelism', async () => {
  fixtures(); render(<SetupFleetPolicy canWrite releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.click(screen.getByRole('button', { name: 'Предпросмотр охвата' }))
  expect(await screen.findByText(/Готовы: 1/)).toBeTruthy()
  expect(vi.mocked(request).mock.calls.some(([, o]) => o?.method === 'PUT')).toBe(false)
  fireEvent.click(screen.getByLabelText('Включить автоматическое обновление'))
  fireEvent.change(screen.getByLabelText('Одновременных цепочек'), { target: { value: '2' } })
  fireEvent.click(screen.getByRole('button', { name: 'Сохранить политику' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/fleet', expect.objectContaining({ method: 'PUT', body: JSON.stringify({ expected_revision: 4, enabled: true, release_id: 'release', scope: 'all_active', device_ids: [], max_parallel: 2, reason: 'Canary passed' }) })))
})
it('includes devices outside the Windows rollout scope in the preview totals', async () => {
  fixtures()
  render(<SetupFleetPolicy canWrite={false} releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  vi.mocked(request).mockResolvedValueOnce({
    read_only: true,
    counts: { eligible: 6, already_current: 1, waiting: 3, blocked: 24, outside_scope: 19 },
    evaluated_count: 53, available_slots: 0, active_chains: 1, truncated: false, data: [],
  })
  fireEvent.click(screen.getByRole('button', { name: 'Предпросмотр охвата' }))
  const summary = await screen.findByText(/Проверено: 53/)
  expect(summary.textContent).toContain('Вне охвата: 19')
})

it('sends explicitly selected wave and keeps it through preview', async () => {
  fixtures(); render(<SetupFleetPolicy canWrite releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.change(screen.getByLabelText('Охват обновления'), { target: { value: 'selected' } })
  fireEvent.click(screen.getByLabelText('Windows two'))
  fireEvent.click(screen.getByRole('button', { name: 'Предпросмотр охвата' }))
  await waitFor(() => expect(vi.mocked(request)).toHaveBeenCalledWith('/api/admin/setup-updates/fleet/preview', expect.objectContaining({ body: JSON.stringify({ release_id: 'release', scope: 'selected', device_ids: ['two'], max_parallel: 1, page_size: 50 }), method: 'POST' })))
})
it('keeps unqualified fleet disabled and does not offer mutation to read-only users', async () => {
  fixtures(false); const { unmount } = render(<SetupFleetPolicy canWrite releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  expect((screen.getByLabelText('Включить автоматическое обновление') as HTMLInputElement).disabled).toBe(true)
  expect(screen.getByText(/Нет действующей квалификации/)).toBeTruthy()
  unmount(); render(<SetupFleetPolicy canWrite={false} releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  expect(screen.queryByRole('button', { name: 'Сохранить политику' })).toBeNull()
})
it('shows retained evidence without allowing automatic delivery', async () => {
  vi.mocked(request).mockResolvedValue({ data: policy, qualifications: { release: [
    { ...qualification, evidence_issue: 'support_required' },
    { ...qualification, evidence_issue: 'lab_only', evidence_assignment_id: 'lab' },
  ] }, active_chains: 0, decisions: [] })
  render(<SetupFleetPolicy canWrite releases={releases} devices={devices} revision={0} />)
  expect(await screen.findByText(/Требуется подтверждение работы Support Access/)).toBeTruthy()
  expect(screen.getByText(/Квалификация только для лаборатории/)).toBeTruthy()
  expect((screen.getByLabelText('Включить автоматическое обновление') as HTMLInputElement).disabled).toBe(true)
})

it.each([
  ['windows_support_qualification_required', 'свежий отчёт Support Access'],
  ['windows_support_reset_during_setup', 'регистрацию Support Access сбросили вручную'],
])('explains the qualification conflict %s', async (code, message) => {
  fixtures(false)
  const fallback = vi.mocked(request).getMockImplementation()!
  vi.mocked(request).mockImplementation((path, options) => path.endsWith('/qualifications')
    ? Promise.reject(new ApiError(409, 'conflict', code)) : fallback(path, options))
  render(<SetupFleetPolicy canWrite releases={releases} devices={devices} revision={0}
    renderCanary={(_, qualify) => <button onClick={() => void qualify('applied')}>Квалифицировать</button>} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.click(screen.getByRole('button', { name: 'Квалифицировать' }))
  expect(await screen.findByRole('alert')).toHaveProperty('textContent', expect.stringContaining(message))
})
it('retains draft and explains optimistic conflict instead of claiming a save', async () => {
  fixtures(); const implementation = vi.mocked(request).getMockImplementation()!
  vi.mocked(request).mockImplementation((path, options) => options?.method === 'PUT' ? Promise.reject(new ApiError(409, 'conflict')) : implementation(path, options))
  render(<SetupFleetPolicy canWrite releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.change(screen.getByLabelText('Причина политики'), { target: { value: 'Keep my draft' } })
  fireEvent.click(screen.getByRole('button', { name: 'Сохранить политику' }))
  expect(await screen.findByRole('alert')).toHaveProperty('textContent', expect.stringContaining('другим администратором'))
  expect((screen.getByLabelText('Причина политики') as HTMLInputElement).value).toBe('Keep my draft')
})
it('reloads current server revision when discarding a conflicting draft', async () => {
  fixtures(); const implementation = vi.mocked(request).getMockImplementation()!
  let conflict = false
  vi.mocked(request).mockImplementation((path, options) => {
    if (options?.method === 'PUT') { conflict = true; return Promise.reject(new ApiError(409, 'conflict')) }
    if (conflict) return Promise.resolve({ data: { ...policy, revision: 5, reason: 'Other administrator choice' }, qualifications: { release: [] }, active_chains: 0, decisions: [] })
    return implementation(path, options)
  })
  render(<SetupFleetPolicy canWrite releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.change(screen.getByLabelText('Причина политики'), { target: { value: 'My stale draft' } })
  fireEvent.click(screen.getByRole('button', { name: 'Сохранить политику' }))
  await screen.findByRole('alert')
  fireEvent.click(screen.getByRole('button', { name: 'Сбросить изменения' }))
  await waitFor(() => expect((screen.getByLabelText('Причина политики') as HTMLInputElement).value).toBe('Other administrator choice'))
  expect(screen.getByText(/Версия политики: 5/)).toBeTruthy()
})

it('clears the previous coverage preview when the draft target changes', async () => {
  fixtures()
  render(<SetupFleetPolicy canWrite releases={[...releases, { id: 'next', version: '3.2.165', artifact_name: 'Setup165.exe' }]} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.click(screen.getByRole('button', { name: 'Предпросмотр охвата' }))
  await screen.findByText(/Готовы: 1/)
  fireEvent.change(screen.getByLabelText('Целевой полный Setup'), { target: { value: 'next' } })
  expect(screen.queryByText(/Готовы: 1/)).toBeNull()
})

it('invalidates preview when a refreshed persisted policy changes the clean target', async () => {
  fixtures()
  const implementation = vi.mocked(request).getMockImplementation()!
  let finish: (value: unknown) => void = () => {}
  let refreshed = false
  vi.mocked(request).mockImplementation((path, options) => {
    if (path.endsWith('/preview')) return new Promise(resolve => { finish = resolve })
    if (refreshed) return Promise.resolve({ data: { ...policy, revision: 5, release_id: 'next' }, qualifications: {}, active_chains: 0, decisions: [] })
    return implementation(path, options)
  })
  const props = { canWrite: true, releases: [...releases, { id: 'next', version: '3.2.165', artifact_name: 'Setup165.exe' }], devices }
  const { rerender } = render(<SetupFleetPolicy {...props} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.click(screen.getByRole('button', { name: 'Предпросмотр охвата' }))
  refreshed = true
  rerender(<SetupFleetPolicy {...props} revision={1} />)
  await screen.findByText(/Версия политики: 5/)
  finish({ read_only: true, counts: { eligible: 99 }, active_chains: 0, available_slots: 1, evaluated_count: 99, truncated: false, data: [] })
  await waitFor(() => expect((screen.getByRole('button', { name: 'Предпросмотр охвата' }) as HTMLButtonElement).disabled).toBe(false))
  expect((screen.getByLabelText('Целевой полный Setup') as HTMLSelectElement).value).toBe('next')
  expect(screen.queryByText(/Готовы: 99/)).toBeNull()
})

it('does not submit a policy form from a read-only view', async () => {
  fixtures()
  render(<SetupFleetPolicy canWrite={false} releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  fireEvent.submit(screen.getByLabelText('Охват обновления').closest('form')!)
  expect(vi.mocked(request).mock.calls.some(([, options]) => options?.method === 'PUT')).toBe(false)
})

it('renders exact per-source hashes and keeps legacy or expired proof ineligible', async () => {
  const legacy = { source_foundation: '3.2.156', source_core: null, windows_edition: 'Professional', expires_at: qualification.expires_at, evidence_assignment_id: 'legacy' }
  const expired = { ...qualification, expires_at: '2020-01-01T00:00:00Z', evidence_assignment_id: 'expired' }
  const future = { ...qualification, qualified_at: '2098-01-01T05:00:00+05:00', evidence_assignment_id: 'future' }
  const noStart = { ...qualification, qualified_at: null, evidence_assignment_id: 'unknown' }
  const second = { ...qualification, source_core: '3.2.158', source_msi_sha256: 'b'.repeat(64), evidence_assignment_id: 'second' }
  const options = { canWrite: true, releases, devices }
  vi.mocked(request).mockResolvedValue({ data: policy, qualifications: { release: [legacy, expired, future, noStart] }, active_chains: 0, decisions: [] })
  const { rerender } = render(<SetupFleetPolicy {...options} revision={0} />)
  expect(await screen.findByText(/Историческое подтверждение с неполным исходным состоянием/)).toBeTruthy()
  expect(screen.getByText(/Windows Professional · сборка не зафиксирована/)).toBeTruthy()
  const expiredRow = screen.getByText(/Срок квалификации истёк/)
  expect([...expiredRow.querySelectorAll('time')].map(time => time.dateTime)).toEqual([expired.qualified_at, expired.expires_at])
  const futureRow = screen.getByText(/Срок квалификации ещё не начался/)
  expect([...futureRow.querySelectorAll('time')].map(time => time.dateTime)).toEqual([future.qualified_at, future.expires_at])
  expect(screen.getByText(/Дата начала квалификации неизвестна/)).toBeTruthy()
  expect(screen.getByRole('option', { name: /без квалификации для автообновления/ })).toBeTruthy()
  expect((screen.getByLabelText('Включить автоматическое обновление') as HTMLInputElement).disabled).toBe(true)

  vi.mocked(request).mockResolvedValue({ data: policy, qualifications: { release: [qualification, second] }, active_chains: 0, decisions: [] })
  rerender(<SetupFleetPolicy {...options} revision={1} />)
  const firstHash = await waitFor(() => screen.getByText(qualification.source_msi_sha256))
  expect(firstHash.closest('li')?.textContent).toContain('Исходная Foundation 3.2.156 · Core 3.2.157')
  expect(screen.getByText(second.source_msi_sha256).closest('li')?.textContent).toContain('Core 3.2.158')
  expect((screen.getByLabelText('Включить автоматическое обновление') as HTMLInputElement).disabled).toBe(false)
})

it('shows the exact Setup, distinguishes current facts from the prior MSI receipt, and loads the next page', async () => {
  fixtures()
  render(<SetupFleetPolicy canWrite={false} releases={releases} devices={devices} revision={0} />)
  await screen.findByText(/Версия политики: 4/)
  const target = { release_id: 'release', version: '3.2.158', exe_sha256: 'f'.repeat(64) }
  const oldMsi = 'c'.repeat(64)
  const first = { read_only: true, counts: { blocked: 1 }, active_chains: 0, available_slots: 1, evaluated_count: 1, truncated: true, next_after_device_id: 'one', evaluated_at: '2026-11-30T11:01:00Z', target, data: [
    { device_id: 'one', display_name: 'Shared card name', hostname: 'source-one', safe_code: 'source_not_qualified', source_profile: {
      code: 'observer_does_not_report_exact_profile',
      wss: { current: true, foundation_version: '3.2.277', core_version: '3.2.277' },
      setup_hello: { current: true, observer_version: '1.0.13', ready: true },
      native_installation: { state: 'installed', version: '3.2.277', msi_sha256: oldMsi, received_at: '2026-11-30T11:00:00Z' },
    } },
  ] }
  const second = { ...first, next_after_device_id: null, truncated: false, evaluated_at: '2026-11-30T11:02:00Z', data: [
    { device_id: 'two', display_name: 'Shared card name', hostname: 'source-two', safe_code: 'source_not_qualified', source_profile: {
      code: 'current_exact_setup_hello', windows_edition: 'EnterpriseS', windows_build: '26100.9457',
      source_msi_sha256: 'e'.repeat(64), native_installation: null,
    } },
  ] }
  vi.mocked(request).mockResolvedValueOnce(first).mockResolvedValueOnce(second)
  fireEvent.click(screen.getByRole('button', { name: 'Предпросмотр охвата' }))
  expect(await screen.findByText(target.exe_sha256)).toBeTruthy()
  expect(screen.getByText('Shared card name').closest('li')?.textContent).toContain('source-one')
  expect(screen.getByText('one').parentElement?.textContent).toContain('UUID')
  expect(screen.getByText(/Снимок проверки/).querySelector('time')?.dateTime).toBe(first.evaluated_at)
  expect(screen.getByText(/Observer не передаёт точную редакцию/)).toBeTruthy()
  expect(screen.getByText(oldMsi).parentElement?.textContent).toContain('Историческая квитанция')
  expect(screen.getByText(/SHA-256 исходной MSI не зафиксирован/)).toBeTruthy()
  fireEvent.click(screen.getByRole('button', { name: 'Следующая страница' }))

  expect(await screen.findByText(/Windows EnterpriseS.*26100.9457/)).toBeTruthy()
  expect(screen.getByText('e'.repeat(64))).toBeTruthy()
  expect(screen.queryByText(oldMsi)).toBeNull()
  expect(screen.getByText(/Страница 2/)).toBeTruthy()
  expect(screen.getByText('Shared card name').closest('li')?.textContent).toContain('source-two')
  expect(screen.getByText('two').parentElement?.textContent).toContain('UUID')
  expect(screen.getByText(/Снимок проверки/).querySelector('time')?.dateTime).toBe(second.evaluated_at)
  expect(screen.getByRole('button', { name: 'Первая страница' })).toBeTruthy()
  const calls = vi.mocked(request).mock.calls.filter(([path]) => path.endsWith('/preview'))
  expect(calls.map(([, options]) => JSON.parse(String(options?.body)))).toEqual([
    { release_id: 'release', scope: 'all_active', device_ids: [], max_parallel: 1, page_size: 50 },
    { release_id: 'release', scope: 'all_active', device_ids: [], max_parallel: 1, page_size: 50, after_device_id: 'one' },
  ])
})
