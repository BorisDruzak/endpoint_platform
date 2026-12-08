import { useEffect, useState, type FormEvent } from 'react'
import { request } from './api'
import { SetupReleaseRegistration } from './SetupReleaseRegistration'
import { SetupFleetPolicy, SetupSourceDetails, hasExactSetupSource, windowsProfileLabel, setupStartBlockReasons, type WindowsProfile, type SetupSource } from './SetupFleetPolicy'

type Release = { id: string; version: string; artifact_name: string }
type Device = { id: string; display_name: string; hostname?: string | null }
type DeviceSelection = { id: string; label?: string }

function deviceLabel(device: Device) {
  return device.hostname ? [device.hostname, device.display_name].join(' · ') : device.display_name
}
type Client = WindowsProfile & { client_version: string; core_version: string | null; foundation_version: string | null; ready: boolean; safe_code?: string | null; last_seen_at: string }
type Soak = {
  sensor_count: number
  sensor_cpu_percent_max: number
  duration_seconds: number
  services_stable?: boolean
  companions_stable?: boolean
  connected?: boolean
}
type Job = WindowsProfile & {
  id: string
  release_id: string
  status: string
  reason: string
  safe_code?: string | null
  updated_at: string
  finished_at?: string | null
  source_foundation_version?: string | null
  source_core_version?: string | null
  source_msi_sha256?: string | null
  last_report?: { phase?: string; proof?: { exit_code?: number | null; soak?: Soak | null } | null } | null
}
type State = {
  client: Client | null
  data: Job[]
  support_setup?: { installed: boolean; error_code?: string | null; reason: string | null; observed_at: string } | null
  observer_tls?: { client_version: string; safe_code: string; observed_at: string } | null
}
const observerTlsReasons: Record<string, string> = {
  default_os_tls_required: 'Setup Observer не смог включить штатную проверку TLS Windows.',
  endpoint_tls_trust_failed: 'Setup Observer не подтвердил сертификат сервера.',
  endpoint_tls_handshake_failed: 'Setup Observer не смог согласовать защищённое соединение с сервером.',
}
const supportServicingReasons: Record<string, string> = {
  worker_lock_missing: 'Отсутствует блокировка прежнего процесса обслуживания OpenSSH.',
  worker_lock_held: 'Блокировка процесса обслуживания OpenSSH ещё удерживается.',
  worker_completion_missing: 'Отсутствует квитанция завершения обслуживания OpenSSH.',
  servicing_host_not_settled: 'Текущее состояние обслуживания Windows или границы доступа OpenSSH требует проверки.',
  servicing_boot_unverified: 'Не удалось подтвердить загрузку Windows после обслуживания OpenSSH.',
  servicing_reboot_not_observed: 'После прерванного обслуживания OpenSSH более поздняя загрузка Windows не подтверждена.',
  servicing_capabilities_unexpected: 'Состояние компонентов OpenSSH не допускает штатное восстановление.',
}
const supportSetupErrors: Record<string, string> = {
  support_dependency_recovery_required: 'Для Support требуется восстановление OpenSSH.',
  support_dependency_reboot_required: 'Для установки Support требуется перезагрузка Windows.',
  support_registration_conflict: 'Обнаружен конфликт при регистрации Support на сервере.',
  support_service_not_ready: 'Служба Support не подтвердила готовность после запуска.',
}
const labels: Record<string, string> = { recovering_client: 'Восстановление клиента обновления', recovering_source: 'Возврат исходной версии Core', recovery_required: 'Требуется восстановление', preparing_client: 'Подготовка клиента', restoring_core: 'Подготовка полного Setup', assigned: 'Назначено', downloading: 'Загрузка', verified: 'Проверено перед установкой', installing: 'Установка', verifying: 'Проверка после перезапуска', applied: 'Установлено и проверено', already_current: 'Уже установлено', blocked: 'Требуется разбор', failed: 'Ошибка', cancelled: 'Отменено', rolled_back: 'Выполнен откат' }
const cancellable = ['preparing_client', 'restoring_core', 'assigned', 'downloading', 'verified']
const active = [...cancellable, 'recovering_client', 'recovering_source', 'installing', 'verifying', 'recovery_required']

function qualificationSource(job: Job): SetupSource {
  return {
    source_foundation: job.source_foundation_version,
    source_core: job.source_core_version,
    source_msi_sha256: job.source_msi_sha256,
    windows_edition: job.windows_edition,
    windows_build: job.windows_build,
  }
}

function hasRecentNativeEvidence(job: Job, now: number) {
  const age = now - Date.parse(job.finished_at ?? '')
  const report = job.last_report
  const soak = report?.proof?.soak
  return age >= 0 && age <= 86_400_000 && report?.phase === 'applied'
    && report.proof?.exit_code === 0 && Boolean(soak && soak.sensor_count > 0 && soak.duration_seconds >= 180
      && soak.services_stable === true && soak.companions_stable === true && soak.connected === true)
}

export function FullSetupPage({ canWrite, initialDevice = '', revision }: { canWrite: boolean; initialDevice?: string; revision: number }) {
  const [releases, setReleases] = useState<Release[]>([])
  const [releaseRefresh, setReleaseRefresh] = useState(0)
  const [devices, setDevices] = useState<Device[]>([])
  const [selection, setSelection] = useState<DeviceSelection>({ id: initialDevice })
  const device = selection.id
  const selectionIsListed = devices.some(item => item.id === device)
  const [reason, setReason] = useState('')
  const [search, setSearch] = useState('')
  const [state, setState] = useState<State | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [refresh, setRefresh] = useState(0)
  useEffect(() => {
    let mounted = true
    request<{ data: Release[] }>('/api/admin/setup-updates/releases')
      .then(result => { if (mounted) setReleases(result.data) })
      .catch(e => { if (mounted) setError(e.message) })
    return () => { mounted = false }
  }, [revision, releaseRefresh])
  useEffect(() => {
    let mounted = true
    request<{ data: Device[] }>(`/api/admin/console/devices?${new URLSearchParams({ limit: '100', platform: 'windows', search })}`)
      .then(d => {
        if (!mounted) return
        setDevices(d.data)
        setSelection(current => {
          const match = d.data.find(item => item.id === current.id)
          return match ? { id: match.id, label: deviceLabel(match) } : current
        })
      })
      .catch(e => { if (mounted) setError(e.message) })
    return () => { mounted = false }
  }, [search, revision])
  useEffect(() => {
    if (!device) return
    let mounted = true
    let timer: ReturnType<typeof setTimeout>
    setState(null)
    async function poll() {
      try { const result = await request<State>(`/api/admin/setup-updates/devices/${device}`); if (mounted) setState(result) }
      catch (e) { if (mounted) setError(e instanceof Error ? e.message : 'Не удалось получить состояние') }
      finally { if (mounted) timer = setTimeout(poll, 10_000) }
    }
    void poll()
    return () => { mounted = false; clearTimeout(timer) }
  }, [device, revision, refresh])
  async function assign(event: FormEvent, release: string) {
    event.preventDefault(); if (!canWrite || busy || !release || !device || !reason.trim()) return
    setBusy(true); setError('')
    try { await request('/api/admin/setup-updates/assignments', { method: 'POST', body: JSON.stringify({ release_id: release, device_id: device, reason: reason.trim() }) }); setRefresh(v => v + 1) }
    catch (e) { setError(e instanceof Error ? e.message : 'Не удалось назначить обновление') }
    finally { setBusy(false) }
  }
  async function cancel(job: Job) {
    setBusy(true); setError('')
    try { await request(`/api/admin/setup-updates/assignments/${job.id}/cancel`, { method: 'POST' }); setRefresh(v => v + 1) }
    catch (e) { setError(e instanceof Error ? e.message : 'Не удалось отменить задание') }
    finally { setBusy(false) }
  }
  const now = Date.now()
  const clientAge = state?.client ? now - Date.parse(state.client.last_seen_at) : Infinity
  const fresh = clientAge <= 600_000
  const profileFresh = clientAge >= -30_000 && clientAge <= 150_000
  const deviceLabelCounts = new Map<string, number>()
  const deviceOptions = devices.map(item => {
    const label = deviceLabel(item)
    const labelKey = label.trim().replace(/\s+/g, ' ').toLowerCase()
    deviceLabelCounts.set(labelKey, (deviceLabelCounts.get(labelKey) ?? 0) + 1)
    return { id: item.id, label, labelKey }
  })

  return <section className="panel full-setup-page" aria-label="Обновление полным Setup">
    <h2>Полный Setup Windows</h2><p className="muted">Установка и проверка выполняются автоматически на выбранном устройстве. Существующие учётные данные и регистрация сохраняются.</p>
    {canWrite && <SetupReleaseRegistration onRegistered={() => setReleaseRefresh(value => value + 1)} />}
    <SetupFleetPolicy canWrite={canWrite} releases={releases} devices={devices} revision={revision} renderCanary={(release, qualify, policyBusy, pinTarget) => <>
    <h4>2. Проверьте выпуск на одном устройстве</h4>
    {error && <p role="alert" className="error">{error}</p>}
    <p className="muted">Ручной пилот позволяет проверить устройство с новым профилем Windows.</p>
    <form className="form-grid" onSubmit={event => void assign(event, release)}>
      <label>Поиск устройства<input value={search} onChange={e => { pinTarget(); setSearch(e.target.value) }} /></label>
      <label>Устройство<select value={device} onChange={e => {
        pinTarget()
        const match = devices.find(item => item.id === e.target.value)
        if (match) setSelection({ id: match.id, label: deviceLabel(match) })
        else if (!e.target.value) setSelection({ id: '' })
        setState(null)
      }}>
        <option value="">Выберите Windows-устройство</option>
        {deviceOptions.map(({ id, label, labelKey }) => <option key={id} value={id}>
          {(deviceLabelCounts.get(labelKey) ?? 0) > 1 ? label + ' · ' + id : label}
        </option>)}
        {device && !selectionIsListed && <option value={device}>{selection.label ?? device} · вне результатов поиска</option>}
      </select></label>
      {device && <p className="muted">UUID устройства <code>{device}</code></p>}
      {device && !state && <p aria-live="polite">Получение состояния…</p>}
      {state?.client && <p className="muted">{profileFresh ? windowsProfileLabel(state.client) ?? 'Клиент не сообщил профиль Windows' : 'Ожидаются свежие данные о профиле Windows'}</p>}
      {state && <p aria-live="polite">{state.client ? `Core ${state.client.core_version ?? 'неизвестен'} · Foundation ${state.client.foundation_version ?? 'неизвестен'} · ${fresh ? state.client.ready ? 'клиент готов' : 'клиент ожидает завершения текущей операции' : 'нет свежего ответа клиента'}` : 'Клиент будет подготовлен автоматически, если исходная версия поддерживается.'}</p>}
      {state?.client?.safe_code === 'local_native_outcome_unconfirmed' && <p role="status">
        Локальная установка Setup требует внимания. Результат MSI не подтверждён.
        {' '}Последнее наблюдение <time dateTime={state.client.last_seen_at}>{new Date(state.client.last_seen_at).toLocaleString('ru-RU')}</time>.
      </p>}
      {state?.observer_tls && <p role="status">
        {observerTlsReasons[state.observer_tls.safe_code] ?? 'Setup Observer сообщил об ошибке TLS.'}
        {' '}Версия {state.observer_tls.client_version}. Наблюдение от <time dateTime={state.observer_tls.observed_at}>{new Date(state.observer_tls.observed_at).toLocaleString('ru-RU')}</time>.
      </p>}
      {state?.support_setup?.installed === false && <p role="status">
        {supportServicingReasons[state.support_setup.reason ?? '']
          ?? supportSetupErrors[state.support_setup.error_code ?? 'support_dependency_recovery_required']
          ?? 'Windows Setup не активировал Support.'}
        {state.support_setup.error_code && <> Код <code>{state.support_setup.error_code}</code>.</>}
        {' '}Квитанция Setup от <time dateTime={state.support_setup.observed_at}>{new Date(state.support_setup.observed_at).toLocaleString('ru-RU')}</time>.
      </p>}
      {canWrite && <><label>Причина<input required maxLength={256} value={reason} onChange={e => { pinTarget(); setReason(e.target.value) }} /></label><div><button className="primary" disabled={busy || !state || !device || !release || !reason.trim() || state.data.some(j => active.includes(j.status))}>Обновить полным Setup</button></div></>}
    </form>
    {state?.data.map(job => <article className="panel" key={job.id}><h3>{labels[job.status] ?? job.status} · {releases.find(r => r.id === job.release_id)?.version ?? 'Setup'}</h3><p>{job.reason}</p><p className="muted">{new Date(job.updated_at).toLocaleString('ru-RU')}</p>{job.last_report?.proof?.soak && <p>Проверка {Math.round(job.last_report.proof.soak.duration_seconds)} с · {job.last_report.proof.soak.sensor_count > 0 ? `CPU датчика, максимум ${job.last_report.proof.soak.sensor_cpu_percent_max}% · датчиков: ${job.last_report.proof.soak.sensor_count}` : 'Датчик не наблюдался; CPU и пользовательская телеметрия не проверены'}</p>}{job.safe_code && (job.safe_code === 'windows_profile_source_missing' || ['failed', 'blocked', 'rolled_back', 'recovery_required'].includes(job.status)) && <p>{setupStartBlockReasons[job.safe_code] ?? `Код диагностики: ${job.safe_code}`}</p>}{canWrite && cancellable.includes(job.status) && <><button disabled={busy} onClick={() => void cancel(job)}>Отменить следующие этапы</button><p className="muted">Уже начатый этап подготовки Core может завершиться.</p></>}</article>)}
    {state && state.data.length === 0 && <p className="empty-text">Обновления полным Setup ещё не назначены.</p>}
    <h4>3. Квалифицируйте фактический результат</h4>
    <p className="muted">Сервер проверит принятие точного выпуска, исходные Foundation, Core и хеш MSI, профиль Windows до и после установки, 180 секунд наблюдения, свежее подключение и датчик пользователя. Квалификация не включает политику.</p>
    {release && state?.data.filter(job => job.release_id === release && job.status === 'applied').map(job => {
      const source = qualificationSource(job)
      const exact = hasExactSetupSource(source)
      const native = hasRecentNativeEvidence(job, now)
      return <div className="setup-qualification" key={job.id}>
        <p>Принятый результат · {releases.find(r => r.id === release)?.artifact_name} · {new Date(job.updated_at).toLocaleString('ru-RU')} · операция {job.id}</p>
        <SetupSourceDetails source={source} />
        {!exact && <p className="muted">Для квалификации не хватает сохранённых данных об исходной системе.</p>}
        {exact && !native && <p className="muted">Для квалификации нужен свежий принятый результат с проверкой датчика пользователя.</p>}
        {canWrite && <button type="button" disabled={busy || policyBusy || !exact || !native} onClick={() => void qualify(job.id)}>Квалифицировать этот результат</button>}
      </div>
    })}
    {(!release || !state?.data.some(job => job.release_id === release && job.status === 'applied')) && <p>Для выбранного выпуска на этом устройстве ещё нет принятого результата.</p>}
    </>} />
  </section>
}
