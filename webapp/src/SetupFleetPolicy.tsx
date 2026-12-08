import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { ApiError, request } from './api'

type Release = { id: string; version: string; artifact_name: string }
type Device = { id: string; display_name: string; hostname?: string | null }
type Policy = { revision: number; enabled: boolean; release_id: string | null; scope: 'all_active' | 'selected'; device_ids: string[]; max_parallel: number; reason: string; safe_code: string | null }
type Draft = Omit<Policy, 'revision' | 'safe_code'> & { expected_revision: number }
export type WindowsProfile = { windows_edition?: string | null; windows_build?: string | null }
export type SetupSource = WindowsProfile & {
  source_foundation?: string | null
  source_core?: string | null
  source_msi_sha256?: string | null
}
export const setupStartBlockReasons: Record<string, string> = {
  platform_unsupported: 'Windows Setup недоступен для платформы, указанной агентом.',
  setup_legacy_browser_active: 'Setup заблокирован до запуска MSI. Закройте Chrome и Яндекс Браузер во всех сеансах и повторите запуск.',
  setup_legacy_browser_state_unknown: 'Setup заблокирован до запуска MSI. Не удалось проверить состояние браузеров. Повторите предварительную проверку с правами администратора.',
  setup_source_not_supported: 'Клиент отклонил исходное состояние. Для уточнения причины запустите предварительную проверку целевого Setup на устройстве.',
  windows_profile_qualification_changed: 'Setup заблокирован до запуска MSI. Исходное состояние устройства изменилось или его квалификация истекла.',
  windows_profile_source_missing: 'Setup отменён до запуска MSI. У задания отсутствуют сохранённые сведения об исходной системе.',
  setup_observer_destination_conflict: 'Setup заблокирован до запуска MSI. Проверьте содержимое и права доступа к каталогу Setup Observer.',
  setup_observer_archive_invalid: 'Setup заблокирован до запуска MSI. В подписанном пакете повреждён или отсутствует Setup Observer.',
  artifact_file_busy: 'Файл установщика занят другим процессом. Setup остановлен до запуска MSI.',
  artifact_security_blocked: 'Windows сообщила о блокировке файла установщика защитным ПО. Setup остановлен до запуска MSI.',
}
type Qualification = SetupSource & {
  qualified_at?: string | null
  expires_at?: string | null
  evidence_assignment_id: string
  lab_only?: boolean
  evidence_issue?: 'lab_only' | 'support_required' | null
}
type SourceProfile = WindowsProfile & {
  code: string
  source_msi_sha256?: string | null
  wss?: { current: boolean; foundation_version?: string | null; core_version?: string | null } | null
  setup_hello?: { current: boolean; observer_version: string; ready: boolean } | null
  native_installation?: { state: string; version: string; msi_sha256: string; received_at: string } | null
}
type Item = WindowsProfile & { source_profile?: SourceProfile; hostname?: string | null; device_id: string; display_name: string | null; status: string; safe_code: string; job_id?: string | null; policy_revision?: number }
type Status = { data: Policy; qualifications: Record<string, Qualification[]>; active_chains: number; decisions: Item[] }
type Preview = {
  target?: { release_id: string; version: string; exe_sha256: string } | null
  next_after_device_id?: string | null
  evaluated_at?: string
  read_only: boolean; counts: Record<string, number>; active_chains: number; available_slots: number; evaluated_count: number; truncated: boolean; data: Item[] }
export function windowsProfileLabel(profile: WindowsProfile | null | undefined) {
  if (profile?.windows_edition && profile.windows_build) {
    return `Windows ${profile.windows_edition} · сборка ${profile.windows_build}`
  }
  return null
}

export function hasExactSetupSource(source: SetupSource) {
  return Boolean(source.source_foundation?.trim() && source.source_core?.trim()
    && /^[a-f0-9]{64}$/.test(source.source_msi_sha256 ?? '') && windowsProfileLabel(source))
}

function qualificationStatus(qualification: Qualification, now: number) {
  if (qualification.evidence_issue) return qualification.evidence_issue
  if (qualification.lab_only) return 'lab_only'
  if (!hasExactSetupSource(qualification)) return 'incomplete'
  const start = Date.parse(qualification.qualified_at ?? '')
  const end = Date.parse(qualification.expires_at ?? '')
  if (!Number.isFinite(start)) return 'start_unknown'
  if (!Number.isFinite(end)) return 'end_unknown'
  if (end < start) return 'invalid_interval'
  if (start > now) return 'not_started'
  return end < now ? 'expired' : 'active'
}

const qualificationStatusLabels = {
  lab_only: 'Квалификация только для лаборатории',
  support_required: 'Требуется подтверждение работы Support Access',
  incomplete: 'Историческое подтверждение с неполным исходным состоянием',
  start_unknown: 'Дата начала квалификации неизвестна',
  end_unknown: 'Срок квалификации неизвестен',
  invalid_interval: 'Некорректный срок квалификации',
  not_started: 'Срок квалификации ещё не начался',
  expired: 'Срок квалификации истёк',
  active: 'Действующая квалификация',
}

const qualificationConflicts = new Map([
  ['windows_support_qualification_required', 'Для квалификации нужен свежий отчёт Support Access после завершения Setup. Проверьте службу Support Access на устройстве и повторите квалификацию.'],
  ['windows_support_reset_during_setup', 'Во время пилота регистрацию Support Access сбросили вручную. Для квалификации нужен пилот со штатным восстановлением службы.'],
])

function qualificationDate(value?: string | null) {
  if (!value) return null
  const date = new Date(value)
  return Number.isFinite(date.getTime())
    ? <time dateTime={value}>{date.toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' })}</time>
    : null
}

export function SetupSourceDetails({ source }: { source: SetupSource }) {
  return <p>
    Исходная Foundation {source.source_foundation || 'не зафиксирована'} · Core {source.source_core || 'не зафиксирован'}
    {' · '}{windowsProfileLabel(source) ?? `Windows ${source.windows_edition || 'редакция неизвестна'} · сборка ${source.windows_build || 'не зафиксирована'}`}
    {' · '}SHA-256 исходной MSI {source.source_msi_sha256 ? <code>{source.source_msi_sha256}</code> : 'не зафиксирован'}
  </p>
}

const initial: Policy = { revision: 0, enabled: false, release_id: null, scope: 'all_active', device_ids: [], max_parallel: 1, reason: '', safe_code: null }
function draftOf(policy: Policy): Draft {
  return { expected_revision: policy.revision, enabled: policy.enabled, release_id: policy.release_id, scope: policy.scope, device_ids: policy.device_ids, max_parallel: policy.max_parallel, reason: policy.reason }
}
const reasons: Record<string, string> = {
  eligible: 'Готово к обновлению', already_current: 'Целевая или более новая Foundation уже установлена',
  waiting_reconnect: 'Ожидается свежее подключение WSS', platform_unknown: 'Платформа неизвестна; требуется новое подключение',
  waiting_setup_client: 'Ожидается готовый клиент установки', waiting_source_confirmation: 'Ожидается совпадение версий WSS и клиента установки',
  source_unknown: 'Исходная версия неизвестна',
  source_unsupported: 'Исходная версия не поддерживается', source_not_qualified: 'Нет квалификации для сочетания исходных Foundation, Core и MSI',
  windows_profile_unknown: 'Нет свежих данных о редакции и полной сборке Windows',
  windows_profile_not_qualified: 'Редакция и полная сборка Windows требуют отдельного пилота',
  ...setupStartBlockReasons,
  native_recovery_required: 'Неизвестный результат Setup; сохранена блокировка восстановления',
  native_exit_requires_recovery: 'Устройство удерживает слот до завершения восстановления',
  owned_job_missing: 'Запись цепочки отсутствует, требуется проверка устройства',
  previous_attempt_requires_review: 'Предыдущая попытка требует разбора; повтор не запускается',
  active_operation: 'Устройство занято текущей операцией', capacity_full: 'Лимит занят текущими цепочками или удержаниями',
  policy_paused: 'Политика на паузе', fleet_failure_requires_review: 'Новые назначения остановлены после ошибки цепочки',
  canonical_request_rejected: 'Контроллер отклонил подготовку; требуется разбор',
  fleet_request_requires_review: 'Новые назначения остановлены: контроллер отклонил подготовку',
  target_not_product: 'Выберите полный выпуск продукта', outside_scope: 'Вне выбранной группы', chain_requested: 'Цепочка назначена',
}

export function SetupFleetPolicy({ canWrite, releases, devices, revision, renderCanary }: { canWrite: boolean; releases: Release[]; devices: Device[]; revision: number; renderCanary?: (releaseId: string, qualify: (assignmentId: string) => Promise<void>, busy: boolean, pinTarget: () => void) => ReactNode }) {
  const [status, setStatus] = useState<Status | null>(null)
  const [draft, setDraft] = useState<Draft>(() => draftOf(initial))
  const [preview, setPreview] = useState<(Preview & { pageNumber: number }) | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const dirty = useRef(false)
  const generation = useRef(0)
  const loadedRevision = useRef(-1)
  useEffect(() => {
    let mounted = true
    let timer: ReturnType<typeof setTimeout>
    async function poll() {
      try {
        const result = await request<Status>('/api/admin/setup-updates/fleet')
        if (mounted) {
          setStatus(result)
          if (!dirty.current) {
            if (loadedRevision.current !== result.data.revision) {
              generation.current += 1; setPreview(null)
            }
            loadedRevision.current = result.data.revision
            setDraft(draftOf(result.data))
          }
        }
      } catch (e) { if (mounted) setError(e instanceof Error ? e.message : 'Не удалось получить политику') }
      finally { if (mounted) timer = setTimeout(poll, 10_000) }
    }
    void poll()
    return () => { mounted = false; clearTimeout(timer) }
  }, [revision])
  function change(update: Partial<Draft>) {
    generation.current += 1
    dirty.current = true; setDraft(current => ({ ...current, ...update })); setPreview(null); setNotice('')
  }
  const proofs = draft.release_id ? status?.qualifications[draft.release_id] ?? [] : []
  const now = Date.now()
  const qualified = proofs.some(proof => qualificationStatus(proof, now) === 'active')
  const invalid = !draft.release_id || (draft.scope === 'selected' && draft.device_ids.length === 0)
  async function showPreview(afterDeviceId?: string) {
    if (busy || invalid) return
    setBusy(true); setError('')
    const currentGeneration = generation.current
    try {
      const result = await request<Preview>('/api/admin/setup-updates/fleet/preview', {
        method: 'POST',
        body: JSON.stringify({
          release_id: draft.release_id, scope: draft.scope, device_ids: draft.device_ids,
          max_parallel: draft.max_parallel, page_size: 50, after_device_id: afterDeviceId,
        }),
      })
      if (currentGeneration !== generation.current) return
      if (afterDeviceId && (result.target?.release_id !== preview?.target?.release_id
        || result.target?.exe_sha256 !== preview?.target?.exe_sha256)) {
        setPreview(null)
        setError('Целевой Setup изменился во время просмотра. Запустите предпросмотр заново.')
        return
      }
      setPreview({ ...result, pageNumber: afterDeviceId ? (preview?.pageNumber ?? 1) + 1 : 1 })
    }
    catch (e) { if (currentGeneration === generation.current) setError(e instanceof Error ? e.message : 'Не удалось получить предпросмотр') }
    finally { setBusy(false) }
  }
  async function qualify(assignmentId: string) {
    if (!canWrite || !draft.release_id || busy) return
    const currentGeneration = generation.current
    setBusy(true); setError(''); setNotice(''); setPreview(null)
    try {
      await request('/api/admin/setup-updates/fleet/qualifications', { method: 'POST', body: JSON.stringify({ release_id: draft.release_id, evidence_assignment_id: assignmentId }) })
      const result = await request<Status>('/api/admin/setup-updates/fleet')
      setStatus(result)
      if (currentGeneration === generation.current) setNotice('Сервер квалифицировал точный Setup и сохранённое сочетание исходных Foundation, Core, MSI и профиля Windows.')
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setError(qualificationConflicts.get(e.code ?? '') ?? 'Результат не прошёл квалификацию. Проверьте исходные Foundation, Core и MSI, профиль Windows до и после установки, подключение и датчик пользователя.')
      } else setError(e instanceof Error ? e.message : 'Не удалось квалифицировать выпуск')
    }
    finally { setBusy(false) }
  }
  async function save(event: FormEvent) {
    event.preventDefault(); if (!canWrite || busy || (draft.enabled && (invalid || !qualified))) return
    setBusy(true); setError(''); setNotice('')
    try {
      const result = await request<{ data: Policy }>('/api/admin/setup-updates/fleet', { method: 'PUT', body: JSON.stringify({ ...draft, reason: draft.reason.trim() }) })
      generation.current += 1; setPreview(null)
      dirty.current = false; setDraft(draftOf(result.data)); setStatus(current => current ? { ...current, data: result.data } : current)
      setNotice(result.data.enabled ? 'Политика сохранена. Новые цепочки будут назначаться автоматически.' : 'Политика сохранена на паузе. Новые цепочки не назначаются.')
    } catch (e) {
      setError(e instanceof ApiError && e.status === 409 ? 'Политика изменена другим администратором или выпуск больше не квалифицирован. Черновик сохранён; обновите состояние и проверьте настройки.' : e instanceof Error ? e.message : 'Не удалось сохранить политику')
    } finally { setBusy(false) }
  }
  async function reloadDraft() {
    setBusy(true); setError('')
    try {
      const result = await request<Status>('/api/admin/setup-updates/fleet')
      generation.current += 1
      setStatus(result); setDraft(draftOf(result.data)); dirty.current = false; setPreview(null)
      setNotice('Черновик заменён свежим состоянием сервера.')
    } catch (e) { setError(e instanceof Error ? e.message : 'Не удалось обновить состояние') }
    finally { setBusy(false) }
  }
  const selectedMissing = draft.device_ids.filter(id => !devices.some(d => d.id === id))
  const nextPreviewCursor = preview?.next_after_device_id
  const previewTime = qualificationDate(preview?.evaluated_at)
  return <section className="panel setup-fleet-policy" aria-label="Автообновление Windows">
    <h3>Автообновление Windows полным Setup</h3>
    <p className="muted">Автоматическое назначение требует совпадения исходных Foundation, Core, SHA-256 MSI, редакции и полной сборки Windows с действующей квалификацией выбранного Setup. Отключённые устройства дождутся подключения. Уже установленная или более новая Foundation пропускается.</p>
    {error && <p role="alert" className="error">{error}</p>}
    {!status ? <p aria-live="polite">Получение политики…</p> : <>
      <p aria-live="polite">{status.data.enabled ? 'Включено' : 'На паузе'} · Версия политики: {status.data.revision} · Занято цепочек: {status.active_chains}</p>
      {status.data.safe_code && <p role="status">{reasons[status.data.safe_code] ?? status.data.safe_code}</p>}
      <h4>1. Выберите опубликованный полный Setup</h4>
      <p className="muted">Сборка и подпись выполняются по процедуре публикации. Один выбранный артефакт используется для теста и автоматического обновления.</p>
        <label>Целевой полный Setup<select value={draft.release_id ?? ''} disabled={busy} onChange={e => change({ release_id: e.target.value || null, enabled: false })}><option value="">Выберите выпуск</option>{releases.map(r => <option key={r.id} value={r.id}>{r.version} · {r.artifact_name}{status.qualifications[r.id]?.some(proof => qualificationStatus(proof, now) === 'active') ? ' · квалифицирован для отдельных профилей' : ' · без квалификации для автообновления'}</option>)}</select></label>
        {proofs.length > 0 && <ul aria-label="Подтверждения квалификации Windows">{proofs.map(q => {
          const start = qualificationDate(q.qualified_at)
          const end = qualificationDate(q.expires_at)
          return <li key={q.evidence_assignment_id}>
            <SetupSourceDetails source={q} />
            <p className="muted">
              {qualificationStatusLabels[qualificationStatus(q, now)]}
              {start && <> · с {start}</>}
              {end && <> · до {end}</>}
            </p>
          </li>
        })}</ul>}
      {renderCanary?.(draft.release_id ?? '', qualify, busy, () => { dirty.current = true })}
      <form className="form-grid" onSubmit={save}>
        <h4 className="setup-step">4. Проверьте охват и лимит цепочек</h4>
        <label>Охват обновления<select value={draft.scope} disabled={busy} onChange={e => change({ scope: e.target.value as Draft['scope'], device_ids: [] })}><option value="all_active">Все активные Windows-устройства</option><option value="selected">Выбранная группа устройств</option></select></label>
        {draft.scope === 'selected' && <fieldset className="setup-fleet-selection"><legend>Устройства группы ({draft.device_ids.length})</legend><p className="muted">Список использует поиск устройств в шаге 2. Выбор сохраняется при поиске.</p>{devices.map(d => <label key={d.id}><input type="checkbox" checked={draft.device_ids.includes(d.id)} disabled={busy} onChange={e => change({ device_ids: e.target.checked ? [...draft.device_ids, d.id] : draft.device_ids.filter(i => i !== d.id) })} /> {d.hostname ? `${d.hostname} · ${d.display_name}` : d.display_name}</label>)}{selectedMissing.map(id => <label key={id}><input type="checkbox" checked disabled={busy} onChange={() => change({ device_ids: draft.device_ids.filter(i => i !== id) })} /> Выбрано: {id}</label>)}</fieldset>}
        <label>Одновременных цепочек<select value={draft.max_parallel} disabled={!canWrite || busy} onChange={e => change({ max_parallel: Number(e.target.value) })}><option value={1}>1</option><option value={2}>2</option></select></label>
        <p className="muted">Лимит включает полные цепочки Setup с подготовкой Core и удержания восстановления, в том числе ручные назначения Setup. Неизвестный результат установки сохраняет занятый слот.</p>
        {!qualified && <p className="muted">Нет действующей квалификации точного Setup и исходного профиля с работающим датчиком. Для пилота с квалификацией нужен клиент Setup, который передаёт хеш исходной MSI, редакцию и полную сборку Windows. Обновите клиент через подписанный выпуск Core, сохранив исходную Foundation, и выполните пилот выше.</p>}
        <div className="row-actions"><button type="button" disabled={busy || invalid} onClick={() => void showPreview()}>Предпросмотр охвата</button></div>
      {preview && <div aria-live="polite"><p>Предпросмотр без назначений · Проверено: {preview.evaluated_count} · Готовы: {preview.counts.eligible ?? 0} · Уже актуальны: {preview.counts.already_current ?? 0} · Ожидают: {preview.counts.waiting ?? 0} · Заблокированы: {preview.counts.blocked ?? 0} · Вне охвата: {preview.counts.outside_scope ?? 0} · Свободных слотов: {preview.available_slots}</p>{previewTime && <p>Снимок проверки на {previewTime}. Данные относятся к моменту запроса этой страницы.</p>}
        {preview.target && <p>Целевой Setup {preview.target.version} · SHA-256 EXE <code>{preview.target.exe_sha256}</code></p>}
        {(preview.truncated || preview.pageNumber > 1) && <p>Страница {preview.pageNumber}. Показатели относятся к этой странице.</p>}
        <DecisionList items={preview.data} />
        {(preview.pageNumber > 1 || nextPreviewCursor) && <div className="row-actions">
          {preview.pageNumber > 1 && <button type="button" disabled={busy} onClick={() => void showPreview()}>Первая страница</button>}
          {nextPreviewCursor && <button type="button" disabled={busy} onClick={() => void showPreview(nextPreviewCursor)}>Следующая страница</button>}
        </div>}</div>}
        <h4 className="setup-step">5. Сохраните постоянную политику</h4>
        {canWrite && <><label className="checkbox-label"><input type="checkbox" checked={draft.enabled} disabled={busy || (!qualified && !draft.enabled)} onChange={e => change({ enabled: e.target.checked })} /> Включить автоматическое обновление</label><label>Причина политики<input required maxLength={256} value={draft.reason} disabled={busy} onChange={e => change({ reason: e.target.value })} /></label></>}
        <div className="row-actions">{canWrite && <button className="primary" disabled={busy || !draft.reason.trim() || (draft.enabled && (invalid || !qualified))}>Сохранить политику</button>}<button type="button" disabled={busy} onClick={() => void reloadDraft()}>Сбросить изменения</button></div>
      </form>
      <h4>6. Контроль результатов и пауза</h4>
      <p className="muted">Для паузы снимите «Включить автоматическое обновление» и сохраните политику в шаге 5. Пауза останавливает новые назначения. Уже начатые цепочки продолжаются до проверяемого результата; автоматического повтора MSI нет.</p>
      {notice && <p role="status">{notice}</p>}

      {status.decisions.length > 0 && <><h4>Последние решения сервера</h4><DecisionList items={status.decisions} /></>}
    </>}
  </section>
}

const sourceProfileReasons: Record<string, string> = {
  current_exact_setup_hello: 'Исходный профиль подтверждён на момент снимка',
  installation_removed: 'Сервер подтвердил удаление установки',
  platform_unsupported: 'Профиль Windows для этой платформы неприменим',
  windows_wss_not_current: 'Нет свежего подключения Windows по WSS',
  setup_hello_missing: 'Setup Observer ещё не прислал данные',
  setup_hello_stale: 'Данные Setup Observer устарели',
  setup_hello_wss_mismatch: 'Версии Foundation или Core в WSS и Setup Observer расходятся',
  observer_does_not_report_exact_profile: 'Этот Setup Observer не передаёт точную редакцию, полную сборку Windows и SHA-256 MSI',
  exact_windows_edition_or_build_missing: 'Не получена точная редакция или полная сборка Windows',
  source_msi_digest_missing: 'Setup Observer не передал SHA-256 исходной MSI',
}

function PreviewSource({ source }: { source: SourceProfile }) {
  const hello = source.setup_hello
  const wss = source.wss
  const receipt = source.native_installation
  return <>
    <div>{sourceProfileReasons[source.code] ?? source.code}
      {hello && <> · Observer {hello.observer_version} ({hello.current ? (hello.ready ? 'готов' : 'занят') : 'данные устарели'})</>}
    </div>
    {source.code !== 'platform_unsupported' && <>
      {wss?.current && <div>WSS на момент снимка · Foundation {wss.foundation_version ?? 'неизвестна'} · Core {wss.core_version ?? 'неизвестен'}</div>}
      <div>{windowsProfileLabel(source) ?? `Windows ${source.windows_edition ?? 'редакция неизвестна'} · сборка ${source.windows_build ?? 'не зафиксирована'}`}
        {' · '}SHA-256 исходной MSI {source.source_msi_sha256
          ? <code>{source.source_msi_sha256}</code> : 'не зафиксирован'}
      </div>
    </>}
    {receipt && <div className="muted">
      Историческая квитанция {receipt.state === 'removed' ? 'удаления' : 'установки'} {receipt.version} · SHA-256 MSI{' '}
      <code>{receipt.msi_sha256}</code>
      {' · '}{qualificationDate(receipt.received_at)}
    </div>}
  </>
}

function DecisionList({ items }: { items: Item[] }) {
  return <ul className="setup-fleet-decisions">{items.map((item, index) => <li key={`${item.device_id}-${item.policy_revision ?? index}`}>
    <strong>{item.display_name ?? item.device_id}</strong> · {reasons[item.safe_code] ?? item.safe_code}
    {!item.source_profile && windowsProfileLabel(item) && ` · ${windowsProfileLabel(item)}`}
    {item.policy_revision !== undefined && ` · политика ${item.policy_revision}`}
    {item.job_id && <span className="muted"> · операция {item.job_id}</span>}
    {item.source_profile && <>
      <div className="muted">{item.hostname && <>Hostname по инвентаризации: {item.hostname} · </>}UUID <code>{item.device_id}</code></div>
      <PreviewSource source={item.source_profile} />
    </>}
  </li>)}</ul>
}
