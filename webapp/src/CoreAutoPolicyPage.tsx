import { useEffect, useState } from 'react'
import { ApiError, request } from './api'

type Build = { id: string; platform: string; channel: string; version: string; build_identifier: string; artifact_name: string }
type Policy = {
  platform: string; build_id: string; version: string; channel: string; revision: number
  enabled: boolean; stage: string; max_parallel: number; canary_id: string; checked_at: string | null
}
type Device = { id: string; display_name: string; device_identifier: string; online: boolean }
type Props = {
  canWrite: boolean; revision: number; builds: Build[]; offset: number; total: number
  onChanged(): void; onPilot(id: string): void; onPage(offset: number): void
}

const path = '/api/admin/updates/automatic'
const names: Record<string, string> = { windows_amd64: 'Windows', linux_amd64: 'Альт (RPM)' }
const stages: Record<string, string> = {
  pilot: 'Пилотная установка', pilot_paused: 'Пилот приостановлен',
  stabilizing: 'Ожидаем 3 минуты стабильной связи с новой версией',
  scanning: 'Проверяем совместимость устройств', watching: 'Ожидаем подходящие устройства',
  rolling: 'Назначено обновление', busy: 'Все места заняты', paused: 'Приостановлено оператором',
  failure: 'Назначения остановлены. Проверьте ошибку, отмену или откат в истории.',
  pilot_changed: 'Пилот изменился. Проверьте новое развёртывание.',
  pilot_failed: 'Пилот не прошёл. Проверьте отчёт перед следующим запуском.',
}
const blockers: Record<string, string> = {
  core_setup_only: 'Эта служебная сборка предназначена для подготовки полного Setup.',
  core_artifact_unavailable: 'Проверьте адрес, размер и контрольную сумму файла сборки на сервере.',
  core_canary_not_successful: 'Выберите пилотное устройство. У этой сборки нет действующего или успешного пилота.',
  core_pilot_unavailable: 'Нужен доступный агент с активным подключением, без предыдущей попытки и других назначений.',
  core_target_foundation_unknown: 'Агент не сообщил версию Foundation.',
  core_target_foundation_too_old: 'Для пилота требуется более новая версия Foundation.',
  core_target_requires_newer_build: 'Установленная версия новее выбранной.',
}

function errorMessage(error: unknown) {
  if (error instanceof ApiError && error.status === 409) {
    return blockers[error.code ?? ''] ?? 'Проверьте текущую политику, активные назначения и пилот. Обновите страницу.'
  }
  return error instanceof Error ? error.message : 'Не удалось получить состояние политики'
}

function supported(build: Build) {
  return build.platform === 'windows_amd64' ? build.artifact_name.endsWith('.zip')
    : build.platform === 'linux_amd64' && build.channel === 'canary' && build.artifact_name.endsWith('.tar.gz')
}

export function CoreAutoPolicyPage({ canWrite, builds, offset, total, onPage, onPilot, revision, onChanged }: Props) {
  const [policies, setPolicies] = useState<Policy[] | null>(null)
  const [buildId, setBuildId] = useState('')
  const [limit, setLimit] = useState(1)
  const [pilot, setPilot] = useState('')
  const [search, setSearch] = useState('')
  const [devices, setDevices] = useState<Device[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const build = builds.find(item => item.id === buildId)

  useEffect(() => {
    let active = true
    setError('')
    request<{ data: Policy[] }>(path).then(value => {
      if (active) setPolicies(value.data)
    }).catch(reason => { if (active) { setPolicies(null); setError(errorMessage(reason)) } })
    return () => { active = false }
  }, [revision])

  useEffect(() => {
    if (!build) return
    let active = true
    const platform = build.platform === 'windows_amd64' ? 'windows' : 'linux'
    const query = new URLSearchParams({ limit: '100', platform, search })
    request<{ data: Device[] }>('/api/admin/console/devices?' + query)
      .then(value => { if (active) setDevices(value.data.filter(device => device.online)) })
      .catch(reason => { if (active) setError(errorMessage(reason)) })
    return () => { active = false }
  }, [build, search])

  function selectBuild(id: string) {
    setBuildId(id); setPilot(''); setSearch(''); setDevices([]); setError('')
  }

  async function save(target: Build | Policy, enabled: boolean) {
    const configure = 'id' in target
    const previous = policies?.find(item => item.platform === target.platform)
    const max = configure ? limit : target.max_parallel
    const chosen = configure && devices.find(device => device.id === pilot)
    const action = enabled
      ? 'Обновлять все совместимые устройства, включая новые подключения? Одновременно до ' + max + '.'
      : 'Остановить новые назначения? Выданные задания продолжат выполняться.'
    const pilotText = chosen ? '\nПилот — ' + chosen.display_name + ' · ' + chosen.device_identifier : ''
    if (!window.confirm(names[target.platform] + ' · ' + target.version + ' · ' + target.channel + pilotText + '\n' + action)) return
    setBusy(true); setError('')
    try {
      await request(path, { method: 'POST', body: JSON.stringify({
        platform: target.platform, build_id: configure ? target.id : target.build_id,
        expected_revision: previous?.revision ?? 0, enabled, max_parallel: max,
        pilot_device_id: chosen ? chosen.id : null,
      }) })
      setPolicies(null); selectBuild(''); onChanged()
    } catch (reason) { setError(errorMessage(reason)) }
    finally { setBusy(false) }
  }

  return <section className="panel full-setup-page" aria-label="Автообновление Core">
    <h2>Автообновление Core</h2>
    <p>После пилота сервер назначает версию всем совместимым агентам при подключении. Ошибка установки, откат или отмена останавливают новые назначения.</p>
    {error && <p className="error" role="alert">{error}</p>}
    {policies && Object.entries(names).map(([platform, name]) => {
      const current = policies.find(item => item.platform === platform)
      return <article className="panel setup-fleet-policy" key={platform}>
        <h3>{name} · {current ? current.version + ' · ' + current.channel : 'Вручную'}</h3>
        {current && <>
          <p>{stages[current.stage] ?? current.stage} · Лимит {current.max_parallel}</p>
          {current.checked_at && <p className="muted">Последняя проверка {new Date(current.checked_at).toLocaleString('ru-RU')}</p>}
          <div className="row-actions">
            <button onClick={() => onPilot(current.canary_id)}>Открыть пилот</button>
            {canWrite && <button disabled={busy} onClick={() => void save(current, !current.enabled)}>
              {current.enabled ? 'Приостановить назначения' : 'Возобновить назначения'}
            </button>}
          </div>
        </>}
      </article>
    })}
    {canWrite && policies && <form className="form-grid" onSubmit={event => {
      event.preventDefault()
      if (build) void save(build, true)
    }}>
      <label>Целевая сборка<select required value={buildId} onChange={event => selectBuild(event.target.value)}>
        <option value="">Выберите версию</option>
        {builds.filter(supported).map(item => <option key={item.id} value={item.id}>
          {names[item.platform]} · {item.version} · {item.channel} · {item.build_identifier}
        </option>)}
      </select></label>
      <label>Одновременных обновлений<select value={limit} onChange={event => setLimit(Number(event.target.value))}>
        {[1, 2, 3, 4, 5].map(n => <option key={n}>{n}</option>)}
      </select></label>
      {total > 50 && <div className="action-row">
        <button type="button" disabled={!offset} onClick={() => { selectBuild(''); onPage(offset - 50) }}>Назад</button>
        <button type="button" disabled={offset + 50 >= total} onClick={() => { selectBuild(''); onPage(offset + 50) }}>Далее</button>
      </div>}
      {build && <>
        <label>Поиск по имени<input type="search" value={search} onChange={event => {
          setSearch(event.target.value); setDevices([]); setPilot('')
        }} /></label>
        <label>Пилотное устройство<select value={pilot} onChange={event => setPilot(event.target.value)}>
          <option value="">Использовать существующий пилот</option>
          {devices.map(device => <option key={device.id} value={device.id}>{device.display_name} · {device.device_identifier}</option>)}
        </select></label>
        <p>Если пилота ещё нет, укажите одно устройство. Массовое обновление начнётся после успешного отчёта и трёх минут стабильной связи с новой версией.</p>
        {build.platform === 'linux_amd64' && <p>Для Альт требуется локальное разрешение на эту сборку на каждом устройстве.</p>}
      </>}
      <div><button type="submit" className="primary" disabled={!build || busy}>Включить автообновление</button></div>
    </form>}
  </section>
}
