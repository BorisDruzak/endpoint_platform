import { useEffect, useState, type FormEvent } from 'react'
import { ApiError, request } from './api'

const manifestFields = {
  schema_version: 'Формат манифеста',
  release_identifier: 'Идентификатор выпуска',
  version: 'Версия',
  artifact_name: 'Файл Setup',
  sha256: 'SHA-256 Setup',
  size: 'Размер Setup в байтах',
  source_revision: 'Ревизия исходников',
  msi_sha256: 'SHA-256 MSI',
  tray_sha256: 'SHA-256 приложения в трее',
  sensor_sha256: 'SHA-256 UserSensor',
} as const

type Manifest = { [K in keyof typeof manifestFields]: K extends 'size' ? number : string }
const fields = Object.keys(manifestFields) as (keyof Manifest)[]
const releasePath = '/api/admin/setup-updates/releases/verified'

export function SetupReleaseRegistration({ onRegistered }: { onRegistered: () => void }) {
  const [manifests, setManifests] = useState<Manifest[]>([])
  const [selected, setSelected] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [registered, setRegistered] = useState('')
  const manifest = manifests.find(item => item.release_identifier === selected) ?? manifests[0]

  useEffect(() => {
    let mounted = true
    request<{ data: Manifest[] }>(releasePath)
      .then(result => { if (mounted && Array.isArray(result.data)) setManifests(result.data) })
      .catch(() => { if (mounted) setManifests([]) })
    return () => { mounted = false }
  }, [])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!manifest || busy) return
    setBusy(true)
    setError('')
    setRegistered('')
    const releaseIdentifier = manifest.release_identifier
    try {
      await request(releasePath, { method: 'POST', body: JSON.stringify({ release_identifier: releaseIdentifier }) })
      setRegistered(releaseIdentifier)
      setManifests(items => items.filter(item => item.release_identifier !== releaseIdentifier))
      onRegistered()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setManifests(items => items.filter(item => item.release_identifier !== releaseIdentifier))
        setError('Сервер не подтвердил соответствие выпуску. Обновите страницу и проверьте кандидат.')
      } else {
        setError(e instanceof Error ? e.message : 'Не удалось зарегистрировать выпуск')
      }
    } finally {
      setBusy(false)
    }
  }

  if (!manifest && !registered && !error) return null
  return <details className="panel setup-release-registration">
    <summary>Регистрация выпуска Full Setup</summary>
    {registered && <p role="status">Выпуск {registered} зарегистрирован.</p>}
    {error && <p role="alert" className="error">{error}</p>}
    {manifest && <form onSubmit={event => void submit(event)}>
      {manifests.length > 1 && <label>Проверенный выпуск
        <select value={manifest.release_identifier} disabled={busy} onChange={event => {
          setSelected(event.target.value)
          setError('')
        }}>
          {manifests.map(item => <option key={item.release_identifier} value={item.release_identifier}>
            {item.version} · {item.artifact_name}
          </option>)}
        </select>
      </label>}
      <p className="muted">Сверьте реквизиты проверенного выпуска перед добавлением в каталог Full Setup.</p>
      <dl className="detail-grid" aria-label="Реквизиты выпуска">
        {fields.map(key => <div key={key}>
          <dt>{manifestFields[key]}</dt><dd><code>{manifest[key]}</code></dd>
        </div>)}
      </dl>
      <button type="submit" disabled={busy}>Зарегистрировать выпуск</button>
    </form>}
  </details>
}
