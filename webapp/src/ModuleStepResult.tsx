export type ModuleOperationStep = {
  sequence: number
  capability: string
  status: string
  error_code: string | null
  safe_result: unknown
}

function processFinding(step: ModuleOperationStep) {
  if (step.capability !== 'process.find') return null
  if (step.status === 'failed' || step.status === 'expired') return 'Не удалось установить'

  const result = step.safe_result
  if (typeof result !== 'object' || result === null || !('schema_version' in result)
      || result.schema_version !== 'process_find_result_v1') return null
  if (('status' in result && result.status === 'failed')
      || ('error_code' in result && result.error_code === 'process_find_name_unavailable')) {
    return 'Не удалось установить'
  }
  if (step.status !== 'succeeded' || !('present' in result) || typeof result.present !== 'boolean') return null
  return result.present ? 'Найден' : 'Не найден'
}

export function ModuleStepResult({ step }: Readonly<{ step: ModuleOperationStep }>) {
  const finding = processFinding(step)
  return <>
    {finding && <p>{finding}</p>}
    {step.safe_result != null && <pre className="safe-log">{JSON.stringify(step.safe_result, null, 2)}</pre>}
  </>
}
