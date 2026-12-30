/// <reference lib="webworker" />
import { ingestTexts } from '../parsers'
import type { IngestResult } from '../types'

export interface WorkerRequest {
  files: { name: string; text: string }[]
}

export interface WorkerResponse {
  ok: boolean
  result?: IngestResult
  error?: string
}

self.onmessage = (event: MessageEvent<WorkerRequest>) => {
  try {
    const result = ingestTexts(event.data.files, true)
    const response: WorkerResponse = { ok: true, result }
    self.postMessage(response)
  } catch (err) {
    const response: WorkerResponse = {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    }
    self.postMessage(response)
  }
}
