import type { EngineInterface } from 'claude-code'

import type { Settings } from './config'
import { redact } from './guard'

export type Entry = {
  time: number
  session: string
  tool: string
  decision: 'allow' | 'deny'
  rule?: string
  summary: string
}

export const SUMMARY_MAX = 300

/** One line, secrets masked, bounded. What the log keeps of a command or path. */
export function summarize(text: string): string {
  const one = redact(text).replace(/\r?\n/g, '\\n')
  return one.length > SUMMARY_MAX ? `${one.slice(0, SUMMARY_MAX)}...` : one
}

type Fs = Pick<EngineInterface['fs'], 'read' | 'write' | 'exists'>
type Store = Pick<EngineInterface['store'], 'get' | 'set'>
type Io = { fs: Fs; store: Store }

function parseLines(text: string): Entry[] {
  const out: Entry[] = []
  for (const line of text.split('\n')) {
    if (line.trim() === '') continue
    try {
      out.push(JSON.parse(line) as Entry)
    } catch {
      // A damaged line is skipped, never fatal.
    }
  }
  return out
}

async function readFile(io: Io, path: string): Promise<string> {
  if (!(await io.fs.exists(path))) return ''
  const text = await io.fs.read(path)
  return typeof text === 'string' ? text : ''
}

export async function readEntries(io: Io, cfg: Settings): Promise<Entry[]> {
  if (cfg.auditFile !== '') return parseLines(await readFile(io, cfg.auditFile))
  const v = await io.store.get(cfg.auditKey)
  return Array.isArray(v) ? (v as Entry[]) : []
}

/** Appends one entry and trims to the cap; in file mode the overflow rotates into `<file>.1`. */
export async function appendEntry(io: Io, cfg: Settings, entry: Entry): Promise<void> {
  if (cfg.auditFile === '') {
    const all = [...(await readEntries(io, cfg)), entry]
    await io.store.set(cfg.auditKey, all.slice(-cfg.maxEntries))
    return
  }
  const lines = (await readFile(io, cfg.auditFile)).split('\n').filter(l => l.trim() !== '')
  lines.push(JSON.stringify(entry))
  if (lines.length > cfg.maxEntries) {
    const dropped = lines.slice(0, lines.length - cfg.maxEntries)
    const rotated = `${cfg.auditFile}.1`
    const older = (await readFile(io, rotated)).split('\n').filter(l => l.trim() !== '')
    await io.fs.write(rotated, `${[...older, ...dropped].slice(-cfg.maxEntries).join('\n')}\n`)
  }
  await io.fs.write(cfg.auditFile, `${lines.slice(-cfg.maxEntries).join('\n')}\n`)
}

export function parseCount(args: string, fallback = 10, max = 200): number {
  const n = Number.parseInt(args.trim().split(/\s+/)[0] ?? '', 10)
  return Number.isFinite(n) && n >= 1 ? Math.min(n, max) : fallback
}

export function formatEntry(e: Entry): string {
  const when = new Date(e.time).toISOString().replace('T', ' ').slice(0, 19)
  const verdict = e.decision === 'deny' ? 'DENY ' : 'allow'
  const rule = e.rule === undefined ? '' : ` [${e.rule}]`
  return `${when}Z ${verdict} ${e.tool}${rule} ${e.session.slice(0, 8)} ${e.summary}`
}

export function formatAudit(entries: readonly Entry[], n: number, counts: { allowed: number; denied: number }): string {
  const head = `tool-guard audit: ${entries.length === 0 ? 'no entries yet' : `last ${Math.min(n, entries.length)} of ${entries.length}`} (this session: ${counts.allowed} allowed, ${counts.denied} denied)`
  return [head, ...entries.slice(-n).map(formatEntry)].join('\n')
}
