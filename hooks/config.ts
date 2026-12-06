import type { PluginOptions } from 'claude-code'

import { ALL_RULES, toList } from './guard'

export type Settings = {
  rules: ReadonlySet<string>
  allow: string[]
  protectedPaths: string[]
  auditFile: string
  auditKey: string
  maxEntries: number
  statusLine: boolean
}

export const DEFAULT_PROTECTED = '~/.*;~/.*/**;.env;.env.*;.ssh/**;.git/hooks/**'

/** Turns the manifest's `userConfig` values into typed settings, with the documented defaults. */
export function parseSettings(options: PluginOptions): Settings {
  const rules = toList(options['rules'] ?? ALL_RULES.join(','), /[,\s]+/)
  const max = Number(options['maxEntries'] ?? 500)
  const key = String(options['auditKey'] ?? 'audit').trim()
  return {
    rules: new Set(rules),
    allow: toList(options['allow'] ?? '', /;|\n/),
    protectedPaths: toList(options['protectedPaths'] ?? DEFAULT_PROTECTED, /;|\n/),
    auditFile: String(options['auditFile'] ?? '').trim(),
    auditKey: key === '' ? 'audit' : key,
    maxEntries: Number.isFinite(max) && max >= 1 ? Math.floor(max) : 500,
    statusLine: options['statusLine'] !== false,
  }
}
