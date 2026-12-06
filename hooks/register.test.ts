import { expect, mock, test } from 'claude-code/testing'
import type { CommandRunArgs, CommandRunResult, On, RenderElement } from 'claude-code'

import { formatAudit, parseCount, summarize } from './audit'
import type { Entry } from './audit'

const SESSION = 'sess-1234567890'

// Stands in for the engine beneath the plugin: where things live, and that a
// tool call "runs". Every call on `$` is answered `{ value }`.
function world(on: On, files: Record<string, string> = {}) {
  on('session.root', () => ({ value: '/work/app' }))
  on('session.cwd', () => ({ value: '/work/app' }))
  on('session.id', () => ({ value: SESSION }))
  on('command.register', () => ({ value: { command: 'audit' } }))
  on('tool.call', () => ({ result: {} }))
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  drawStatusText(on)
  mock.env(on, { HOME: '/home/dev' })
  const clock = mock.clock(on, { now: Date.UTC(2026, 0, 2, 3, 4, 5) })
  const writes: Record<string, string> = {}
  on('fs.exists', (_, e) => ({ value: e.path in files || e.path in writes }))
  on('fs.read', (_, e) => ({ value: writes[e.path] ?? files[e.path] ?? '' }))
  on('fs.write', (_, e) => {
    writes[e.path] = e.text

    return { value: undefined }
  })

  return { clock, writes }
}

// Stands in for the engine's own StatusLine drawing: a Text of the text it is handed.
function drawStatusText(on: On) {
  on('ui.render', { component: 'StatusLine' }, ($, e) => {
    const { Text } = $.ui.resolve(e)

    return h(Text, {}, e.props.text ?? '') as RenderElement
  })
}

type Runner = { command: { run: (input: CommandRunArgs) => Promise<CommandRunResult> } }
const audit = ($: unknown, args?: string) =>
  ($ as Runner).command.run({ command: 'audit', ...(args === undefined ? {} : { args }) })

const start = ($: { session: { start: (a: { cwd: string; surface: 'terminal'; isInteractive: boolean }) => Promise<unknown> } }) =>
  $.session.start({ cwd: '/work/app', surface: 'terminal', isInteractive: true })

test('a risky Bash call is denied with a reason, a safe one runs, both are logged', async ($, on) => {
  mock.store(on)
  world(on)
  await start($)

  const bad = await $.tool.call({ tool: 'Bash', command: 'git   push --force origin main' })
  expect(bad.deny).toContain('tool-guard blocked this (force-push)')
  const good = await $.tool.call({ tool: 'Bash', command: 'git status' })
  expect(good.deny).toBeUndefined()

  const out = await audit($)
  expect(out.text).toContain('1 allowed, 1 denied')
  expect(out.text).toContain('DENY  Bash [force-push]')
  expect(out.text).toContain('allow Bash')
  expect(out.text).toContain('git   push --force origin main')
})

test('Write and Edit to a protected path are denied, to a project file allowed', async ($, on) => {
  mock.store(on)
  world(on)
  await start($)

  const a = await $.tool.call({ tool: 'Write', file_path: '/home/dev/.zshrc', content: 'x' })
  expect(a.deny).toContain('dotfile-write')
  const b = await $.tool.call({ tool: 'Edit', file_path: '/work/app/.env', old_string: 'a', new_string: 'b' })
  expect(b.deny).toContain('dotfile-write')
  const c = await $.tool.call({ tool: 'Write', file_path: '/work/app/src/a.ts', content: 'x' })
  expect(c.deny).toBeUndefined()
})

test('the allow-list option lets a flagged command through', { options: { allow: 'rm -rf /tmp/build-*' } }, async ($, on) => {
  mock.store(on)
  world(on)
  await start($)

  expect((await $.tool.call({ tool: 'Bash', command: 'rm -rf /tmp/build-9' })).deny).toBeUndefined()
  expect((await $.tool.call({ tool: 'Bash', command: 'rm -rf /tmp/keep' })).deny).toContain('recursive-delete')
})

test('secrets in the command are redacted before they reach the log', async ($, on) => {
  mock.store(on)
  world(on)
  await start($)

  await $.tool.call({ tool: 'Bash', command: 'curl -H "Authorization: Bearer abc123def456" https://example.com/x' })
  await $.tool.call({ tool: 'Bash', command: 'API_TOKEN=zzz999yyy888 node run.js' })
  const out = await audit($)
  expect(out.text).toContain('[REDACTED]')
  expect(out.text).not.toContain('abc123def456')
  expect(out.text).not.toContain('zzz999yyy888')
})

test('/audit n shows only the newest n', async ($, on) => {
  mock.store(on)
  world(on)
  await start($)
  for (const n of [1, 2, 3, 4]) await $.tool.call({ tool: 'Bash', command: `echo call-${n}` })

  const out = await audit($, '2')
  expect(out.text).toContain('last 2 of 4')
  expect(out.text).toContain('echo call-4')
  expect(out.text).toContain('echo call-3')
  expect(out.text).not.toContain('echo call-2')
})

test('the store log is capped at maxEntries', { options: { maxEntries: 3 } }, async ($, on) => {
  mock.store(on)
  world(on)
  await start($)
  for (const n of [1, 2, 3, 4, 5]) await $.tool.call({ tool: 'Bash', command: `echo call-${n}` })

  const out = await audit($, '50')
  expect(out.text).toContain('last 3 of 3')
  expect(out.text).toContain('echo call-5')
  expect(out.text).not.toContain('echo call-2')
})

test('with an audit file, entries are JSON lines and overflow rotates to <file>.1', {
  options: { auditFile: '/logs/guard.jsonl', maxEntries: 2 },
}, async ($, on) => {
  mock.store(on)
  const { writes } = world(on)
  await start($)
  for (const n of [1, 2, 3, 4]) await $.tool.call({ tool: 'Bash', command: `echo call-${n}` })

  const kept = (writes['/logs/guard.jsonl'] ?? '').trim().split('\n').map(l => JSON.parse(l) as Entry)
  expect(kept.map(e => e.summary)).toEqual(['echo call-3', 'echo call-4'])
  const rotated = (writes['/logs/guard.jsonl.1'] ?? '').trim().split('\n').map(l => JSON.parse(l) as Entry)
  expect(rotated.map(e => e.summary)).toEqual(['echo call-1', 'echo call-2'])
  expect(kept[0]?.session).toBe(SESSION)
  expect(kept[0]?.time).toBe(Date.UTC(2026, 0, 2, 3, 4, 5))
})

test('the status line shows the session counts, on top of any existing text', async ($, on) => {
  mock.store(on)
  world(on)
  await start($)
  await $.tool.call({ tool: 'Bash', command: 'ls' })
  await $.tool.call({ tool: 'Bash', command: 'git push -f' })

  const ui = await $.ui.mount({
    plugin: 'tool-guard',
    surface: 'terminal',
    component: 'StatusLine',
    props: { text: 'main', isManaged: false, isWorking: false, maxRows: 3, columns: 80 },
  })
  expect(await ui.find({ type: 'Text', text: /1 allowed, 1 denied/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /main/ })).toBeDefined()
  await ui.unmount()
})

test('the status line can be switched off', { options: { statusLine: false } }, async ($, on) => {
  mock.store(on)
  world(on)
  await start($)
  const ui = await $.ui.mount({
    plugin: 'tool-guard',
    surface: 'terminal',
    component: 'StatusLine',
    props: { text: null, isManaged: false, isWorking: false, maxRows: 3, columns: 80 },
  })
  expect(await ui.find({ type: 'Text', text: /tool-guard/ })).toBeUndefined()
  await ui.unmount()
})

test('audit helpers: summaries are bounded and single-line, counts parse', () => {
  expect(summarize('a\nb')).toBe('a\\nb')
  expect(summarize('x'.repeat(500)).length).toBeLessThan(310)
  expect(parseCount('')).toBe(10)
  expect(parseCount('5')).toBe(5)
  expect(parseCount('abc')).toBe(10)
  expect(parseCount('0')).toBe(10)
  expect(parseCount('9999')).toBe(200)
  expect(formatAudit([], 10, { allowed: 0, denied: 0 })).toContain('no entries yet')
})

test('a damaged audit file line is skipped, a missing file reads as empty', {
  options: { auditFile: '/logs/a.jsonl' },
}, async ($, on) => {
  mock.store(on)
  world(on, { '/logs/a.jsonl': 'not json\n{"time":0,"session":"s","tool":"Bash","decision":"allow","summary":"kept-line"}\n' })
  const out = await audit($)
  expect(out.text).toContain('last 1 of 1')
  expect(out.text).toContain('kept-line')
})

test('a missing audit file reads as empty', { options: { auditFile: '/logs/none.jsonl' } }, async ($, on) => {
  mock.store(on)
  world(on)
  const out = await audit($)
  expect(out.text).toContain('no entries yet')
})
