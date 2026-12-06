import type { Register } from 'claude-code'

import { appendEntry, formatAudit, parseCount, readEntries, summarize } from './audit'
import type { Entry } from './audit'
import { parseSettings } from './config'
import { checkCommand, checkPath } from './guard'
import type { GuardConfig, Verdict } from './guard'

const GUARDED = ['Bash', 'Write', 'Edit', 'NotebookEdit'] as const

export const register: Register = (on, options) => {
  const settings = parseSettings(options)
  let allowed = 0
  let denied = 0
  let sessionId: string | undefined
  // Appends run one at a time so two quick calls cannot overwrite each other.
  let queue: Promise<unknown> = Promise.resolve()

  on('session.start', async ($, e, next) => {
    allowed = 0
    denied = 0
    sessionId = undefined
    await $.command.register({
      name: 'audit',
      description: 'Show the last n tool-guard audit entries',
      argumentHint: '[n]',
    })

    return next(e)
  })

  on('command.run', { command: 'audit' }, async ($, e) => {
    const entries = await readEntries($, settings)

    return {
      text: formatAudit(entries, parseCount(e.args ?? ''), { allowed, denied }),
    }
  })

  on('tool.call', { tool: GUARDED }, async ($, e, next) => {
    const input = e as unknown as Record<string, unknown>
    const tool = String(e.tool)
    const [root, cwd, home] = await Promise.all([
      $.session.root(),
      $.session.cwd(),
      $.env.get('HOME'),
    ])
    const cfg: GuardConfig = {
      rules: settings.rules,
      allow: settings.allow,
      protectedPaths: settings.protectedPaths,
      root,
      cwd,
      home: home ?? '',
    }

    let verdict: Verdict = { denied: false }
    let subject = ''
    if (tool === 'Bash' && typeof input['command'] === 'string') {
      subject = input['command']
      verdict = checkCommand(subject, cfg)
    } else {
      const path = input['file_path'] ?? input['notebook_path']
      if (typeof path === 'string') {
        subject = path
        verdict = checkPath(path, cfg)
      }
    }

    if (verdict.denied) denied += 1
    else allowed += 1

    sessionId ??= await $.session.id()
    const entry: Entry = {
      time: await $.clock.now(),
      session: sessionId,
      tool,
      decision: verdict.denied ? 'deny' : 'allow',
      ...(verdict.denied ? { rule: verdict.rule } : {}),
      summary: summarize(subject),
    }
    // A broken log must never block the work, nor hide a denial.
    queue = queue.then(() => appendEntry($, settings, entry)).catch(() => undefined)
    await queue

    return verdict.denied ? { deny: verdict.reason } : next(e)
  }).catch(($, e, next) =>
    next.called ? next(e) : { deny: 'tool-guard failed while checking this call, so it was refused. Try again, or ask the user.' },
  )

  on('ui.render', { component: 'StatusLine' }, ($, e, next) => {
    if (!settings.statusLine) return next(e)
    const mine = `tool-guard: ${allowed} allowed, ${denied} denied`
    const text = e.props.text === null || e.props.text === '' ? mine : `${e.props.text} · ${mine}`

    return next({ ...e, props: { ...e.props, text } })
  })
}
