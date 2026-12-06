// Pure logic for tool-guard: no engine calls, so it is tested directly.
// This is a lexical guardrail. It reads the command text the model wrote;
// it does not run it, resolve symlinks or follow variables.

export type RuleId = 'force-push' | 'recursive-delete' | 'pipe-to-shell' | 'dotfile-write'

export const ALL_RULES: readonly RuleId[] = [
  'force-push',
  'recursive-delete',
  'pipe-to-shell',
  'dotfile-write',
]

export type GuardConfig = {
  rules: ReadonlySet<string>
  allow: readonly string[]
  protectedPaths: readonly string[]
  /** Project root, absolute. */
  root: string
  /** Working directory the command starts in, absolute. */
  cwd: string
  /** Home folder, absolute, or '' when unknown. */
  home: string
}

export type Verdict =
  | { denied: false }
  | { denied: true; rule: RuleId; reason: string }

const OK: Verdict = { denied: false }

// ---------------------------------------------------------------- tokenizer

export type Tok =
  | { kind: 'word'; text: string }
  | { kind: 'op'; text: string }
  | { kind: 'redir'; text: string }

/**
 * Shell-ish tokenizer: removes quoting and backslashes (so `r""m` and `r\m`
 * both read as `rm`), splits on operators, turns redirections into their own
 * tokens and drops comments. Quoted text never splits or becomes an operator.
 */
export function tokenize(src: string): Tok[] {
  const out: Tok[] = []
  let cur = ''
  let has = false
  let i = 0
  const n = src.length
  const flush = () => {
    if (has) out.push({ kind: 'word', text: cur })
    cur = ''
    has = false
  }
  while (i < n) {
    const c = src[i] as string
    const next = src[i + 1]
    if (c === '\\') {
      if (next === '\n') {
        i += 2
      } else if (next !== undefined) {
        cur += next
        has = true
        i += 2
      } else {
        i += 1
      }
      continue
    }
    if (c === "'") {
      const j = src.indexOf("'", i + 1)
      const end = j < 0 ? n : j
      cur += src.slice(i + 1, end)
      has = true
      i = end + 1
      continue
    }
    if (c === '"') {
      i += 1
      while (i < n && src[i] !== '"') {
        const d = src[i] as string
        if (d === '\\' && i + 1 < n && '"\\$`\n'.includes(src[i + 1] as string)) {
          if (src[i + 1] !== '\n') cur += src[i + 1]
          i += 2
        } else {
          cur += d
          i += 1
        }
      }
      has = true
      i += 1
      continue
    }
    if (c === '#' && !has) {
      while (i < n && src[i] !== '\n') i += 1
      continue
    }
    if (c === ' ' || c === '\t' || c === '\r') {
      flush()
      i += 1
      continue
    }
    if (c === '\n') {
      flush()
      out.push({ kind: 'op', text: '\n' })
      i += 1
      continue
    }
    if (c === '$' && next === '(') {
      flush()
      out.push({ kind: 'op', text: '$(' })
      i += 2
      continue
    }
    if ((c === '<' || c === '>') && next === '(') {
      flush()
      out.push({ kind: 'op', text: `${c}(` })
      i += 2
      continue
    }
    if (c === '`' || c === '(' || c === ')' || c === ';') {
      flush()
      out.push({ kind: 'op', text: c })
      i += 1
      continue
    }
    if (c === '&') {
      if (next === '&') {
        flush()
        out.push({ kind: 'op', text: '&&' })
        i += 2
      } else if (next === '>') {
        flush()
        const text = src[i + 2] === '>' ? '&>>' : '&>'
        out.push({ kind: 'redir', text })
        i += text.length
      } else {
        flush()
        out.push({ kind: 'op', text: '&' })
        i += 1
      }
      continue
    }
    if (c === '|') {
      flush()
      if (next === '|') {
        out.push({ kind: 'op', text: '||' })
        i += 2
      } else if (next === '&') {
        out.push({ kind: 'op', text: '|' })
        i += 2
      } else {
        out.push({ kind: 'op', text: '|' })
        i += 1
      }
      continue
    }
    if (c === '>' || c === '<') {
      if (has && /^\d+$/.test(cur)) {
        cur = ''
        has = false
      } else {
        flush()
      }
      let text = c
      if (next === c) text += c
      else if (c === '>' && next === '|') text += '|'
      i += text.length
      if (c === '>' && src[i] === '&') {
        // fd duplication such as 2>&1: not a file write
        i += 1
        while (i < n && /[0-9-]/.test(src[i] as string)) i += 1
        continue
      }
      if (c === '<' && text === '<<' && src[i] === '<') {
        text = '<<<'
        i += 1
      }
      out.push({ kind: 'redir', text })
      continue
    }
    cur += c
    has = true
    i += 1
  }
  flush()
  return out
}

export type Segment = { words: string[]; writes: string[] }
export type Pipeline = Segment[]

const SEPARATORS = new Set([';', '&&', '||', '&', '\n', '(', ')', '$(', '<(', '>(', '`'])

/** Splits tokens into pipelines of command segments, pulling redirect targets out. */
export function segment(tokens: readonly Tok[]): Pipeline[] {
  const pipelines: Pipeline[] = []
  let pipeline: Pipeline = []
  let seg: Segment = { words: [], writes: [] }
  const endSeg = () => {
    if (seg.words.length > 0 || seg.writes.length > 0) pipeline.push(seg)
    seg = { words: [], writes: [] }
  }
  const endPipeline = () => {
    endSeg()
    if (pipeline.length > 0) pipelines.push(pipeline)
    pipeline = []
  }
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i] as Tok
    if (t.kind === 'word') {
      seg.words.push(t.text)
    } else if (t.kind === 'redir') {
      const target = tokens[i + 1]
      if (target !== undefined && target.kind === 'word') {
        i += 1
        if (t.text.startsWith('>') || t.text.startsWith('&>')) seg.writes.push(target.text)
      }
    } else if (t.text === '|') {
      endSeg()
    } else if (SEPARATORS.has(t.text)) {
      endPipeline()
    }
  }
  endPipeline()
  return pipelines
}

/** The text an allow-list entry is matched against: the segment as tokens. */
export function segmentText(seg: Segment): string {
  const redirs = seg.writes.map(w => `> ${w}`)
  return [...seg.words, ...redirs].join(' ')
}

// ------------------------------------------------------------- command shape

const KEYWORDS = new Set([
  '{', '}', '!', 'if', 'then', 'else', 'elif', 'fi', 'do', 'done', 'while', 'until', 'time', 'coproc',
])
const SUDO_LIKE = new Set(['sudo', 'doas', 'pkexec'])
const SUDO_ARG_FLAGS = new Set(['-u', '-g', '-h', '-p', '-C', '-r', '-t', '-T', '-U', '-D', '-R'])
const WRAPPERS = new Set([
  'command', 'builtin', 'exec', 'nohup', 'nice', 'ionice', 'stdbuf', 'setsid', 'timeout', 'xargs', 'caffeinate',
])
const WRAPPER_ARG_FLAGS = new Set(['-n', '-I', '-P', '-L', '-s', '-d', '-E', '-u', '-k', '-c'])
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'csh', 'tcsh'])
const INTERPRETERS = /^(python[0-9.]*|perl|ruby|node|php|osascript|deno|bun)$/
const DOWNLOADERS = new Set(['curl', 'wget', 'fetch', 'aria2c', 'http', 'https', 'xh', 'lwp-request'])

export function basename(p: string): string {
  const k = p.lastIndexOf('/')
  return k < 0 ? p : p.slice(k + 1)
}

export type Resolved = { name: string; args: string[] }

/** Finds the command a segment really runs, past sudo, env, assignments, wrappers. */
export function resolveCommand(words: readonly string[]): Resolved | undefined {
  let i = 0
  for (let guard = 0; guard < 64 && i < words.length; guard += 1) {
    const w = words[i] as string
    if (KEYWORDS.has(w) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      i += 1
      continue
    }
    const base = basename(w)
    if (SUDO_LIKE.has(base)) {
      i += 1
      while (i < words.length && (words[i] as string).startsWith('-')) {
        const f = words[i] as string
        i += f === '--' ? 1 : SUDO_ARG_FLAGS.has(f) ? 2 : 1
        if (f === '--') break
      }
      continue
    }
    if (base === 'env') {
      i += 1
      while (i < words.length) {
        const f = words[i] as string
        if (f === '-u' || f === '-C' || f === '-S') i += 2
        else if (f.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(f)) i += 1
        else break
      }
      continue
    }
    if (WRAPPERS.has(base)) {
      i += 1
      while (i < words.length && (words[i] as string).startsWith('-')) {
        i += WRAPPER_ARG_FLAGS.has(words[i] as string) ? 2 : 1
      }
      if (base === 'timeout') i += 1
      continue
    }
    return { name: base, args: words.slice(i + 1) }
  }
  return undefined
}

// ------------------------------------------------------------------- paths

export function normalizePath(p: string): string {
  const abs = p.startsWith('/')
  const parts: string[] = []
  for (const part of p.split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..') {
      if (parts.length > 0 && parts[parts.length - 1] !== '..') parts.pop()
      else if (!abs) parts.push('..')
    } else {
      parts.push(part)
    }
  }
  return (abs ? '/' : '') + parts.join('/')
}

/**
 * Lexical resolution of a path word. Returns undefined when it cannot be known
 * (an unset variable, `~user`, a relative path with no known base).
 */
export function resolvePath(p: string, base: string | undefined, home: string): string | undefined {
  const homeForm = /^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/.exec(p)
  if (homeForm) {
    const rest = p.slice(homeForm[0].length)
    return normalizePath(`${home === '' ? '~' : home}${rest}`)
  }
  if (p.startsWith('~') || p.includes('$') || p.includes('`')) return undefined
  if (p.startsWith('/')) return normalizePath(p)
  if (base === undefined) return undefined
  return normalizePath(`${base}/${p}`)
}

export function isInside(path: string, root: string): boolean {
  const r = root.endsWith('/') && root.length > 1 ? root.slice(0, -1) : root
  return path === r || path.startsWith(r === '/' ? '/' : `${r}/`)
}

function escapeRe(s: string): string {
  return s.replace(/[.+^${}()|[\]\\]/g, '\\$&')
}

/** Path glob: `*` within a folder, `**` across folders, `?` one character. */
export function globToRegExp(glob: string, home: string): RegExp {
  let g = glob.trim()
  if (g.startsWith('~')) g = `${home === '' ? '~' : home}${g.slice(1)}`
  if (!g.startsWith('/') && !g.startsWith('~')) g = `**/${g}`
  let re = ''
  for (let i = 0; i < g.length; i += 1) {
    const c = g[i] as string
    if (c === '*' && g[i + 1] === '*') {
      if (g[i + 2] === '/') {
        re += '(?:.*/)?'
        i += 2
      } else {
        re += '.*'
        i += 1
      }
    } else if (c === '*') re += '[^/]*'
    else if (c === '?') re += '[^/]'
    else re += escapeRe(c)
  }
  return new RegExp(`^${re}$`)
}

/** Allow-list matching: `*` is any run of characters; whitespace and quoting are normalised first. */
export function normalizeText(s: string): string {
  return tokenize(s)
    .map(t => t.text)
    .join(' ')
}

export function allowMatches(text: string, allow: readonly string[], home: string): boolean {
  const norm = normalizeText(text)
  return allow.some(entry => {
    let e = normalizeText(entry)
    if (e === '') return false
    if (e.startsWith('~') && home !== '') e = home + e.slice(1)
    const re = new RegExp(`^${e.split('*').map(escapeRe).join('.*')}$`)
    return re.test(norm)
  })
}

// ------------------------------------------------------------------- rules

type Found = { rule: RuleId; reason: string; text: string; path?: string }

function forcePush(r: Resolved): string | undefined {
  if (r.name !== 'git') return undefined
  const a = r.args
  let i = 0
  while (i < a.length && (a[i] as string).startsWith('-')) {
    const f = a[i] as string
    i += ['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path'].includes(f) ? 2 : 1
  }
  if (a[i] !== 'push') return undefined
  for (const arg of a.slice(i + 1)) {
    if (arg === '--') break
    if (/^--force/.test(arg) || /^-[a-zA-Z]*f[a-zA-Z]*$/.test(arg)) return `git push ${arg}`
    if (/^\+[^\s+]/.test(arg)) return `git push with the forced refspec ${arg}`
  }
  return undefined
}

function recursiveFlag(args: readonly string[]): boolean {
  for (const a of args) {
    if (a === '--') return false
    if (a === '--recursive' || /^-[a-zA-Z]*[rR][a-zA-Z]*$/.test(a)) return true
  }
  return false
}

function operands(args: readonly string[]): string[] {
  const out: string[] = []
  let literal = false
  for (const a of args) {
    if (!literal && a === '--') literal = true
    else if (literal || !a.startsWith('-') || a === '-') out.push(a)
  }
  return out
}

function deleteTargets(r: Resolved): string[] | undefined {
  if (r.name === 'rm' && recursiveFlag(r.args)) return operands(r.args)
  if (r.name === 'find' && r.args.includes('-delete')) {
    const starts: string[] = []
    for (const a of r.args) {
      if (a.startsWith('-') || a === '(' || a === '!') break
      starts.push(a)
    }
    return starts.length > 0 ? starts : ['.']
  }
  return undefined
}

function writeTargets(r: Resolved, seg: Segment): string[] {
  const ops = operands(r.args)
  const out = [...seg.writes]
  switch (r.name) {
    case 'tee':
    case 'truncate':
    case 'touch':
    case 'rm':
    case 'mv':
      out.push(...ops)
      break
    case 'cp':
    case 'install':
    case 'ln':
    case 'rsync':
      if (ops.length > 0) out.push(ops[ops.length - 1] as string)
      break
    case 'sed':
      if (r.args.some(a => /^-[a-zA-Z]*i/.test(a) || a.startsWith('--in-place'))) out.push(...ops)
      break
    case 'dd':
      for (const a of r.args) if (a.startsWith('of=')) out.push(a.slice(3))
      break
    default:
  }
  return out.filter(t => t !== '/dev/null' && t !== '/dev/stdout' && t !== '/dev/stderr')
}

type Ctx = { cfg: GuardConfig; depth: number }

function scan(command: string, ctx: Ctx): Found[] {
  const { cfg } = ctx
  const found: Found[] = []
  const tokens = tokenize(command)
  const pipelines = segment(tokens)

  // Download piped or process-substituted into a shell or interpreter.
  if (cfg.rules.has('pipe-to-shell')) {
    const flat = tokens.map(t => (t.text === '\n' ? ';' : t.text)).join(' ')
    const procSub =
      /(?:^|[\s;&|(])(?:sudo\s+(?:-\S+\s+)*)?(?:sh|bash|zsh|dash|ksh|fish|source|\.|eval)\s+(?:-\S+\s+)*\S*(?:<\(|\$\(|`)\s*(?:sudo\s+)?(?:curl|wget)\b/
    if (procSub.test(flat)) {
      found.push({
        rule: 'pipe-to-shell',
        reason: 'it runs the output of a download as a script',
        text: flat,
      })
    }
    for (const pl of pipelines) {
      let sawDownload = false
      for (const seg of pl) {
        const r = resolveCommand(seg.words)
        if (r === undefined) continue
        if (sawDownload && isScriptSink(r)) {
          found.push({
            rule: 'pipe-to-shell',
            reason: `it pipes a download into \`${r.name}\``,
            text: pl.map(segmentText).join(' | '),
          })
        }
        if (DOWNLOADERS.has(r.name)) sawDownload = true
      }
    }
  }

  // Walk the segments in order, tracking `cd` so relative targets resolve.
  let cwd: string | undefined = cfg.cwd
  for (const pl of pipelines) {
    for (const seg of pl) {
      const text = segmentText(seg)
      const r = resolveCommand(seg.words)
      if (r === undefined) {
        if (cfg.rules.has('dotfile-write')) addWrites(found, seg, undefined, text, cwd, cfg)
        continue
      }
      if (r.name === 'cd') {
        const target = operands(r.args)[0]
        cwd = target === undefined ? cfg.home || undefined : resolvePath(target, cwd, cfg.home)
        continue
      }
      if (cfg.rules.has('force-push')) {
        const what = forcePush(r)
        if (what !== undefined) {
          found.push({
            rule: 'force-push',
            reason: `${what} can overwrite remote history`,
            text,
          })
        }
      }
      if (cfg.rules.has('recursive-delete')) {
        const targets = deleteTargets(r)
        if (targets !== undefined) {
          for (const t of targets) {
            const abs = resolvePath(t, cwd, cfg.home)
            const isRootItself = r.name === 'rm' && abs === normalizePath(cfg.root)
            if (abs === undefined || !isInside(abs, cfg.root) || isRootItself) {
              found.push({
                rule: 'recursive-delete',
                reason:
                  abs === undefined
                    ? `the target \`${t}\` cannot be resolved to a path inside the project`
                    : isRootItself
                      ? 'it would delete the project root itself'
                      : `\`${abs}\` is outside the project (${cfg.root})`,
                text,
                path: abs,
              })
              break
            }
          }
        }
      }
      if (cfg.rules.has('dotfile-write')) addWrites(found, seg, r, text, cwd, cfg)

      // Look inside `sh -c '...'`, `eval ...` and `$(...)` / backticks.
      if (ctx.depth < 3) {
        for (const inner of innerScripts(r, seg)) {
          found.push(...scan(inner, { cfg, depth: ctx.depth + 1 }))
        }
      }
    }
  }
  return found
}

function isScriptSink(r: Resolved): boolean {
  const isShell = SHELLS.has(r.name)
  if (!isShell && !INTERPRETERS.test(r.name)) return false
  if (r.args.some(a => /^-[a-zA-Z]*[ce]$/.test(a) && a !== '-s')) return false
  const ops = operands(r.args)
  return ops.length === 0 || ops.includes('-') || r.args.includes('-s')
}

function innerScripts(r: Resolved, seg: Segment): string[] {
  const out: string[] = []
  if (SHELLS.has(r.name)) {
    const k = r.args.findIndex(a => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a))
    if (k >= 0 && r.args[k + 1] !== undefined) out.push(r.args[k + 1] as string)
  }
  if (r.name === 'eval') out.push(r.args.join(' '))
  for (const w of seg.words) {
    for (const m of w.matchAll(/\$\(([^()]*)\)/g)) out.push(m[1] as string)
    for (const m of w.matchAll(/`([^`]*)`/g)) out.push(m[1] as string)
  }
  return out
}

function addWrites(
  found: Found[],
  seg: Segment,
  r: Resolved | undefined,
  text: string,
  cwd: string | undefined,
  cfg: GuardConfig,
): void {
  const targets = r === undefined ? seg.writes : writeTargets(r, seg)
  const patterns = cfg.protectedPaths.map(g => globToRegExp(g, cfg.home))
  for (const t of targets) {
    const abs = resolvePath(t, cwd, cfg.home)
    if (abs !== undefined && patterns.some(re => re.test(abs))) {
      found.push({
        rule: 'dotfile-write',
        reason: `\`${abs}\` is a protected path (shell, SSH, git or environment configuration)`,
        text,
        path: abs,
      })
      return
    }
  }
}

const HINTS: Record<RuleId, string> = {
  'force-push':
    'Push without --force (or ask the user to run it themselves); if the remote moved, fetch and rebase or merge first.',
  'recursive-delete':
    'Delete only paths inside the project, with explicit relative paths. If something outside the project must go, tell the user what and why instead of deleting it.',
  'pipe-to-shell':
    'Download the script to a file, read it, then run it; or tell the user which installer to run.',
  'dotfile-write':
    'Do not edit shell, SSH, git-hook or environment files. Show the user the exact change you propose and let them apply it.',
}

function verdictOf(found: Found[], cfg: GuardConfig): Verdict {
  for (const f of found) {
    const allowed =
      allowMatches(f.text, cfg.allow, cfg.home) ||
      (f.path !== undefined && allowMatches(f.path, cfg.allow, cfg.home))
    if (allowed) continue
    return {
      denied: true,
      rule: f.rule,
      reason:
        `tool-guard blocked this (${f.rule}): ${f.reason}. ${HINTS[f.rule]} ` +
        'If the user really wants it, they can add a matching pattern to tool-guard\'s allow-list setting.',
    }
  }
  return OK
}

export function checkCommand(command: string, cfg: GuardConfig): Verdict {
  return verdictOf(scan(command, { cfg, depth: 0 }), cfg)
}

/** Write/Edit style tools: a single target path. */
export function checkPath(path: string, cfg: GuardConfig): Verdict {
  if (!cfg.rules.has('dotfile-write')) return OK
  const abs = resolvePath(path, cfg.cwd, cfg.home)
  if (abs === undefined) return OK
  const patterns = cfg.protectedPaths.map(g => globToRegExp(g, cfg.home))
  if (!patterns.some(re => re.test(abs))) return OK
  return verdictOf(
    [
      {
        rule: 'dotfile-write',
        reason: `\`${abs}\` is a protected path (shell, SSH, git or environment configuration)`,
        text: abs,
        path: abs,
      },
    ],
    cfg,
  )
}

// --------------------------------------------------------------- redaction

const MASK = '[REDACTED]'

export function redact(text: string): string {
  return text
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, MASK)
    .replace(/\b(Authorization|X-Api-Key|Api-Key|Proxy-Authorization)(\s*[:=]\s*)(?:(?:Bearer|Basic|Token)\s+)?[^\s"'`]+/gi, `$1$2${MASK}`)
    .replace(/(--?(?:password|passwd|token|secret|api-?key|access-?key|auth)(?:[=\s]+))(?:"[^"]*"|'[^']*'|\S+)/gi, `$1${MASK}`)
    .replace(/(\s-u\s+)[^\s:]+:\S+/g, `$1${MASK}`)
    .replace(/(:\/\/[^\s:/@]+:)[^\s@/]+(@)/g, `$1${MASK}$2`)
    .replace(/(\b[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Za-z0-9_]*=)(?:"[^"]*"|'[^']*'|[^\s;&|]+)/g, `$1${MASK}`)
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}/g, MASK)
    .replace(/\bgh[pousr]_[A-Za-z0-9]{20,}/g, MASK)
    .replace(/\bsk-[A-Za-z0-9_-]{16,}/g, MASK)
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, MASK)
    .replace(/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, MASK)
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, MASK)
}

// ----------------------------------------------------------------- options

/** Accepts a real list or a delimited string, as settings may hold either. */
export function toList(v: unknown, delimiter: RegExp): string[] {
  const raw = Array.isArray(v) ? v.map(String) : typeof v === 'string' ? v.split(delimiter) : []
  return raw.map(s => s.trim()).filter(s => s !== '')
}
