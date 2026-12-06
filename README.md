# tool-guard

A config-driven guardrail and audit log for Claude Code tool calls. It refuses a short list of risky Bash and file-write patterns with a reason the model can act on, keeps an audit log of every guarded call with secrets masked, shows allowed/denied counts on the status line, and adds a `/audit [n]` command.

> **This is a guardrail, not a security boundary.** It reads the text of a command and matches patterns. It does not run, sandbox or trace anything. A determined or sufficiently creative command (a script written to disk and then run, an interpreter one-liner, a symlink, a variable it cannot resolve, a tool it does not know about) gets past it. Use it to stop honest mistakes and to leave a trail. For real isolation use the permission system, a sandbox, a container or a throwaway checkout.

## Install

At the prompt of a terminal session:

```
/plugin install tool-guard --marketplace jerrylroach/tool-guard
```

Answer `y` to add the marketplace, then pick a scope. From a shell: `claude plugin install tool-guard --marketplace jerrylroach/tool-guard`. In the desktop app, `/plugin` does not run: use + next to the prompt box, then Plugins, Add marketplace, `jerrylroach/tool-guard`.

## What it blocks

Applies to the `Bash`, `Write`, `Edit` and `NotebookEdit` tools. Each rule can be switched off.

| Rule id | Blocks | Still allowed |
| --- | --- | --- |
| `force-push` | `git push` with `--force`, `--force-with-lease`, `-f` (also in clusters like `-fu`) or a `+refspec` | plain `git push` |
| `recursive-delete` | `rm -r/-R/--recursive` and `find ... -delete` whose target is outside the project, cannot be resolved (for example `$SOMEVAR/x`), or is the project root itself | `rm -rf node_modules`, anything under the project root |
| `pipe-to-shell` | a download (`curl`, `wget`, ...) piped into `sh`, `bash`, `python` and similar, `bash <(curl ...)`, `sh -c "$(curl ...)"`, `eval "$(curl ...)"` | `curl ... \| jq`, downloading to a file first |
| `dotfile-write` | writing, copying over, moving or deleting a protected path: shell redirects, `tee`, `cp`, `mv`, `rm`, `sed -i`, `dd of=`, and the Write/Edit tools | reading those files; project files like `.gitignore` |

Checks look through `sudo`/`doas`, `env`, `VAR=x` prefixes, `nohup`/`timeout`/`xargs` and similar wrappers, extra whitespace, quoting and backslash tricks (`r""m`, `"git" push "--force"`), `;`/`&&`/`||`/pipes, `{ ...; }` groups, `cd` earlier in the same command, and the inside of `sh -c '...'`, `eval ...` and `$(...)`.

When a call is refused the model receives, for example:

```
tool-guard blocked this (force-push): git push --force can overwrite remote history. Push without --force (or ask the user to run it themselves); if the remote moved, fetch and rebase or merge first. If the user really wants it, they can add a matching pattern to tool-guard's allow-list setting.
```

## Configuration

Set in `/config` (each field is a row), or under `pluginConfigs` in settings.

| Option | Default | Meaning |
| --- | --- | --- |
| `rules` | `force-push,recursive-delete,pipe-to-shell,dotfile-write` | Comma-separated rule ids to enforce |
| `allow` | empty | Semicolon-separated wildcard patterns (`*` matches anything). A flagged command segment, or the flagged path, that matches is let through; the rest of the command is still checked |
| `protectedPaths` | `~/.*;~/.*/**;.env;.env.*;.ssh/**;.git/hooks/**` | Path globs for `dotfile-write`: `*` within a folder, `**` across folders, `~` is the home folder, a pattern with no leading `/` or `~` matches at any depth |
| `auditFile` | empty | Absolute path of a JSON-lines audit file. Empty keeps the log in the plugin's own store |
| `auditKey` | `audit` | Store key used when there is no audit file |
| `maxEntries` | `500` | Newest entries kept. In file mode the overflow moves to `<file>.1` (itself capped) |
| `statusLine` | `true` | Show counts on the status line |

Allow-list examples (synthetic): `rm -rf /tmp/build-*`, `git push --force origin scratch`, `~/.cache/**`. Quoting and whitespace in an entry are normalised the same way as the command, so `rm   -rf "/tmp/build-1"` matches `rm -rf /tmp/build-*`.

## Audit log

Every guarded call (Bash, Write, Edit, NotebookEdit), allowed or denied, appends one entry: time, session id, tool, decision, rule (for a denial) and a one-line summary of the command or path. The summary is redacted before it is written and cut at 300 characters. Redaction covers `Authorization`/`X-Api-Key` header values, `--password`/`--token`/`--secret`/`--api-key` arguments, `curl -u user:pass`, passwords in URLs, `*_KEY`/`*_TOKEN`/`*_SECRET`/`*_PASSWORD=` assignments, private-key blocks, and common token shapes (GitHub, `sk-`, AWS access key ids, Slack, JWTs). It is pattern based: a secret in an unusual form is not masked.

`/audit [n]` prints the newest `n` entries (default 10, at most 200), one per line:

```
2026-01-02 03:04:05Z DENY  Bash [force-push] sess-123 git push --force origin main
2026-01-02 03:04:09Z allow Bash sess-123 git status
```

The status line adds `tool-guard: 12 allowed, 1 denied` after any existing status text. Counts are for the current session and reset when the session starts or the mod reloads; the audit log persists.

If the log cannot be written, the call is not blocked by that and the denial still happens.

## Failure behaviour

The check hook is registered with a `.catch` that refuses the call if the guard itself throws. A bug in the guard therefore stops the tool call rather than silently skipping the check. Turn the mod off in `/plugin` if that is not what you want.

## Known gaps

- Lexical only: no symlink or variable resolution. `rm -rf $VAR/x` is refused because it cannot be judged; `echo x > "$F"` is not.
- Download-then-run in two commands, interpreter one-liners (`python -c "open(...)"`), `git` aliases and scripts that do the work are not seen.
- Heredoc bodies are scanned as commands, so text inside one that looks like `rm -rf /` can cause a false positive.
- Only the guarded tools are logged, not every tool Claude can call (MCP tools, Read, Grep, ...).

## Development

```
claude plugin validate .
claude plugin test .
```

Type-checking needs the declaration file Claude Code writes when it loads a mod (`.claude-plugin/types/`, git-ignored) or the one shipped with the plugin-authoring skill, with a tsconfig kept outside this folder, as the skill describes.

CI (`.github/workflows/ci.yml`) checks that the manifests are valid JSON and that the files the plugin needs exist. It also installs the Claude Code CLI and runs `claude plugin validate` and `claude plugin test`, in a job that is allowed to fail because the CLI's install and plugin commands are not something this repository controls. CI does **not** type-check: the API declarations are generated by the engine and are not in this repository.

## Verified and not verified

Verified here with the CLI's own tools: manifest and module validation, 24 tests (patterns, obfuscation, allow-list, redaction, cap and rotation, command and status line through the test kit), and a type-check against the skill's declarations.

Not verified live: loading the mod in a real session, the status line repainting as counts change, the `/audit` command in the typeahead, and the `userConfig` rows in `/config`.

## License

MIT
