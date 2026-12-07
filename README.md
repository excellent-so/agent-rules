# agent-rules

Six safety rules for AI coding agents, in one Python file you can read in a few minutes. It runs as a hook before each tool call in Claude Code and Codex. No dependencies, no network, no account.

| Rule | What it catches | Claude Code | Codex |
|---|---|---|---|
| `force-push` | `git push --force`, `-f`, `--force-with-lease`, `--mirror`, `+branch` | Deny | Deny |
| `delete-outside` | `rm -r` on the whole project, its `.git` folder or anything outside it. Temp folders are fine | Deny; asks if the path is a variable | Deny |
| `discard-work` | `git reset --hard`, `git clean -f`, `git restore .`, `git checkout -f`, `git stash clear`, `git branch -D` | Ask | Deny |
| `env-files` | Reading or changing `.env` files. `.env.example` is fine | Ask | Deny for shell commands and patches |
| `publish` | `npm publish`, `cargo publish`, `twine upload`, `gh release create` | Ask | Deny |
| `drop-data` | `terraform destroy`, `prisma migrate reset`, `DROP TABLE`, `TRUNCATE`, `DELETE` without `WHERE` | Ask | Deny |

It understands more than the start of a command. `cd x && git -C . push origin main -f`, `bash -c 'git push -f'` and `sudo /usr/bin/git push --force` all match `force-push`.

## Try a command

```sh
git clone https://github.com/excellent-so/agent-rules ~/.agent-rules
python3 ~/.agent-rules/guard.py --check "git push origin main -f"
```

`--check` only reads the text. It never runs the command.

## Claude Code

Add this to `~/.claude/settings.json`, or to `.claude/settings.json` in one project:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|Write",
        "hooks": [{ "type": "command", "command": "python3 ~/.agent-rules/guard.py" }]
      }
    ]
  }
}
```

## Codex

Add this to `~/.codex/hooks.json`, then open `/hooks` in Codex to review and trust it. Codex skips a hook until you do.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|apply_patch",
        "hooks": [{ "type": "command", "command": "python3 ~/.agent-rules/guard.py --agent codex" }]
      }
    ]
  }
}
```

A Codex `PreToolUse` hook can deny a call. With `--agent codex`, an "ask" becomes a deny that tells the agent to check with you.

## Choose rules

Name the ones you want. With none named, all six run.

```sh
python3 ~/.agent-rules/guard.py force-push delete-outside
```

A misspelled rule name blocks every call with a message, so a typo can't quietly turn the rules off.

## What it can't do

This is a guard rail, not a sandbox.

- It reads a command's text. It can't see what a script, a Makefile or a Python program does once it runs.
- Someone trying to get past it can. It is built for mistakes, not attackers.
- It can't undo anything.
- It doesn't see commands typed into a shell that is already running.

Keep the agent's own sandbox on, protect your main branch on the Git host, and keep backups. For a much larger set of rules, look at [Destructive Command Guard](https://github.com/Dicklesworthstone/destructive_command_guard).

## Add a rule

A rule is a function that takes the words of one command and returns `("deny" or "ask", reason)` or `None`. Add it to `RULES`, then add commands it should catch and commands it should leave alone to `tests/test_guard.py`.

```sh
python3 -m unittest discover -s tests
```

## License

MIT
