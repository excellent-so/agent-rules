#!/usr/bin/env python3
"""Small, readable safety rules for AI coding agents.

Runs as a PreToolUse hook in Claude Code and Codex. Reads the hook's JSON on stdin and prints a decision when a rule
matches. Prints nothing otherwise, so the agent's own permission flow carries on. Python standard library only.

    guard.py                          every rule
    guard.py force-push env-files     only these rules
    guard.py --agent codex            turns "ask" into "deny" (Codex hooks here can only deny)
    guard.py --check "git push -f"    try a command without an agent

This is a guard rail, not a sandbox. It reads the text of a command and can't see what a script does once it runs.
"""
import json
import os
import re
import shlex
import sys

SEPARATORS = {";", "&&", "||", "|", "&", "|&", "(", ")", "\n", ";;"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
# Commands that run another command, with the options of theirs that take a value.
WRAPPERS = {"sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T"}, "env": {"-u", "-C", "-S"}, "nice": {"-n"},
            "timeout": {"-s", "-k"}, "command": set(), "builtin": set(), "exec": {"-a"}, "nohup": set(), "time": set(),
            "xargs": {"-I", "-n", "-P", "-L", "-d", "-s", "-E"}}
GIT_VALUE_OPTIONS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}
PACKAGE_VALUE_OPTIONS = {"--prefix", "-C", "--dir", "--cwd", "--filter", "-F", "-w", "--workspace"}
TEMP = ("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders")


def split_commands(text):
    """The simple commands in a shell line, each as a list of words. Looks inside bash -c, $(...) and backticks."""
    text = text.replace("\\\n", " ")
    nested = re.findall(r"\$\(([^()]*)\)", text) + re.findall(r"`([^`]*)`", text)
    for line in text.split("\n"):
        lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        words = []
        try:
            for token in lexer:
                if token in SEPARATORS or (token and set(token) <= set(";&|()")):
                    yield from unwrap(words)
                    words = []
                else:
                    words.append(token)
        except ValueError:  # an unfinished quote: a heredoc or a string over several lines
            words = line.split()
        yield from unwrap(words)
    for inner in nested:
        yield from split_commands(inner)


def unwrap(words):
    """Strips VAR=x, sudo, env and the like, and opens bash -c '...'."""
    words = list(words)
    while words:
        if re.match(r"^[A-Za-z_]\w*=", words[0]) or words[0] in {"{", "!", "then", "do", "else", "if", "while"}:
            words.pop(0)
            continue
        name = os.path.basename(words[0])
        if name in WRAPPERS:
            takes_value = WRAPPERS[name]
            words.pop(0)
            while words and words[0].startswith("-"):
                option = words.pop(0)
                if option in takes_value and words:
                    words.pop(0)
            if name == "timeout" and words:
                words.pop(0)
            continue
        break
    if not words:
        return
    name = os.path.basename(words[0])
    if name in SHELLS:
        for i, word in enumerate(words[1:], 1):
            if re.match(r"^-[a-z]*c[a-z]*$", word) and i + 1 < len(words):
                yield from split_commands(words[i + 1])
                return
    if name == "eval":
        yield from split_commands(" ".join(words[1:]))
        return
    yield [name] + words[1:]


def git(words):
    """(subcommand, its arguments) for a git command, past options such as -C <path>."""
    if words[0] != "git":
        return None, []
    i = 1
    while i < len(words) and words[i].startswith("-"):
        i += 2 if words[i] in GIT_VALUE_OPTIONS else 1
    return (words[i], words[i + 1:]) if i < len(words) else (None, [])


def has_flag(args, short, *long):
    """A short flag, alone or in a group (-xdf), or one of the long ones."""
    for arg in args:
        if arg == "--":
            return False
        if arg in long or (short and re.match(r"^-[A-Za-z]+$", arg) and short in arg):
            return True
    return False


def force_push(words, cwd):
    sub, args = git(words)
    if sub != "push":
        return None
    if has_flag(args, "f", "--force", "--mirror") or any(a.startswith(("--force-with-lease", "--force-if-includes")) for a in args) \
            or any(a.startswith("+") and len(a) > 1 for a in args):
        return "deny", "This push rewrites history on the remote. Push normally, or ask the person to force-push."
    return None


def discard_work(words, cwd):
    sub, args = git(words)
    lost = (sub == "reset" and "--hard" in args) or \
           (sub == "clean" and has_flag(args, "f", "--force") and not has_flag(args, "n", "--dry-run")) or \
           (sub in {"checkout", "restore"} and "." in args and "--staged" not in args) or \
           (sub in {"checkout", "switch"} and has_flag(args, "f", "--force", "--discard-changes")) or \
           (sub == "stash" and args[:1] in (["drop"], ["clear"])) or \
           (sub == "branch" and has_flag(args, "D"))
    return ("ask", "This git command can throw away work that isn't committed or pushed.") if lost else None


def is_env_file(path):
    name = os.path.basename(path.rstrip("/"))
    return bool(re.match(r"^\.env(\..+|[*?\[{].*)?$", name)) and not re.search(r"\.(example|sample|template|dist|defaults?)$", name)


def env_files(words, cwd):
    for word in words[1:]:
        if any(is_env_file(part) for part in re.split(r"[=:@<>,]", word) if part):
            return "ask", "This command touches a .env file, which usually holds secrets."
    return None


def delete_outside(words, cwd):
    if words[0] != "rm" or not (has_flag(words[1:], "r", "--recursive") or has_flag(words[1:], "R")):
        return None
    targets, options = [], True
    for word in words[1:]:
        if options and word == "--":
            options = False
        elif not (options and word.startswith("-")):
            targets.append(word)
    root = os.path.realpath(cwd)
    for target in targets:
        if re.match(r"^\$\{?(?!HOME\b|PWD\b|TMPDIR\b)", target):
            return "ask", "This deletes a folder named by a variable, so the real path isn't visible here."
        path = re.sub(r"^\$\{?HOME\}?", "~", target)
        path = re.sub(r"^\$\{?PWD\}?", root, path)
        if re.match(r"^\$\{?TMPDIR\}?/.", path) and ".." not in path:
            continue
        path = os.path.expanduser(path)
        # "folder/*" deletes what is in the folder, so judge the folder.
        bare = re.sub(r"/?\*+$", "", path) or ("/" if path.startswith("/") else ".")
        full = os.path.normpath(os.path.join(root, bare))
        real = os.path.join(os.path.realpath(os.path.dirname(full)), os.path.basename(full)) if full != "/" else "/"
        if any(real.startswith(t + "/") for t in TEMP) and not root.startswith(real + "/") and real != root:
            continue
        if real == root or not real.startswith(root + "/"):
            return "deny", "This deletes the whole project or a folder outside it. Name a folder inside the project."
        if real == os.path.join(root, ".git"):
            return "deny", "This deletes the repository's history."
    return None


def publish(words, cwd):
    name, args, skip = words[0], [], False
    for word in words[1:]:
        if not skip and not word.startswith("-"):
            args.append(word)
        skip = word in PACKAGE_VALUE_OPTIONS
    hit = (name in {"npm", "pnpm", "yarn", "bun"} and (args[:1] == ["publish"] or args[:2] == ["npm", "publish"])) or \
          (name in {"cargo", "uv", "poetry"} and args[:1] == ["publish"]) or \
          (name == "twine" and args[:1] == ["upload"]) or (name == "gem" and args[:1] == ["push"]) or \
          (name == "gh" and args[:2] == ["release", "create"])
    if hit and "--dry-run" not in words:
        return "ask", "This publishes a release that other people can install."
    return None


def drop_data(words, cwd):
    name, text = words[0], " ".join(words[1:])
    if name in {"terraform", "tofu"} and ("destroy" in words[1:] or "-destroy" in words[1:]) and "plan" not in words[1:]:
        return "ask", "This destroys infrastructure."
    if "prisma" in words[:4] and re.search(r"\bmigrate reset\b|\bdb push\b.*--force-reset\b", text):
        return "ask", "This Prisma command deletes every row in the database it is connected to."
    if name == "dropdb":
        return "ask", "This deletes a database."
    if name in {"psql", "mysql", "mariadb", "sqlite3", "duckdb"}:
        if re.search(r"\b(drop\s+(table|database|schema)|truncate)\b", text, re.I):
            return "ask", "This SQL deletes tables or their rows."
        if re.search(r"\bdelete\s+from\s+[\w.\"`]+\s*(;|$)", text, re.I):
            return "ask", "This DELETE has no WHERE, so it removes every row."
    return None


RULES = {"force-push": force_push, "discard-work": discard_work, "env-files": env_files,
         "delete-outside": delete_outside, "publish": publish, "drop-data": drop_data}


def decide(tool, tool_input, cwd, rules=None):
    """(decision, rule, reason), or None when nothing matched. A deny beats an ask."""
    rules = rules or list(RULES)
    found = []
    if tool == "Bash":
        for words in split_commands(str(tool_input.get("command", ""))):
            for rule in rules:
                hit = RULES[rule](words, cwd)
                if hit:
                    found.append((hit[0], rule, hit[1]))
    elif tool in {"Read", "Edit", "Write", "MultiEdit"} and "env-files" in rules:
        if is_env_file(str(tool_input.get("file_path", ""))):
            found.append(("ask", "env-files", "This is a .env file, which usually holds secrets."))
    elif tool == "apply_patch" and "env-files" in rules:
        names = re.findall(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", str(tool_input.get("command", "")), re.M)
        if any(is_env_file(n.strip()) for n in names):
            found.append(("ask", "env-files", "This patch changes a .env file, which usually holds secrets."))
    return sorted(found, key=lambda f: f[0] != "deny")[0] if found else None


def main(argv):
    args, agent, check = list(argv), "claude", None
    if "--agent" in args:
        i = args.index("--agent")
        agent = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
    if "--check" in args:
        i = args.index("--check")
        check = " ".join(args[i + 1:])
        args = args[:i]
    unknown = [a for a in args if a not in RULES]
    if unknown or agent not in {"claude", "codex"}:
        # Exit 2 blocks the call: a typo in the config must not quietly turn the rules off.
        print(f"agent-rules: unknown option {' '.join(unknown) or agent}. Rules: {', '.join(RULES)}", file=sys.stderr)
        return 2
    if check is not None:
        hit = decide("Bash", {"command": check}, os.getcwd(), args)
        print(f"{hit[0]}: {hit[1]}. {hit[2]}" if hit else "no rule matched")
        return 0
    try:
        event = json.load(sys.stdin)
        hit = decide(event.get("tool_name"), event.get("tool_input") or {}, event.get("cwd") or os.getcwd(), args)
    except Exception as error:  # block, and say why, instead of letting a call through unchecked
        print(f"agent-rules could not read this call ({type(error).__name__}).", file=sys.stderr)
        return 2
    if hit:
        decision, rule, reason = hit
        if agent == "codex" and decision == "ask":
            decision, reason = "deny", reason + " Ask the person to run it or to approve it."
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                                 "permissionDecisionReason": f"[{rule}] {reason}"}}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
