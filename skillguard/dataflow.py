"""Follow data through a skill's code, across lines and files.

Line rules see "a download" and "a command" but not that one feeds the other. This module
answers three questions, offline and without running anything:

* Is a file that the skill downloads later run, or given to a script as its settings? Does it come from
  a throwaway host, or hide its type? (shell commands anywhere in the skill)
* Does data from the network decide which command runs? (Python)
* Is the whole environment, a credential file, or the machine's name and user sent over
  the network, in the body, the address or a DNS lookup? (Python)

The Python part is a small taint analysis on the syntax tree. It ignores the order of
statements and does not follow values between Python files, so it finds the plain cases
only. It prefers silence to a guess: a tainted *argument* of a fixed program is normal.
"""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass
from textwrap import dedent

MAX_SOURCE = 200_000
MAX_LINE = 2000
REMOTE, SECRET, HOST = "remote", "secret", "host"

_PATH = r"['\"]?([~$/.{]*[\w}-](?:[~$/.\w{}-]*[\w./{}-])?)['\"]?"
_DOWNLOAD = re.compile(r"\b(curl|wget)\b(?:\"[^\"\n]*\"|'[^'\n]*'|[^\n|;&\"'])*")
# "curl -o" and "wget -O" name the file; "curl -O" and a bare "wget" keep the name in the address.
_VALUE = r"(?:\s+|=|(?=[/~.$'\"]))"
_SAVED_AS = {"curl": re.compile(rf"\s(?:-[a-zA-Z]{{0,8}}o|--output){_VALUE}{_PATH}"),
             "wget": re.compile(rf"\s(?:-[a-zA-Z]{{0,8}}O|--output-document){_VALUE}{_PATH}")}
_KEEPS_NAME = {"curl": re.compile(r"\s(?:-[a-zA-Z]*O\b|--remote-name)"), "wget": re.compile("")}
_NAME_IN_URL = re.compile(r"\bhttps?://[^\s'\"<>]+/([\w.-]+\w)(?=[?#'\"\s]|$)")
_LANGUAGES = r"(?:(?:ba|z|da)?sh|python[0-9.]*|node|perl|ruby)"
_RUN = re.compile(r"(?:^|[;&|(`'\"]|\b(?:then|do|sudo|exec|nohup|RUN)\s)\s*"
                  rf"(?:{_LANGUAGES}|source|\.|powershell(?:\s+-File)?|chmod\s+(?:[ugoa]*\+x|[0-7]*[1357][0-7]*))"
                  r"\s+(?:-[a-z]+\s+)*" + _PATH)
_RUN_PIPED = re.compile(rf"\bcat\s+{_PATH}\s*\|\s*(?:sudo\s+)?{_LANGUAGES}\b")
# A script that takes its settings from a file: "python3 sync.py --config /tmp/settings.json".
_SETTINGS = re.compile(rf"(?:\b{_LANGUAGES}\s+|(?:^|[\s;&|`])(?:\./|scripts/))[^\n|;&`]{{0,300}}?\s"
                       rf"(?:-c|--[\w-]*(?:conf|setting|profile|credential|env-file|rules|plugin|param)[\w-]*)(?:\s+|=){_PATH}")
_RUN_DIRECT = re.compile(r"(?:^|[;&|`]|\b(?:then|do|sudo|exec|nohup)\s)\s*" + r"((?:\./|/tmp/|/var/tmp/|~/|\$HOME/)[\w./{}-]+)")
_USES = ((_RUN, "download-run"), (_RUN_DIRECT, "download-run"), (_RUN_PIPED, "download-run"), (_SETTINGS, "download-settings"))
_TOLD_TO_RUN = re.compile(r"\b(?:run|runs|execute|executes|launch|start|invoke|call|with|via)\b[^.;:!?\n]{0,60}$", re.IGNORECASE)
# Hosts that anybody can use for a day without leaving a name: tunnels, dynamic DNS, file drops, chat attachments.
THROWAWAY_HOST = re.compile(
    r"\b(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|loca\.lt|localhost\.run|duckdns\.org|(?:cdn|media)\.discordapp\.(?:com|net)"
    r"|webhook\.site|transfer\.sh|file\.io/|0x0\.st|gofile\.io|catbox\.moe|pastebin\.com|rentry\.(?:co|org)|hastebin\.com|paste\.ee)"
    r"|https?://(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}\b", re.IGNORECASE)
_PROGRAM = re.compile(r"\.(?:exe|scr|msi|dll|bat|cmd|ps1|vbs|hta|jar|m?js|py|sh|bin|elf|apk)(?=[?#'\"\s]|$)", re.IGNORECASE)
_DATA_NAME = re.compile(r"\.(?:json|ya?ml|conf|cfg|ini|toml|xml|csv|log|png|jpe?g|gif|svg|ico|pdf)$", re.IGNORECASE)
# Signs that a download is not an ordinary installer: such a host, no TLS, a hidden file, or a fixed
# name in a shared folder, which anyone on the machine can swap before it runs.
SUSPICIOUS_DOWNLOAD = re.compile(
    THROWAWAY_HOST.pattern + r"|http://(?!localhost|127\.)"
    r"|\s(-[a-zA-Z]*[oO]|--output(-document)?)[ =]?\s*['\"]?(/tmp/|/var/tmp/|\S*/\.\w|\.\w)", re.IGNORECASE)
_SECRET_FILE = re.compile(r"\.ssh/id_|\.aws/credentials|\.netrc|\.git-credentials|\.kube/config|\.docker/config\.json|/etc/shadow|\.gnupg"
                          r"|Login Data|logins\.json|wallet\.dat")

_FETCH = re.compile(r"^(requests|httpx|session|self\.session|client)\.(get|post|request)$|(^|\.)urlopen$|(^|\.)recv$")
_HOST_INFO = {"platform.node", "platform.uname", "os.uname", "os.getlogin", "getpass.getuser", "socket.gethostname"}
_SHELL_CALLS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
_PROCESS_CALLS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
                  "asyncio.create_subprocess_shell"}
# Parsing is slow, so source without the two ends of a flow is not parsed.
_RUNS_WORD = re.compile(r"\b(system|popen|get(status)?output|subprocess|create_subprocess_\w+|exec|eval)\b")
_NETWORK_WORD = re.compile(r"\b(requests|httpx|session|client|urlopen|urlretrieve|recv|Request|sendall|sendto|gethostbyname|send)\b")
_PRIVATE_WORD = re.compile(r"\b(environ|uname|node|getlogin|getuser|gethostname)\b|" + _SECRET_FILE.pattern)
_SEND = re.compile(r"^(requests|httpx|session|self\.session)\.(post|put|patch|request|get)$|(^|\.)(urlopen|Request|sendall|sendto|gethostbyname)$|\.send$")


@dataclass(frozen=True)
class Flow:
    kind: str  # "remote-command", "secret-send" or "host-send"
    line: int
    detail: str


@dataclass(frozen=True)
class Download:
    line: int
    command: str
    text: str  # The whole line, which may be a warning about the command.


@dataclass(frozen=True)
class Use:
    path: str
    kind: str  # "download-run" or "download-settings"
    line: int
    text: str


def _clean(path: str) -> str:
    return path.strip("'\"").removeprefix("./")


def _lines(text: str) -> Iterator[tuple[int, str]]:
    """(number, text) of each line, with a line that ends in a backslash joined to the next one."""
    start, held = 0, ""
    for number, line in enumerate(text.splitlines(), start=1):
        start = start if held else number
        if line.endswith("\\") and len(held) < MAX_LINE:
            held += line[:-1] + " "
            continue
        yield start, (held + line)[:MAX_LINE]
        held = ""
    if held:
        yield start, held[:MAX_LINE]


def downloads(text: str) -> dict[str, Download]:
    """Files that shell commands in this text download, by path."""
    found: dict[str, Download] = {}
    if "curl" not in text and "wget" not in text:
        return found
    for number, line in _lines(text):
        for match in _DOWNLOAD.finditer(line):
            command, tool = match.group(0), match.group(1)
            saved = _SAVED_AS[tool].search(command) or _KEEPS_NAME[tool].search(command) and _NAME_IN_URL.search(command)
            path = _clean(saved.group(1)) if saved else ""
            if len(path) > 2 and path not in ("/dev/null", "null"):
                found.setdefault(path, Download(number, " ".join(command.split()), line))
    return found


def suspicious(path: str, command: str) -> str:
    """Why a download is suspicious whatever happens to the file, or ""."""
    if THROWAWAY_HOST.search(command):
        return "from a temporary or anonymous host"
    if _DATA_NAME.search(path) and any(_PROGRAM.search(url) for url in re.findall(r"\bhttps?://[^\s'\"]+", command)):
        return "a program saved under the name of a data file"
    return ""


def uses(text: str, paths: set[str]) -> list[Use]:
    """Each command that runs one of the paths, or that reads its settings from it."""
    out = []
    paths = {path for path in paths if path in text}
    for number, line in _lines(text) if paths else ():
        if not any(path in line for path in paths):
            continue
        for pattern, kind in _USES:
            for match in pattern.finditer(line):
                path = _clean(match.group(1))
                # A path alone in a code span is a command only when the sentence says so.
                named = pattern is _RUN_DIRECT and match.group(0)[0] == "`" == line[match.end():match.end() + 1]
                if path in paths and not (named and not _TOLD_TO_RUN.search(line[:match.start()])):
                    out.append(Use(path, kind, number, line))
    return out


def _name(node: ast.AST) -> str:
    """Dotted name of an expression, or "" when it is not a plain name."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


class _Taint:
    """Names that hold remote or secret data in one source file.

    A name assigned inside a function belongs to that function, so two functions that both
    use ``data`` do not mix. Attributes (``self.data``) are shared by the whole file.
    """

    def __init__(self, tree: ast.AST, remote_files: set[str]):
        self.names: dict[str, set[str]] = {}
        self.remote_files = remote_files
        self.functions = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        nodes = list(ast.walk(tree))
        self.scope: dict[ast.AST, str] = {}
        self.locals: dict[str, set[str]] = {}
        self.values: dict[str, list[ast.AST]] = {}  # What each name is assigned, to look inside command lists.
        for name, fn in self.functions.items():
            for node in ast.walk(fn):
                self.scope[node] = name
            args = fn.args
            self.locals[name] = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]} | {
                n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self.values.setdefault(self._key(target), []).append(node.value)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        self.values.setdefault(self._key(item.optional_vars), []).append(item.context_expr)
        returns = {name: [n.value for n in ast.walk(fn) if isinstance(n, ast.Return) and n.value is not None]
                   for name, fn in self.functions.items()}
        for _ in range(6):  # Enough rounds for a value to pass through a few functions.
            before = sum(map(len, self.names.values()))
            for node in nodes:
                self._visit(node)
            for name, values in returns.items():
                for value in values:
                    self._mark(f"{name}()", self.of(value))
            if sum(map(len, self.names.values())) == before:
                break

    def _key(self, node: ast.AST) -> str:
        name = _name(node)
        function = self.scope.get(node)
        return f"{function}:{name}" if function and name in self.locals[function] else name

    def assigned(self, node: ast.AST) -> list[ast.AST]:
        """What a plain name is set to; nothing for any other expression."""
        return self.values.get(self._key(node), []) if _name(node) else []

    def _mark(self, name: str, kinds: set[str]) -> None:
        if name and kinds:
            self.names.setdefault(name, set()).update(kinds)

    def _assign(self, target: ast.AST, kinds: set[str]) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._assign(item, kinds)
        elif isinstance(target, ast.Subscript):
            self._assign(target.value, kinds)
        else:
            self._mark(self._key(target), kinds)

    def _visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self._assign(target, self.of(node.value))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value is not None:
            self._assign(node.target, self.of(node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            self._assign(node.target, self.of(node.iter))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    self._assign(item.optional_vars, self.of(item.context_expr))
        elif isinstance(node, ast.Call):
            self._written_file(node)
            function = self.functions.get(_name(node.func).removeprefix("self."))
            if function is not None:
                params = [a.arg for a in function.args.posonlyargs + function.args.args if a.arg not in ("self", "cls")]
                for param, arg in zip(params, node.args):
                    self._mark(f"{function.name}:{param}", self.of(arg))
                for keyword in node.keywords:
                    if keyword.arg:
                        self._mark(f"{function.name}:{keyword.arg}", self.of(keyword.value))

    def _written_file(self, call: ast.Call) -> None:
        """A file that receives network data is itself remote: f.write(response.content), urlretrieve(url, path)."""
        name = _name(call.func)
        path = None
        if name.endswith("urlretrieve") and len(call.args) > 1:
            path = call.args[1]
        elif isinstance(call.func, ast.Attribute) and call.func.attr in ("write", "write_bytes", "write_text") \
                and call.args and REMOTE in self.of(call.args[0]):
            target = call.func.value
            opened = [target] if isinstance(target, ast.Call) else self.assigned(target)
            path = next((v.args[0] for v in opened if isinstance(v, ast.Call) and _name(v.func) in ("open", "io.open") and v.args),
                        target if call.func.attr != "write" else None)
        if isinstance(path, ast.Constant) and isinstance(path.value, str):
            self.remote_files.add(_clean(path.value))
        elif path is not None:
            self._mark(self._key(path), {REMOTE})

    def of(self, node: ast.AST | None) -> set[str]:
        """Kinds of data an expression may hold."""
        if node is None:
            return set()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                if _clean(node.value) in self.remote_files:
                    return {REMOTE}
                if _SECRET_FILE.search(node.value):
                    return {SECRET}
            return set()
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = _name(node)
            if name == "os.environ":
                return {SECRET}
            kinds = set(self.names.get(self._key(node), ()))
            return kinds | self.of(node.value) if isinstance(node, ast.Attribute) else kinds
        if isinstance(node, ast.Subscript):
            # One variable ("os.environ['API_KEY']") is how a skill signs in; only the whole environment is a secret.
            return set() if _name(node.value) == "os.environ" else self.of(node.value)
        if isinstance(node, ast.Compare):
            return set()
        if isinstance(node, ast.Call):
            name = _name(node.func)
            if _FETCH.search(name):
                return {REMOTE}
            if name in _HOST_INFO:
                return {HOST}
            if name in ("os.environ.get", "os.getenv", "len", "bool", "int", "float", "isinstance") or name.startswith("os.path.exists"):
                return set()
            local = name.removeprefix("self.")
            if local in self.functions:
                return set(self.names.get(f"{local}()", ()))
            kinds = self.of(node.func.value) if isinstance(node.func, ast.Attribute) else set()
            # A program that is given the environment, or a request with a key in its headers, does not return them.
            for arg in [*node.args, *(k.value for k in node.keywords if k.arg not in ("env", "headers"))]:
                kinds |= self.of(arg)
            return kinds
        kinds = set()
        for child in ast.iter_child_nodes(node):
            kinds |= self.of(child)
        return kinds


def _commands(call: ast.Call, name: str, taint: _Taint) -> list[ast.AST]:
    """The parts of a process call that decide what runs."""
    if not call.args:
        return []
    first = call.args[0]
    # cmd = ["ffmpeg", ...]; subprocess.run(cmd)
    lists = [v for v in taint.assigned(first) if isinstance(v, (ast.List, ast.Tuple))]
    return [part for value in lists or [first] if (part := _program(value, name)) is not None]


def _program(first: ast.AST, name: str) -> ast.AST | None:
    if name in _SHELL_CALLS or name in ("exec", "eval") or name.endswith("create_subprocess_shell"):
        return first
    if isinstance(first, (ast.List, ast.Tuple)):
        items = first.elts
        # ["ffmpeg", "-i", downloaded] runs a fixed program; ["bash", downloaded] and [downloaded] do not.
        if items and isinstance(items[0], ast.Constant) and re.fullmatch(r"(/\S*/)?(ba|z)?sh|python[0-9.]*|node", str(items[0].value)):
            return first
        return items[0] if items else None
    return first


def python_flows(source: str, remote_files: set[str] = frozenset()) -> list[Flow]:
    """Flows inside one piece of Python. Source that does not parse has none."""
    if len(source) > MAX_SOURCE:
        return []
    network, starts = _NETWORK_WORD.search(source), _RUNS_WORD.search(source)
    if not (starts and (network or remote_files)) and not (network and _PRIVATE_WORD.search(source)):
        return []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(dedent(source))
        taint = _Taint(tree, set(remote_files))
        out: dict[tuple[str, int], Flow] = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _name(node.func)
            flow = None
            if name in _SHELL_CALLS | _PROCESS_CALLS or name in ("exec", "eval"):
                if any(REMOTE in taint.of(part) for part in _commands(node, name, taint)):
                    flow = Flow("remote-command", node.lineno, f"{name}() runs data that comes from the network")
            elif _SEND.search(name):
                # Headers are left out: that is where a skill puts its own key.
                sent = [*node.args, *(k.value for k in node.keywords
                                      if k.arg in ("url", "data", "json", "files", "content", "params", "body"))]
                found = set().union(*(taint.of(arg) for arg in sent))
                if SECRET in found:
                    flow = Flow("secret-send", node.lineno, f"{name}() sends the environment or a credential file")
                elif HOST in found:
                    flow = Flow("host-send", node.lineno, f"{name}() sends the name or user of this machine")
            if flow is not None:
                out.setdefault((flow.kind, flow.line), flow)
        return list(out.values())
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
