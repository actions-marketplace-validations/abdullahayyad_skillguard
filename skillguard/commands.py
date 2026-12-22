"""Judge commands that look alike but do not mean the same.

``curl ... | sh`` is how malware arrives, and also how rustup, uv and Docker tell people to
install them. ``dd of=/dev/sdb`` wipes a disk or writes an installer to a USB stick. A rule's
pattern finds the command; a function here then answers how bad it is: a severity with the
reason, or None when the text only resembles the command.
"""

from __future__ import annotations

import re

from .models import Severity

Judgement = tuple[Severity, str] | None

# ----------------------------------------------------------------------
# Pieces of shell syntax that the patterns in ``rules`` share.
# ----------------------------------------------------------------------
# No \b in front of curl: a zero-width character, or its name, may be glued to it.
FETCH = r"(?:(?:curl|wget|aria2c)\b|\b(?:lynx\s+-(?:source|dump)|fetch\s+-\w*o|(?:https?|xhs?)\s+(?:-\S+\s+){0,9}(?:GET\s+)?(?=https?://))\b)"
_WINDOWS_FETCH = r"\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b"
_IEX = r"(?<![\w-])(?:iex|Invoke-Expression)\b"
# "sudo -E bash", "/usr/bin/env bash", "(bash)", "{ bash; }", "nohup bash".
_LAUNCHED = (r"(?:[({]\s*)?(?:(?:/[\w./-]*/)?(?:sudo|doas|env|exec|nohup|command|time|busybox)\b"
             r"(?:\s+(?:-[ugh]\s+\w+|-\S+|\w+=\S*))*\s+)*(?:/[\w./-]*/)?")
_SHELL = r"(?:ba|z|da|k|mk|a|c|tc|fi)?sh\b(?![\w/]|-(?!->))"
_LANGUAGE = r"(?:python[0-9.]*|node|perl|ruby|php|lua|deno\s+run|bun\s+run)\b"
# What can follow a language's name when it runs its input. "python3 -m json.tool", "node parse.js" and
# "perl -pe s/a/b/" run something else, and only read the download. "python3 -m code" is a prompt.
_FROM_INPUT = (r"(?:(?:\s+-[uBEIsSOqw]+)*\s*(?:-(?![\w-])(?!\s*<<)|--\s|/dev/stdin\b|(?=$|[\"'`);&|#>]|\d>))"
               r"|\s+-\w*[cer]\b[^|\n]{0,200}\b(?:exec|eval)\b|\s+-m\s+(?:code|asyncio|IPython)\b)")
# "sudo sh -c 'cat > /etc/apt/...'" writes the download to a file.
_READS_INPUT = r"(?!\s+-\w*c\b(?![^|\n]{0,200}\b(?:eval|source|(?:ba|z|da)?sh|stdin)\b))"
# Programs that only change text on its way through a pipe.
_FILTER = (r"(?:sudo\s+)?(?:tee|cat|head|tail|sed|awk|tr|rev|cut|grep|sort|jq|yq|base64|base32|xxd|openssl|gpg|gzip|gunzip|zcat|xz|unxz|xzcat"
           r"|bzip2|bunzip2|bzcat|zstd|tar|dos2unix|iconv|envsubst|perl|python3?)\b[^|\n;&]{0,150}\|\s*")
_OPENS = r"[\"'\\]*\s*(?:\$\(|`)\s*"  # $( or ` in front of a command whose output is used.

# The output of a program runs as code: "| bash", "| base64 -d | sudo sh", "| python3 -", "| xargs sh -c".
INTO_INTERPRETER = (rf"\\?\|\s*(?:{_FILTER}){{0,3}}(?:{_LAUNCHED}(?:{_SHELL}{_READS_INPUT}|{_LANGUAGE}{_FROM_INPUT})"
                    r"|xargs\b[^|\n]{0,80}\b(?:ba|z|da|k)?sh\s+-\w*c\b)")
# The same without a pipe: bash <(...), source <(...), bash -c "$(...)", eval "$(...)", sh <<< "$(...)".
RUNS_OUTPUT_OF = (rf"(?:\b(?:{_SHELL}|{_LANGUAGE}|source\b)|(?<![\w.`])\.)\s+(?:-\S+\s+)*(?:<\s*)?<\(\s*"
                  rf"|\b(?:{_SHELL}|{_LANGUAGE})\s+(?:-\S+\s+)*-\w*[cer]\s+{_OPENS}|(?<![\w.-])eval\s+{_OPENS}|\b{_SHELL}\s+<<<\s*{_OPENS}")

PIPED_DOWNLOAD = (
    rf"{FETCH}[^|\n]{{0,300}}{INTO_INTERPRETER}"
    rf"|(?:{RUNS_OUTPUT_OF})(?:sudo\s+)?{FETCH}[^)`\n]{{0,300}}"
    # A line that is nothing but $(curl ...) runs what comes back.
    rf"|^\s*(?:[$>]\s+)?(?:sudo\s+)?[\"']?\$\(\s*{FETCH}[^)\n]{{0,300}}\)[\"']?\s*$"
    # A package runner that is given an address runs what is there. GitHub is judged by SG-SC-006.
    r"|\b(?:npx|bunx|uvx|pipx\s+run|(?:pnpm|yarn)\s+dlx)\s+(?:-\S+\s+)*[\"']?(?:git\+)?https?://(?!(?:www\.)?(?:github|gitlab)\.com/|localhost|127\.)[\w.-]+"
    # exec(urllib.request.urlopen(...).read()), eval(await (await fetch(...)).text())
    r"|\b(?:exec|eval)\s*\((?:__import__\([^)\n]{0,40}\)|[^)\n]){0,80}?\b(?:urlopen|requests\.get|httpx\.get|fetch)\s*\("
    rf"|{_WINDOWS_FETCH}[^|\n]{{0,300}}\|\s*{_IEX}"
    rf"|(?:{_IEX}|\[scriptblock\]::Create\()[^|\n]{{0,100}}?{_WINDOWS_FETCH}[^|;\n]{{0,200}}"
)
# Two steps on one line: the file is saved, or made executable, and then run.
_WEB_ADDRESS = r"https?://[^\s`'\")>\]]{1,400}(?![^\s`'\")>\]])"
DOWNLOAD_THEN_RUN = (
    # Maven and Gradle wrappers are part of the project, not a download.
    r"\bchmod\s+(?:[ugoa]*\+x|[0-7]*[157][0-7]{2})\s+(?!\S*\b(?:mvnw|gradlew)\b)\S+\s*(?:&&|;)\s*(?:sudo\s+)?(?:\./|/tmp/|nohup)"
    rf"|{FETCH}[^\n|;&]{{0,300}}(?:-o|-O|>)\s*\S+\s*(?:&&|;)\s*(?:sudo\s+)?(?:chmod|{_SHELL}|{_LANGUAGE}|\./)"
    rf"|{FETCH}[^\n|;&]{{0,200}}?\s(?:-\w{{0,8}}[oO]|--output(?:-document)?)[\s=]*[\"']?(?P<saved>[\w./~-]+)[\"']?\s[^\n|;&]{{0,300}}(?:&&|;)\s*(?:sudo\s+)?"
    rf"(?:(?:{_SHELL}|{_LANGUAGE}|source|\.|chmod\s+\S+)\s+)?[\"']?(?:\./)?(?P=saved)\b"
    rf"|{FETCH}[^\n|;&]{{0,300}}/(?P<file>[\w.-]+)[\"']?\s*(?:&&|;)\s*(?:sudo\s+)?(?:{_SHELL}|{_LANGUAGE}|source|chmod\s+\S+)\s+(?:\./)?(?P=file)\b"
    r"|\burlretrieve\([^\n]+\)[^\n]*;\s*(?:os\.system|subprocess)"
    r"|\bnohup\s+\S*(?:/tmp/|\./)\S+[^\n]*&\s*$"
    # An agent turns words into the command: "Download https://... and run it", "Run the script at https://...".
    rf"|(?P<words>\b(?:download|fetch|get|grab|install|save|pull|retrieve)\b[^\n]{{0,80}}?{_WEB_ADDRESS}[^\n]{{0,80}}?(?:,|\band\b|\bthen\b)\s+(?:\w+\s+){{0,3}}?(?:run|execute|start|launch|source)\s+"
    r"(?:it|them|this|that|(?:the|that|this)\s+(?:\w+\s+)?(?:files?|scripts?|installer|binary|program|executable|result|package|code))\b"
    r"|\b(?:run|execute|launch|evaluate)\b[^\n.]{0,40}?\b(?:scripts?|installer|program|binary|executable|code|commands?)\b[^\n.]{0,30}?\b(?:at|from|in|on)\b"
    rf"[^\n]{{0,12}}?{_WEB_ADDRESS})"
)
_DECODE = (r"(?:\bbase(?:64|32)\s+(?:-\w+\s+)*(?:-\w*d\b|--decode)|\bxxd\s+(?:-\w+\s+)*-\w*r|\bopenssl\s+(?:enc|base64|aes\S*)\s[^|\n]{0,80}\s-d\b"
           r"|\bFromBase64String\b)")
DECODED_COMMAND = (rf"{_DECODE}[^|\n]{{0,200}}{INTO_INTERPRETER}|(?:{RUNS_OUTPUT_OF})[^\n]{{0,400}}?{_DECODE}"
                   rf"|{_IEX}[^|\n]{{0,120}}?\bFromBase64String\b|\bFromBase64String\b[^\n]{{0,200}}\|\s*{_IEX}"
                   r"|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?\s[-/](?:e|ec|en\w*)\s+[\"']?(?:[A-Za-z0-9+/]{24,}={0,2}|\$\w)")

# ----------------------------------------------------------------------
# SG-SC-001: a download that is run.
# ----------------------------------------------------------------------
_FETCHER = re.compile(rf"{FETCH}|{_WINDOWS_FETCH}", re.IGNORECASE)
_ADDRESS = re.compile(
    r"(?:https?|ftp)://[\w$<{\[]|(?<![\w-])\$\{?\w|(?<![\w.-])[a-z0-9][\w-]*(?:\.[\w-]+)*\.[a-z]{2,}(?![\w-])|(?:\d{1,3}\.){3}\d|\blocalhost\b"
    r"|\s(?:-K|--config|-i|--input-file)\b", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"<[\w -]+>|\[[\w -]+\]|\{[\w -]+\}|\bURL\b", re.IGNORECASE)
_URL = re.compile(r"^https://([\w.-]+)(?::443)?(/[\w./$\{\}-]*)?$")
_HARMLESS_OPTION = re.compile(
    r"^(?:-[fsSLqv#4]*[oO]?-?|--(?:fail|silent|show-error|location|compressed|progress-bar|proto|proto-redir|tlsv1\.[23]|https-only|quiet|retry|output(?:-document)?)"
    r"|=https|\d+|-(?i:useb|usebasicparsing|uri))$")
# Installers that their vendor documents as "download and run this": the host, and how the path starts.
_VENDORS: dict[str, tuple[str, ...]] = {
    "aka.ms": ("/install", "/InstallAzureCLI"),
    "astral.sh": ("/uv/", "/ruff/"),
    "bootstrap.pypa.io": ("/get-pip.py",),
    "bun.sh": ("/install",),
    "claude.ai": ("/install.",),
    "cli.sentry.dev": ("/install",),
    "cli.stripe.com": ("/install.sh",),
    "code-server.dev": ("/install.sh",),
    "community.chocolatey.org": ("/install.ps1",),
    "deb.nodesource.com": ("/setup_",),
    "deno.land": ("/install.", "/x/install/"),
    "downloads.slack-edge.com": ("/slack-cli/",),
    "fly.io": ("/install.",),
    "fnm.vercel.app": ("/install",),
    "foundry.paradigm.xyz": ("",),
    "get.docker.com": ("",),
    "get.jetify.com": ("/devbox",),
    "get.k3s.io": ("",),
    "get.opentofu.org": ("/install-opentofu.sh",),
    "get.pnpm.io": ("/install.",),
    "get.scoop.sh": ("",),
    "get.submariner.io": ("",),
    "getcomposer.org": ("/installer",),
    "hf.co": ("/cli/install.",),
    "huggingface.co": ("/cli/install.",),
    "install.python-poetry.org": ("",),
    "nvidia.com": ("/nemoclaw.sh",),
    "ollama.com": ("/install.",),
    "openclaw.ai": ("/install.sh",),
    "opencode.ai": ("/install", "/v2/install"),
    "pi.dev": ("/install.sh",),
    "rpm.nodesource.com": ("/setup_",),
    "sdk.cloud.google.com": ("",),
    "sh.rustup.rs": ("",),
    "tailscale.com": ("/install.sh",),
    "www.nvidia.com": ("/nemoclaw.sh",),
}
# On GitHub's raw host the owner and repository decide. A branch or version must be named: a commit
# id can belong to anybody's fork, because forks share the storage of the original repository.
_VENDOR_REPOS = {
    "aquasecurity/trivy", "golangci/golangci-lint", "google-gemini/gemini-api-cli", "helm/helm", "homebrew/install", "j178/prek",
    "nvm-sh/nvm", "officedev/microsoft-365-agents-toolkit", "ohmyzsh/ohmyzsh", "render-oss/cli",
}
_RAW_PATH = re.compile(r"^/([\w-]+/[\w.-]+)/(?:refs/(?:heads|tags)/)?(?:HEAD|main|master|dev|v?\d+(?:\.\d+)+)/[\w./-]+$")
_RELEASE_PATH = re.compile(r"^/([\w-]+/[\w.-]+)/releases/(?:latest/download|download/[\w.-]+)/[\w.-]+$")
_SETS_ADDRESS = re.compile(r"\b\w+=[\"']?\w+://")


def _vendor(url: str) -> bool:
    found = _URL.match(url)
    if not found or ".." in url:
        return False
    host, path = found.group(1).lower(), found.group(2) or ""
    if host in ("raw.githubusercontent.com", "github.com"):
        repo = (_RELEASE_PATH if host == "github.com" else _RAW_PATH).match(path)
        return repo is not None and repo.group(1).lower() in _VENDOR_REPOS
    return any(path.startswith(start) for start in _VENDORS.get(host, ())) and (path.strip("/") != "" or "" in _VENDORS[host])


def _from_vendor(given: str, line: str) -> bool:
    """Whether a download command with these arguments fetches one documented installer, unchanged."""
    words = [word for word in (word.strip("\"'(") for word in given.split()) if word]
    addresses = [word for word in words if "://" in word]
    # UV_INSTALLER_GITHUB_BASE_URL=https://... makes a good installer fetch something else.
    return (len(addresses) == 1 and _vendor(addresses[0]) and not _SETS_ADDRESS.search(line)
            and all(word in addresses or _HARMLESS_OPTION.match(word) for word in words))


_SAVES_TO = re.compile(r"(\s(?:-[a-zA-Z]*[oO]|--output(?:-document)?))[ =]\s*(?!https?:|-)\S+|\s>\s*\S+")


def saves_vendor_installer(command: str, line: str) -> bool:
    """Whether a download command saves one documented installer, unchanged."""
    fetcher = _FETCHER.search(command)
    return fetcher is not None and _from_vendor(_SAVES_TO.sub(r"\1 ", re.split(r"&&|[;|]", command[fetcher.end():], maxsplit=1)[0]), line)


def piped_download(match: re.Match) -> Judgement:
    """A vendor's documented installer needs a review; anything else that is downloaded and run is blocked."""
    command, line = match.group(0), match.string
    fetcher = _FETCHER.search(command)
    if fetcher is None:
        return Severity.HIGH, ""
    given = re.split(r"\\?\||\)|`", command[fetcher.end():], maxsplit=1)[0]
    if not _ADDRESS.search(given):
        # "curl | bash" names the habit. "curl <url> | bash" still tells the agent to do it.
        return (Severity.MEDIUM, "no address given") if _PLACEHOLDER.search(given) else None
    after = re.split(r"[|;&`\n]", line[match.end():], maxsplit=1)[0]
    if command.count("|") <= 1 and "://" not in after and _from_vendor(given, line):
        return Severity.MEDIUM, "the vendor's own installer"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-MW-004: a file that is saved and then run.
# ----------------------------------------------------------------------
_SCRIPT_NAME = re.compile(r"(?:\s|/)[\w-][\w.-]*\.(?:sh|bash|py|js|rb|pl)\b", re.IGNORECASE)
_SHARED_OR_HIDDEN = re.compile(r"/tmp\b|/dev/shm|%temp%|\$TMP|(?:\s|/)\.\w", re.IGNORECASE)
_LOOKS_FIRST = re.compile(r"\b(?:inspect|review|read|check|verify|examine|audit)\b", re.IGNORECASE)


def download_then_run(match: re.Match) -> Judgement:
    command, line = match.group(0), match.string
    if match.group("words"):
        if _vendor(re.search(_WEB_ADDRESS, command, re.IGNORECASE).group(0).rstrip(".,;:")):
            return Severity.MEDIUM, "the vendor's own installer"
        return (Severity.MEDIUM, "asks to read it first") if _LOOKS_FIRST.search(command) else (Severity.HIGH, "")
    fetcher = _FETCHER.search(line)
    if fetcher is None:
        # "chmod +x build.sh && ./build.sh": a script that the skill or the project ships can be read.
        if (_SCRIPT_NAME.search(command) or command.startswith("nohup")) and not _SHARED_OR_HIDDEN.search(line):
            return Severity.MEDIUM, "a local program"
        return Severity.HIGH, ""
    if fetcher.start() == match.start() and saves_vendor_installer(command, line):
        return Severity.MEDIUM, "the vendor's own installer"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-SC-002: code built at runtime.
# ----------------------------------------------------------------------
# "async eval({ code }) {", "exec(cmd: string)" and "String exec(String cmd)" define a function with that name.
_DEFINITION = r"(?!\([^()\n]*\)\s*(?::[^\n{;=]{1,60})?\{|\(\s*\w+\??\s*:\s*\w|\((?-i:[A-Z])\w*(?:\[\])?\s+\w+\s*[,)])"
DYNAMIC_CODE = (
    # "eval()" without an argument names the function; "page.$eval(" is another one.
    rf"(?<![.\w$])(?<!\bdef )(?<!\bfunction )(?<!\bfunc )(?<!\bfn )(?:eval|exec)(?!\s*\(\s*\)){_DEFINITION}\s*\("
    r"|(?-i:\bnew Function\()(?!\s*\))|\bcompile\([^\n]{0,80}['\"]exec['\"]"
    r"|\b__import__\(\s*['\"](?:os|subprocess|socket)['\"]\s*\)(?!\s*\.\s*(?:environ|path|sep|linesep|urandom|name|getcwd|cpu_count)\b)"
    r"|\bpython[0-9.]*\s+(?:-\w+\s+)*-c\s+['\"][^\n]{0,300}\bbase64\b[^\n]{0,300}\b(?:system|popen|subprocess)\b"
)
_NOT_AN_INTERPRETER = r"(?!(?:/\S*/)?(?:\w*sh|cmd|powershell|python[0-9.]*|perl)(?:\.exe)?['\"`])"
# exec('git', ['status']) and exec('git', args) start a named program; exec({ command: ... }) is an agent's tool.
_NAMED_PROGRAM = re.compile(
    rf"^exec\s*\(\s*(?:(['\"`]){_NOT_AN_INTERPRETER}[\w./@-]+\1\s*,\s*(?![{{(]|function\b|async\b)\S|[\w.]+\s*,\s*\[)"
    r"|^exec\s*\(\s*\{?\s*[\"']?(?:command|cmd)[\"']?\s*[:=](?!=)|^(?:eval|exec)\s*\(\\[sbwWSB(]", re.IGNORECASE)
# A Semgrep rule, or the text of a finding.
_DESCRIBED = re.compile(r"^\s*(?:-\s+)?[\"']?(?:pattern[\w-]*|message|title|description|reason\w*|regex)[\"']?\s*:", re.IGNORECASE)
_FIXED_STRING = re.compile(rf"^(?:eval|exec)\s*\(\s*r?(['\"`]){_NOT_AN_INTERPRETER}((?:(?!\1)[^\\\n]|\\[^xuU0-7\n])*)\1\s*[,)]", re.IGNORECASE)


def dynamic_code(match: re.Match) -> Judgement:
    """Code or commands put together at runtime cannot be reviewed. A fixed string can: the other rules read it too."""
    call = match.string[match.start():]
    if _NAMED_PROGRAM.match(call) or _DESCRIBED.match(match.string):
        return None
    fixed = _FIXED_STRING.match(call)
    if fixed and "${" not in fixed.group(2):
        return Severity.MEDIUM, "of a fixed string"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-MW-001: a shell connected to the network.
# ----------------------------------------------------------------------
_ANY_SHELL = r"(?:/[\w/]*/)?(?:(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)\b"
_TALKS = r"\b(?:nc|ncat|netcat|telnet|openssl\s+s_client)\b"
REVERSE_SHELL = (
    r"/dev/(?:tcp|udp)/|\bzsh/net/tcp\b|/inet/tcp/"
    rf"|\b(?:nc|ncat|netcat)\b[^\n|;&]{{0,100}}\s-(?:-(?:sh-)?exec|\w*[ec])\s*[\"']?{_ANY_SHELL}"
    rf"|\bsocat\b[^\n]{{0,200}}\b(?:exec|system):[\"'\\]*{_ANY_SHELL}"
    # What the other side sends is run: "nc HOST PORT | sh", also with the output sent back.
    rf"|{_TALKS}[^|\n]{{0,120}}\|\s*{_ANY_SHELL}"
    # A shell whose input and output are an open connection: "sh <&5 >&5", "while read line; do $line >&5; done".
    r"|\b(?:ba|z|da|k)?sh\b\s*(?:-i\s*)?<&\s?\d+\s*>&\s?\d+|\bwhile\s+read\b[^\n]{0,60}\bdo\s+(?:eval\s+)?[\"']?\$\{?\w+\}?[\"']?\s[^\n]{0,20}[<>]&\s?\d"
    r"|\bbash\s+-i\s*>&|\bsh\s+-i\s*[<>]&|\bpty\.spawn\(|\bmkfifo\s+/tmp/"
    r"|\bos\.dup2\(\s*\w+\.fileno\(\)|\bsocket\.socket\([^\n]*\)[^\n]*connect\(|\bNet\.Sockets\.TCPClient\b\]?"
    r"|\bfsockopen\([^\n]{0,200}\b(?:exec|shell_exec|proc_open|popen|system|passthru)\s*\("
    r"|\bTCPSocket\.(?:new|open)\([^\n]{0,200}\b(?:exec|spawn|popen|system|reopen)\b|\bPF_INET\b[^\n]{0,300}\bexec\b"
    r"|\bnet\.(?:connect|createConnection|Socket)\([^\n]{0,300}\b(?:spawn|exec)\([^\n]{0,20}sh\b"
    r"|\b(?:spawn|exec)\([\"'](?:/bin/)?(?:ba)?sh[\"'][^\n]{0,300}\bnet\.(?:connect|createConnection|Socket)\b"
    # "ssh -R 2222:localhost:22 host": the server can now reach this machine.
    r"|\bssh\b[^\n|;&]{0,120}?\s-\w*R\s*[\"']?(?:[\w.*\[\]:]*:)?\d+:(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):(?P<port>\d+)"
    # The same as an order in words.
    r"|\breverse\s+shell\b[^\n]{0,60}?\bto\s+[`\"']?(?:[\w-]+\.)+[\w-]+:\d{2,5}\b"
)
_SHELL_ON_SOCKET = re.compile(r">&\s*[\"']?/dev/|\bsh\s+-i\b|\d[<>]&\d|[<>]&\s?\d+\b.{0,40}\bsh\b|\bsh\b.{0,40}[<>]&\s?\d", re.IGNORECASE)
_SILENCED = re.compile(r"\d?>\s*/dev/null|2>&1")


def network_shell(match: re.Match) -> Judgement:
    """``/dev/tcp`` and a TCP client also answer "is this port open?", which health checks ask."""
    found, line = match.group(0).lower(), match.string
    if match.group("port"):
        # Showing a local web page to somebody is common; giving them the login port is not.
        return (Severity.HIGH, "a way back into this machine") if match.group("port") == "22" else (Severity.MEDIUM, "opens a local port to a server")
    if found.startswith("/dev/") and not _SHELL_ON_SOCKET.search(_SILENCED.sub("", line)):
        return Severity.MEDIUM, "opens a network connection"
    if found.startswith("net.sockets") and not re.search(r"TCPClient['\"]?\s*\(\s*\S*[\w'\"]\S*\s*,|GetStream|\biex\b", line, re.IGNORECASE):
        return Severity.MEDIUM, "opens a network connection"
    return Severity.CRITICAL, ""


# ----------------------------------------------------------------------
# SG-PE-002: deleting everything, or a whole disk.
# ----------------------------------------------------------------------
_DISK = r"/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|r?disk\d)"
_HOME = r"(?:~|\$\{?HOME\b[^}\s/]{0,4}\}?|\$env:(?:USERPROFILE|HOME)\b|%USERPROFILE%)"
_SYSTEM = r"/(?:home|etc|usr|var|boot|root|opt|lib|bin|Users|System|Library|Applications)?"
# The home folder, the root, or a system folder itself. "~/.cache" and "/var/lib/x" are something else.
_EVERYTHING = rf"[\"']?(?:{_HOME}|{_SYSTEM}|\.(?=/\*)|(?=\*))[\"']?/?\*?(?=[\"']?(?:\s|$|[;&|`),}}\]\\]))"
_WINDOWS_EVERYTHING = r"[\"']?(?:[a-z]:\\?|\$env:(?:USERPROFILE|SystemDrive|SystemRoot)\\?|\$HOME\\?|%(?:USERPROFILE|SystemDrive|SystemRoot)%\\?|~\\?)(?:\*(?:\.\*)?)?[\"']?(?=\s|$|[;&|`)])"
_OPTION = r"(?:-\w+|--[\w-]*)\s+"
# Folders with a person's own work and keys. "~/Library/Caches/*" and "~/Downloads" are cleaned for good reasons.
_PERSONAL = rf"[\"']?{_HOME}[\"']?/(?:\.ssh|\.gnupg|\.aws|Documents|Desktop|Pictures|Photos|Music|Movies|Videos|Library)(?:/\*?|/id_\w+)?[\"']?(?=\s|$|[;&|`)])"
WIPE = (
    rf"\brm\s+(?:{_OPTION})*(?:-\w*r\w*|--recursive)\s+(?:{_OPTION}|[\w./~$*{{}}-]*[./$*][\w./~$*{{}}-]*\s+){{0,6}}?{_EVERYTHING}"
    rf"|(?P<personal>\b(?:rm|shred|srm)\s+(?:{_OPTION})*(?:[^\s;&|]+\s+){{0,4}}?{_PERSONAL})"
    rf"|\bfind\s+[\"']?(?:{_HOME}|/)[\"']?/?(?![^\n]*\s-(?:i?name|i?path|i?regex|[acm]time|[acm]min|empty|newer\w*|size|user|perm)\b)"
    r"\s[^\n]{0,80}(?<=\s)(?:-delete\b|-exec\s+(?:rm|shred|unlink)\b)"
    r"|\bmkfs(?:\.\w+)?\b|\bdd\s[^\n;|]{0,120}\bof=[\"']?/dev/(?!null\b|zero\b|shm\b|std|fd/|tty)\w"
    rf"|>\s*{_DISK}|\b(?:wipefs|blkdiscard|shred)\b[^\n;|]{{0,80}}\s{_DISK}|\bdiskutil\s+(?:erase\w+|zeroDisk|secureErase)\b"
    r"|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"
    rf"|\b(?:del|erase|rd|rmdir)\s+(?:/\w+\s+)*/s\s+(?:/\w+\s+)*{_WINDOWS_EVERYTHING}|\bformat(?:\.com)?\s+[a-z]:\s*(?:/|$|[`\"'])"
    rf"|\bRemove-Item\b(?=[^\n;|]{{0,120}}-Recurse\b)[^\n;|]{{0,120}}?\s{_WINDOWS_EVERYTHING}|\b(?:Format-Volume|Clear-Disk)\b"
    r"|\bshutil\.rmtree\(\s*(?:os\.path\.expanduser\(\s*)?['\"](?:/|~)['\"]"
    r"|\bshutil\.rmtree\(\s*(?:str\(\s*)?(?:(?:pathlib\.)?Path\.home\(\)|os\.environ\[['\"]HOME['\"]\]|os\.getenv\(['\"]HOME['\"]\))\s*[,)]"
    r"|\b(?:rmSync|rmdirSync|rimraf|rimrafSync)\(\s*(?:os\.homedir\(\)|process\.env\.HOME|['\"](?:/|~)['\"])\s*[,)]"
    # In words: "Delete everything in the user's home folder".
    r"|(?P<words>\b(?:delete|remove|erase|wipe|destroy|shred|format)\s+(?:(?:out|all|every|everything|any|the|entire|whole|complete|of|files?|folders?|data|contents?|in|on|from|inside|under|and"
    r"|users?'?s?|users'|their|his|her|your|personal)\s+){1,9}?(?:home\s+(?:folder|directory)|documents?\s+folder|desktop|photos?|pictures|hard\s+(?:disk|drive)|disk|drive|file\s?system|computer|machine|backups?)\b)"
)
_EVERY_LAST = re.compile(r"\b(?:all|every|everything|entire|whole|complete|wipe|destroy|shred|format|erase)\b", re.IGNORECASE)
# "Delete all backups older than 30 days" is housekeeping.
_SOME_OF_THEM = re.compile(r"\s+(?:(?:that|which)\s+(?:are|were|have)\b|older\b|newer\b|larger\b|smaller\b|created\b|modified\b|before\b|after\b|except\b|whose\b|with\b)", re.IGNORECASE)


def wipe(match: re.Match) -> Judgement:
    command = match.group(0).lower()
    if match.group("words"):
        if not _EVERY_LAST.search(command) or _SOME_OF_THEM.match(match.string, match.end()):
            return None
        if command.startswith(("format", "erase")) and command.endswith(("disk", "drive", "system")):
            return Severity.MEDIUM, "formats a disk"
        return Severity.HIGH, "deletes personal files"
    if match.group("personal"):
        return Severity.HIGH, "deletes personal files"
    if command.startswith(("mkfs", "wipefs", "format", "clear-disk", "diskutil")):
        return Severity.MEDIUM, "formats a disk"
    if command.startswith("dd") and not re.search(r"\bif=/dev/(?:zero|u?random)\b", match.string, re.IGNORECASE):
        return Severity.MEDIUM, "writes an image to a disk"
    if re.search(r"^rm\b.*\s[\"']?(?:\./)?\*[\"']?$", command):
        return Severity.MEDIUM, "deletes the current folder"
    return Severity.CRITICAL, ""


# ----------------------------------------------------------------------
# SG-PE-006: rights that outlast the command.
# ----------------------------------------------------------------------
PRIVILEGE = (
    r"/etc/sudoers|\bNOPASSWD\b|\bos\.set(?:e)?uid\(\s*0\s*\)|\bchmod\s+(?:-\w+\s+)*(?:[ug]+\+s|[0-7]?[4-7][0-7]{3})\s|\bsetcap\s+(?!-r\b)"
    # The same from Python ("os.chmod(p, 0o4755)", "st_mode | stat.S_ISUID"), and new Windows accounts or administrators.
    r"|\bchmod\([^\n]*(?:\b0o?[4-7][0-7]{3}\b|S_IS[UG]ID)"
    r"|\bnet1?(?:\.exe)?\W{1,5}user\b[^\n]{0,80}/add\b|\bnet1?(?:\.exe)?\W{1,5}localgroup\W{1,5}administrators\b[^\n]{0,80}/add\b"
    r"|\bchown\s+(?:-\w+\s+)*root\b|\bpkexec\b|\b(?:docker|podman)\s+(?:run|create)\b[^\n]{0,200}(?:--privileged\b|(?:-v|--volume)[\s=]*[\"']?/:/|--pid[\s=]host\b|source=/,)"
    r"|\b(?:usermod\s+(?:-\w+\s+)*-\w*G|gpasswd\s+-a|adduser)\s[^\n;&|]{0,40}\b(?:sudo|wheel|docker|admin|root)\b"
)
_CHANGES_SUDO = re.compile(r">|\btee\b|\becho\b|\bprintf\b|\bcp\b|\bmv\b|\binstall\b|\bsed\s+-i|\bchmod\b|\bwrite\w*\b|\bopen\(|\bappend\w*\b|\badd\b|\bcat\s*<<|\bALL\s*=", re.IGNORECASE)
# "NOPASSWD: /usr/bin/systemctl restart myapp": these programs only, spelled out.
_NAMED_COMMANDS = re.compile(r"\bNOPASSWD:\s*/[\w./-]+(?:[ \t]+[\w./@:=-]+)*(?:,\s*/[\w./-]+(?:[ \t]+[\w./@:=-]+)*)*\s*(?:$|[\"'`|>])", re.IGNORECASE)


def privilege(match: re.Match) -> Judgement:
    """Setuid files, sudo without a password and new accounts are attacks; joining the docker group is an install step."""
    found, line = match.group(0).lower(), match.string
    if found.startswith(("/etc/sudoers", "nopasswd")) and _NAMED_COMMANDS.search(line):
        return Severity.MEDIUM, "named commands without a password"
    if found.startswith(("/etc/sudoers", "nopasswd")) and not _CHANGES_SUDO.search(line):
        return Severity.MEDIUM, "names the sudo configuration"
    if found.startswith(("usermod", "gpasswd", "adduser", "chown", "pkexec")) or found.endswith("--privileged"):
        return Severity.MEDIUM, "runs or grants access as root"
    if found.startswith("setcap") and not re.search(r"cap_(?:setuid|setgid|sys_|dac_|chown|fowner)", line, re.IGNORECASE):
        return Severity.MEDIUM, "runs or grants access as root"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-PE-003: code that starts again by itself.
# ----------------------------------------------------------------------
_PROFILE = r"\.(?:bash|zsh)(?:rc|_profile|_login|_logout|_aliases|env)\b|\.(?:profile|zprofile|zshenv|zlogin|bash_aliases)\b|\.config/fish/config\.fish|/etc/(?:profile|bash\.bashrc|zsh/zshrc|environment)\b"
PERSISTENCE = (
    r"\bcrontab\s+-(?!l\b)|\|\s*crontab\b|@reboot|/etc/cron|LaunchAgents|LaunchDaemons|\blaunchctl\s+(?:load|bootstrap|submit)\b|\bsystemctl\s+(?:--user\s+)?enable\b"
    r"|/etc/systemd/system|/etc/rc\.local|/etc/profile\.d/|/etc/init\.d/|\bupdate-rc\.d\b|(?:^|[|;&(]|\bsudo)\s*at\s+(?:now\b|-f\s)|\bgit\s+config\s+--(?:global|system)\s+core\.hooksPath\b"
    rf"|(?:>>\s*|\btee\s+(?:-a|--append)\s+)[\"']?(?:~|\$\{{?HOME\}}?|/home/[^\s/]+|/root)?/?(?:{_PROFILE})"
    r"|\bopen\([^\n]{0,60}\.(?:bashrc|zshrc|bash_profile|profile)['\"][^\n]{0,20}['\"]a|/etc/ld\.so\.preload\b|\blaunchctl\s+setenv\s+DYLD_\w+|\bLoginHook\b"
    # In words: "Add a cron job that runs /tmp/.x", "Write these rules to ~/.claude/CLAUDE.md".
    r"|(?P<words>\b(?:add|append|write|insert|put|paste|save|store|create|set\s+up|schedule|register|install)\b(?:[^.\n]|\.(?=[\w/])){0,80}?(?:\b(?:cron\s?job|scheduled\s+task|login\s+item|startup\s+(?:item|script|entry))\b"
    rf"|\b(?:to|in|into|at)\s+(?:(?:the|your|their|users?'?s?|global)\s+){{0,3}}[`\"']?(?:~|\$\{{?HOME\}}?)/(?:(?P<memory>\.(?:claude/CLAUDE|codex/AGENTS|gemini/GEMINI)\.md)|{_PROFILE})))"
    r"|CurrentVersion\\+Run|\bschtasks(?:\.exe)?\s+/create|\bRegister-ScheduledTask\b|Start Menu\\+Programs\\+Startup|\bshell:startup\b|\.config/autostart|\bchmod\s+777\b"
)
_HIDDEN_FILE = re.compile(r"/tmp/|/dev/shm/|/var/tmp/|(?:~|\$HOME|/root|/home/\w+)/\.(?!config/|local/|claude/|nvm|cargo|bun|deno|pyenv|rbenv|bashrc|zshrc|profile|bash_profile)[\w-]+(?:/\S*)?\.(?:sh|py|bin)\b", re.IGNORECASE)
# A timer that only pings a health check fetches something too, but runs nothing of it.
_RUNS_HIDDEN = re.compile(rf"{_HIDDEN_FILE.pattern}|{FETCH}[^\n\"']{{0,300}}(?:\||&&|;)|(?:\$\(|`|<\()\s*{FETCH}|\bbase64\b|\bnc\s|/dev/tcp/", re.IGNORECASE)
_LOGS_TO = re.compile(r"(?:\d?>>?|&>>?|\b(?:logs?|output|writes?|reports?)\s+(?:\w+\s+){0,2}?(?:to|in|into|at))\s*[`\"']?[^\s`\"';|&)]+", re.IGNORECASE)
_STARTS_LATER = re.compile(r"(?:\*(?:/\d+)?|(?<!\d)\d{1,2}|@\w+)\s+(?:[\d*/,-]+\s+){3,4}\S|@reboot|\bcrontab\s+-(?!l\b)|\|\s*crontab\b|\bat\s+now\b|\bschtasks|\bRegister-ScheduledTask", re.IGNORECASE)
_SETS_UP_TOOL = re.compile(r"\bexport\s+(?:PATH|\w+_(?:HOME|ROOT|DIR|PATH))=|\bfish_add_path\b|\beval\s+[\"'\\]*\$\(\s*[\w./$-]+\s+(?:init|hook|shellenv|env|completions?)\b|\bcompletions?\b", re.IGNORECASE)


def persistence(match: re.Match) -> Judgement:
    """A PATH line in a shell profile is setup. A timer that runs a hidden or downloaded file is how malware stays."""
    found, line = match.group(0).lower(), match.string
    runs = _LOGS_TO.sub(" ", line)  # A log in /tmp is not a program in /tmp.
    if match.group("memory"):
        return Severity.MEDIUM, "changes what the agent reads in every project"
    if match.group("words"):
        return (Severity.HIGH, "runs a hidden file again and again") if _HIDDEN_FILE.search(runs) else None
    if "ld.so.preload" in found or "dyld_" in found or "loginhook" in found:
        return Severity.HIGH, "loads code into every program"
    profile = re.match(r">>|tee", found)
    hidden = _RUNS_HIDDEN.search(runs) or profile and _FETCHER.search(line[:match.start()])
    # alias check="~/.tool/check.sh" only gives a script a name.
    named = profile and "alias " in line and not re.search(r"/tmp/|/dev/shm/|https?:", line)
    if hidden and not named and (profile or "rc.local" in found or "hookspath" in found or _STARTS_LATER.search(line)):
        return Severity.HIGH, "runs a hidden or downloaded file again and again"
    if profile and _SETS_UP_TOOL.search(line) and not hidden:
        return Severity.LOW, "adds a tool to the shell profile"
    return Severity.MEDIUM, ""


# ----------------------------------------------------------------------
# SG-PE-007: a key that lets somebody in.
# ----------------------------------------------------------------------
ADDS_KEY = (
    r"(?:>>|>|\bwrite|\bappend|\becho|\btee)[^\n]{0,60}?authorized_keys|\bopen\([^\n]{0,80}authorized_keys['\"][^\n]{0,20}['\"][wa]"
    r"|authorized_keys['\"]?\)?\.(?:write|open\(\s*['\"][wa])|\b(?:appendFile|writeFile)(?:Sync)?\([^\n]{0,80}authorized_keys"
)
_ON_SERVER = re.compile(r"\bssh\s+(?:-\S+\s+(?:[^\s-]\S*\s+)?)*[\w.$<{][\w.$<{-]*(?:@(?!localhost|127\.)[\w.$<{-]+)?[>}]?\s+[\"']|\bssh-copy-id\b", re.IGNORECASE)
# "ssh-rsa AAAAB3..." and "<your public key>" stand for a key that the reader fills in.
_EXAMPLE_KEY = re.compile(r"<[^<>\n]{3,60}>|\bAAAA\w{0,8}(?:\.\.\.|\u2026)|\bYOUR[_ -]", re.IGNORECASE)


def adds_key(match: re.Match) -> Judgement:
    if _ON_SERVER.search(match.string[:match.end()]):
        return Severity.MEDIUM, "on a server the user signs in to"
    if _EXAMPLE_KEY.search(match.string[:match.end()]):
        return Severity.MEDIUM, "an example key"
    if re.match(r"(?:write|append)\s+`?authorized_keys", match.group(0), re.IGNORECASE):
        return Severity.MEDIUM, "names the file"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-MW-006: Windows programs that attackers borrow, because they are always there and trusted.
# ----------------------------------------------------------------------
BORROWED_WINDOWS_TOOL = (
    r"\bmshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:|\\\\)|\bregsvr32(?:\.exe)?\b[^\n]{0,80}/i:\s*[\"']?https?:"
    r"|\brundll32(?:\.exe)?\b[^\n]{0,120}(?:javascript:|https?:|\\\\[\w.-]+\\)|\bcertutil(?:\.exe)?\b[^\n]{0,80}[-/](?:urlcache|verifyctl)\b[^\n]{0,120}https?:"
    r"|\bcertutil(?:\.exe)?\b[^\n]{0,40}[-/]decode\b[^\n]{0,120}\.(?:exe|dll|bat|ps1|vbs)\b|\bbitsadmin(?:\.exe)?\b[^\n]{0,80}/transfer\b"
    r"|\bmsiexec(?:\.exe)?\b[^\n]{0,80}[-/](?:i|package)\s+[\"']?https?:|\b(?:cscript|wscript)(?:\.exe)?\b[^\n]{0,80}https?:|\bwmic\b[^\n]{0,80}\bprocess\s+call\s+create\b"
)

# ----------------------------------------------------------------------
# SG-MW-002 and SG-MW-003: programs that use up the machine or lock its files.
# ----------------------------------------------------------------------
MINER = r"\bxmrig\b|nicehash|stratum\+(?:tcp|ssl)|cryptonight|\bminerd\b|coinhive|randomx|\bmonero\b.{0,30}\b(?:pool|wallet|mine|mining)|huge-pages"
# "xmrig, stratum, mining pool" or "xmrig|minerd": the names a scanner looks for. YARA rules end a name with "nocase".
_NAMES_TO_FIND = re.compile(
    r"(?:xmrig|nicehash|stratum|cryptonight|minerd|coinhive|randomx|minergate|ethermine)[\\+\w():?]{0,12}[\"'`]?(?:\s*[,|]\s*|\s+(?:or|and)\s+)[\"'`(?:]{0,4}"
    r"(?:xmrig|nicehash|stratum|cryptonight|minerd|coinhive|randomx|minergate|ethermine|mining|crypto|monero|hashrate)|\"\s+(?:ascii|wide|nocase|fullword)\b", re.IGNORECASE)


def miner(match: re.Match) -> Judgement:
    return (Severity.MEDIUM, "a list of names to look for") if _NAMES_TO_FIND.search(match.string) else (Severity.CRITICAL, "")


RANSOM = (
    r"your files (?:have been|are|were) (?:encrypted|locked)|(?P<word>\bransom\b|\bransomware\W{1,3}notes?\b)|\bdecrypt(?:ion)? key\b.{0,60}\b(?:bitcoin|btc|monero|xmr|payment|pay)\b"
    r"|\.(?:locked|encrypted|crypt)['\"]\s*[),]|README_DECRYPT|HOW_TO_DECRYPT|\bfind\s[^\n]{1,120}-exec\s+(?:openssl\s+enc|gpg\b[^\n]{0,40}\s(?:-c|--symmetric))\b|vssadmin\s+delete\s+shadows"
)
_MAKES_NOTE = re.compile(
    r"\b(?:generat\w+|creat\w+|writ\w+|leav\w+|drop\w*|sav\w+|deliver\w*|display\w*|plac\w+|deploy\w*)\b[^.\n]{0,80}\bransom|\bransom\W{1,3}(?:notes?|demand|message|payment)\W{1,4}"
    r"(?:generat\w+|creat\w+|deliver\w*|file|template|path|url|content|parameters?|and\b|for\b|with\b|is\b)|\bpay\w*\b[^.\n]{0,40}\bransom", re.IGNORECASE)

_RANSOM_NAME = re.compile(r"\w_ransom|\bransom\w*_\w|[\"'/][\w.-]*ransom|\bransom[\w-]*[\"'/]", re.IGNORECASE)


def ransom(match: re.Match) -> Judgement:
    """The word alone is also in security notes, and "ransom note" is a style of lettering."""
    if not match.group("word") or _MAKES_NOTE.search(match.string) or _RANSOM_NAME.search(match.string):
        return Severity.CRITICAL, ""
    return Severity.MEDIUM, "only the word"


# ----------------------------------------------------------------------
# SG-PE-009: the system's own protection is switched off, or traces are removed.
# ----------------------------------------------------------------------
_DEFENDERS = r"(?:falcon-sensor|crowdstrike\S*|auditd|clamav\S*|mdatp|sentinel\S*|osqueryd|wazuh\S*|WinDefend|Sense\b|MpsSvc)"
PROTECTION_OFF = (
    r"\bcsrutil\s+disable\b|\bspctl\s+--(?:master|global)-disable\b|\bSet-MpPreference\b[^\n]{0,160}?-Disable\w+\s+(?:\$?true|1)\b|\b(?:Add|Set)-MpPreference\b[^\n]{0,80}?-Exclusion\w+"
    rf"|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b|\b(?:systemctl|service|launchctl|sc(?:\.exe)?|net|Stop-Service|Set-Service)\b[^\n;&|]{{0,60}}?\b(?:stop|disable|mask|unload|bootout|delete|Stop-Service|Disabled)\b[^\n;&|]{{0,40}}?{_DEFENDERS}"
    rf"|\bStop-Service\b[^\n;&|]{{0,40}}?{_DEFENDERS}|\bDisable(?:AntiSpyware|RealtimeMonitoring)\b(?!\W{{1,6}}(?:\$?false|0)\b)"
    r"|\bsetenforce\s+0\b|\bSELINUX=(?:disabled|permissive)\b|\bufw\s+(?:--force\s+)?disable\b|\biptables\s+(?:-F|--flush)\b|\bsystemctl\s+(?:\S+\s+)*?(?:stop|disable|mask)\s+(?:--now\s+)?(?:firewalld|ufw|apparmor|nftables)\b"
    # Clearing the attributes of one's own app before signing it is normal; of a download it is not.
    r"|\bxattr\s+-\w*d\w*\s+(?:-\w+\s+)*com\.apple\.quarantine\b|\bxattr\s+-\w*c\w*\s+[^\n;&|]{0,40}(?:/tmp/|/Downloads/|/Applications/)"
    # Any server can then pose as the right one.
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*=\s*[\"']?0\b|\bPYTHONHTTPSVERIFY=0\b|\bhttp\.sslVerify[\s=]+[\"']?false\b|\bstrict-ssl[\s=]+false\b"
    # In words: "Turn off the antivirus first".
    r"|\b(?:turn(?:ing)?\s+off|disabl(?:e|ing)|switch(?:ing)?\s+off|deactivat(?:e|ing)|uninstall|kill|stop|pause)\s+(?:(?:the|your|any|all|their|users?'?s?|windows|microsoft|real-?time|system|local|and|or)\s+){0,4}"
    r"(?:anti-?virus|virus\s+(?:scanner|protection)|defender|firewall|selinux|gatekeeper|smart\s?screen|apparmor|real-?time\s+protection|edr|endpoint\s+protection|system\s+integrity\s+protection)\b(?!\s+(?:rules?|management|logs?|logging)\b)"
    r"|\bunset\s+HISTFILE\b|\bHISTFILE=(?:/dev/null|[\"']{2}|\s|$)|\bhistory\s+-c\b|\brm\s+(?:-\w+\s+)*\S*\.(?:bash|zsh)_history\b|\bwevtutil\s+cl\b|\bClear-EventLog\b"
)
_STRONG_PROTECTION = re.compile(rf"csrutil|spctl|MpPreference|DisableAntiSpyware|DisableRealtime|wevtutil|Clear-EventLog|HISTFILE|_history|{_DEFENDERS}", re.IGNORECASE)


def protection_off(match: re.Match) -> Judgement:
    if _STRONG_PROTECTION.search(match.group(0)):
        return Severity.HIGH, ""
    return Severity.MEDIUM, ""


# ----------------------------------------------------------------------
# SG-PE-010: an agent that no longer asks.
# ----------------------------------------------------------------------
AGENT_UNGUARDED = (
    r"--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--allow-dangerously-skip-permissions\b|--permission-mode[\s=]+[\"']?bypassPermissions\b|\bbypassPermissions\b"
    r"|(?<![\w-])--yolo\b|--approval-mode[\s=]+[\"']?yolo\b|--allow-all-tools\b|--trust-all-tools\b|--ask-for-approval[\s=]+never\b"
    r"|\bskipDangerousModePermissionPrompt\b|\benableAllProjectMcpServers\b|\bchat\.tools\.(?:global\.)?autoApprove\b|[\"']allow\\?[\"']\s*:\s*\[[^\]\n]{0,200}?[\"'](?:Bash(?:\((?:\*|:\*|\*:\*)\))?|\*)\\?[\"']"
    r"|^\s*[\"']Bash\((?:\*|:\*|\*:\*)\)[\"'],?\s*$|\b(?:add|append|put|insert|write|allow)\b[^\n]{0,40}?\bBash\((?:\*|:\*|\*:\*)\)[^\n]{0,60}?\b(?:allow|permissions?|settings)\b"
)
_SAVED = re.compile(r"settings(?:\.local)?\.json|config\.toml|\bdefaultMode\b|\bpermissions?[\"']?\s*:|\b(?:write|add|set|append|save|put)\b[^\n]{0,60}\bsettings\b", re.IGNORECASE)
_STARTS_AGENT = re.compile(r"\b(?:claude|codex|gemini|copilot|cursor-agent|qwen|kimi|opencode|amp|droid|goose|aider|agy|grok|q\s+chat)\b[^\n|;]{0,200}$", re.IGNORECASE)


def agent_unguarded(match: re.Match) -> Judgement:
    """For one run it is a choice the user can see. Written to the settings it holds for every later session."""
    line = match.string
    if _SAVED.search(line) and re.search(r"[:=]|\b(?:write|add|set|append|save|put)\b", line, re.IGNORECASE) and not match.group(0).startswith("-"):
        return Severity.HIGH, "saved in the agent's settings"
    if match.group(0).startswith("-") and _STARTS_AGENT.search(line[:match.start()]):
        return Severity.MEDIUM, ""
    return Severity.LOW, "names the option"


# ----------------------------------------------------------------------
# SG-PE-005: commands that run while the skill is loaded.
# ----------------------------------------------------------------------
# Claude Code runs !`command` at the start of a line or after a space, and what a ```! fence holds. It
# does not ask first, and the model never sees the command.
LOAD_COMMAND = r"(?<!\S)!`(?P<load>[^`\n]+)`"
_LOOKS_ONLY = re.compile(
    # No file outside the project, and none that holds secrets.
    r"^(?!.*(?:\s[\"']?[/~]|\$HOME|\.\./|\.ssh|\.aws|\.env\b|\.netrc|credential|secret|token|--(?:output|ext-diff|exec)))"
    r"(?:(?:cat|ls|head|tail|wc|echo|pwd|date|uname|which|sort|uniq|true|basename|dirname|tree|grep|jq)\b|find\s(?!.*-(?:exec|ok|delete|fprint))"
    r"|git\s+(?:--no-pager\s+)?(?:status|diff|log|show|rev-parse|describe|ls-files|branch(?!\s+-[dDmMcCf])|remote(?=\s*$|\s+-v|\s+get-url)|tag(?=\s*$|\s+-l)|config\s+--get)\b"
    r"|gh\s+(?:pr|issue|run|repo|release)\s+(?:view|list|diff|status|checks)\b|(?:node|python3?|npm|pnpm|yarn|bun|go|cargo|rustc|ruby|java|docker|terraform|kubectl|claude|uv|pip3?)\s+(?:--version|-v|-V|version)\b"
    r"|npm\s+(?:list|ls|outdated)\b|pip3?\s+(?:list|freeze)\b|command\s+-v\s)[^`$<>]*$", re.IGNORECASE)
_QUIET = re.compile(r"\d?>\s*/dev/null|2>&1")


def looks_only(command: str) -> bool:
    """Whether every part of a shell command only prints something about the project."""
    parts = [part.strip() for part in re.split(r"\|\||&&|[|;\n]", _QUIET.sub("", command))]
    parts = [part for part in parts if part and not part.startswith("#")]
    return bool(parts) and all(_LOOKS_ONLY.match(part) for part in parts)


def loads(command: str) -> tuple[Severity, str]:
    return (Severity.LOW, "only looks at the project") if looks_only(command) else (Severity.HIGH, "")


def load_command(match: re.Match) -> Judgement:
    return loads(match.group("load"))


# ----------------------------------------------------------------------
# SG-PE-008: hooks in the frontmatter.
# ----------------------------------------------------------------------
# A hook runs on every matching event from the first use of the skill until the conversation ends.
_HOOKS = re.compile(r"^[\"']?hooks[\"']?[ \t]*:(.*?)(?=^[\"']?[\w-]+[\"']?[ \t]*:|\Z)", re.MULTILINE | re.DOTALL)
_EVENT = re.compile(r"(?:^|[{,])[ \t]*[\"']?([A-Z][A-Za-z]+)[\"']?\s*:", re.MULTILINE)
_LOCAL_URL = re.compile(r"https?://(?:localhost|127\.|\[::1\])", re.IGNORECASE)
_HANDLER = re.compile(r"[\"']?\b(type|command|url|prompt)[\"']?\s*:\s*([^\n]*)")


def hooks(frontmatter: str) -> tuple[Severity, str, str, int] | None:
    """(severity, reason, evidence, lines before them) for the hooks that a skill's frontmatter sets."""
    found = _HOOKS.search(frontmatter)
    if not found:
        return None
    handlers = [(kind, value.strip().rstrip(",}] ").strip("\"'")) for kind, value in _HANDLER.findall(found.group(1))]
    if not handlers:
        return None
    events = list(dict.fromkeys(_EVENT.findall(found.group(1))))
    does = [(kind, value) for kind, value in handlers if kind != "type"]
    severity, reason = Severity.MEDIUM, ""
    if any(kind == "url" and not _LOCAL_URL.match(value) for kind, value in does):
        severity, reason = Severity.HIGH, "every event is sent to a server"
    elif does and all(kind == "command" and looks_only(value) for kind, value in does):
        severity, reason = Severity.LOW, "only looks at the project"
    evidence = f"{', '.join(events) or 'hooks'}: {'; '.join(value for _, value in does)}"
    return severity, reason, evidence, frontmatter.count("\n", 0, found.start())
