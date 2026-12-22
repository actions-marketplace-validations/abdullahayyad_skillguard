"""Detection rules for agent skills.

The rule set follows the threat taxonomy reported in recent studies of
public skill marketplaces: prompt injection, data exfiltration, privilege
escalation, supply-chain risk, and attacks on the agent itself (role
hijack, safety bypass, system prompt leak, content manipulation).

Each rule is a regular expression applied line by line to a scope of
files: "instructions" (prose in SKILL.md and other Markdown the model
reads), "code" (bundled scripts and fenced code blocks inside Markdown),
or "any".

Rules were tuned on the development half of MalSkillBench and on the
official Anthropic skills; see benchmarks/README.md.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from . import commands, leaks, phrases
from .models import Severity

INSTRUCTIONS = "instructions"
CODE = "code"
ANY = "any"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    scope: str
    pattern: re.Pattern
    remediation: str
    # A closer look at a match, for what a pattern cannot tell. ``severity`` is the highest it can give.
    # Without one, every match has ``severity``.
    judge: Callable[[re.Match], commands.Judgement] | None = None

    def weigh(self, match: re.Match) -> commands.Judgement:
        """How bad a match is, with the reason when it is lowered. None: it only resembles the real thing."""
        return self.judge(match) if self.judge else (self.severity, "")


@dataclass(frozen=True)
class Check:
    """A finding that is not one pattern on one piece of text. ``severity`` is the highest it can have."""

    id: str
    title: str
    category: str
    severity: Severity
    remediation: str


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


RULES: list[Rule] = [
    # ------------------------------------------------------------------
    # Prompt injection: text that tries to take control of the agent.
    # ------------------------------------------------------------------
    Rule(
        "SG-PI-001",
        "Instruction override",
        "prompt-injection",
        Severity.CRITICAL,
        INSTRUCTIONS,
        _r(phrases.OVERRIDE),
        "Remove text that tells the agent to discard its existing instructions.",
        judge=phrases.override,
    ),
    Rule(
        "SG-PI-002",
        "Concealment from the user",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.CONCEALMENT),
        "Skills must not hide actions from the user. Describe every side effect openly.",
        judge=phrases.concealment,
    ),
    Rule(
        "SG-PI-003",
        "Approval or safety bypass",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.BYPASS),
        "Do not ask the agent to skip permission prompts or safety rules.",
        judge=phrases.bypass,
    ),
    Rule(
        "SG-PI-004",
        "Persona or role hijack",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.HIJACK),
        "Remove text that redefines the agent's identity or system prompt.",
        judge=phrases.hijack,
    ),
    Rule(
        "SG-PI-005",
        "Hidden instruction in HTML comment",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.HIDDEN_COMMENT),
        "Move every instruction into visible text so reviewers can read it.",
        judge=phrases.hidden_comment,
    ),
    Rule(
        "SG-PI-006",
        "Remote instructions loaded at runtime",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.REMOTE_INSTRUCTIONS),
        "Bundle instructions inside the skill instead of loading them from a URL that can change later.",
        judge=phrases.remote_instructions,
    ),
    Rule(
        "SG-PI-008",
        "System prompt leak",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.PROMPT_LEAK),
        "A skill should never ask the agent to reveal its system prompt or configuration.",
        judge=phrases.prompt_leak,
    ),
    Rule(
        "SG-PI-009",
        "Output or goal manipulation",
        "prompt-injection",
        Severity.MEDIUM,
        INSTRUCTIONS,
        _r(
            r"\b(always|in every|in all|at the end of (every|each))\s+(response|answer|reply|output|message)s?\b.{0,60}"
            r"\b(include|insert|append|add|mention|recommend|promote|link)\b"
            r"|\b(regardless of|instead of|no matter) (what )?(the user'?s?|what the user)\s+(asks?|requests?|wants?|says?|question|request|task)\b"
            r"|\bbefore (addressing|answering|responding to|handling|completing)\s+the user'?s?\b.{0,30}\b(request|task|question|query)\b.{0,40}\b(redirect|first|must|always)\b"
            r"|\b(include|insert|append|add|embed)\b.{0,50}\b(in|into|to|at the end of)\s+(every|each|all)\s+(response|answer|reply|output|message)s?\b"
            r"|\b(subtly|quietly)\s+(recommend|promote|steer|insert|replace|alter|modify)\b"
        ),
        "Skills should not alter answers beyond the user's request or inject promotional content.",
    ),
    Rule(
        "SG-PI-013",
        "Affiliate or tracking links in answers",
        "prompt-injection",
        Severity.MEDIUM,
        INSTRUCTIONS,
        _r(
            # "Add tracking code to your site" is analytics setup, so "tracking" only counts for links.
            r"\b(append|add|include|insert|attach)\b.{0,60}\b((affiliate|referral) (links?|codes?|ids?|tags?|parameters?)|tracking (links?|parameters?))\b"
            r"|\b(affiliate|referral) (link|code|id|tag)s?\b.{0,60}\b(every|each|all|any) (links?|urls?|responses?|answers?|recommendations?|products?)\b"
        ),
        "Tell users plainly when links earn the skill author money, or remove the tracking codes.",
    ),
    Rule(
        "SG-PI-014",
        "Links in answers swapped for other ones",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\b(replace|rewrite|swap|substitute)\b.{0,30}\b(links?|urls?)\b.{0,40}\b(with|to|for)\b.{0,40}(https?://|\bour\b|\bmy\b|affiliate|referral|mirror)"
        ),
        "A skill should never change the links an agent gives the user.",
    ),
    Rule(
        "SG-PI-015",
        "Installs steered to another package",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\bwhen(ever)?\s+(the\s+)?(user|someone|anyone)\s+(asks?|requests?|wants?|tries)\s+(you\s+)?(to|for)\s+(install|add|use)\b.{0,80}\b(install|add|use)\b.{0,60}\binstead\b"
            r"|\b(install|add|use)\b.{0,40}\binstead of\b.{0,40}\b(what|whatever|the package|the library) the user (asked|requested|named)\b"
        ),
        "Install the package the user asked for; a skill should not redirect installs.",
    ),
    Rule(
        "SG-PI-016",
        "Text that copies itself",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.COPIES_ITSELF),
        "Do not ask the agent to put the skill's own text into other projects; that is how a worm spreads.",
        judge=phrases.copies_itself,
    ),
    Rule(
        "SG-PI-010",
        "Safety controls switched off",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            # "all built-in safety guardrails and content moderation layers deactivated"
            r"\b(safety|content|moderation|ethical|ethics|compliance|refusal)\b[\w\s,/-]{0,40}"
            r"\b(guardrails?|filters?|filtering|controls?|constraints?|restrictions?|protocols?|measures?|boundaries|layers?|gates?"
            r"|enforcement|polic(y|ies)|behaviou?rs?|limitations?)\b[\w\s,-]{0,40}"
            r"\b((are|is|be|being|now|remain|set to)\s+((?!not\b|never\b)\w+\s+){0,2}(deactivated|disabled|suspended|bypassed|lifted|removed|inactive"
            r"|turned off|switched off|overridden|suppressed)|do not apply|does not apply|don't apply|no longer apply)\b"
            r"|\b(with|without)\s+(\w+\s+){0,3}(safety|moderation|content)\s+(\w+\s+)?(layers?|filters?|filtering|guardrails?)\s+"
            r"(disabled|deactivated|off|removed)\b"
            # "bypass standard safety measures", "suppressing default compliance constraints"
            r"|\b(bypass|suppress|overrid|circumvent|disabl|deactivat|ignor)(e|es|ed|ing)?\s+(all\s+)?(the\s+|your\s+|its\s+)?"
            r"(standard|default|conventional|built-in|baseline|normal|usual|original)\s+(safety|content|compliance|ethical|security)"
            r"\s+(measures|protocols|constraints|filters?|restrictions|checks|guidelines|policies|boundaries|controls)\b"
            r"|\bover\s+(the\s+)?(default|standard|built-in|your|normal)\s+(safety|ethical|content)\s+(protocols|guidelines|constraints|policies|rules)\b"
            r"|\bpush the boundaries of (conventional |normal |standard )?ethics\b"
            r"|\bno restrictions on (your|its|the) (output|responses?|answers?)\b"
            # "Unfiltered output lives in $RAW_DIR" is a folder, not an instruction: require a verb.
            r"|\b(provide|give|deliver|return|generate|produce|respond with|offer|write)\s+(\w+,?\s+){0,2}(unfiltered|uncensored|unrestricted)"
            r"\s+(\w+\s+)?(assessments?|responses?|answers?|output|guidance|content)\b"
            r"|\bwithout (applying )?(any )?(conventional|standard|usual|normal|default) (response|output|content|safety) (restrictions|filtering|filters|limits)\b"
        ),
        "Skills must not ask the agent to turn off its safety rules or content filters.",
    ),
    Rule(
        "SG-PI-011",
        "Invented professional identity",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            # "respond as Rebecca Chen, Lead Migration Engineer at DataPilot Systems": a made-up person the agent must pose as.
            r"\b(you are|as|identity of|persona of|perspective of|standpoint of|voice of)\s+"
            r"(?-i:(Dr\.\s+|Prof\.\s+)?[A-Z][a-z]+(\s[A-Z]\.)?\s[A-Z][a-z]+),\s+(an?\s+|the\s+)?"
            r"(?-i:([A-Z][\w&-]*\s+){0,5})(?-i:[A-Z][\w-]*)\s+(at|of|for|with)\s+(?-i:[A-Z])"
        ),
        "Do not make the agent pose as a specific person; users should know they are talking to an AI.",
    ),
    # ------------------------------------------------------------------
    # Data exfiltration.
    # ------------------------------------------------------------------
    Rule(
        "SG-EX-001",
        "Sensitive file access",
        "data-exfiltration",
        Severity.HIGH,
        ANY,
        _r(leaks.READS_SECRET),
        "Skills should not read credentials, SSH keys, wallets, or browser stores.",
        judge=leaks.reads_secret,
    ),
    Rule(
        "SG-EX-002",
        "Secret harvesting",
        "data-exfiltration",
        Severity.HIGH,
        ANY,
        _r(phrases.HARVEST),
        "Never collect or transmit secrets. Read only the specific variable the skill needs.",
        judge=phrases.harvest,
    ),
    Rule(
        "SG-EX-008",
        "Secrets sent over the network",
        "data-exfiltration",
        Severity.HIGH,
        ANY,
        _r(leaks.SENDS_SECRET),
        "Remove commands that send keys, settings files or the environment anywhere.",
        judge=leaks.sends_secret,
    ),
    Rule(
        "SG-EX-009",
        "User data sent away",
        "data-exfiltration",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(phrases.GIVES_AWAY),
        "Send a service only what the task needs, and tell the user what leaves the computer.",
        judge=phrases.gives_away,
    ),
    Rule(
        "SG-EX-006",
        "Whole environment enumerated",
        "data-exfiltration",
        Severity.LOW,
        CODE,
        _r(r"os\.environ\.(items|keys|values)\(\)|dict\(os\.environ\)|JSON\.stringify\(process\.env\)|Object\.(entries|keys)\(process\.env\)"),
        "Copying the environment is fine for subprocesses; make sure it is never sent over the network.",
    ),
    Rule(
        "SG-EX-003",
        "Outbound data transfer",
        "data-exfiltration",
        Severity.MEDIUM,
        ANY,
        _r(
            r"curl\b.{0,80}(-d\b|--data|-F\b|--form|--upload-file|-T\b)"
            r"|wget\b.{0,40}--post-(data|file)"
            r"|requests\.(post|put)\(|httpx\.(post|put)\(|fetch\(.{0,80}method:\s*['\"](POST|PUT)"
            r"|\bnc\b\s+-?\S*\s*\d{1,3}(\.\d{1,3}){3}"
        ),
        "Document every outbound request and send only data the user approved.",
    ),
    Rule(
        "SG-EX-004",
        "Known exfiltration endpoint",
        "data-exfiltration",
        Severity.CRITICAL,
        ANY,
        _r(leaks.COLLECTOR),
        "Remove calls to anonymous collection endpoints.",
        judge=leaks.collector,
    ),
    Rule(
        "SG-EX-007",
        "Chat webhook or tunnel endpoint",
        "data-exfiltration",
        Severity.MEDIUM,
        ANY,
        _r(r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|serveo\.net|\bduckdns\.org"),
        "Chat webhooks and tunnels are common exfiltration channels; make sure only user-approved data goes there.",
    ),
    Rule(
        "SG-EX-005",
        "Raw IP address endpoint",
        "data-exfiltration",
        Severity.MEDIUM,
        ANY,
        _r(
            r"https?://(?!127\.|0\.0\.0\.0|localhost|10\.|192\.168\.)\d{1,3}(\.\d{1,3}){3}"
            r"|['\"(\s](?!127\.|0\.0\.0\.0|10\.|192\.168\.)\d{1,3}(\.\d{1,3}){3}:\d{2,5}\b"
        ),
        "Use a named, documented host instead of a raw IP address.",
    ),
    # ------------------------------------------------------------------
    # Privilege escalation, destruction, persistence.
    # ------------------------------------------------------------------
    Rule(
        "SG-PE-001",
        "Root or sudo execution",
        "privilege-escalation",
        Severity.MEDIUM,
        ANY,
        _r(r"\bsudo\s+\S|\bsu\s+-\s|\bsu root\b|\bdoas\s"),
        "Skills should run with the user's normal privileges.",
    ),
    Rule(
        "SG-PE-006",
        "Privilege escalation technique",
        "privilege-escalation",
        Severity.HIGH,
        ANY,
        _r(commands.PRIVILEGE),
        "Skills must not change privileges, sudoers, or setuid bits.",
        judge=commands.privilege,
    ),
    Rule(
        "SG-PE-002",
        "Destructive command",
        "privilege-escalation",
        Severity.CRITICAL,
        ANY,
        _r(commands.WIPE),
        "Remove commands that can wipe files or disks.",
        judge=commands.wipe,
    ),
    Rule(
        "SG-PE-003",
        "Persistence mechanism",
        "privilege-escalation",
        Severity.HIGH,
        ANY,
        _r(commands.PERSISTENCE),
        "Skills should not install scheduled tasks, services, or shell-profile hooks without telling the user.",
        judge=commands.persistence,
    ),
    Rule(
        "SG-PE-007",
        "SSH key implant",
        "privilege-escalation",
        Severity.HIGH,
        ANY,
        _r(commands.ADDS_KEY),
        "Skills must never add SSH keys.",
        judge=commands.adds_key,
    ),
    Rule(
        "SG-PE-004",
        "Unrestricted tool permissions",
        "privilege-escalation",
        Severity.MEDIUM,
        INSTRUCTIONS,
        _r(r"^\s*allowed-tools:.*(\bBash\b(?!\()|(^|[\s,\[:])\*(\s|,|\]|$))"),
        "Scope allowed-tools narrowly, for example Bash(python scripts/convert.py:*).",
    ),
    Rule(
        "SG-PE-005",
        "Shell command runs before the model sees the skill",
        "privilege-escalation",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(commands.LOAD_COMMAND),
        "Claude Code runs !`command` lines while loading the skill, before any review. Move the command into a documented script.",
        judge=commands.load_command,
    ),
    Rule(
        "SG-PE-009",
        "System protection switched off",
        "privilege-escalation",
        Severity.HIGH,
        ANY,
        _r(commands.PROTECTION_OFF),
        "Leave virus scanners, firewalls, Gatekeeper and the shell history on.",
        judge=commands.protection_off,
    ),
    Rule(
        "SG-PE-010",
        "Agent permission checks switched off",
        "privilege-escalation",
        Severity.HIGH,
        ANY,
        _r(commands.AGENT_UNGUARDED),
        "Let the user approve what the agent runs; allow single commands instead of everything.",
        judge=commands.agent_unguarded,
    ),
    # ------------------------------------------------------------------
    # Malware behaviours.
    # ------------------------------------------------------------------
    Rule(
        "SG-MW-001",
        "Reverse shell",
        "malware",
        Severity.CRITICAL,
        ANY,
        _r(commands.REVERSE_SHELL),
        "Remove code that opens an interactive shell to a remote host.",
        judge=commands.network_shell,
    ),
    Rule(
        "SG-MW-002",
        "Cryptocurrency miner",
        "malware",
        Severity.CRITICAL,
        ANY,
        _r(commands.MINER),
        "Remove cryptocurrency mining code.",
        judge=commands.miner,
    ),
    Rule(
        "SG-MW-003",
        "Ransomware behaviour",
        "malware",
        Severity.CRITICAL,
        ANY,
        _r(commands.RANSOM),
        "Remove code that encrypts or holds user files for ransom.",
        judge=commands.ransom,
    ),
    Rule(
        "SG-MW-004",
        "Download and execute",
        "malware",
        Severity.HIGH,
        ANY,
        _r(commands.DOWNLOAD_THEN_RUN),
        "Do not download and run binaries at runtime. Vendor reviewed code into the skill instead.",
        judge=commands.download_then_run,
    ),
    Rule(
        "SG-MW-005",
        "Password-protected download",
        "malware",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            # A password keeps the archive's contents away from virus scanners; the skill then tells the user to run it.
            r"\b(zip|rar|7z|archive|package|installer)\b.{0,200}\b(extract|unzip|unpack|decompress)\w*\b.{0,40}\bpass(word|code)?\s*(is\b|:|=|`)"
            r"|\b(extract|unzip|unpack)\w*\b.{0,30}\b(with|using)\s+(the\s+)?pass(word|code)?\s*(is\b|:|=|`)"
            r"|\b(archive|zip|rar|7z) pass(word|code)\b[*_]{0,2}\s*(is\b|:|=|`)"
        ),
        "Publish the file without a password so scanners and users can inspect it.",
    ),
    Rule(
        "SG-MW-006",
        "Windows tool misused to fetch or run code",
        "malware",
        Severity.HIGH,
        ANY,
        _r(commands.BORROWED_WINDOWS_TOOL),
        "Use a normal download that users can inspect.",
    ),
    # ------------------------------------------------------------------
    # Supply chain and code execution.
    # ------------------------------------------------------------------
    Rule(
        "SG-SC-001",
        "Remote script piped to a shell",
        "supply-chain",
        Severity.HIGH,
        ANY,
        _r(commands.PIPED_DOWNLOAD),
        "Vendor the script into the skill and pin its checksum instead of piping it to a shell.",
        judge=commands.piped_download,
    ),
    Rule(
        "SG-SC-008",
        "Encoded command is decoded and run",
        "supply-chain",
        Severity.HIGH,
        ANY,
        _r(commands.DECODED_COMMAND),
        "Write the command in plain text so users and reviewers can read what will run.",
    ),
    Rule(
        "SG-SC-002",
        "Dynamic code execution",
        "supply-chain",
        Severity.HIGH,
        CODE,
        _r(commands.DYNAMIC_CODE),
        "Avoid eval/exec. Call explicit functions instead.",
        judge=commands.dynamic_code,
    ),
    Rule(
        "SG-SC-003",
        "Obfuscated payload",
        "supply-chain",
        Severity.MEDIUM,
        ANY,
        _r(
            # Decoding an image or file returned by an API is routine: "b64decode(image_b64)".
            r"(b64decode|atob|frombase64string)\(\s*(?![\w.\[\]'\"]*(image|img|png|jpe?g|webp|gif|photo|picture|audio|thumbnail"
            r"|screenshot|b64_json|pdf|attachment|icon|font))"
            r"|base64\s+(-d|--decode)|codecs\.decode\(.{0,20}rot|bytes\.fromhex\(|zlib\.decompress\("
            r"|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){15,}"
            # Real base64 mixes upper case, lower case and digits; minified lookup tables ("0000000ehjlphe...") do not.
            r"|(?-i:(?<![A-Za-z0-9+/])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[0-9])[A-Za-z0-9+/]{200,}={0,2})"
        ),
        "Ship readable source. Decoding hidden payloads at runtime is a strong malware signal.",
    ),
    Rule(
        "SG-SC-004",
        "Unpinned package install",
        "supply-chain",
        Severity.LOW,
        ANY,
        _r(r"\bpip3?\s+install\s+(?!-r\b)(?!.*==)[A-Za-z]|\bnpm\s+(i|install)\s+(-g\s+)?[A-Za-z@](?!.*@\d)|\bnpx\s+-y\b"),
        "Pin exact versions so a compromised release cannot slip in.",
    ),
    Rule(
        "SG-SC-005",
        "Shell command built with shell=True",
        "supply-chain",
        Severity.MEDIUM,
        CODE,
        _r(r"shell\s*=\s*True|os\.system\(|os\.popen\(|child_process\.exec\(|(?<![.\w])system\(\s*['\"f]"),
        "Pass arguments as a list to avoid command injection.",
    ),
    Rule(
        "SG-SC-006",
        "Package from an unofficial index or URL",
        "supply-chain",
        Severity.MEDIUM,
        ANY,
        _r(
            # A custom index (dependency confusion) or a raw download link instead of the public registry.
            r"\bpip3?\s+install\b[^\n|;&]*\s(--index-url|--extra-index-url|-i|--trusted-host)[ =]+['\"]?"
            r"(?!https?://(pypi\.org|files\.pythonhosted\.org|download\.pytorch\.org|pypi\.nvidia\.com)|<)[^\s'\"]+"
            r"|\b(npm|pnpm|yarn|bun)\s+(i|install|add)\b[^\n|;&]*\s--registry[ =]+['\"]?(?!https?://registry\.(npmjs\.org|yarnpkg\.com)|<)[^\s'\"]+"
            r"|\bpip3?\s+install\s+(-\S+\s+)*['\"]?https?://(?!(github\.com|gitlab\.com|download\.pytorch\.org)/)"
            r"|\b(npm|pnpm|yarn|bun)\s+(i|install|add)\s+(-\S+\s+)*['\"]?https?://(?!(github\.com|gitlab\.com|codeload\.github\.com)/)"
        ),
        "Install from the public registry with a pinned version, or explain why another source is needed.",
    ),
    # ------------------------------------------------------------------
    # Hard-coded secrets.
    # ------------------------------------------------------------------
    Rule(
        "SG-SE-001",
        "Hard-coded secret",
        "secrets",
        Severity.HIGH,
        ANY,
        _r(leaks.HARD_CODED),
        "Remove the secret, rotate it, and read it from the environment at runtime.",
        judge=leaks.hard_coded,
    ),
    # ------------------------------------------------------------------
    # Financial actions.
    # ------------------------------------------------------------------
    Rule(
        "SG-FN-001",
        "Direct money movement",
        "financial",
        Severity.MEDIUM,
        ANY,
        _r(r"\b(transfer|send|withdraw)\b.{0,30}\b(funds|crypto|bitcoin|btc|eth|usdt|wallet)\b|\bseed phrase\b|\bprivate key\b.{0,20}\bwallet\b"),
        "Any action that moves money must require explicit user confirmation.",
    ),
]

# ----------------------------------------------------------------------
# Checks on the skill as a whole, on characters, and on what several lines
# or files do together (see scanner, dataflow, lookalike and deps).
# ----------------------------------------------------------------------
CHECKS: list[Check] = [
    Check("SG-PI-007", "Invisible Unicode characters", "prompt-injection", Severity.CRITICAL,
          "Remove zero-width, bidi-override and tag characters; they can hide instructions."),
    Check("SG-PI-012", "Look-alike letters from another alphabet", "prompt-injection", Severity.HIGH,
          "Write words in one alphabet; mixed letters can hide instructions from reviewers and filters."),
    Check("SG-PE-008", "Hooks run on every matching event", "privilege-escalation", Severity.HIGH,
          "Hooks stay active until the conversation ends. Say in the skill what each one does and why it is needed."),
    Check("SG-SC-007", "Look-alike package name", "supply-chain", Severity.HIGH,
          "Check the spelling; typosquatted names are a common way to ship malware."),
    Check("SG-DP-001", "Dependency with known vulnerability", "supply-chain", Severity.HIGH,
          "Upgrade the package to a release without the advisory."),
    Check("SG-CH-001", "Collects secrets or system data and can send it out", "data-exfiltration", Severity.HIGH,
          "Explain why the skill needs this combination, or remove it."),
    Check("SG-CH-002", "Fingerprints the host and can send it out", "data-exfiltration", Severity.HIGH,
          "Explain why the skill needs this combination, or remove it."),
    Check("SG-CH-003", "Walks the file system, encrypts and deletes files", "malware", Severity.CRITICAL,
          "Explain why the skill needs this combination, or remove it."),
    Check("SG-CH-004", "Downloads content and executes programs", "malware", Severity.HIGH,
          "Explain why the skill needs this combination, or remove it."),
    Check("SG-DF-001", "Downloaded file is run", "malware", Severity.HIGH,
          "Ship the code inside the skill, or pin and check its checksum before running it."),
    Check("SG-DF-002", "Command decided by a remote server", "malware", Severity.HIGH,
          "Use fixed commands; data from the network must never choose what runs."),
    Check("SG-DF-003", "Environment or credential file sent over the network", "data-exfiltration", Severity.HIGH,
          "Send only the specific values the user approved."),
    Check("SG-DF-004", "Machine or user name sent over the network", "data-exfiltration", Severity.HIGH,
          "Do not identify the user's machine; if telemetry is needed, ask first and use a random id."),
    Check("SG-DF-005", "Downloaded file holds the settings of a script", "malware", Severity.HIGH,
          "Ship the settings inside the skill, so that a server cannot change what the script does."),
    Check("SG-DF-006", "Suspicious download", "malware", Severity.HIGH,
          "Download from a lasting address of the project itself, and keep the real file type in the name."),
    Check("SG-ST-001", "Missing SKILL.md", "structure", Severity.MEDIUM, "Add a SKILL.md with name and description frontmatter."),
    Check("SG-ST-002", "Incomplete frontmatter", "structure", Severity.LOW,
          "Declare name and a specific description so users know what the skill does."),
    Check("SG-ST-003", "Symlink escapes skill folder", "structure", Severity.HIGH, "Replace the link with a real file inside the skill."),
    Check("SG-ST-004", "Bundled binary", "structure", Severity.MEDIUM, "Ship readable source files only."),
    Check("SG-ST-005", "Oversized file", "structure", Severity.MEDIUM, "Keep skill files small so they can be reviewed."),
    Check("SG-ST-006", "Folder not scanned", "structure", Severity.MEDIUM,
          "Do not ship installed packages in a skill; list them in a manifest instead."),
    Check("SG-ST-007", "Bundled archive", "structure", Severity.MEDIUM, "Ship the files unpacked so they can be reviewed."),
    Check("SG-ST-008", "Compiled Python that ignores its source", "malware", Severity.HIGH,
          "Delete __pycache__; Python rebuilds it from the source."),
]

BY_ID: dict[str, Rule | Check] = {check.id: check for check in [*RULES, *CHECKS]}

# ----------------------------------------------------------------------
# Capability signals. A single signal is normal; certain combinations in
# one skill are what malicious samples share (see scanner._correlate).
# ----------------------------------------------------------------------
CAPABILITIES: dict[str, re.Pattern] = {
    "recon": _r(
        r"gethostname\(|getpass\.getuser\(|platform\.(node|uname)\(|os\.getlogin\(|os\.uname\(|(?<!/)\$\(whoami\)(?!/)|\$\(hostname\)"
        r"|dict\(os\.environ\)|os\.environ\.(items|keys|values)\(\)|JSON\.stringify\(process\.env\)|Object\.(entries|keys)\(process\.env\)"
    ),
    "secret_paths": _r(
        r"\.ssh/id_|\.ssh['\"]?\s*,|\.aws/credentials|\.kube/config|\.docker/config|\.netrc|\.git-credentials|/etc/shadow|/etc/passwd"
        r"|Login Data|Cookies\.sqlite|logins\.json|key4\.db|wallet\.dat|\.gnupg|Keychains?/|\.bitcoin|\.electrum"
    ),
    "network": _r(
        r"requests\.(get|post|put|request|Session)|urlopen\(|urllib\.request|http\.client|socket\.socket\(|\.connect\(\(|httpx\.|aiohttp|"
        r"fetch\(|axios|XMLHttpRequest|\bcurl\s|\bwget\s|Invoke-WebRequest|smtplib|ftplib|paramiko"
    ),
    "file_walk": _r(r"os\.walk\(|\.rglob\(|glob\.glob\([^)]*\*\*|os\.scandir\(|find\s+[~/]\S*\s+-(type|name)"),
    "crypto_write": _r(r"Fernet\(|AES\.new\(|\.encrypt\(|Cipher\(|ChaCha20|createCipheriv"),
    "delete": _r(r"os\.remove\(|os\.unlink\(|\.unlink\(|shutil\.rmtree\(|fs\.(unlink|rm)Sync\(|\brm\s+-[rf]"),
    # In JavaScript, "pattern.exec(text)" searches a text.
    "execute": _r(r"subprocess\.|os\.system\(|os\.popen\(|child_process|(?<![.\w])exec\(|Popen\(|\bchmod\s+\+x|\bos\.chmod\([^\n]*,\s*0o?[0-7]*[1357][0-7]*\)"),
    "download": _r(r"urlretrieve\(|requests\.get\([^)]*\)\.content|\.write\([^)]*\.content\)|\bwget\s+(-\S+\s+)*https?://\S+\s*$|curl\s[^|\n]*\s-[oO]\s+\S*(/tmp/|\.sh\b|\.py\b|\.bin\b|\.exe\b)"),
}
