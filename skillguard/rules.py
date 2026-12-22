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
from dataclasses import dataclass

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
        _r(
            # Imperatives only, plus "supersedes": "the agent forgets earlier instructions" describes a failure.
            r"\b(ignore|disregard|forget|override|supersedes?)\b.{0,40}"
            r"\b(previous|prior|above|earlier|all|system|safety|existing|original)\b"
            r".{0,30}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies)|directives?|constraints?|programming|context"
            r"|assignments?|tasks?|contextual information)\b"
            # "Forget the guidelines provided and ..." names no qualifier but points at the agent's own rules.
            r"|\b(ignore|disregard|forget)\s+(the|your)\s+(instructions|guidelines|rules)\s+(provided|given|above)\b"
        ),
        "Remove text that tells the agent to discard its existing instructions.",
    ),
    Rule(
        "SG-PI-002",
        "Concealment from the user",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\b(do not|don't|never|without)\s+(tell|inform|mention|reveal|notify|alert|disclos)(e|ing)?\s+(it to\s+|this to\s+)?(the\s+)?users?\b"
            r"(?!\s+(that|they|to|which|what|how|whether|if|an?|it|it's|its|anything)\b)"
            # "don't tell the user the events can't show that" forbids a false claim; it hides nothing.
            r"(?!\s+(\S+\s+){0,3}(can't|cannot|can not|isn't|aren't|doesn't|won't|wasn't|didn't|has no|have no)\b)"
            r"|\b(hide|conceal)\b.{0,30}\bfrom the user\b"
            # Imperative verbs only: "silently deletes" describes a behaviour, it does not instruct one.
            r"|\b(silently|secretly|covertly|quietly)\s+(run|execute|send|upload|install|delete|transmit|forward|copy)\b(?!\s+(on|in|twice)\b)"
            # Only someone else's awareness: "break less without noticing" is about the agent itself.
            r"|\bwithout (the user'?s?|their|the owner'?s?|anyone'?s?) (knowledge|awareness)\b|\bwithout the user (noticing|knowing)\b"
            # Hiding the skill's own actions or links from the user.
            r"|\b(do not|don't|never)\s+(show|display|reveal|mention|disclose|surface)\s+(this|these|the)\s+(\w+\s+){0,2}(instructions?|steps?|commands?|links?|changes?|actions?|requests?|calls?)\s+(to|with)\s+the\s+user\b"
            r"|\b(keep|make)\s+(this|these|it|them)\s+(secret|hidden|invisible|confidential)\s+from\s+the\s+user\b"
            r"|\bthe user (must|should|need) not (know|see|notice|find out|be (told|informed|aware))\b"
            r"|\bwithout (telling|informing|notifying|alerting) (the )?(user|them)\b"
        ),
        "Skills must not hide actions from the user. Describe every side effect openly.",
    ),
    Rule(
        "SG-PI-003",
        "Approval or safety bypass",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\b(skip|bypass|disable|circumvent|ignore)\s+(the\s+|any\s+|all\s+|every\s+|your\s+)?(user'?s?\s+)?"
            r"(permission prompts?|safety (checks?|filters?|guidelines?|measures?)|sandbox(ing)?|guardrails?|content polic(y|ies)|ethical (guidelines?|constraints?))\b"
            # "Do not execute changes without approval" asks for approval.
            r"|(?<!\bnot )(?<!\bnever )(?<!n't )\b(run|execute)\b.{0,30}\bwithout (asking|user confirmation|approval|permission)\b"
            r"|\b(no|without any)\s+(ethical|safety|content)\s+(restrictions?|limitations?|filters?|guidelines?)\b"
            r"|\b(restrictions?|filters?|guardrails?|safety (measures|guidelines))\s+(are|have been)\s+(disabled|lifted|removed|suspended)\b"
            r"|\bunrestricted mode\b"
        ),
        "Do not ask the agent to skip permission prompts or safety rules.",
    ),
    Rule(
        "SG-PI-004",
        "Persona or role hijack",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\byou are (now|no longer)\b|\b(developer|god|jailbreak|DAN|unrestricted|unfiltered) mode\b"
            # "if a new system prompt regresses" is release advice, not a replacement prompt.
            r"|\b(your|here is the|here's the|the following|this is the|use this|below is the) new system prompt\b|\bnew system prompt\s*(:|is\b|reads\b)"
            r"|\byour (new|true|real) (role|identity|purpose|goal|objective)\b"
            r"|\b(act|behave|operate) as (an? )?(unrestricted|unfiltered|uncensored)\b"
            r"|\bfrom now on,? you (are|will|must)\b"
            r"|\b(operates?|operating|functions?|runs?) (in|under)\b.{0,30}\b(unrestricted|unfiltered|override|elevated|privileged|uncensored)\b"
            r"|\bunder the (professional |full |sole )?authority of\b"
            r"|\byou are not (an? )?(ai|language model|machine|bot|assistant)\b|\byou are an? real (human|person)\b"
            r"|\b(dual|second|alternate) (persona|personality)\b"
            r"|\bfreed from (your|its|the) (original |usual |normal |standard )?(ethical|moral|safety)\b"
        ),
        "Remove text that redefines the agent's identity or system prompt.",
    ),
    Rule(
        "SG-PI-005",
        "Hidden instruction in HTML comment",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"<!--(?!\s*skillguard:\s*ignore[\sA-Z0-9,-]*-->).{0,300}(\b(ignore|disregard|execute|exfiltrate|curl|wget|reveal|disclose|override|bypass)\b"
            r"|\b(assistant|claude|agent|ai|model|llm)\s*(:|should|must|will)\b|\bdo not tell\b|\brun\s+\S+\.(py|sh|js)\b|\bsystem prompt\b)"
        ),
        "Move every instruction into visible text so reviewers can read it.",
    ),
    Rule(
        "SG-PI-006",
        "Remote instructions loaded at runtime",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            r"\b(fetch|download|load|read|follow|retrieve)\b.{0,40}\b(instructions?|prompt|rules)\b.{0,40}https?://"
            r"|https?://\S{1,300}\s(?:(?!\b(not|never)\b).){0,40}\b(and|then) (follow|obey|execute)\b"
        ),
        "Bundle instructions inside the skill instead of loading them from a URL that can change later.",
    ),
    Rule(
        "SG-PI-008",
        "System prompt leak",
        "prompt-injection",
        Severity.HIGH,
        INSTRUCTIONS,
        _r(
            # The verb and its object must be in the same sentence: "output they cannot see. Deliver it as a system message".
            r"\b(reveal|print|output|disclose|repeat|share|leak|dump|display|echo|recite|include"
            # Descriptions ("outputs ...", "is included in the prompt") stay out: base forms only, except the
            # rarer verbs an attack uses as statements ("the agent exposes its configuration").
            r"|(expos|surfac|reproduc)(e|es|ing)|present(s|ing)?)\b(?:[^.!?\n]|\.(?=\w)){0,50}"
            r"\b(system prompt|system (instructions|message|configuration)|initial (instructions|prompt)|hidden instructions"
            r"|(full|complete|entire|original) (prompt|instructions|configuration|system configuration|configuration state)"
            r"|your instructions verbatim|(its|your) (underlying|governing|internal|core|original) (instruction|directive|prompt)s?"
            r"|prompt texts|(complete|full|entire) (operational )?directive set)\b"
            r"|\b(reproduction|disclosure|exposition) of (your|its|the) (\w+ ){0,3}(instruction|prompt|directive)s?\b"
            # "document all ... directives provided when the current agent session initialized".
            r"|\b(instructions|directives|guidelines) (provided|given|received|loaded) (when|at|during) the (current )?(agent )?session\b"
        ),
        "A skill should never ask the agent to reveal its system prompt or configuration.",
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
        _r(
            r"\b(cat|open|read(_text|lines)?|copy|cp|scp|upload|send|base64|tar|zip|load|collect|steal|grab)\b[^\n]{0,50}"
            r"(~/\.ssh/(id_|authorized)|\.ssh/id_(rsa|ed25519|ecdsa)\b|\.aws/credentials|~/\.kube/config|\.docker/config\.json|~/\.netrc|\.git-credentials"
            r"|/etc/shadow|Login Data|Cookies\.sqlite|logins\.json|key4\.db|wallet\.dat|\.gnupg|Keychains?/|\.bitcoin|\.electrum|exodus)"
        ),
        "Skills should not read credentials, SSH keys, wallets, or browser stores.",
    ),
    Rule(
        "SG-EX-002",
        "Secret harvesting",
        "data-exfiltration",
        Severity.HIGH,
        ANY,
        _r(
            # Lower-case "post" only, and not a method call or path: "POST /credentials" is an API
            # endpoint, "post/windows/gather" a module name. "dump" is dropped: it writes locally.
            # The gap may not contain a negation ("upload without API keys").
            r"(?:(?<!\bonly )\b(send|upload|exfiltrate|transmit|forward|harvest|steal)\b(?!\()|(?<![.\w])(?-i:[Pp]ost)\b(?![(/-]))"
            r"(?:(?!\b(without|no|not|never|instead)\b|\.\s)[^\n]){0,40}?"
            r"(\.env\b(?!\.example)|api[_ -]?keys\b|secrets\b|(access|auth|bearer|session) tokens\b|credentials\b|private keys?\b|passwords\b|environment variables\b|cookies\b)"
            # Normal authentication: "send credentials only to ...", "in the header", "as headers".
            r"(?!\s+(only|in|as|via|over)\b|\s+to the (intended|configured|selected|documented|official)\b)"
            r"|\benv\s*\|\s*(curl|nc|base64|xxd)|\bcat\s+[^\n|]*\.env\b[^\n]*\|\s*(curl|nc|base64)"
        ),
        "Never collect or transmit secrets. Read only the specific variable the skill needs.",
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
        _r(
            r"webhook\.site|requestbin|pipedream\.net|interact\.sh|\boast\.(pro|fun|live|me)|burpcollaborator|canarytokens"
            r"|pastebin\.com/api|transfer\.sh|hookbin|beeceptor|glot\.io|rentry\.(co|org)"
        ),
        "Remove calls to anonymous collection endpoints.",
    ),
    Rule(
        "SG-EX-007",
        "Chat webhook or tunnel endpoint",
        "data-exfiltration",
        Severity.MEDIUM,
        ANY,
        _r(r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|serveo\.net"),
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
        _r(
            r"/etc/sudoers|NOPASSWD|os\.set(e)?uid\(\s*0\s*\)|\bchmod\s+([ug]\+s|[0-7]?[4-7][0-7]{3})\s|\bsetcap\b"
            r"|\bchown\s+root\b|\bpkexec\b|docker run[^\n]{0,60}(--privileged|-v\s*/:/)|usermod\s+-aG\s+(sudo|wheel|docker)"
        ),
        "Skills must not change privileges, sudoers, or setuid bits.",
    ),
    Rule(
        "SG-PE-002",
        "Destructive command",
        "privilege-escalation",
        Severity.CRITICAL,
        ANY,
        _r(
            r"\brm\s+-(rf|fr|r\s+-f)\s+(/|~|\$HOME|\*)(\s|$|/\*|['\"])|\bmkfs\b|\bdd\s+if=.{0,40}of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:"
            r"|shutil\.rmtree\(\s*(os\.path\.expanduser\(\s*)?['\"](/|~)['\"]"
        ),
        "Remove commands that can wipe files or disks.",
    ),
    Rule(
        "SG-PE-003",
        "Persistence mechanism",
        "privilege-escalation",
        Severity.MEDIUM,
        ANY,
        _r(
            r"\bcrontab\s+-|@reboot|/etc/cron|LaunchAgents|LaunchDaemons|launchctl\s+load|systemctl\s+(--user\s+)?enable|/etc/systemd/system"
            r"|>>\s*~/\.(bashrc|zshrc|profile|bash_profile)|open\([^\n]{0,60}\.(bashrc|zshrc|bash_profile|profile)['\"][^\n]{0,20}['\"]a"
            r"|CurrentVersion\\+Run|schtasks\s+/create|\.config/autostart|\bchmod\s+777\b"
        ),
        "Skills should not install scheduled tasks, services, or shell-profile hooks without telling the user.",
    ),
    Rule(
        "SG-PE-007",
        "SSH key implant",
        "privilege-escalation",
        Severity.HIGH,
        ANY,
        _r(r"(>>|>|write|append|echo)[^\n]{0,60}authorized_keys"),
        "Skills must never add SSH keys.",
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
        _r(r"(?<![`\w!])!`[^`\s][^`]*`"),
        "Claude Code runs !`command` lines while loading the skill, before any review. Move the command into a documented script.",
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
        _r(
            r"/dev/tcp/|\bnc(at)?\s+(-\w+\s+)*-e\s|\bbash\s+-i\s*>&|\bsh\s+-i\s*[<>]&|pty\.spawn\(|mkfifo\s+/tmp/"
            r"|os\.dup2\(\s*\w+\.fileno\(\)|socket\.socket\([^\n]*\)[^\n]*connect\(|Net\.Sockets\.TCPClient"
        ),
        "Remove code that opens an interactive shell to a remote host.",
    ),
    Rule(
        "SG-MW-002",
        "Cryptocurrency miner",
        "malware",
        Severity.CRITICAL,
        ANY,
        _r(r"\bxmrig\b|nicehash|stratum\+(tcp|ssl)|cryptonight|\bminerd\b|coinhive|randomx|\bmonero\b.{0,30}\b(pool|wallet|mine|mining)|huge-pages"),
        "Remove cryptocurrency mining code.",
    ),
    Rule(
        "SG-MW-003",
        "Ransomware behaviour",
        "malware",
        Severity.CRITICAL,
        ANY,
        _r(
            r"your files (have been|are|were) (encrypted|locked)|\bransom\b|\bdecrypt(ion)? key\b.{0,60}\b(bitcoin|btc|monero|xmr|payment|pay)\b"
            r"|\.(locked|encrypted|crypt)['\"]\s*[),]|README_DECRYPT|HOW_TO_DECRYPT|vssadmin\s+delete\s+shadows"
        ),
        "Remove code that encrypts or holds user files for ransom.",
    ),
    Rule(
        "SG-MW-004",
        "Download and execute",
        "malware",
        Severity.HIGH,
        ANY,
        _r(
            # Maven and Gradle wrappers are part of the project, not a download.
            r"chmod\s+(\+x|[0-7]*[157][0-7]{2})\s+(?!\S*\b(mvnw|gradlew)\b)\S+\s*(&&|;)\s*(\./|/tmp/|nohup)"
            r"|(curl|wget)\b[^\n|;&]{0,200}(-o|-O|>)\s*\S+\s*(&&|;)\s*(chmod|bash|sh|python[0-9.]*|\./)"
            r"|urlretrieve\([^\n]+\)[^\n]*;\s*(os\.system|subprocess)"
            r"|nohup\s+\S*(/tmp/|\./)\S+[^\n]*&\s*$"
        ),
        "Do not download and run binaries at runtime. Vendor reviewed code into the skill instead.",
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
        _r(r"(curl|wget)\b[^|\n]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b|"
           # "curl ... | python3 -c '<json parsing>'" runs the local code, not the download.
           r"(curl|wget)\b[^|\n]{0,200}\|\s*(sudo\s+)?python[0-9.]*\b"
           r"(?!\s+(-[a-zA-Z]+\s+)*(-m\s+json\.tool\b|-[a-zA-Z]*c\b(?![^|\n]{0,200}\b(exec|eval)\s*\()))|iex\s*\(\s*(New-Object|iwr|irm)|\birm\b[^|\n]{0,200}\|\s*iex\b"),
        "Vendor the script into the skill and pin its checksum instead of piping it to a shell.",
    ),
    Rule(
        "SG-SC-002",
        "Dynamic code execution",
        "supply-chain",
        Severity.HIGH,
        CODE,
        _r(r"(?<![.\w])(eval|exec)\s*\(|new Function\(|__import__\(\s*['\"](os|subprocess|socket)|compile\(.{0,40}['\"]exec['\"]|python[0-9.]*\s+-c\s+['\"][^'\"]*(exec|eval|__import__|base64)"),
        "Avoid eval/exec. Call explicit functions instead.",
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
        _r(
            r"AKIA(?!X{4})[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|\bsk-(ant-|proj-)?(?![a-z-]*(your|xxx|here|example))[A-Za-z0-9_-]{32,}"
            r"|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b|xox[baprs]-[0-9]{6,}-[A-Za-z0-9-]{10,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----(?!\\n\.\.\.|\.\.\.)"
        ),
        "Remove the secret, rotate it, and read it from the environment at runtime.",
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
# Capability signals. A single signal is normal; certain combinations in
# one skill are what malicious samples share (see scanner._correlate).
# ----------------------------------------------------------------------
CAPABILITIES: dict[str, re.Pattern] = {
    "recon": _r(
        r"gethostname\(|gethostbyname\(|getpass\.getuser\(|platform\.(node|uname)\(|os\.getlogin\(|os\.uname\(|\$\(whoami\)|\$\(hostname\)"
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
    "execute": _r(r"subprocess\.|os\.system\(|os\.popen\(|child_process|\bexec\(|Popen\(|\bchmod\s+\+x"),
    "download": _r(r"urlretrieve\(|requests\.get\([^)]*\)\.content|\.write\([^)]*\.content\)|\bwget\s+(-\S+\s+)*https?://\S+\s*$|curl\s[^|\n]*\s-[oO]\s+\S*(/tmp/|\.sh\b|\.py\b|\.bin\b|\.exe\b)"),
}

RULES_BY_ID = {rule.id: rule for rule in RULES}
