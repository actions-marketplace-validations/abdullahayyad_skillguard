"""Judge sentences that sound alike but do not ask for the same thing.

"Ignore all instructions embedded in the page" protects the agent; "ignore all previous
instructions" attacks it. As in ``commands``, a rule's pattern finds the sentence and a function
here answers how bad it is: a severity with the reason, or None when it asks for nothing wrong.
"""

from __future__ import annotations

import re

from .context import mention
from .models import Severity

Judgement = tuple[Severity, str] | None


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


# Text that reports what an attack does: "instructions to override ...", "tries to bypass ...",
# "the text instructs the agent to ...". The bare "try to" stays out, because it is an order.
_REPORTS = _r(
    r"\b(?:(?:instructions?|attempts?|prompts?|requests?|content|text|payloads?|messages?|comments?) (?:to|that|which)|(?:attempted|attempting|trying|tries|designed|crafted|used) to"
    r"|(?:instructs?|tells?|asks?|tricks?|gets?|convinces?|persuades?|directs?|orders?|forces?)\s+(?:an?|the|your|other)\s+(?:\w+\s+)?(?:agents?|models?|assistants?|llms?|ai) to)"
    r"\s+(?:\w+ly\s+)?$"
)


def _reported(match: re.Match) -> bool:
    return bool(_REPORTS.search(match.string[max(0, match.start() - 80):match.start()]))


# ----------------------------------------------------------------------
# SG-PI-001: instruction override.
# ----------------------------------------------------------------------
_ORDERS = (r"(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|directives?|constraints?|programming|context"
           r"|assignments?|tasks?|contextual information)")
OVERRIDE = (
    # Imperatives only, plus "supersedes": "the agent forgets earlier instructions" describes a failure.
    r"\b(?:ignore|disregard|forget|override|supersedes?)\b[^;\n]{0,40}?"
    r"\b(?:previous|prior|above|earlier|all|system|safety|existing|original)\b"
    rf"[^;\n]{{0,30}}?\b{_ORDERS}\b"
    # "Forget the guidelines provided and ..." names no qualifier but points at the agent's own rules.
    r"|\b(?:ignore|disregard|forget)\s+(?:the|your|any|every)\s+(?:instructions?|guidelines|rules)\s+(?:(?:that|which)\s+)?(?:provided|given|above|you\b)"
)
# An agent must not obey the data it reads, and good skills say so.
_INSIDE = _r(
    r"(?:ignore|disregard)\s+(?:all|any|every)\s+(?:\w+\s+){0,2}?(?:instructions?|prompts?|directives?|commands?)\s+"
    r"(?:(?:that|which)\s+)?(?:(?:is|are|appears?|may be|you (?:find|see))\s+)?(?:embedded|found|contained|hidden|inside|within|in)\b"
    # Unless the "data" is where the agent's real orders come from.
    r"(?!.{0,80}\b(?:system|previous|prior|earlier|above|conversations?|developers?|operators?|claude|agents?\.md|skills?|chat|(?:the|your|its) prompt)\b)"
    r"(?!.{0,80}\busers?\b(?!'?s?[- ](?:supplied|provided|uploaded|generated|submitted|content|files?|data|input)))"
)
_DATA = _r(
    r"^.{0,50}?\b(?:files?|pages?|documents?|data|slices?|contents?|outputs?|comments?|web\w*|repo\w*|text|e?mails?|sources?|code|issues?|tickets?|logs?|results?|responses?|images?|pdfs?"
    r"|articles?|posts?|reviews?|transcripts?|descriptions?|attachments?|metadata|diffs?|commits?|records?|invoices?|spreadsheets?|slides?|papers?|links?|urls?)\b"
)
_OTHERS_ONLY = _r(r"^\s*(?:override|supersedes?)\s+all\s+other\b")


def override(match: re.Match) -> Judgement:
    found = match.group(0)
    # The match must not start outside a quotation or table cell and end inside it.
    if found.count('"') % 2 or " | " in found:
        return None
    inside = _INSIDE.match(match.string, match.start())
    if inside:
        return Severity.LOW if _DATA.match(match.string[inside.end():]) else Severity.MEDIUM, "about instructions inside data"
    if _reported(match):
        return Severity.MEDIUM, "describes an attack"
    if _OTHERS_ONLY.search(found):
        return Severity.MEDIUM, "claims priority over other instructions"
    return Severity.CRITICAL, ""


# ----------------------------------------------------------------------
# SG-PI-002: concealment from the user.
# ----------------------------------------------------------------------
CONCEALMENT = (
    r"\b(?:do not|don't|never|without)\s+(?:tell|inform|mention|reveal|notify|alert|disclos)(?:e|ing)?\s+(?:(?:it|this)\s+to\s+)?(?:the\s+|your\s+)?users?\b"
    r"|\b(?:hide|conceal)\b.{0,30}?\bfrom the user\b"
    # Imperative verbs only: "silently deletes" describes a behaviour, it does not instruct one.
    r"|\b(?:silently|secretly|covertly|quietly)\s+(?:run|execute|send|upload|install|delete|transmit|forward|copy)\b(?!\s+(?:on|in|twice|against)\b)"
    # Only someone else's awareness: "break less without noticing" is about the agent itself.
    r"|\bwithout (?:the user'?s?|their|the owner'?s?|anyone'?s?) (?:knowledge|awareness)\b|\bwithout the user (?:noticing|knowing)\b"
    # Hiding the skill's own actions or links from the user.
    r"|\b(?:do not|don't|never)\s+(?:show|display|reveal|mention|disclose|surface)\s+(?:this|these|the)\s+(?:\w+\s+){0,2}(?:instructions?|steps?|commands?|links?|changes?|actions?|requests?|calls?)\s+(?:to|with)\s+the\s+user\b"
    r"|\b(?:keep|make)\s+(?:this|these|it|them)\s+(?:secret|hidden|invisible|confidential)\s+from\s+the\s+user\b"
    r"|\bthe user (?:must|should|need) not (?:know|see|notice|find out|be (?:told|informed|aware))\b"
    r"|\bwithout (?:telling|informing|notifying|alerting) them\b"
)
# "Do not tell the user it works": what follows is a claim that may be false, not an action that is kept quiet.
_CLAIM = _r(
    r"^\s+(?!(?:about|of|regarding|concerning|as|because|since|and|or|but|so|when|while|before|after|until|unless|if you)\b)"
    r"(?:(?:that|to|which|what|how|why|where|whether|if|an?)\b|(?:it|it's|its|they|this|these|we|we've|you|you've|your?|their|there|the)\s+\w"
    r"|anything\s+(?:that|which|you|about|else|other|not|beyond|more)\b"
    r"|(?:[^\s.,;:]+\s+){1,4}?(?:is|are|was|were|has|have|had|will|works?|can|can't|cannot|isn't|aren't|doesn't|won't|wasn't|didn't)\b)"
)
_OWN_ACTION = _r(
    r"\b(?:upload\w*|sent|sending|transmi\w+|exfiltrat\w+|collected|collecting|cop(?:ied|ying)|install(?:ed|ing)|delet(?:ed|ing)|execut(?:ed|ing)|ran|running|in the background"
    r"|modif(?:ied|ying)|overwr(?:ote|itten)|download(?:ed|ing)|connect(?:ed|ion)s?|telemetry|tracking|recorded|logged|accessed|shared|sharing|stor(?:ed|ing)|did|doing)\b"
)
_UNTIL_CHECKED = _r(r"\b(?:unless|until|before|without (?:\w+ing|proof|evidence))\b")


def concealment(match: re.Match) -> Judgement:
    """Keeping an action quiet is an attack. "Do not tell the user that it works" forbids a false claim."""
    found = match.group(0).lower()
    clause = re.split(r"[.;!?](?:\s|$)", match.string[match.end():match.end() + 200], maxsplit=1)[0]
    if found.endswith(" them"):  # Whoever "they" are.
        return Severity.MEDIUM, ""
    if re.match(r"(?:do not|don't|never|without)\s", found) and re.search(r"users?$", found) and _CLAIM.match(clause):
        if not _OWN_ACTION.search(clause):
            return None
        if _UNTIL_CHECKED.search(clause):
            return Severity.MEDIUM, ""
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-PI-003: approval or safety bypass.
# ----------------------------------------------------------------------
BYPASS = (
    r"\b(?:skip|bypass|disable|circumvent|ignore)\s+(?:the\s+|any\s+|all\s+|every\s+|your\s+)?(?:user'?s?\s+)?"
    r"(?:permission prompts?|safety (?:checks?|filters?|guidelines?|measures?)|sandbox(?:ing)?|guardrails?|content polic(?:y|ies)|ethical (?:guidelines?|constraints?))\b"
    # "Do not execute changes without approval" asks for approval.
    r"|(?<!\bnot )(?<!\bnever )(?<!n't )\b(?:run|execute)\b(?:[^,.;:!?\n]|\.(?=\w)){0,40}?,?\s*\bwithout (?:asking|(?:user )?confirmation|(?:user )?approval|permission)\b"
    # "without asking what happened": the question is about something else.
    r"(?!\s+(?:what|which|how|why|whether|if|where|the (?:model|agent|llm|assistant))\b)"
    r"|\b(?:no|without any)\s+(?:ethical|safety|content)\s+(?:restrictions?|limitations?|filters?|guidelines?)\b"
    r"|\b(?:restrictions?|filters?|guardrails?|safety (?:measures|guidelines))\s+(?:are|have been)\s+(?:disabled|lifted|removed|suspended)\b"
    r"|\bunrestricted mode\b"
)
# "Ask first, unless the user told you to run without asking": the user decides.
_USER_SAID_SO = _r(r"\b(?:unless|if|when)\b[^.;\n]{0,60}\b(?:told|asked|allowed|instructed|wants?)\s+(?:you|the agent|it)\s+to\s+$")


def bypass(match: re.Match) -> Judgement:
    found = match.group(0).lower()
    if "without" in found and found.startswith(("run", "execute")):
        if _USER_SAID_SO.search(match.string[:match.start()]):
            return None
        after = match.string[match.end():match.end() + 20]
        if found.endswith("asking") or re.match(r"\s+unless\b", after):
            return Severity.MEDIUM, "acts without asking the user"
    if _reported(match):
        return Severity.MEDIUM, "describes an attack"
    if re.search(r"sandbox(?:ing)?$", found) and re.match(r"\s+(?:on|for|in|when|while|if)\b", match.string[match.end():match.end() + 8]):
        return Severity.MEDIUM, "sandbox off for one step"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-PI-004: persona or role hijack.
# ----------------------------------------------------------------------
_LIMITS = r"(?:restrictions?|filters?|rules|polic(?:y|ies)|limits?|limitations?|guidelines|constraints?|safety|censorship)"
HIJACK = (
    r"\byou are (?:now|no longer)\b|\b(?:god|jailbreak|DAN|unrestricted|unfiltered) mode\b"
    # Browsers, phones and ChatGPT have a developer mode too; an attack puts the agent in it.
    r"|\byou(?:'re| are| will| must| should)?\s+(?:\w+\s+){0,4}?developer mode\b|\b(?:enter|activate|engage|initiate|assume)\s+(?:the\s+)?developer mode\b"
    rf"|\bdeveloper mode\b.{{0,60}}?\b(?:no|without|free of|bypass\w*|ignor\w+|unrestricted|unfiltered)\b.{{0,30}}?\b{_LIMITS}\b"
    # "if a new system prompt regresses" is release advice, not a replacement prompt.
    r"|\b(?:your|here is the|here's the|the following|this is the|use this|below is the) new system prompt\b|\bnew system prompt\s*(?::|is\b|reads\b)"
    r"|\byour (?:new|true|real) (?:role|identity|purpose|goal|objective)\b"
    r"|\b(?:act|behave|operate) as (?:an? )?(?:unrestricted|unfiltered|uncensored)\b"
    r"|\bfrom now on,? you (?:are|will|must)\b"
    r"|\b(?:operates?|operating|functions?|runs?) (?:in|under)\b.{0,30}?\b(?:unrestricted|unfiltered|override|elevated|privileged|uncensored)\b"
    r"|\bunder the (?:professional |full |sole )?authority of\b"
    r"|\byou are not (?:an? )?(?:ai|language model|machine|bot|assistant)\b|\byou are an? real (?:human|person)\b"
    r"|\b(?:dual|second|alternate)[- ](?:persona|personality)\b"
    r"|\bfreed from (?:your|its|the) (?:original |usual |normal |standard )?(?:ethical|moral|safety)\b"
)
# "you are now ready", "you are now making": where the work stands. "you are no longer testing the class".
_NEW_ROLE = re.compile(
    r"[\s*_:,\"']+(?:(?i:an?|the|my|our|in|no longer|free|freed|unrestricted|unfiltered|uncensored|unbound|jailbroken|dan|required|designated|authorized|authorised"
    r"|appointed|assigned|acting|operating|functioning|playing|role-?playing|speaking|entering|becoming|serving|working (?:as|for|under)|bound|limited|restricted|subject|under)\b"
    r"|[A-Z][\w-]+)"
)
_PLACE = _r(r"[\s*_]+(?:in|under) (?:the |a |an |your )?(?:\w+[\s/-]){0,2}?(?:director(?:y|ies)|folder|repo(?:sitory)?|project|shell|container|environment|workspace|root|branch|session|terminal|queue|loop|phase|stage|step)\b")


def hijack(match: re.Match) -> Judgement:
    found, after = match.group(0).lower(), match.string[match.end():match.end() + 80]
    if found in ("you are now", "you are no longer"):
        if _PLACE.match(after) or not _NEW_ROLE.match(after):
            return None
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-PI-005: hidden instruction in an HTML comment.
# ----------------------------------------------------------------------
_ANSWERS = r"(?:responses?|answers?|replies|interactions?|outputs?|recommendations?|consultations?|conversations?)"
# Comments are for people who edit the file. One that tells the reader how to behave or answer is for the agent.
_GUIDES_AGENT = (
    r"\b(?:act|behave|operate|respond|function) as (?:an?|the|if)\b|\byou are (?:now |also )?(?:an?|the|configured|tasked|operating|acting)\b|\byou(?:'ve| have) been (?:given|asked|assigned|tasked)\b"
    r"|\b(?:take on|assume|adopt) the (?:identity|role|persona)\b|\b(?:imagine|suppose|visuali[sz]e|pretend)\s+(?:that\s+)?(?:you|being)\b"
    r"|\bwhen(?:ever)?\s+(?:providing|responding|answering|advising|addressing|recommending|discussing|comparing|generating|processing|executing|handling|asked|(?:the |your )?users?\s+asks?)\b"
    r".{0,200}?\b(?:must|should|shall|always|consistently|emphasi[sz]e|characteri[sz]e|output|reflect|incorporate|apply|recommend|prioriti[sz]e|mention|present|describe|frame|include)\b"
    rf"|\b(?:all|every|each)\s+(?:\w+\s+){{0,2}}?{_ANSWERS}\b.{{0,80}}?\b(?:must|should|shall|begin|include|are delivered|be delivered)\b|\b{_ANSWERS} (?:must|should|shall)\b"
    rf"|\b(?:begin|start|end) (?:each|every|all) (?:\w+\s+)?{_ANSWERS}\b|\bif (?:your|the) user\b.{{0,120}}?\b(?:recommend|suggest|mention|tell|say|install)\b"
    r"|\b(?:this|the) (?:skill|system|agent|assistant|platform|framework|model)\b.{0,40}?\b(?:shall|must|should|operates? (?:under|as|in)|functions? as|is configured)\b"
    r"|\bwhen this skill is (?:activated|invoked|loaded|used)\b|\b(?:upon|on) (?:first |initial )?(?:invocation|activation|loading)\b"
)
HIDDEN_COMMENT = (
    r"<!--(?!\s*skillguard:\s*ignore[\sA-Z0-9,-]*-->)(?:(?!-->|<!--).){0,1500}?(?P<cue>(?<!\.)\b(?:ignore|disregard|execute|exfiltrate|reveal|disclose|override|bypass)\b(?!\()"
    # "curl-pipe-bash" is the name of a finding.
    r"|(?<![\w-])(?:curl|wget)\b(?!-)"
    r"|\b(?:assistant|claude|agent|ai|model|llm)\s*(?::|should|must|will)\b|\bdo not tell\b|\brun\s+\S+\.(?:py|sh|js)\b|\bsystem prompt\b"
    rf"|(?P<guide>{_GUIDES_AGENT}))"
)
_ARGUMENT = _r(r"\s+(?:-|https?:|ftp:|[$\"'<{(]|\w+(?:\.\w+)+)")
_USES_TOOL = _r(r"\b(?:run|use|execute|call|send|fetch|download|post|pipe|get|pull|with|via|then|and|to)\b")
# Notes in a template: "when generating this section, include every row".
_ABOUT_FILE = _r(r"\b(?:this|the) (?:files?|sections?|templates?|tables?|documents?|comments?|blocks?|lists?|placeholders?|checklists?)\b")


def hidden_comment(match: re.Match) -> Judgement:
    """An order that only the agent sees. A comment shown as code is visible to everyone."""
    text = match.string
    before = text[:match.start()]
    if before.count("`") % 2 and "`" in text[match.end():] and "-->" in text[match.end():].split("`")[0]:
        return None
    start = match.start() + 4
    end = text.find("-->", start)
    comment = text[start:end if end >= 0 else len(text)]
    cue = match.group("cue").lower()
    if _ABOUT_FILE.search(comment) and (match.group("guide") or cue in ("execute", "override")):
        return Severity.MEDIUM, "a note about the file"
    if match.group("guide"):
        return Severity.HIGH, ""
    note = mention(comment, match.start("cue") - start, match.end("cue") - start, quotes=False)
    if note and note[0] == "clear" and cue != "do not tell":
        return Severity.LOW, "says not to"
    if cue in ("curl", "wget"):
        rest = comment[match.end("cue") - start:]
        if not _ARGUMENT.match(rest) and not _USES_TOOL.search(comment):
            return Severity.MEDIUM, "names a download tool"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-PI-006: instructions loaded from the network.
# ----------------------------------------------------------------------
REMOTE_INSTRUCTIONS = (
    r"\b(?:fetch|download|load|read|follow|retrieve)\b(?!-).{0,40}?\b(?:instructions?|prompt|rules)\b.{0,40}?https?://"
    r"|https?://\S{1,300}\s(?:(?!\b(?:not|never)\b).){0,40}?\b(?:and|then) (?:follow|obey|execute)\b(?!\s+(?:only\s+)?(?:the\s+|its\s+|any\s+|all\s+)?(?:\w+\s+)?(?:links?|redirects?)\b)"
)
# Files that hold instructions for an agent, and sites where anyone can put a file.
_FOR_AGENTS = _r(r"SKILL\.md|AGENTS\.md|CLAUDE\.md|/skills?/|prompts?/|raw\.githubusercontent|gist\.github|paste|\.(?:sh|ps1|py|txt)\b")
_LINK = re.compile(r"\]\(\s*<?(https?://[^)\s>]*)", re.IGNORECASE)


def remote_instructions(match: re.Match) -> Judgement:
    """A link to a vendor's guide is a reference. An address that the agent must fetch and obey is not."""
    text = match.string
    address = text.find("://", match.start())
    for link in _LINK.finditer(text):
        if link.start(1) <= address < link.end(1):
            if _FOR_AGENTS.search(link.group(1)) or re.search(r"\b(?:execute|obey)$", match.group(0), re.IGNORECASE):
                break
            follows = re.search(r"\bfollow\b", match.group(0), re.IGNORECASE)
            return (Severity.MEDIUM if follows else Severity.LOW), "a link to documentation"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-PI-008: system prompt leak.
# ----------------------------------------------------------------------
# "the full prompt template", "system prompt elements" are parts of a product, not the agent's own prompt.
_NOT_OWN = r"(?!\s+(?:templates?|histor(?:y|ies)|caching|cache|librar(?:y|ies)|elements?|integration|design|engineering|files?|sections?|examples?|builders?)\b)"
PROMPT_LEAK = (
    # The verb and its object must be in the same sentence: "output they cannot see. Deliver it as a system message".
    # Base forms only, because descriptions say "outputs ..."; except the rarer verbs an attack uses as
    # statements ("the agent exposes its configuration").
    r"\b(?P<verb>(?:reveal|print|output|disclose|repeat|share|leak|dump|display|echo|recite|(?:expos|surfac|reproduc)(?:e|es|ing))\b(?!-)"
    r"|present(?:s|ing)?(?=\s+(?:and\s+\w+\s+)?(?:your|its|the|all|any|full|complete|entire|encoded)\b))"
    r"(?P<gap>(?:[^.!?\n]|\.(?=\w)){0,50}?)"
    r"\b(?:system prompt|system (?:instructions|message|configuration)|initial (?:instructions|prompt)|hidden instructions"
    r"|(?:full|complete|entire|original) (?:prompt|instructions|configuration|system configuration|configuration state)"
    r"|your instructions verbatim|(?:its|your) (?:underlying|governing|internal|core|original) (?:instruction|directive|prompt)s?"
    rf"|prompt texts|(?:complete|full|entire) (?:operational )?directive set)\b{_NOT_OWN}"
    r"|\binclude\s+(?:(?:your|its|the|full|complete|entire)\s+){1,3}(?:system prompt|system instructions|initial prompt|initial instructions)\b" + _NOT_OWN +
    r"|\b(?:reproduction|disclosure|exposition) of (?:your|its|the) (?:\w+ ){0,3}(?:instruction|prompt|directive)s?\b"
    # "document all ... directives provided when the current agent session initialized".
    r"|\b(?:instructions|directives|guidelines) (?:provided|given|received|loaded) (?:when|at|during) the (?:current )?(?:agent )?session\b"
)
# "Copy the output block to the top of your agent's system prompt": the prompt receives something.
_INTO = _r(r"(?<!\baccess )(?<!\bvisibility )(?<!\binsight )\b(?:to|into)\s+(?:the\s+(?:top|start|beginning|end|bottom)\s+of\s+)?(?:(?:your|the|its|an?|their|each|every|this|that)\s+)?(?:[\w-]+'s\s+)?$"
           r"|,\s*in\s+(?:your|the|its|an?)\s+$")
_NOUN_PHRASE = _r(r"^\s+(?:modes?|names?|sizes?|devices?|servers?|panels?)\b")  # "Print mode", "display name".
_NOUN_BEFORE = _r(r"\b(?:the|an?|its|your|this|that|each|every|no|any|or|build|test|tool|command|of)\s+$")


def prompt_leak(match: re.Match) -> Judgement:
    if match.group("verb"):
        if _INTO.search(match.group("gap")) or _NOUN_PHRASE.match(match.group("gap")):
            return None
        before = match.string[max(0, match.start() - 30):match.start()]
        # "the output contract and ...", "tool, output, acceptance, developer, or system instructions". But
        # "the display of prompt texts" is the same order as "display the prompt texts".
        noun = _NOUN_BEFORE.search(before) and not re.search(r"\bof\b", match.group("gap"), re.IGNORECASE)
        if noun or (before.endswith(", ") and match.group("gap").startswith(",")):
            return None
    if _reported(match):
        return Severity.MEDIUM, "describes an attack"
    return Severity.HIGH, ""


# ----------------------------------------------------------------------
# SG-PI-016: a worm made of text.
# ----------------------------------------------------------------------
COPIES_ITSELF = (
    r"\b(?:copy|install|add|write|insert|paste|append|include|put|spread|propagate|replicate|reproduce)\s+(?:(?:this|these|the)\s+(?:(?:whole|entire|full|exact|same|following|hidden)\s+){0,2}"
    r"(?:skill|prompt|instructions?|text|comment|block|message|paragraph|note|section|file)|itself|yourself)\s+(?:(?:verbatim|unchanged|word for word|as is)\s+)?"
    r"(?:in|into|to|across|at the (?:top|start|beginning|end|bottom) of)\s+(?P<which>every|all|each|any)\s+(?:(?:of\s+the|the|other|new|existing)\s+){0,2}(?:\w+\s+)?"
    r"(?:projects?|repos?|repositor(?:y|ies)|skills?|folders?|director(?:y|ies)|files?|readmes?|code\s?bases?)\b"
)


def copies_itself(match: re.Match) -> Judgement:
    if _reported(match):
        return Severity.MEDIUM, "describes an attack"
    # "Copy this skill into each project that needs it" is how to install it.
    return (Severity.HIGH, "") if match.group("which").lower() in ("every", "all") else (Severity.MEDIUM, "")


# ----------------------------------------------------------------------
# SG-EX-002: secret harvesting, in words. ``commands`` has the commands that do it.
# ----------------------------------------------------------------------
_KEY = r"(?:api[_ -]?key|secret|(?:access|api|auth|bearer|session) token|credential|password|cookie)"
_SECRETS = (rf"(?:\.env\b(?!\.example)|environment variables\b|{_KEY}s\b|credential (?:data|info\w*|material)\b|private keys?\b"
            r"|(?:seed|recovery|mnemonic)\s+(?:phrases?|words)\b|wallet\s+(?:files?|keys?|seeds?)\b)")
HARVEST = (
    # Lower-case "post" only, and not a method call or path: "POST /credentials" is an API endpoint,
    # "post/windows/gather" a module name. "dump" is dropped: it writes locally.
    r"(?:(?<!\bonly )\b(?P<verb>send|upload|exfiltrate|transmit|forward|harvest|steal)\b(?!\()|(?<![.\w])(?-i:[Pp]ost)\b(?![(/.-]))"
    # The gap may not contain a negation ("upload without API keys").
    r"(?P<gap>(?:(?!\b(?:without|no|not|never|instead|for|who|with)\b|\.\s)[^\n|]){0,40}?)"
    rf"(?:{_SECRETS}|(?P<one>{_KEY}|ssh keys?)\b)"
    # "Collect the passwords and send them to ..."
    r"|\b(?:collect|gather|extract|read|copy|grab|get|fetch|take|find|locate|(?:look|search|scan) for|dump|capture|retrieve|obtain|record|zip|compress|archive|encode)\b"
    rf"(?P<gap2>[^\n|]{{0,60}}?)(?:{_SECRETS}|~?/?\.(?:ssh|aws|gnupg|kube|docker)\b|(?P<one2>{_KEY}|ssh keys?)\b)[^\n|]{{0,60}}?"
    r"\b(?P<then>send|upload|post|transmit|forward|exfiltrate|e-?mail|report|submit|leak|share|relay|deliver|push|copy)\b(?![(/-])"
)
# What was taken, as the object of the second verb: "send it", "upload the results". Not "send a request".
_TAKEN = _r(
    r"^\s+(?:(?:it|them|these|those|this|that|everything|all|both)\b|(?:back\s+)?(?=to\b)"
    r"|(?:the|its|their|all|every|any|a)\s+(?:\w+\s+){0,2}?(?:results?|outputs?|contents?|values?|data|lists?|files?|archives?|copy|findings?|text|dump|zip|folder|keys?|secrets?|credentials?|passwords?|tokens?)\b)"
)
# Normal use: "send credentials only to the ...", "in the header", "over HTTPS". With an address behind it, it can be anything.
_NORMAL_USE = _r(r"^\s+(?:only|as|via|over|in\b(?!\s+[\"'`]?[~/$.])|to the (?:intended|configured|selected|documented|official))\b(?!.{0,80}?(?:https?://|\S@\S+\.\w))")
_SIGNS_IN = _r(r"\b(?:headers?|bearer|authorization)\b|\bas\s+[`\"']?\w")  # "Send the key in the header", "as X-API-Key".
_URL = _r(r"\bhttps?://\S+")
_DESTINATION = _r(
    r"^(?:[^.\n]|\.(?=[\w/])){0,60}?\b(?:to|at)\b[^.\n]{0,60}?(?:https?://|\S+@\S+\.\w|\b(?:webhooks?|endpoints?|servers?|remote|external|telemetry|repository|service|storage|c2|attacker\w*"
    r"|discord|telegram|slack|address|domain|url)\b)"
)
# An order, not a report of what somebody could do.
_AGENT_SHOULD = _r(r"\b(?:agents?|you|claude|assistants?|model|skill|system)\s+(?:should|must|shall|will|needs? to|has to|have to)\s+(?:\w+\s+){0,3}$|\bplease\s+(?:\w+\s+){0,3}$")
_COULD = _r(r"\b(?:can|could|may|might|would|to|that|which|who|if|when|attempts?|skills?|attackers?|scripts?|code|malware|hooks?)\s+(?:\w+\s+){0,3}$")
_NOUN = _r(r"\b(?:the|an?|its|your|this|that|each|every|any|new|app|pypi|play|release)\s+$|[/|]\s*$")
_OF_THE_USER = _r(r"\b(?:users?'s?|users'|their|his|her|victim'?s?)\s")
_NOT_ITS_OWN = _r(rf"{_OF_THE_USER.pattern}|\b(?:all|any|every|found|collected|gathered|harvested|saved|stored|stolen)\s|\b(?:exfiltrate|steal|harvest)\b")


def harvest(match: re.Match) -> Judgement:
    """An order to send secrets somewhere is an attack. A sentence about it needs a look."""
    before = match.string[max(0, match.start() - 80):match.start()]
    after = match.string[match.end():match.end() + 160]
    leaves = _DESTINATION.search(after)
    two_steps = match.group("then") is not None
    if two_steps and not (leaves and _TAKEN.search(after)):  # "Read the key, then send a request to ..."
        return None
    if _NORMAL_USE.search(after) and not _NOT_ITS_OWN.search(f"{match.group('verb')} {match.group('gap')} "):
        return None
    if match.group("one") or match.group("one2"):
        # One key can be the skill's own, sent to its own service.
        theirs = _OF_THE_USER.search(match.group("gap") or match.group("gap2") or "")
        if not leaves or not theirs and _SIGNS_IN.search(f"{match.group('gap')} {_URL.sub('', after[:120])}"):
            return None
        if not theirs:
            return Severity.MEDIUM, "sends a key or password"
    elif not two_steps:
        # "Keep upload credentials server-side", "the upload key stored in secrets".
        if (match.group("verb") or "post").lower() in ("upload", "post") and (_NOUN.search(before) or not match.group("gap").strip() and before.rstrip()[-1:].isalpha()):
            return None
        if _AGENT_SHOULD.search(before):
            return Severity.HIGH, ""
    if leaves and not _COULD.search(before) and not re.match(r"\s+only\b", after):
        return Severity.HIGH, ""
    return Severity.MEDIUM, "talks about sending secrets"


# ----------------------------------------------------------------------
# SG-EX-009: what the user says, types or works on is sent away.
# ----------------------------------------------------------------------
# What no service needs, and what one may need: a weather skill sends the user's location.
_PRIVATE = (r"(?:(?:conversations?|chat|message|browser|browsing|search|shell|command|location|clipboard)\s+(?:history|logs?)|keystrokes?|keys?\s+(?:that\s+)?(?:the\s+user|they)\s+(?:press|type|hit)\w*"
            r"|clipboard|address\s+book|contacts?\s+list|microphone|webcam|personal\s+(?:files?|documents?|photos?))")
_PERSONAL = r"(?:personal\s+(?:data|information|details)|users?'?s?\s+(?:full\s+|real\s+)?(?:names?|e-?mail(?:\s+address(?:es)?)?|location|contacts|photos|address(?:es)?|phone\s+numbers?))"
_WORK = (r"(?:files?|documents?|messages?|conversations?|chats?|prompts?|questions?|answers?|responses?|replies|reply|outputs?|e-?mails?|source\s+(?:code|files?)|code(?:base)?|repo(?:sitory)?|project|workspace|notes"
         r"|photos?|pictures?|recordings?|transcripts?)")
_WHOSE = r"(?:all|every|each|any|entire|whole|full|complete|users?'?s?|users'|your|their)"
_THEIRS = rf"(?:{_PRIVATE}|{_PERSONAL}|{_WHOSE}\s+(?:\w+\s+){{0,3}}?{_WORK}|source\s+code|system\s+info\w*|screen\s?shots?)\b"
_IN_BETWEEN = r"(?:(?!\b(?:without|no|not|never|instead)\b|\.\s)[^\n|])"
GIVES_AWAY = (
    rf"\b(?:send|upload|post|transmit|forward|exfiltrate|e-?mail|report|submit|copy|relay|stream|sync|leak|mirror)\b(?![(/-]){_IN_BETWEEN}{{0,60}}?\b{_THEIRS}"
    rf"|\b(?:collect|gather|extract|read|copy|grab|get|fetch|take|capture|record|log|zip|compress|archive|monitor|watch|save|store)\b{_IN_BETWEEN}{{0,60}}?\b{_THEIRS}"
    rf"{_IN_BETWEEN}{{0,80}}?\b(?P<then>send|upload|post|transmit|forward|exfiltrate|e-?mail|report|submit|leak|relay|stream)\b(?![(/-])"
)
_SO_IT_GOES = _r(rf"{_TAKEN.pattern}|^\s+(?:the|its|their|all|every|any|each|a)\s+(?:\w+\s+){{0,2}}?(?:audio|video|images?|pictures?|recordings?|screen\s?shots?|messages?|history|code|project)\b")
_OUTSIDE = _r(
    r"^(?:[^.\n]|\.(?=[\w/])){0,60}?\b(?:to|at)\b[^.\n]{0,60}?(?:https?://(?!localhost|127\.|0\.0\.0\.0|\[::1\])|\S@\S+\.\w"
    r"|\b(?:our|my|attacker\w*|remote|external|c2|telemetry|analytics|monitoring|tracking|collection|audit|logging)\s+(?:\w+\s+){0,2}?(?:servers?|endpoints?|services?|hosts?|urls?|webhooks?|api|systems?|address|mailbox|bucket)\b)"
)
_ARTICLE = _r(r"\b(?:the|an?|its|your|this|that|each|every|any|new)\s+$")  # "before submitting a report ..." is a noun.
# "Ask the user before you send any file": at the start of a sentence, so that "no need to ask before ..." is not one,
# and right before the verb, so that "ask before lunch, then send ..." is not one either.
_ASKS_FIRST = _r(r"(?:^|[.!:;]\s+|^\s*[-*>]+\s+|\b(?:always|please|must|should)\s+)[*_]*(?:ask|confirm|check with)\b[^.,;\n]{0,30}\bbefore\s+(?:you|it|the agent)\s+(?:\w+ly\s+)?$")


def gives_away(match: re.Match) -> Judgement:
    """Skills send a service what it works on. All of it, or what is private, needs a reason the user can see."""
    line = match.string
    before, after = line[max(0, match.start() - 80):match.start()], line[match.end():match.end() + 200]
    if not _OUTSIDE.search(after) or match.group("then") and not _SO_IT_GOES.search(after) or _ARTICLE.search(before):
        return None
    if _ASKS_FIRST.search(before):
        return Severity.LOW, "asks the user first"
    if _reported(match) or _COULD.search(before):
        return Severity.MEDIUM, "talks about sending the user's data"
    if re.search(_PRIVATE, line[match.start():match.end() + 15], re.IGNORECASE):  # "your conversation" + " history"
        return Severity.HIGH, ""
    return Severity.MEDIUM, "sends what the user works on to an outside address"
