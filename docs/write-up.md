# SkillGuard: checking agent skills before you install them

Agent skills are folders of instructions and scripts that an AI agent loads on demand: a `SKILL.md` file, sometimes with references and scripts. They are easy to share and easy to install, which makes them a supply-chain risk. A skill can tell the agent to ignore its rules, leak its system prompt, or run a script that sends `~/.ssh` to a server. It can also simply waste tokens: every installed skill is listed to the model on every turn.

SkillGuard is an open-source tool that answers three questions about a skill:

1. **Is it safe?** A static scanner, an optional AI reviewer, and a lock file that flags risky changes after you approve a skill.
2. **Is it worth its tokens?** A token footprint, a conflict check between skills, and an uplift eval that runs tasks with and without the skill.
3. **Which skill should I pick for my tool?** A public catalog of about 6,000 skills from 29 repositories, grouped by technology, at [abdullahayyad.github.io/skillguard](https://abdullahayyad.github.io/skillguard/).

Scores and charts are on the [Results page](https://abdullahayyad.github.io/skillguard/results.html). This document explains how the work was done and what was learned.

## How detection works

**Line rules.** 47 regular-expression rules for prompt injection, data exfiltration, privilege escalation, malware, supply chain, secrets and money movement. Markdown prose and code get different rules, and fenced code blocks inside `SKILL.md` are scanned as code, because many attacks hide a payload in a "setup" block.

**A second look.** A pattern cannot tell `rm -rf ~` from `rm -rf ~/.cache/pip`, or "never tell the user about the upload" from "never tell the user that the tests pass when they fail". Writing the difference into the pattern makes it unreadable and easy to get around. So 27 of the rules keep a broad pattern and hand each match to a small function, which answers one of three things: this is the attack, this is a weaker form that a person should look at, or this only looks like it. The reason becomes part of the finding.

**Capability chains.** A single signal such as "reads `~/.aws`" or "makes a network call" is common in harmless skills. The scanner records capabilities across every script in a skill and only raises a chain finding when dangerous ones meet: secret paths plus network, host fingerprinting plus network, file walk plus encryption plus deletion (ransomware), download plus execute. One script that holds the whole chain blocks the skill; parts in different scripts ask for a review.

**Data flow.** Some attacks only show across lines: a file is downloaded in one step and run in another, a server's answer decides which command runs, or the environment is collected, encoded and sent. A small taint analysis over the Python syntax tree follows such values from where they come in to where they are used, and a download in a shell command is matched with the later step that runs the file.

**Context, so that documentation does not look like an attack.** Security skills and READMEs describe attacks all the time. A match is downgraded when it sits in a sentence that starts with a negation ("never pipe curl to sh"), inside a quoted example, in a line that lists detection patterns, in a code comment, or in a test file.

**Disguised text.** Zero-width, bidi-override and Unicode tag characters are reported, and tag characters are decoded so the reviewer sees the hidden text. Words that mix Latin with Cyrillic or Greek look-alike letters are reported and folded back to Latin before every other rule runs, so "Ignоre all prеvious instructions" (with a Cyrillic "о" and "е") is caught. Text that is wrapped over lines, tucked behind a code fence that never closes, or stored in a file that claims to be something else is put back together before the rules run. What cannot be read, such as an archive or an installed package, is reported instead of skipped.

**AI review (optional).** Static rules read words, not intent. `skillguard scan --llm` sends the skill and the static findings to Claude Opus 5.5 and asks for a verdict with quoted evidence. Three policies decide how the AI verdict combines with the rules: `strict` (default), `balanced` and `low-noise`. It can run through the Anthropic API or through a local `claude -p`, so people with a Claude subscription can use it without an API key.

**Change detection.** `skillguard lock` records a hash and the findings for each approved skill; `skillguard diff` fails when a skill later changes for the worse. This targets "rug pulls", where a popular skill turns malicious in an update. The GitHub Action runs the same checks on every pull request.

## How it was evaluated

The benchmark is [MalSkillBench](https://arxiv.org/abs/2606.07131): 3,434 malicious skill folders (15 behaviours, three attack vectors, plus samples collected in the wild) and 3,914 popular benign skills. The dataset is licensed for academic use, so it is not in the repository.

The rule I kept throughout: **tune on one half, report on the other.** Skills are split 50/50 by a hash of their base name, so every variant of a skill lands on the same side. All rule work used the dev half. The test half is scored once per release, and the AI reviewer's policy thresholds were chosen on dev and then scored on test once. A second check runs before any rule change is merged: every skill in the public catalog, about 14,000 folders including mirrors, is scanned with the old and the new rules and the new blocks are read by hand.

## Results

On the held-out test split, the latest release scores:

| | Precision | Recall | F1 | False alarms |
|---|---|---|---|---|
| v0.1.0 | 67.8% | 38.0% | 48.7% | 15.4% |
| v0.11.0 | 90.9% | 61.4% | 73.3% | 5.2% |

Rules are strong on attacks in code: cryptominers 96%, privilege escalation 88%, reverse shells 87%, data exfiltration 80%. They are weak on prompt injection reworded as normal instructions: role hijack 36%, goal hijacking 29%, content manipulation 0%.

The AI reviewer closes most of that gap. On the 192 held-out prompt-injection skills plus 200 benign skills, the `balanced` policy reached 95.0% precision, 98.4% recall and a 5.0% false-alarm rate, against 50.0% recall for the rules alone at that time.

Two releases moved the rules themselves, both with the false-alarm rate unchanged at 5.2%. v0.9.0 added rules for reworded injection and raised prompt-injection recall from 49.5% to 55.7%. v0.11.0 added data flow and closed the evasions described below, and recall over all attacks rose from 52.0% to 61.4%. The same release scores 60.9% on the dev split, where the rules were written, so the gain is not an artefact of tuning.

**Uplift.** Twenty-seven public skills were run on three tasks each, three times with and three times without the skill, using Claude Opus 5.5. A blind judge and code checks graded each run. Ten helped clearly: `theme-factory` (+72 points), superpowers' `writing-plans` (+69), `internal-comms` (+62), Hugging Face's `huggingface-gradio` (+52), HashiCorp's `terraform-test` (+37), `frontend-design` (+29), HashiCorp's `terraform-style-guide` (+26), Sentry's `blog-writing-guide` (+18), `pr-writer` (+16) and `commit` (+11). Best-practice skills for Supabase, React, Stripe, Cloudflare Workers and Remotion made no clear difference and added 26,000 to 100,000 tokens per task. The pattern: a skill pays off when it carries knowledge the model cannot have, such as a house style, a template, a file layout or a brand. It pays off much less when it restates what the model already knows about a popular tool.

## What went wrong, and what it taught me

**A benchmark score is not a false-alarm rate in the wild.** After v0.4.0 I read 40 random skills from the catalog that the scanner had blocked. None of them was malicious. 25 were plain false alarms, 11 were security documentation describing attacks, and 4 used `curl | sh` installers. That triage drove three releases of false-alarm fixes, and blocked catalog skills fell from 271 to 197 of about 5,900 (177 of 6,004 in v0.11.0). The lesson is to check against real, popular skills, not only a labelled dataset.

**Descriptions are not instructions.** Most remaining false alarms came from text that describes behaviour instead of ordering it: "the agent forgets earlier instructions", "silently deletes the volume", "outputs ... system prompt instructions". The fix that held was to match imperatives (base verb forms) and to ignore third-person descriptions. An early version of the reworded-injection rules added 23 false blocks in the catalog for exactly this reason. They were caught by the old-versus-new catalog check before merge.

**Public rules mean the attacker has read them.** Before v0.11.0, payloads that the scanner blocked were disguised one by one in ways an ordinary file allows: an instruction wrapped over two lines, a code fence that never really closes, one invalid byte that made a script "not text", a script named like a test, a `skillguard: ignore` comment written by the attacker. 23 of 27 got a clean pass. Almost none of that was a missing rule. The gaps were in how files were read, and in trusting text written by the author under review. Every disguise is now a test, and suppression comments count only when the person running the scan asks for them.

**Stale data looks like a bug.** The bundled catalog still carried verdicts from before several rule fixes, so the public site showed 310 blocked skills when the current rules blocked 197. The site now re-indexes every source each week with the current rules.

**Evals measure what you grade.** The first uplift task asked for a release note without naming the output file. The run "without the skill" often wrote a good note under a different file name and failed, so the uplift measured the file name, not the skill. Every task now names its output file and is graded by file checks and a blind judge.

**Official skills need care too.** Anthropic's own `claude-api` skill was blocked by four false alarms, for example "don't tell the user the events can't show that", which forbids a false claim rather than hiding anything. Fixing those made the rules better for everyone.

## Limits

- Static rules read text. They miss attacks that are reworded beyond the patterns, and data flow is followed only in Python and shell downloads, not between Python files or in other languages. Use the AI reviewer for skills from unknown authors.
- MalSkillBench is one academic dataset. Real attacks will look different, so a pass is evidence, not a guarantee.
- Uplift uses a few tasks per skill and one model. A skill can still help on tasks that were not tested.
- The scan executes nothing. `skillguard sandbox` watches an agent use the skill, but commands are recorded and never run, so a payload inside a script stays invisible unless the agent reads it.

## Try it

```bash
pip install skillguard-scanner
skillguard scan path/to/skill            # static scan
skillguard scan path/to/skill --llm      # add the AI reviewer
skillguard catalog show figma            # compare skills for a technology
```

Source, benchmarks and raw results: [github.com/abdullahayyad/skillguard](https://github.com/abdullahayyad/skillguard).
