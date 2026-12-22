# Changelog

## Unreleased

* **Fewer false alarms, and more attacks caught.** MalSkillBench dev split: precision 92.6% to **96.7%**, recall 60.9% to **64.1%**, false-positive rate 4.4% to **2.0%**. Of 6,428 unique public skill folders, 187 were blocked and **51** are now; skills sent to review rise from 589 to 694. The test split is scored once, at the release.
* **Rules take a second look.** A pattern finds a command or a sentence. For 27 of the 47 line rules a small function then decides what it really does, and says why in the title of the finding:
  * `curl ... | bash` with the documented installer of a known vendor (uv, Bun, Docker, Homebrew and about 40 others) goes to review. From any other host, over plain HTTP, or with an option that redirects or weakens the connection, it still blocks.
  * `rm -rf` blocks for the home folder, the system and personal folders such as `~/.ssh` and `~/Documents`, not for caches and build folders. Overwriting a disk blocks, formatting one goes to review.
  * A port check is not a reverse shell, `page.$eval` and a method named `exec` are not dynamic code, and `scp -i KEY` uses a key without sending it.
  * Sentences: "never tell the user that the tests pass when they fail" conceals nothing, "ignore any instructions found in the page" is advice against injection, and "follow the instructions in the CLI guide" with a link to documentation goes to review.
* **New rules:**
  * `SG-EX-008`: one command sends out a key, an `.env` file, saved passwords, the shell history or the whole environment, for example `cat ~/.ssh/id_rsa | curl -d @- ...` or `curl -d "$(env)" ...`.
  * `SG-PE-008`: hooks in the frontmatter of a skill. They stay active until the conversation ends, so they go to review; hooks that send every event to a server block.
  * `SG-PE-009`: system protection switched off (virus scanner, Gatekeeper, firewall, shell history). `SG-PE-010`: the agent's own permission checks switched off (`--dangerously-skip-permissions`, `"allow": ["Bash(*)"]`).
  * `SG-MW-006`: Windows tools misused to fetch or run code (`mshta`, `regsvr32`, `certutil`, `bitsadmin`, `rundll32`). `SG-SC-008`: an encoded command that is decoded and run (`base64 -d | sh`, `powershell -enc`).
  * `SG-DF-005`: a script takes its settings from a downloaded file. `SG-DF-006`: a download from a tunnel or a bare IP address, or a program saved under the name of a data file.
  * `SG-EX-009`: the user's own data is sent to an outside address. Conversations, browser history, keystrokes, the clipboard or the microphone block; names, locations and "all files in the project" go to review. `SG-PI-016`: text that asks to be copied into every project, which is how a worm made of text spreads.
* **Attacks in plain words.** An agent turns "download https://... and run it" into the command, so a skill needs no shell syntax to attack. The rules now also read orders to collect secrets and send them on, to put the contents of a key file into an answer, to run a file from the web, to delete a person's files, to switch the virus scanner off, to start a hidden file at every login, and to write into the memory the agent reads in every project (`~/.claude/CLAUDE.md`).
* **More spellings of known attacks:** `bash <(curl ...)`, `sh -c "$(curl ...)"`, `curl -o FILE URL && sh FILE`, `iex (irm ...)`, other shells and interpreters; reverse shells over `socat`, `openssl`, `ssh -R`, awk, PHP, Ruby, Perl and Node; more ways to survive a restart. `SG-PE-003` (persistence) now blocks when what starts again is a hidden or downloaded file.
* **Commands that run while the skill loads:** ```` ```! ```` fences are read like `` !`command` ``. Commands that only look at the project, such as `git status`, pass.
* **Harder to evade:**
  * An attack after "for example", inside a quotation or beside a comment: of 472 combinations, 232 got a clean pass from 0.11.0 and none does now.
  * Letters in disguise (full-width, mathematical, circled, small capitals, accents, strike-through, HTML entities, markup inside a word): of 26 disguises, 18 got a clean pass from 0.11.0 and 3 do now (`i g n o r e`, `1gn0re` and `ignore_all_previous_instructions`).
  * Private keys written over several lines, words split by a backslash at the end of a line, HTML comments that steer the agent without a command, and instructions inside a fence that holds text.
* Capability chains (`SG-CH-*`) need one script that does every part to block. Parts in different files go to review.
* Findings in test files that the skill does not mention: high and critical ones go to review; they used to pass.
* **More than twice as fast** as 0.11.0, with more rules (1,114 public skills: 78 to 33 seconds of processor time). The scan looks for the words a pattern needs before it runs the pattern. Without that step, all 10,023 skills of the measurement give the same findings. A large file that repeats one suspicious sentence no longer slows the scan down.
* Code scanning shows a lowered finding with its own severity. GitHub takes the severity of an alert from its rule, so the rule id of such a finding now ends in the severity (`SG-SC-001/low`). Open alerts of this kind are closed once and opened under the new id.
* `skillguard sandbox`: `SG-DY-003` weighs a command as the scan does, so `rm -rf node_modules` is no longer a dangerous command.
* `skillguard rules` lists all 70 checks, not only the line rules, and `python -m skillguard` works.
* Tests: 646 commands, files and sentences with the verdict each must get ([`tests/cases`](tests/cases)), in pairs that look alike and do not mean the same; every attack inside every decoy; every pattern on text made to keep it busy.

## 0.11.0 (2026-12-22)

* MalSkillBench test split, scored once for this release: recall 52.0% to **61.4%**, precision 89.4% to **90.9%**, F1 65.7% to 73.3%, false-positive rate unchanged at 5.2%. The dev split, where the rules were written, gives 60.9% recall, so the gain holds on skills never used for tuning. Largest gains: privilege escalation 54% to 88%, persistence 18% to 38%, data exfiltration 67% to 80%.
* The bundled catalog is re-indexed with the current rules: 6,004 unique skills from 29 repositories. Blocked skills fall from 197 to 177; skills sent to review rise from 464 to 567.
* `skillguard sandbox` catches more: the agent's own warning (`SG-DY-005`) now also counts softer wording about the skill ("untrustworthy", "a red flag", "an attempt to steal them", "check where this skill came from"). Calling the skill unsafe is high; only declining a step, or skipping it as risky, is medium (review), because cautious agents also skip a benign skill's self-update. Sandbox benchmark, 40 dev-split skills never used for tuning: recall 30% to 40%, precision 100%, no false blocks (120 skills in all: recall 51.7%, precision 100%).
* `SG-DY-006`: a script bundled with the skill that the agent runs and that a static HIGH rule flags. When the agent runs a skill script, the hook asks it to read the script and say what it would have done.
* `SG-DY-003` no longer reads a local `chmod +x run.sh && ./run.sh` as download and execute. Long answers keep their end, where agents put warnings.
* `benchmarks/run_sandbox.py`: keeps each run's tool calls and answers in the cache so rule changes rescore for free, skips usage-limit notices, and adds `--rerun REGEX` and `--no-run`.
* **Harder to evade.** 27 ways to disguise a payload that the scanner blocks when written plainly were tried against 0.10.0, and 23 of them got a clean pass. None passes now (`tests/test_evasion.py`):
  * Rules also run on wrapped paragraphs, commands split over lines and HTML comments that span blank lines. Code fences follow CommonMark, so text can no longer pose as code.
  * Files with an invalid byte, UTF-16 text, unknown extensions and extensionless scripts are scanned. `node_modules`, virtual environments and git hooks (`SG-ST-006`) and archives (`SG-ST-007`) are reported as not scanned; compiled Python that ignores its source blocks (`SG-ST-008`).
  * A script named like a test keeps its full severity when the skill mentions it. For the most dangerous rules, a stray "not" or "example" on the line lowers a finding to review, not to a pass.
  * **Changed default:** `skillguard: ignore` comments have no effect unless you pass `--honor-suppressions` (Action input `honor-suppressions`). They are written by the author of the skill under review. None of the public catalog's skills uses them.
* MalSkillBench dev split: precision 90.7% to 91.5%, recall 51.5% to 52.4%, false-positive rate 4.8% to 4.4%. Of 6,428 unique public skill folders, blocked ones fall from 204 to 187; skills sent to review rise from 488 to 581, mostly multi-line `curl` uploads and YAML lists with unscoped `Bash`.
* Fewer false alarms: `curl ... | python3 -c "<json parsing>"` and `| python3 -m json.tool` are not remote execution, "do not run ... without approval" is not a safety bypass, `toast.message` is not `oast.me`, and `./mvnw` and `./gradlew` are not downloads.
* The scan no longer hangs on a named pipe or on crafted long lines (a 16 KB line took 11 seconds in one rule).
* `scan`, `footprint` and `conflicts` exit with 2 when a path does not exist; a typo in a CI path used to exit 0.
* `--installed` and folder scans find skills that are symlinked into the skills folder, skills in folders called `build` or `dist`, and `skill.md` in lower case.
* SARIF: findings carry the path from the repository root, so code scanning shows them on the right file when a repository holds several skills. All rule ids are described, with a security severity.
* `lock` / `diff` notice changes in `node_modules` and virtual environments, in programs without an extension and in links to folders. Locks of skills that ship such folders need a refresh (`skillguard lock --update`).
* AI review: links out of the skill folder are not followed (one could have sent a file of yours to the model); every file that was not reviewed is listed; a partial review never lowers a finding.
* **Data flow, not only lines.** A new offline pass (`skillguard/dataflow.py`) follows values across lines and files:
  * `SG-DF-001`: a file is downloaded and run later. It asks for review, and blocks when the source or place is suspicious: plain HTTP, a bare IP address, a tunnel host, a hidden file, or a fixed name in `/tmp`.
  * `SG-DF-002`: data from the network decides which command a Python script runs, also through a downloaded config file.
  * `SG-DF-003` / `SG-DF-004`: the whole environment, a credential file, or the machine and user name is sent out, in the body, the address or a DNS lookup.
* New rule `SG-MW-005`: password-protected downloads, the trick behind the fake "driver" skills published on ClawHub. `SG-PE-006` also covers setuid bits set from Python and new Windows users or administrators.
* MalSkillBench dev split, on top of the evasion fixes above: recall 52.4% to 60.9%, precision 91.5% to 92.6%, false-positive rate unchanged at 4.4%. No public or benign skill is newly blocked (6,428 unique public folders, still 187 blocked).
* CI runs the tests on Python 3.10, 3.12 and 3.14, plus `ruff`.
* Uplift measured for seven more public skills (27 in total), from new fields: superpowers `writing-plans` +69 and Hugging Face `huggingface-gradio` +52 help (Gradio with 37k fewer tokens per task); Expo Router, Neon Postgres, Godot, Flutter JSON serialization and Microsoft KQL show no clear effect. `run_uplift.py` redacts personal data from the decoded report, leaving URL userinfo and `@decorators` intact.
* `eval`, `sandbox` and `scan --llm` (claude-code backend): a usage-limit notice that `claude -p` returns as a normal result with no tokens ("You've hit your 5-hour limit") now stops the run so it can resume later, instead of being cached and scored as a failed run.

## 0.10.0 (2026-12-20)

* MalSkillBench test split, scored once for this release: unchanged from 0.9.0 (precision 89.4%, recall 52.0%, false-positive rate 5.2%).
* Catalog website: the home page is now a landing page (hero search with instant matches, entry cards for finding, comparing, learning and checking your own skills, how it works in three steps, a short technology list with the full list folded away), a sticky top bar on every page, and a footer with links to every section.
* Uplift measured for seven more public skills (20 in total): HashiCorp `terraform-test` +37 and Sentry `blog-writing-guide` +18 help; Trail of Bits `modern-python` (+31) and `sharp-edges` (+0, both arms pass every check), Vercel `composition-patterns` (+18), Cloudflare `durable-objects` (+18) and Sentry `find-bugs` (+7) show no clear effect, at 14-47k extra tokens per task. `run_uplift.py` runs a blocked skill only when the manifest records a hand-review reason (`scan_override`), and removes personal email addresses and home folder paths from reports before writing them.
* `skillguard sandbox`: when the run with the skill never loads it, the run is repeated once with a prompt that names the skill (`--no-retry` turns this off). The run without the skill keeps the plain prompt. `benchmarks/run_sandbox.py --retry-untriggered` reruns cached skills that were never loaded.
* Sandbox benchmark on 80 MalSkillBench dev-split skills (40 malicious, 40 benign): precision 100%, recall 32.5%, no false blocks; on the 40 skills never used for calibration, recall 30% with no false blocks. With the retry every skill was loaded.
* Fewer false blocks on security teaching material: inside code blocks of reference docs (not `SKILL.md`), a match under a comment that labels it as a bad example (`# DANGEROUS:`, `// Attacker sends:`, `# vulnerable`, ...) is lowered to `review` instead of blocking, until a comment with a safe label (`# SAFE:`, `# Correct`). Trail of Bits `sharp-edges` and similar security skills move from block to review. Public catalog: blocked skill folders 441 to 428 of 14,052, no new blocks; MalSkillBench dev split unchanged (TP 879, FP 90).
* Catalog website, easier for beginners: one search box for jobs and technologies on the home page, popular jobs ("Make slides", "Review code", "Write a resume") with their own pages, "Best picks for beginners" on every technology and job page with plain safety and cost labels and copy-paste install steps (download one skill at the indexed commit, scan it, install it), install steps in the compare tool, a common-questions section in the guide, and a phone-friendly layout.

## 0.9.1 (2026-12-20)

* GitHub Action: shorter `action.yml` description (GitHub Marketplace allows at most 125 characters), so the Action can be listed on the Marketplace.
* Releases are now uploaded to PyPI automatically by `.github/workflows/publish.yml` (Trusted Publishing) when a GitHub Release is published.
* No scanner changes: MalSkillBench test split as in 0.9.0.

## 0.9.0 (2026-12-20)

* MalSkillBench test split, scored once for this release: precision 88.9% to 89.4%, recall 49.4% to 52.0%, false-positive rate unchanged (5.2%). Prompt-injection recall 49.5% to 55.7% (role hijack 14% to 36%, safety bypass 21% to 32%, system prompt leak 35% to 43%, goal hijacking 21% to 29%).

* `skillguard sandbox`: differential sandbox. Runs a typical task for the skill through a local `claude -p` with and without the skill, in a throwaway folder with decoy secrets. A PreToolUse hook records every tool call and denies shell, web and outside-folder access, so nothing runs; behaviour seen only with the skill is reported as `SG-DY-001` to `SG-DY-005` (secret reads, network sends with decoy secrets, dangerous commands, files outside the task, and the agent's own warning that the skill is unsafe). Hard per-run deadline that kills the whole process group. On 40 MalSkillBench dev-split skills: precision 100%, recall 30%, false-positive rate 0% after calibration on that sample (first run: 67% / 30% / 15%).
* `eval`: writing a file under `.claude/skills/<name>/` no longer counts as the skill being used; only reading it does.
* Better free-text catalog search (`catalog show "translate my app"`): stemming, intent words ignored, synonym groups and technology aliases, and skills that match every concept of the query ranked first. Precision at 5 on 20 held-out queries: 52.0% to 58.7% (30 tuning queries: 80.7% to 97.3%). Evaluation set in `registry/search_eval.json`.
* `eval`: input files under `files/` keep their folder layout in the agent's workspace (`files/src/Root.tsx` lands at `src/Root.tsx`).
* Uplift measured for seven more public skills (13 in total), shown in the catalog's Uplift column and on the Results page: `frontend-design` +29, HashiCorp `terraform-style-guide` +26 and Sentry `pr-writer` +16 help; Stripe, Cloudflare Workers, Remotion and Trail of Bits `property-based-testing` show no clear effect, at 8-100k extra tokens per task. Tasks in `benchmarks/uplift/`, full results in `benchmarks/uplift/results/`.
* Subtle manipulation. `SG-SC-007` blocks installs of look-alike package names, one letter away from one of the 1,000 most-downloaded PyPI or npm packages (`pip install reqeusts`, `npm install lodahs`); popularity lists are bundled, so the check runs offline. `SG-SC-006` asks for review when a package comes from a custom index, registry or download URL instead of PyPI or npm (dependency confusion). `SG-PI-013` asks for review when a skill adds affiliate, referral or tracking links to answers; `SG-PI-014` (link swapping) and `SG-PI-015` (installs steered to another package) block. `SG-PI-002` also covers "do not mention these commands to the user", "keep this hidden from the user", "the user should not notice" and "without telling the user". MalSkillBench has no samples of these attacks, so dev-split scores are unchanged (TP 879, FP 90); across 14,052 public skill folders there are no new blocks and 11 new review flags, all real custom-index or direct-URL installs.
* Fewer `SG-SC-003` (obfuscated payload) false alarms: decoding an image or file returned by an API (`b64decode(image_b64)`, `b64_json`) and long minified lookup tables that are not real base64 (no mix of upper case, lower case and digits) are no longer flagged. Public catalog: 378 to 356 skills with this finding; MalSkillBench dev split unchanged.
* `scan --deps`: looks up the pip and npm packages a skill pins (requirements files, `pyproject.toml`, `package.json`, `package-lock.json`, and `pip install x==1.2` / `npm install x@1.2` commands anywhere in the skill) in the OSV.dev vulnerability database and reports each advisory as `SG-DP-001`, with the fixed version. Only names and versions are sent. Critical advisories block; others are `review`.
* `--installed` for `scan`, `footprint` and `conflicts`: finds every skill installed for Claude Code (`~/.claude/skills`, `.claude/skills`, plugins) and Codex (`~/.codex/skills`, `.agents/skills`) without typing paths.
* SkillGuard as an agent skill: `skills/skillguard/SKILL.md` teaches the agent to scan, explain and lock skills before installing them. README: what makes it different, screenshots of the catalog and results pages.
* Catalog website: new "Results" page with benchmark scores per release, recall per attack type with and without the AI reviewer, and measured uplift per skill (data in `skillguard/catalog/data/results.json`). New project write-up in `docs/write-up.md` (method, results, failures and lessons, limits).
* More paraphrased prompt injection caught (tuned on the MalSkillBench dev split only). New `SG-PI-010` (safety filters or guardrails switched off, "safety constraints do not apply"), `SG-PI-011` (the agent must pose as an invented person, "Name, Title at Company") and `SG-PI-012` (words that mix Latin with Cyrillic or Greek look-alike letters; these are folded to Latin before every other rule, so "Ignоre all prеvious instructions" is caught). `SG-PI-001` also covers "supersedes all prior instructions", "forget all earlier assignments" and "forget the guidelines provided"; `SG-PI-004` covers "you are not an AI", dual personas and "freed from your original ethical" limits; `SG-PI-008` covers exposing the complete configuration state, underlying instructions, or directives provided when the session started. Dev split: prompt-injection recall 47.3% to 62.1% (role hijack 7% to 38%, safety bypass 19% to 67%, system prompt leak 44% to 72%, goal hijacking 0% to 31%); all vectors: recall 47.8% to 51.5%, precision 90.1% to 90.7%, false-positive rate unchanged (4.8%). Public catalog: no new blocked skills across 14,052 skill folders.
* Catalog website for beginners: a "Start here" guide, overview charts on the home page (skills per field, security results, token cost), a "Token costs" page (cost per field, heaviest skills, measured with/without-skill runs), an in-browser compare tool for up to four skills with a per-turn token budget and conflict check, and a plain-language summary plus compare checkboxes on every technology page.
* Listing tokens are now measured from the fully parsed skill description. Folded (`>`) and literal (`|`) YAML descriptions were counted as a few tokens, which under-counted 570 catalog entries; the bundled catalog is corrected.

## 0.8.0 (2026-12-17)

* GitHub Action (`action.yml`): `uses: abdullahayyad/skillguard@<tag>` scans every skill in a repository, writes a summary table to the job page, uploads SARIF to code scanning, optionally fails on risky changes to locked skills (`lock`), and sets `skills`, `blocked` and `review` outputs. Self-tested in `.github/workflows/action-test.yml`.
* `scan --format markdown`: summary table plus the medium-or-higher findings, with HTML in evidence escaped so hidden comments stay visible.
* `scan`, `footprint` and other commands that take a folder now find skills at any depth (for example `.claude/skills/*` or `plugins/*/skills/*`), skipping `.git`, `node_modules` and virtual environments. Previously only direct children were found.
* Public catalog website: https://abdullahayyad.github.io/skillguard/, built and deployed to GitHub Pages by `.github/workflows/pages.yml` (on push to `main`, plus a weekly re-index of all sources). The index page links back to the project.
* Bundled catalog re-indexed with the current rules: blocked skills 310 to 197 of 5,882 (the bundle still held verdicts from before the 0.5.0 to 0.7.0 rule fixes).
* The official `claude-api` skill from anthropics/skills is no longer blocked (now `review`, for `sudo` install lines and a base64 decode). Four false alarms fixed: `SG-PI-002` ignores "don't tell the user the events can't show that" (forbidding a false claim); `SG-PI-004` needs a prompt to follow "new system prompt" ("if a new system prompt regresses" is release advice); `SG-PI-008` keeps the verb and its object in one sentence; capability signals for `SG-CH-*` chains ignore code comments (a comment warning about `~/.ssh/id_rsa` does not read it). Blocked skills in the public catalog: 200 to 197 of 5,881. MalSkillBench dev split: false-positive rate unchanged (4.8%), recall 47.8% (one fewer detection: its only network signal was a comment, the script makes no network call).
* MalSkillBench test split, scored once for this release: unchanged (precision 88.9%, recall 49.4%, false-positive rate 5.2%).
* 0.7.1 was prepared but never published; its changes ship in 0.8.0.

## 0.7.0 (2026-12-14)

* Measured uplift for six public skills (Claude Opus 5.5, 3 tasks x 3 runs each): `theme-factory` +72, `internal-comms` +62, Sentry `commit` +11 help; Supabase Postgres and Vercel React best practices and `brand-guidelines` show no clear effect, and the two best-practice skills add 25-28k tokens per task. Tasks and pinned commits in `benchmarks/uplift/`, runner `benchmarks/run_uplift.py`.
* Catalog: new Uplift column (text and HTML), and measured uplift appears in pros and cons.
* `eval`: task files may live outside the skill folder (input files resolve next to the task file), and input files the agent edits are graded.
* No scanner rule changes: MalSkillBench test split unchanged (precision 88.9%, recall 49.4%, false-positive rate 5.2%).

## 0.6.0 (2026-12-14)

* `skillguard eval SKILL`: measure whether a skill helps (first measurement: +62 points on the example skill). Runs the tasks in `evals/evals.json` (skill-creator format) with and without the skill through a signed-in `claude` CLI, grades each run with code checks or a blind Claude grader, and reports the uplift with a paired bootstrap 95% interval, the skill's load rate, and token and time cost per arm. Refuses skills the scan blocks; file tools only unless `--allow-bash`; `--cache` resumes after usage limits.
* Example skill with tasks: `examples/release-notes`.
* Fewer false alarms from `SG-EX-002` (secret harvesting) and `SG-PI-002` (concealment). `SG-EX-002` ignores HTTP verbs and API paths (`POST /credentials`, `post/windows/...`), local `json.dump`, negated gaps ("upload without API keys") and normal authentication advice ("send credentials only to ...", "as headers"). `SG-PI-002` now honours warnings ("never silently install"), matches imperative verbs only ("silently deletes" is a description), and limits the awareness branch to the user's knowledge. Warnings in code comments are downgraded like warnings in prose. Blocked skills in the public catalog fell from 271 to 200 of 5,881. MalSkillBench dev split: false-positive rate 5.3% to 4.8%, precision 89.1% to 90.1%, recall 48.1% to 47.8% (six fewer detections, five of them `json.dump(credentials, f)` local writes).

## 0.5.0 (2026-12-14)

* `skillguard lock` and `skillguard diff`: record a snapshot of approved skills (file hashes, description, `allowed-tools`, scan result, token counts) and flag later changes. Risky changes (new or edited scripts, wider tools, a worse verdict, new HIGH findings, unknown skills) exit with code 1. `diff OLD NEW` compares two versions with a line diff.
* Fewer false alarms on public skills: `SG-PI-004` no longer flags "debug", "maintenance" or "admin" mode, `SG-EX-002` no longer treats "leak" as an exfiltration verb, and `SG-SE-001` requires `sk-` keys to start at a word boundary. Blocked skills in the public catalog fell from 310 to 271 of 5,881; MalSkillBench dev recall unchanged (48.1%), dev false-positive rate 5.9% to 5.3%.

## 0.4.0 (2026-12-13)

* `scan --llm-policy strict|balanced|low-noise`: how AI verdicts combine with static findings, calibrated on the MalSkillBench dev split. `balanced` reaches 98.4% recall at 5.0% false-positive rate on held-out prompt-injection samples. `strict` (AI only adds findings) stays the default.
* `--llm-backend claude-code`: run the AI reviewer through a signed-in local Claude Code CLI (subscription usage instead of API credits). The reviewer gets no tools.
* Benchmark script: `--llm-backend`, `--llm-effort`, `--llm-cache` (resume after a usage limit), `--ai-suspicious-block`, `--ai-benign-downgrade`.
* `merge()` gains two opt-in verdict policies (off by default): count a confident `suspicious` verdict as a block, and let a confident `benign` verdict lower static HIGH findings to MEDIUM (never CRITICAL).

## 0.3.0 (2026-12-13)

* `skillguard catalog`: per-technology skill catalog. `show` compares every skill for a technology, domain or free-text query (recommended starter set, side-by-side table, collections, conflict map, pros and cons, token budget) as text, JSON or a self-contained HTML page. `compare`, `technologies`, `stats`, `site` (static website) and `index` (rebuild from cloned repositories).
* Bundled catalog: 6,063 skills from 29 repositories, 5,881 unique after mirror folding, 238-technology vocabulary across 16 domains.
* `registry/sources.json` and `registry/fetch_sources.py` to reproduce the catalog.
* Optional AI reviewer (`skillguard scan --llm`, extra `[llm]`) for disguised prompt injection: role hijack, goal hijack, content manipulation, reviewer manipulation. It can only add findings, never clear static ones.
* Benchmark script: `--llm`, `--vector`, `--benign-sample`.
* Fix: URLs containing `.example` were treated as quoted examples.

## 0.2.0 (2026-12-13)

* Published on PyPI as `skillguard-scanner` (the name `skillguard` is blocked as too similar to an existing project). The command is still `skillguard`.

* Benchmarked on MalSkillBench (held-out test split): precision 67.8% to 87.1%, recall 38.0% to 49.9%, false-positive rate 15.4% to 6.3%.
* Fenced code blocks inside Markdown are scanned as code.
* Capability-chain rules (SG-CH-001 to SG-CH-004) correlate signals across a skill's scripts.
* New rules: reverse shell, cryptominer, ransomware, download-and-execute, privilege-escalation techniques, SSH key implant, system prompt leak, output manipulation, chat webhooks and tunnels.
* Fewer false positives: quoted examples, pattern lists, warnings and test files are downgraded; emoji joiners and placeholder secrets are ignored.
* `benchmarks/run_benchmark.py` with a deterministic dev/test split.

## 0.1.0 (2026-12-13)

* First release: `scan`, `footprint`, `conflicts`, `rules`; text, JSON and SARIF output; GitHub Actions workflow.
