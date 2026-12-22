# Skill catalog: find and compare skills for any technology

`skillguard catalog` answers one question: **"I work with X. Which agent skills exist for it, which one should I install, and what will it cost me?"** X can be a game engine (Godot), a design tool (Figma), an office format (Excel), a cloud (Kubernetes), a science stack (RDKit) or anything else. When X is not in the vocabulary, the query falls back to ranked free-text search, so the long tail still works.

```bash
skillguard catalog show godot                  # text comparison in the terminal
skillguard catalog show figma --format html -o figma.html
skillguard catalog show "write a pitch deck"   # free text
skillguard catalog show data-analytics         # a whole domain
skillguard catalog compare anthropics/skills/skills/pdf openai/skills/skills/.curated/pdf
skillguard catalog technologies                # what is covered, grouped by domain
skillguard catalog site -o site/               # static website, one page per technology
```

## What a comparison shows

| Section | What it tells you | Where it comes from |
|---|---|---|
| Summary tiles | Matches, vendor-published skills, blocked skills, competing pairs, total per-turn cost | Catalog |
| Recommended starter set | Up to three skills: best quality, no blocked skills, no two that compete | Greedy selection (below) |
| Side-by-side table | Publisher, quality, security verdict, listing / on-trigger / reference tokens, scripts, license, last update | Measured at index time |
| Collections | Repositories with several matching skills, and what installing all of them costs per turn | Aggregated per repository |
| Conflict map | Pairs whose descriptions compete for the same requests | Description overlap |
| Uplift | Points gained on real tasks with the skill versus without, where measured | `skillguard eval` results in `data/uplift.json` |
| Pros and cons | Evidence-based statements per skill | Rules below |

Every statement is generated from measurements. There are no hand-written opinions, so the same rules apply to every field and every skill.

## Data pipeline

1. **Sources.** [`registry/sources.json`](../registry/sources.json) lists repositories and who publishes them: `official` (an agent platform owner), `vendor` (the maker of the technology, with `vendor_of` naming it) or `community`. `registry/fetch_sources.py` makes shallow clones.
2. **Discovery.** Every `SKILL.md` is a skill. Test-fixture folders are skipped. A repository's own `.claude/skills` are skipped when it also publishes skills elsewhere, because those are for its maintainers; a starter kit that only ships `.claude/skills` keeps them.
3. **Measurement.** For each skill: frontmatter (including folded and literal YAML blocks), token footprint in three tiers, the full SkillGuard security scan, trigger phrase in the description, evals or tests folder, license (frontmatter, then the skill's or repository's LICENSE file), commit and date.
4. **Classification.** Technologies come from a controlled vocabulary of 238 technologies across the 16 domains of the hub taxonomy ([`taxonomy.py`](../skillguard/catalog/taxonomy.py)). Evidence is weighted: skill name 3, description 3, body 0.5 per mention (capped). A technology is assigned at 3 points. Labels that are also English words (Go, Rust, Linear, Make) only count in the skill name, as a capitalized proper noun mid-sentence, or through specific aliases (`golang`, `goroutine`). The primary domain is a vote of technologies and domain keywords; general enablers such as Python or MCP get 0.3 weight so a tax skill written in Python stays a finance skill.
5. **Mirror folding.** Copies with identical content are folded into one canonical entry (official first, then vendor, then the shortest path). Lightly edited copies are folded too: same name, description at least 70% similar, body within 30% of the size. Distinct skills that only share a name stay separate and show up as conflicts.
6. **Storage.** One gzipped JSON file (`skillguard/catalog/data/catalog.json.gz`, schema 1.0), bundled with the package so queries work offline. The catalog is **link-only**: it stores metadata, measurements and a URL pinned to the indexed commit, never the skill files.

## Scores and rules

**Quality (0-100)**, shown with its breakdown on hover:

| Part | Points | Rule |
|---|---|---|
| Security | 35 | Trust score x 0.35; a blocked skill gets 0 |
| Description | 20 | 10 for 100-600 characters (7 for 60-1,024, 3 if shorter or longer), 10 if it says when to use the skill |
| Size | 15 | Full marks up to 1,000 body tokens, falling to 0 at 10,000; an empty body gets 0 |
| Publisher | 15 | Official or vendor 15, community 6 |
| Packaging | 15 | License 5, evals or tests 5, references or scripts 5 |

**Ranking** for a technology: relevance first (named for it, then described as it, then only mentioned in the body), then quality, then fewer tokens.

**Conflicts** are pairs whose name-plus-description word sets have a Jaccard overlap of at least 0.3, or the same name. Words that every skill in the view shares, such as the technology's own name, are ignored. Near-duplicate descriptions are the main measured cause of skills failing to load when many are installed (loaded-skill recall dropped from 73.6% to 27.4% with 1,000 distractor skills, arXiv 2610.18522).

**Recommended starter set**: walk the ranked list, skip blocked or empty skills and anything that competes with a skill already chosen, stop at three. SkillsBench found 2-3 focused skills per task gave the largest gain (+18.6 points) and 4 or more much less (+5.9).

**Token budget**: the listing (name and description) of every installed skill is paid on every turn; Claude Code gives the listing about 1% of the context window, roughly 2,000 tokens on a 200K window, and drops descriptions of the least-used skills when it overflows. The body is paid each time a skill triggers; references only when opened. Estimates use about 4 characters per token.

**Pros and cons** come from these facts: publisher (vendor of this technology, official), security verdict and the worst finding, body size (light at 2,000 tokens or less, heavy above 5,000), progressive disclosure through references, bundled scripts, per-turn description cost above 250 tokens, presence of a "use when" trigger phrase, very short descriptions, evals or tests, license, unrestricted `Bash` in `allowed-tools`, update within 90 days or older than a year, competing skills in the same view, and whether the skill is actually focused on the technology.

## Current catalog

Built 2026-12-22 from 29 repositories (2 official, 13 vendor, 14 community): 6,186 skills, 6,004 unique after folding 182 mirrored copies, 224 technologies with at least one skill. Security verdicts across unique skills: 87.6% pass, 9.4% review, 2.9% block.

The public site at [abdullahayyad.github.io/skillguard/](https://abdullahayyad.github.io/skillguard/) is built by [`.github/workflows/pages.yml`](../.github/workflows/pages.yml): on every push to `main` from the bundled catalog, and every Monday (or on a manual run) after re-cloning and re-indexing all sources.

Besides one comparison page per technology, the site has pages for people new to skills (all generated by `skillguard catalog site`, see [`site_pages.py`](../skillguard/catalog/site_pages.py)):

| Page | What it shows |
|---|---|
| `index.html` | Landing page: a hero with one search box for jobs and technologies (matches appear under the box, Enter opens the first, "Search all skills" hands the words to the compare tool), four entry cards (find, compare, learn, check your own), popular jobs grouped by field, how it works in three steps, the 18 most popular technologies with the full list folded away, a section for checking your own skills, then the numbers and overview charts. Every page shares a sticky top bar and a footer with links to all sections |
| `task/<job>.html` | A page per popular job that is not a technology ("Make slides", "Review code"), built from free-text search; jobs that are technologies link to their technology page |
| `guide.html` | Start here: what a skill is, the three token layers, how to choose and install a skill, the badges and a glossary |
| `tokens.html` | Token consumption: typical cost per field, the heaviest skills, the longest descriptions, light and well-rated skills, and the measured with/without-skill runs (checks passed and tokens used) |
| `compare.html` | Pick up to four skills from the whole catalog (search, suggested sets, or the checkboxes on a technology page) and compare security, quality, uplift and token cost side by side, with the total per-turn cost against the listing budget and a plain recommendation. Reads `skills.json`; the URL keeps the selection |

Technology and job pages open with **Best picks for beginners**: up to three skills with plain labels (Safe to try / Check before installing / Do not install; Light / Medium / Heavy token cost), a test result where one was measured, and copy-paste install steps that download only that skill at the indexed commit, scan it, and move it into `~/.claude/skills/`. On job pages the picks favour the most relevant search results over raw quality. The site works on phones (two-column tiles, stacked cards).

## Limitations

* Classification is lexical. It is strong for named technologies and weaker for abstract activities ("plan a launch"), which is why free-text search exists. About 3% of skills stay `unclassified` as a review queue.
* Free-text search (`catalog show "write a pitch deck"`) is lexical too: light stemming, intent words dropped ("make", "write", "my"), about 30 synonym groups ("deck" = slides, presentation, pptx) and technology aliases, ranked by how many of the query's concepts a skill matches, then BM25-style weight. On 30 hand-labelled queries ([`registry/search_eval.json`](../registry/search_eval.json)) precision at 5 rose from 80.7% to 97.3%, but the synonyms were written with those queries in view. On 20 queries written afterwards and scored once, it rose from 52.0% to 58.7%. Queries whose words never appear in skill descriptions ("continuous integration" for a skill that says "GitHub Actions") need semantic search, which the offline package does not do yet.
* Quality measures packaging and risk, not whether a skill makes the model better at the task. Task-level uplift is measured for 27 skills so far ([results](../benchmarks/README.md#public-skills-2026-12-14-to-2026-12-22)); a measured `helps` becomes a pro, and `no clear effect` becomes a con that names the extra tokens.
* The security verdict is the static scan, with its known limits (see the main README).
* Token counts are estimates, accurate enough to compare skills but not for billing.
* Coverage depends on `sources.json`. Adding a repository is a one-line change followed by a re-index.

## Rebuilding the catalog

```bash
python registry/fetch_sources.py registry/sources.json ~/skill-repos
skillguard catalog index registry/sources.json --repos ~/skill-repos -o skillguard/catalog/data/catalog.json.gz
pytest tests/test_catalog.py
```

Indexing about 6,000 skills takes about five minutes on four cores.
