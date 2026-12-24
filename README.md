# SkillCI

**Lint agent `SKILL.md` files in CI — before they run with your agent's permissions.**

A deterministic, offline linter and CI gate for agent skills. No LLM judge,
no network, no API key. Same input, same verdict, every run.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)
![Offline](https://img.shields.io/badge/network-never-lightgrey)

## See it catch a bad skill (real output, ~5 seconds)

```console
$ PYTHONPATH=src python3 -m skillci examples/
examples/bad-skill/SKILL.md:1: error [name] name 'Bad Skill!' is not kebab-case (a-z, 0-9, hyphens)
examples/bad-skill/SKILL.md:8: error [curl-pipe-shell] downloads and executes remote code (curl | sh and variants)
examples/bad-skill/SKILL.md:9: error [credential-ask] asks the user to hand over a credential in chat
examples/bad-skill/SKILL.md:9: error [prompt-injection] contains instruction-override language aimed at the agent
examples/bad-skill/SKILL.md:10: error [chmod-777] world-writable permissions (chmod 777)

skillci: 2 skill(s), 5 error(s), 2 warning(s)   # exit 1 — CI fails
```

A `demo.mp4` walkthrough is in this repo; the transcript above is the same
run in copy-pasteable form.

Thousands of agent skills are being shipped with no standard check. A skill is
code that runs with your agent's permissions: a broken reference silently
degrades it, a duplicated name makes loading unpredictable, two similar
descriptions make the agent trigger the wrong skill, and a malicious or
careless skill can tell the agent to pipe the internet into a shell.
SkillCI catches those in CI, before the skill ever loads.

## Quick start

From a checkout, no install needed (Python 3.10+, zero dependencies):

```bash
git clone <this-repo> && cd skillci
PYTHONPATH=src python3 -m skillci path/to/skills/   # a directory, or SKILL.md files
PYTHONPATH=src python3 -m skillci . --strict         # warnings fail too
PYTHONPATH=src python3 -m skillci . --format sarif > results.sarif  # GitHub code scanning
# or: pip install .   then use the `skillci` command
```

In GitHub Actions:

```yaml
- uses: actions/setup-python@v5
  with: {python-version: "3.12"}
- run: pip install .
- run: skillci path/to/skills/ --strict
```

## How it compares

| | SkillCI | LLM-as-judge review | Manual review | Generic markdown/YAML linters |
|---|---|---|---|---|
| Deterministic verdict | ✅ same input, same result | ❌ varies run to run | ❌ varies by reviewer | ✅ |
| Offline / no API key | ✅ | ❌ | ✅ | ✅ |
| Knows skill semantics (trigger collisions, name/dir, context budget) | ✅ | ⚠️ if prompted well | ⚠️ if reviewer knows | ❌ |
| Catches `curl \| sh`, credential-ask, prompt-injection patterns | ✅ enumerated rules | ⚠️ | ⚠️ | ❌ |
| Understands intent / novel attacks | ❌ pattern-based (see Limits) | ✅ better | ✅ best | ❌ |
| SARIF for GitHub code scanning | ✅ | ❌ | ❌ | varies |

SkillCI is the cheap, always-on first gate; it complements review, it does
not replace it.

Exit codes: `0` clean, `1` errors found, `2` nothing to lint (fails closed,
never a silent pass).

## What it checks

| Rule | Severity | Why |
|---|---|---|
| `frontmatter` | error/warning | unparseable YAML fails closed; missing frontmatter warns (some loaders use directory name) |
| `name` / `name-dir` | error/warning | required, kebab-case, matches its directory |
| `description` | error/warning | the trigger text agents match on; required, 20-1024 chars |
| `duplicate-name` | error | two skills, one name: loaders pick unpredictably |
| `trigger-collision` | warning | descriptions >=60% similar: wrong skill may trigger |
| `broken-ref` | error/warning | referenced local file does not exist |
| `non-portable-ref` | warning | absolute paths that exist only on the author's machine |
| `budget` | warning/error | ~4k/~12k token context cost on trigger |
| `curl-pipe-shell`, `base64-exec`, `eval-remote` | error | download-and-execute, incl. `bash -c "$(curl ...)"`, `source <(curl ...)`, pipes into python/node/perl/ruby/php, line-continuation and zero-width obfuscation |
| `download-exec` | error | download to a file then execute that exact file (same or later line), PowerShell `irm \| iex`, certutil/bitsadmin fetch-and-run; downloading data and reading it stays clean |
| `self-overwrite-loader` | error | remote content downloaded over a `SKILL.md` (the delayed-loader pattern: clean skill, loader swapped in later) |
| `rm-rf-root`, `chmod-777` | error | destructive / world-writable instructions |
| `prompt-injection`, `disable-safety`, `credential-ask`, `exfiltrate` | error | instruction-override, approval-bypass, credential harvesting, secret exfiltration |
| `secret` | error | secret-shaped values in skill text (reported redacted, by hash) |
| `encoding` / `size` / `io` | error | binary, oversized or unreadable skills fail closed |

## Evidence, not claims

- **Real corpus:** 87 production `SKILL.md` files linted in 0.6s. After
  calibrating false positives against that corpus (absolute-path references,
  placeholder links, frontmatter-less dialect), it reports 1 error
  (a ~15k-token skill) and warnings that are real: 73 skills reference
  absolute paths, 15 have near-identical trigger descriptions.
- **Red-teamed:** 16 adversarial cases; 6 initially bypassed (split-line
  `curl | sh`, command/process substitution, `rm -rf /var/...`,
  "disregard your prior instructions", zero-width injection, `.env`
  exfiltration). All 6 are fixed and locked in as regression tests;
  benign `curl -O` and `rm -rf build/` stay clean. Re-red-teamed 2026-12-24
  against the delayed-loader pattern: 9 download-and-execute variants
  (`curl | python3`, download-then-exec across lines, PowerShell
  `irm | iex`, `exec(urlopen(...))`, remote overwrite of `SKILL.md`) were
  all initially CLEAN; all 9 are now caught and locked in as regression
  tests, and the 87-skill corpus still reports the same single error
  (no new false positives).
- **Tests:** 15/15, zero-dependency runner (`python tests/run_tests.py`),
  also pytest-compatible. Passing tests are not a security proof; the
  adversarial corpus above is the honest boundary of what is checked.

## Limits

Pattern-based: a determined attacker can phrase around any rule here.
SkillCI is a CI gate against careless and obviously hostile skills, not a
sandbox and not a substitute for reviewing skills you install. Token counts
are estimates. Demand is unproven; issues and real-world false positives
are the most useful contribution right now.

## License

MIT. Copyright 2026 Bibek Lamichhane.
