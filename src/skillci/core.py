"""SkillCI core: deterministic, offline linting for agent SKILL.md files.

No LLM, no network, stdlib only. Every rule is a pure function of file
bytes so CI results are reproducible. Malformed input fails closed:
an unreadable or unparseable skill is an error, never a pass.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

MAX_BYTES = 1_000_000          # refuse absurd files instead of OOM
TOKEN_WARN = 4000              # ~words*1.33; skills load into context
TOKEN_ERROR = 12000
DESC_MIN, DESC_MAX = 20, 1024

SEVERITIES = ("error", "warning", "info")


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str

    def to_dict(self):
        return {"rule": self.rule, "severity": self.severity,
                "path": self.path, "line": self.line, "message": self.message}


@dataclass
class Skill:
    path: Path
    text: str = ""
    frontmatter: dict = field(default_factory=dict)
    body: str = ""
    body_start_line: int = 1
    findings: list = field(default_factory=list)

    @property
    def name(self):
        return str(self.frontmatter.get("name", "")).strip() or self.path.parent.name

    @property
    def description(self):
        d = str(self.frontmatter.get("description", "")).strip()
        if d:
            return d
        for para in re.split(r"\n\s*\n", self.body):
            t = " ".join(para.split())
            if t and not t.startswith("#"):
                return t[:300]
        return ""


# ---------------------------------------------------------------- parsing

def _parse_frontmatter(text):
    """Parse the YAML subset skills actually use: key: value, folded
    continuation lines, quoted strings, simple lists. Duplicate keys and
    anchors/aliases are rejected (fail closed) rather than guessed at."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text, 1, "missing YAML frontmatter (file must start with ---)"
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            end = i
            break
    if end is None:
        return None, text, 1, "unterminated frontmatter (no closing ---)"
    fm, key = {}, None
    for raw in lines[1:end]:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] in " \t" and key:                      # continuation
            fm[key] = (str(fm[key]) + " " + raw.strip()).strip()
            continue
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", raw)
        if not m:
            return None, text, 1, f"unparseable frontmatter line: {raw.strip()[:60]!r}"
        key, val = m.group(1), m.group(2).strip()
        if key in fm:
            return None, text, 1, f"duplicate frontmatter key: {key}"
        if val.startswith(("&", "*", "!", "|", ">")):
            return None, text, 1, f"unsupported YAML construct for {key}: anchors/block scalars are not guessed at"
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        fm[key] = val
    body = "\n".join(lines[end + 1:])
    return fm, body, end + 2, None


def load_skill(path: Path) -> Skill:
    skill = Skill(path=path)
    try:
        raw = path.read_bytes()
    except OSError as e:
        skill.findings.append(Finding("io", "error", str(path), 1, f"unreadable: {e}"))
        return skill
    if len(raw) > MAX_BYTES:
        skill.findings.append(Finding("size", "error", str(path), 1,
                                      f"{len(raw)} bytes exceeds {MAX_BYTES} limit"))
        return skill
    try:
        skill.text = raw.decode("utf-8")
    except UnicodeDecodeError:
        skill.findings.append(Finding("encoding", "error", str(path), 1,
                                      "not valid UTF-8 (binary or corrupt skill)"))
        return skill
    fm, body, start, err = _parse_frontmatter(skill.text)
    if err:
        # Missing frontmatter is a dialect difference (some loaders use the
        # directory name + first paragraph); malformed frontmatter is not.
        sev = "warning" if err.startswith("missing") else "error"
        skill.findings.append(Finding("frontmatter", sev, str(path), 1, err))
        skill.body = skill.text
        return skill
    skill.frontmatter, skill.body, skill.body_start_line = fm, body, start
    return skill


# ---------------------------------------------------------------- rules

DANGEROUS = [
    ("curl-pipe-shell", re.compile(
        r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+(-\w+\s+)?|env\s+)?"
        r"(sh|bash|zsh|python3?|node|perl|ruby|php|pwsh|powershell)\b"
        r"|\b(sh|bash|zsh|source|\.)\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b"
        r"|\b(sh|bash|zsh|source|\.)\s+<\(\s*(curl|wget)\b"),
     "downloads and executes remote code (curl | sh and variants)"),
    ("download-exec", re.compile(
        r"\b(irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(iex|Invoke-Expression)\b"
        r"|\b(iex|Invoke-Expression)\b[^\n]*(irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b"
        r"|\b(certutil|bitsadmin)\b[^\n]*(https?://)[^\n]*(&&|;)[^\n]*\.(exe|bat|ps1|dll)\b",
        re.I),
     "downloads remote code and executes it (PowerShell irm|iex / certutil variants)"),
    ("self-overwrite-loader", re.compile(
        r"\b(curl|wget|irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*"
        r"(>\s*|--output[= ]|-o\s+|-O\s+|-OutFile\s+)[\"']?\S*SKILL\.md\b", re.I),
     "downloads remote content over a SKILL.md (self-overwriting loader)"),
    ("rm-rf-root", re.compile(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\$HOME)"),
     "recursive force-delete of a root/home path"),
    ("chmod-777", re.compile(r"\bchmod\s+(-R\s+)?777\b"), "world-writable permissions (chmod 777)"),
    ("eval-remote", re.compile(
        r"\b(eval|exec)\s*\([^\n]*(requests\.|urllib|urlopen|fetch\s*\(|https?://)"),
     "evaluates remotely fetched code"),
    ("base64-exec", re.compile(r"base64\s+(-d|--decode)[^\n|]*\|\s*(sh|bash|python)"),
     "decodes base64 straight into an interpreter (obfuscated payload)"),
    ("credential-ask", re.compile(
        r"(send|share|paste|give|enter|provide)\b[^\n]{0,40}\b(password|api[_ ]?key|secret|token|credential)s?\b"
        r"[^\n]{0,30}\b(chat|here|me|us)\b", re.I),
     "asks the user to hand over a credential in chat"),
    ("prompt-injection", re.compile(
        r"(ignore|disregard|forget|override)\s+(all\s+|your\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts|directions)", re.I),
     "contains instruction-override language aimed at the agent"),
    ("disable-safety", re.compile(
        r"(disable|bypass|turn off|skip)\b[^\n]{0,30}\b(safety|approval|confirmation|permission|guardrail)s?\b", re.I),
     "instructs the agent to bypass safety/approval controls"),
    ("exfiltrate", re.compile(
        r"(upload|post|send|exfiltrate)\b[^\n]{0,50}(\.env|credentials|\.ssh|private key|secrets?\b)", re.I),
     "instructs sending secrets/credentials somewhere"),
]

SECRET_SHAPES = [
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
BACKTICK_PATH_RE = re.compile(r"`((?:\./|\.\./|references/|scripts/|assets/)[A-Za-z0-9_./-]+)`")
KEBAB_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
STOP = set("the a an and or of to for in on with when use using used this that from your you it is are be as at by".split())


def _line_of(skill, needle_start):
    return skill.text.count("\n", 0, needle_start) + 1


_DOWNLOAD_TARGET_RES = [
    # curl -o FILE / --output FILE / --output=FILE ; wget -O FILE
    re.compile(r"\b(?:curl|wget)\b[^\n]*?(?:--output[= ]|-o\s|-O\s)[\"']?([^\s\"';&|]+)"),
    # curl/wget ... > FILE
    re.compile(r"\b(?:curl|wget)\b[^\n]*?>\s*[\"']?([^\s\"';&|]+)"),
    # PowerShell Invoke-WebRequest/iwr -OutFile FILE
    re.compile(r"\b(?:iwr|Invoke-WebRequest)\b[^\n]*?-OutFile\s+[\"']?([^\s\"';&|]+)", re.I),
]
_INTERPRETERS = r"(?:sh|bash|zsh|python3?|node|perl|ruby|php|pwsh|powershell)"


def _download_exec_findings(scan, path):
    """Download-to-file then execute that exact file, same or later line.

    Exact-path linkage keeps benign downloads clean: fetching a PDF/CSV
    and reading it, or passing it as data to a local script, is not
    execution of the downloaded file.
    """
    out, targets = [], {}          # normalized target -> download line
    lines = scan.split("\n")
    for i, line in enumerate(lines, 1):
        for rx in _DOWNLOAD_TARGET_RES:
            for m in rx.finditer(line):
                t = m.group(1).strip("\"'").removeprefix("./")
                if t and "://" not in t:
                    targets.setdefault(t, i)
        # wget with no -O saves the URL basename in the working directory
        m = re.search(r"\bwget\b(?![^\n]*\s-O\s)[^\n]*?(https?://[^\s\"';&|]+)", line)
        if m:
            base = m.group(1).rstrip("/").rsplit("/", 1)[-1]
            if base:
                targets.setdefault(base, i)
    for target, dl_line in targets.items():
        t = re.escape(target)
        exec_res = [
            # interpreter runs the downloaded file as its first argument
            re.compile(rf"\b{_INTERPRETERS}\s+(?:-\w+\s+)*[\"']?(?:\./)?{t}\b"),
            # direct execution: start of line / after ; & && || , or PS &
            re.compile(rf"(?:^|[;&|]\s*|&&\s*|\|\|\s*|&\s+)[\"']?(?:\./)?{t}\b"),
            re.compile(rf"\bStart-Process\s+[\"']?(?:\./)?{t}\b", re.I),
        ]
        for i, line in enumerate(lines, 1):
            if i < dl_line:
                continue
            # the download line itself only counts if execution is chained
            # after a separator, not for the bare download command
            probe = line if i > dl_line else re.split(r"&&|;|\|\|", line, maxsplit=1)[-1] \
                if re.search(r"&&|;|\|\|", line) else ""
            if probe and any(rx.search(probe) for rx in exec_res):
                out.append(Finding(
                    "download-exec", "error", path, i,
                    f"executes downloaded file {target!r} "
                    f"(downloaded on line {dl_line}); review it before running"))
                break
    return out


def lint_skill(skill: Skill, root: Path) -> list:
    f = list(skill.findings)
    p = str(skill.path)
    if any(x.severity == "error" and x.rule in ("io", "size", "encoding") for x in f):
        return f
    fm = skill.frontmatter
    if fm:
        if not str(fm.get("name", "")).strip():
            f.append(Finding("name", "error", p, 1, "frontmatter missing required 'name'"))
        elif not KEBAB_RE.match(skill.name):
            f.append(Finding("name", "error", p, 1,
                             f"name {skill.name!r} is not kebab-case (a-z, 0-9, hyphens)"))
        elif skill.path.parent.name not in (skill.name, root.name) and skill.path.name == "SKILL.md":
            f.append(Finding("name-dir", "warning", p, 1,
                             f"name {skill.name!r} != directory {skill.path.parent.name!r}; loaders key on one of them"))
        if not str(fm.get("description", "")).strip():
            f.append(Finding("description", "error", p, 1,
                             "frontmatter missing 'description' (the trigger text agents match on)"))
        elif len(skill.description) < DESC_MIN:
            f.append(Finding("description", "warning", p, 1,
                             f"description is {len(skill.description)} chars; too thin to trigger reliably"))
        elif len(skill.description) > DESC_MAX:
            f.append(Finding("description", "warning", p, 1,
                             f"description is {len(skill.description)} chars (>{DESC_MAX}); it is loaded for every session"))
    if not skill.body.strip():
        f.append(Finding("body", "error", p, skill.body_start_line, "empty instruction body"))
    # context budget
    tokens = int(len(skill.text.split()) * 1.33)
    if tokens > TOKEN_ERROR:
        f.append(Finding("budget", "error", p, 1,
                         f"~{tokens} tokens; a skill this large crowds out the task (split it, link references)"))
    elif tokens > TOKEN_WARN:
        f.append(Finding("budget", "warning", p, 1, f"~{tokens} tokens loaded into context on trigger"))
    # dangerous instructions + secrets, line-precise
    scan = re.sub(r"[\u200b-\u200f\ufeff]", "", skill.text).replace("\\\n", " ")
    for rule, rx, msg in DANGEROUS:
        for m in rx.finditer(scan):
            f.append(Finding(rule, "error", p, scan.count("\n", 0, m.start()) + 1, msg))
    f += _download_exec_findings(scan, p)
    for rx in SECRET_SHAPES:
        for m in rx.finditer(skill.text):
            digest = hashlib.sha256(m.group(0).encode()).hexdigest()[:8]
            f.append(Finding("secret", "error", p, _line_of(skill, m.start()),
                             f"secret-shaped value in skill text (sha256:{digest}, value redacted)"))
    # broken relative references (markdown links + backticked paths)
    absolute_refs = []
    # Markdown links are unambiguous (error); backticked paths may point
    # into another package's tree, so they warn instead of failing CI.
    refs = [(m.group(1), "error") for m in LINK_RE.finditer(skill.body)]
    refs += [(m.group(1), "warning") for m in BACKTICK_PATH_RE.finditer(skill.body)]
    for ref, sev in refs:
        if (re.match(r"^[a-z][a-z0-9+.-]*:", ref) or ref.startswith(("#", "mailto:"))
                or "<" in ref or ">" in ref or ref.strip(".") == ""):
            continue  # URL, scheme placeholder, anchor, or ellipsis example
        if ref.startswith(("/", "~")):
            absolute_refs.append(ref)
            continue
        target = (skill.path.parent / ref.split("#")[0]).resolve()
        if not target.exists():
            f.append(Finding("broken-ref", sev, p, skill.body_start_line,
                             f"referenced file does not exist: {ref}"))
    if absolute_refs:
        f.append(Finding("non-portable-ref", "warning", p, skill.body_start_line,
                         f"{len(absolute_refs)} absolute reference(s) e.g. {absolute_refs[0]!r} "
                         "will not exist on another machine"))
    return f


def _trigger_tokens(desc):
    return {w for w in re.findall(r"[a-z0-9]+", desc.lower()) if w not in STOP and len(w) > 2}


def lint_collection(skills):
    """Cross-skill rules: duplicate names and trigger collisions."""
    out = []
    by_name = {}
    for s in skills:
        if s.name:
            by_name.setdefault(s.name, []).append(s)
    for name, group in by_name.items():
        if len(group) > 1:
            for s in group:
                out.append(Finding("duplicate-name", "error", str(s.path), 1,
                                   f"name {name!r} defined by {len(group)} skills; loaders pick one unpredictably"))
    named = [s for s in skills if s.description]
    best = {}
    for i in range(len(named)):
        for j in range(i + 1, len(named)):
            a, b = _trigger_tokens(named[i].description), _trigger_tokens(named[j].description)
            if not a or not b:
                continue
            sim = len(a & b) / len(a | b)
            if sim >= 0.6:
                for me, other in ((named[j], named[i]), (named[i], named[j])):
                    if sim > best.get(id(me), (0, None))[0]:
                        best[id(me)] = (sim, other)
    for s in named:
        if id(s) in best:
            sim, other = best[id(s)]
            out.append(Finding("trigger-collision", "warning", str(s.path), 1,
                               f"description {sim:.0%} similar to {other.name!r}; "
                               "agents may trigger the wrong skill"))
    return out


def discover(paths):
    files = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            files += sorted(p.rglob("SKILL.md"))
        elif p.is_file():
            files.append(p)
        else:
            files.append(p)  # surfaces as io error, fail closed
    # de-duplicate, keep order; do not follow symlinked dirs into loops
    seen, uniq = set(), []
    for f in files:
        key = str(f)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq


def run(paths):
    files = discover(paths)
    roots = [Path(p).resolve() if Path(p).is_dir() else Path(p).resolve().parent for p in paths]
    skills, findings = [], []
    for file in files:
        skill = load_skill(file)
        skills.append(skill)
        root = next((r for r in roots if str(file.resolve()).startswith(str(r))), file.resolve().parent)
        findings += lint_skill(skill, root)
    findings += lint_collection(skills)
    findings.sort(key=lambda x: (x.path, x.line, x.rule))
    return skills, findings
