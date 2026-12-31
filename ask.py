"""compline ask: an inspector asks questions about a product; answers come only from its evidence (D17).

The evidence bundle (D3) and the interview answers (D6) are flattened into small numbered records, each with
its provenance. For a question, a deterministic ranking picks at most k records; the model sees only those and
must cite them sentence by sentence. A checker then refuses any sentence without a citation, with a citation to
a record it was not shown, with a number that the cited records do not contain, or with a verdict only the
manufacturer may give. What the evidence does not answer becomes the interview question that would.
Every question can be logged in a hash-chained session file for the engineer to sign.
"""
import datetime
import hashlib
import html
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

import compline

DEFAULT_MODEL = 'claude-opus-5-5'
NOT_IN_EVIDENCE = 'NOT_IN_EVIDENCE'

SYSTEM = """You answer questions from a market surveillance inspector about one product with digital elements, \
under the EU Cyber Resilience Act. You may use only the numbered evidence records in the message.

Rules:
1. Use only facts that the records state. No outside knowledge about the product, its maintainers or the vulnerabilities.
2. End every sentence with the ids of the records it relies on, in square brackets, for example [R3] or [R3, R9]. Every sentence, no exception.
3. Copy numbers, versions, identifiers and file paths exactly as the records write them. Do not compute totals, ratios or percentages that no record states.
4. Say what a record shows and no more: write "in the CISA KEV catalogue", never "actively exploited". Never say that the product conforms, is compliant or is secure: that decision belongs to the manufacturer.
5. A record marked PENDING means the manufacturer has not answered that question; say so when it is relevant.
6. If the records do not answer the question, reply with exactly NOT_IN_EVIDENCE and nothing else.
7. Plain prose without Markdown (no bold, headings or bullet points), at most six sentences."""

FORBIDDEN = [
    (re.compile(r'\bconforms?\b', re.I), 'says the product conforms'),
    (re.compile(r'\b(?:non-?)?compliant\b|\bcomplies\b', re.I), 'gives a compliance verdict'),
    (re.compile(r'\bactive(?:ly)?[\s-]+exploit|\bbeing exploited\b|\bexploited in the wild\b', re.I),
     'claims exploitation (D10: say "in the CISA KEV catalogue")'),
    (re.compile(r'\b(?:is|are)\s+(?:\w+\s+)?(?:secure|safe)\b', re.I), 'gives a security verdict'),
]

STOP = set('a an the of in on at to is are was were be been by for with and or what which who whom how many much does do did '
           'it its this that these those there any all has have had from as not no can could should would will your you we our '
           'product their they them me i'.split())


# ---------------------------------------------------------------- records

def records(m, d, questions, answers):
    """The evidence as small numbered facts, each with where it comes from. Ids are stable for a bundle and answers file."""
    out = []

    def add(kind, text, source):
        out.append({'id': f'R{len(out) + 1}', 'kind': kind, 'text': ' '.join(text.split()), 'source': source})

    def artefact(key, pointer):
        meta = m['artefacts'][key]
        return {'artefact': meta['file'], 'sha256': meta['sha256'], 'pointer': pointer}

    for c in compline.scan_claims(m, d) + compline.interview_claims(questions, answers):
        first = c['sources'][0] if c['sources'] else {}
        add('claim', f"Annex VII point {c['item']}: {c['text']}", {**first, 'claim': c['key'], 'status': c['status'], 'sources': c['sources']})

    runtime = d['repo'].get('runtime')
    shipped = set(runtime['packages']) if runtime else None

    def ships(name, version):
        if shipped is None:
            return 'ship status unknown'
        return 'shipped with the product' if f'{name}@{version}' in shipped else 'development only, not in the product'

    kev = {v['cveID'] for v in d['kev'].get('vulnerabilities', [])}
    kev_version = d['kev'].get('catalogVersion', 'unknown')
    for i, x in enumerate(d['grype'].get('matches', [])):
        a, v = x['artifact'], x['vulnerability']
        vid = compline.vuln_id(x)
        fix = v.get('fix', {})
        fixed = f"fix {fix.get('state', 'unknown')}" + (f" in {', '.join(fix['versions'])}" if fix.get('versions') else '')
        epss = max(v.get('epss', []), key=lambda e: e['epss'], default=None)
        text = (f"Known vulnerability {vid} in {a['name']} {a['version']} ({ships(a['name'], a['version'])}): severity {v.get('severity', 'Unknown')}; "
                f"{fixed}; {'in' if vid in kev else 'not in'} the CISA KEV catalogue version {kev_version}")
        if epss:
            text += f"; EPSS {epss['epss']} on {epss['date']}"
        if v['id'] != vid:
            text += f"; advisory {v['id']}"
        add('vuln', text + '.', artefact('grype', f'/matches/{i}'))

    for j, c in enumerate(d['sbom'].get('components', [])):
        if c.get('type') == 'file':
            continue
        add('component', f"Component {c.get('name')} {c.get('version')} ({compline.ecosystem(c)}), {ships(c.get('name'), c.get('version'))}.",
            artefact('sbom', f'/components/{j}'))

    commit = m['target'].get('commit', '')
    for i, r in enumerate(d.get('code', {}).get('results', [])):
        sev = compline.CODE_SEVERITY.get(r['extra'].get('severity'), 'low')
        message = ' '.join(r['extra'].get('message', '').split()).split('. ')[0].rstrip('.')
        add('code', f"Static analysis finding {r['check_id'].split('.')[-1]} ({sev}) at {r['path']}:{r['start']['line']}, commit {commit[:12]}: {message}.",
            {**artefact('code', f'/results/{i}'), 'path': r['path'], 'line': r['start']['line'], 'commit': commit})

    for i, f in enumerate(d['repo'].get('files', [])):
        add('signal', f"Repository file {f['path']} at commit {commit[:12]}: {f['signal']} signal.", artefact('repo', f'/files/{i}'))
    for i, s in enumerate(d['repo'].get('missing', [])):
        looked = ', '.join(d['repo'].get('looked_for', {}).get(s, []))
        add('signal', f"No {s} file in the repository at commit {commit[:12]}; looked for {looked}.", artefact('repo', f'/missing/{i}'))
    return out


# ---------------------------------------------------------------- retrieve

# The file says "runtime dependencies" where an inspector says "shipped"; one word each way is enough for this corpus.
SYNONYMS = {'ship': 'runtime', 'shipped': 'runtime', 'ships': 'runtime', 'shipping': 'runtime',
            'matches': 'vulnerability', 'match': 'vulnerability'}  # the scan says 'matches' where an inspector says 'vulnerabilities'


def singular(t):
    if identifier(t) or len(t) <= 4:
        return t
    if t.endswith('ies'):
        return t[:-3] + 'y'
    return t[:-1] if t.endswith('s') and not t.endswith('ss') else t


def tokens(text):
    out = []
    for t in re.findall(r'[a-z0-9][a-z0-9._@/+-]*', text.lower()):
        t = t.rstrip('.-/')
        if not t or t in STOP:
            continue
        if t in SYNONYMS:
            out.append(SYNONYMS[t])
        t = singular(t)
        out.append(t)
        parts = [p for p in re.split(r'[-./@]', t) if p and p not in STOP]
        if len(parts) > 1:
            out += parts
    return out


def identifier(t):
    """A token an inspector types exactly: a CVE, a package name with a hyphen, a path, a version."""
    return len(t) > 3 and bool(re.search(r'[-/.@]|\d', t))


# The file's own claims summarise; 278 component lines should not crowd them out of a small context.
PRIOR = {'claim': 1.5, 'vuln': 0.5, 'code': 0.0, 'signal': 0.0, 'component': -0.5}


def retrieve(question, recs, k=12):
    """BM25 over the record texts, with a boost when an identifier of the question appears verbatim. Deterministic."""
    q = tokens(question)
    docs = [Counter(tokens(r['text'])) for r in recs]
    n = len(docs)
    avg = sum(sum(c.values()) for c in docs) / max(n, 1)
    df = Counter(t for c in docs for t in set(c))
    scores = []
    for i, c in enumerate(docs):
        length = sum(c.values())
        s = 0.0
        for t in set(q):
            if t not in c:
                continue
            idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
            s += idf * c[t] * 2.2 / (c[t] + 1.2 * (0.25 + 0.75 * length / avg))
            if identifier(t):
                s += 5
        if s:
            s += PRIOR[recs[i]['kind']]
        scores.append((s, -i))
    best = sorted(range(n), key=lambda i: scores[i], reverse=True)
    return [recs[i] for i in best[:k] if scores[i][0] > 0]


# ---------------------------------------------------------------- check

CITE = re.compile(r'\[(R\d+(?:\s*[,;]?\s*R\d+)*)\]')


def sentences(text):
    text = re.sub(r'\*\*|__', '', text.strip())  # bold must not glue an uncited sentence to a cited one
    # a sentence may open with inline code or italics, and close inside italics; the full stop of e.g. and i.e. ends nothing
    return [s.strip() for s in re.split(r'\s*\n\s*|(?<=[.!?])(?<!e\.g\.)(?<!i\.e\.)["\'”’)*_]*\s+(?=[\w"“(\[`*])', text) if s.strip()]


def mentions(haystack, term):
    """`term` occurs as a whole: '10' is not found in '10.7.0' or '110', a name not inside a longer word."""
    return re.search(r'(?<![\w])(?<!\d\.)' + re.escape(term) + r'(?![\w])(?!\.\d)', haystack, re.I) is not None


def check(answer, shown):
    """What stands between the model and the inspector. An empty list means the answer may be shown."""
    text = answer.strip()
    if text == NOT_IN_EVIDENCE:
        return []
    if not text:
        return ['the answer is empty']
    by_id = {r['id']: r for r in shown}
    problems = []
    for n, s in enumerate(sentences(text), 1):
        ids = [i.strip() for group in CITE.findall(s) for i in re.split(r'[,;\s]+', group)]
        quote = s if len(s) < 90 else s[:87] + '...'
        if not ids:
            problems.append(f'sentence {n} cites no record: "{quote}"')
            continue
        unknown = [i for i in ids if i not in by_id]
        if unknown:
            problems.append(f"sentence {n} cites {', '.join(unknown)}, which you were not shown")
        cited = ' '.join(by_id[i]['text'] for i in ids if i in by_id)
        bare = CITE.sub('', s)
        for num in sorted(set(re.findall(r'(?<![\w.])\d+(?:\.\d+)*(?!\w)', bare))):  # digits inside a word are not a number
            if not mentions(cited, num):
                problems.append(f'sentence {n} states {num}, which the records it cites do not contain')
        for ident in sorted(set(re.findall(r'(?<![\w-])(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[\w-]{6,}', bare))):  # hashes, advisories
            if ident.lower() not in cited.lower():
                problems.append(f'sentence {n} names {ident}, which the records it cites do not contain')
        for pattern, why in FORBIDDEN:
            if pattern.search(s):
                problems.append(f'sentence {n} {why}')
    return problems


# ---------------------------------------------------------------- model

def prompt(question, shown):
    listed = '\n'.join(f"[{r['id']}] {r['text']}" for r in shown)
    return SYSTEM, f'Evidence records:\n{listed}\n\nQuestion: {question}'


def prompt_key(system, user):
    return hashlib.sha256((system + '\0' + user).encode()).hexdigest()


def model_name():
    """The model that wrote the answers. A replay names the model recorded in the cassette, marked as replayed."""
    replay = os.environ.get('COMPLINE_REPLAY')
    if not replay:
        return os.environ.get('COMPLINE_MODEL', DEFAULT_MODEL)
    models = {v.get('model') for v in json.loads(Path(replay).read_text()).values()} - {None}
    return (models.pop() if len(models) == 1 else 'several models') + ' (replayed)'


def complete(system, user):
    """One model call. COMPLINE_REPLAY reads recorded answers (tests, offline demo); otherwise the Anthropic API when
    ANTHROPIC_API_KEY is set, or the claude command line. COMPLINE_RECORD saves each answer for later replay."""
    key = prompt_key(system, user)
    replay = os.environ.get('COMPLINE_REPLAY')
    if replay:
        hit = json.loads(Path(replay).read_text()).get(key)
        if not hit:
            compline.die(f'{replay} has no recorded answer for this prompt (key {key[:12]}); record one with COMPLINE_RECORD.')
        return hit['text']
    model = model_name()
    text = _api(system, user, model) if os.environ.get('ANTHROPIC_API_KEY') else _cli(system, user, model)
    record = os.environ.get('COMPLINE_RECORD')
    if record:
        p = Path(record)
        cassette = json.loads(p.read_text()) if p.exists() else {}
        cassette[key] = {'text': text, 'model': model}
        p.write_text(json.dumps(cassette, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    return text


def _api(system, user, model):
    try:
        import anthropic  # optional: only this backend needs it (D5 holds for everything else)
    except ImportError:
        compline.die('ANTHROPIC_API_KEY is set but the anthropic package is not installed: pip install anthropic')
    r = anthropic.Anthropic().beta.messages.create(
        model=model, max_tokens=16000, system=system, messages=[{'role': 'user', 'content': user}],
        output_config={'effort': os.environ.get('COMPLINE_EFFORT', 'medium')},
        betas=['server-side-fallback-2026-07-01'], fallbacks='default')
    if r.stop_reason == 'refusal':
        compline.die('the model declined to answer this question')
    return ''.join(b.text for b in r.content if b.type == 'text').strip()


def _cli(system, user, model):
    exe = shutil.which('claude')
    if not exe:
        compline.die('no model: set ANTHROPIC_API_KEY, install the claude command line, or replay a session with COMPLINE_REPLAY')
    # No tools, no settings, no MCP servers: the model sees the system prompt and the records, nothing else.
    if model.startswith('-'):
        compline.die(f'not a model name: {model}')
    err = ''
    with tempfile.TemporaryDirectory() as cwd:  # an empty private folder: no CLAUDE.md or .claude for the model to pick up
        for attempt in range(3):  # a network blip should not end a long eval run
            if attempt:
                time.sleep(30 * attempt)
            try:
                r = subprocess.run([exe, '-p', '--tools', '', '--setting-sources', '', '--strict-mcp-config', '--system-prompt',
                                    system, '--model', model, '--output-format', 'text'],
                                   input=user, capture_output=True, text=True, timeout=600, cwd=cwd)
            except subprocess.TimeoutExpired:
                err = 'no answer in 600 s'
                continue
            if not r.returncode and r.stdout.strip():
                return r.stdout.strip()
            err = (r.stderr or r.stdout).strip()[:300]
    compline.die(f'the claude command line failed: {err}')


# ---------------------------------------------------------------- answer

GENERIC = {'security', 'cybersecurity', 'vulnerability', 'vulnerabilities'}  # in most of the bank: they pick no question


def nearest_question(question, questions):
    """The interview question whose label and wording share most with the inspector's question."""
    q = set(tokens(question)) - GENERIC

    def score(item):
        return 3 * len(q & set(tokens(item['label']))) + len(q & set(tokens(item['ask'])))
    best = max(questions['questions'], key=score)
    return best if q & set(tokens(best['label'])) else None  # a label word must match, or none is named


def settle(text):
    """An abstention on a line of its own wins over anything around it: saying less can never mislead."""
    text = text.strip()
    return NOT_IN_EVIDENCE if NOT_IN_EVIDENCE in (line.strip(' .') for line in text.splitlines()) else text


def answer(question, recs, questions, complete=None, k=12):
    """Ask once; if the checker objects, ask once more with its objections; otherwise refuse. Never shows an unchecked answer."""
    call = complete or globals()['complete']
    shown = retrieve(question, recs, k)
    system, user = prompt(question, shown)
    if not shown:  # nothing in the evidence shares a word with the question: no model call
        q = nearest_question(question, questions)
        return {'question': question, 'text': NOT_IN_EVIDENCE, 'shown': [], 'cited': [], 'problems': [], 'tries': 0,
                'model': None, 'prompt_sha256': None, 'k': k, 'status': 'abstained', 'question_id': q and q['id'], 'interview': q}
    text, tries = settle(call(system, user)), 1
    problems = check(text, shown)
    if problems:
        retry = (f'{user}\n\nYour previous answer was refused by the checker:\n' + '\n'.join(f'- {p}' for p in problems)
                 + f'\n\nPrevious answer:\n{text}\n\nAnswer again, following every rule.')
        text, tries = settle(call(system, retry)), 2
        problems = check(text, shown)
    by_id = {r['id']: r for r in shown}
    cited = [by_id[i] for i in dict.fromkeys(i.strip() for g in CITE.findall(text) for i in re.split(r'[,;\s]+', g)) if i in by_id]
    out = {'question': question, 'text': text, 'shown': [r['id'] for r in shown], 'cited': cited, 'problems': problems,
           'tries': tries, 'model': model_name(), 'prompt_sha256': prompt_key(system, user), 'k': k}
    if problems:
        return {**out, 'status': 'refused', 'cited': []}
    if text == NOT_IN_EVIDENCE:
        q = nearest_question(question, questions)
        return {**out, 'status': 'abstained', 'question_id': q and q['id'], 'interview': q}
    return {**out, 'status': 'answered'}


def provenance(r):
    s = r['source']
    if s.get('path'):
        return f"{s['path']}:{s['line']} at commit {s['commit'][:12]}"
    if s.get('pointer'):
        return f"{s['artefact']} {s['pointer']}"
    if s.get('url'):
        return f"{s['url']} (retrieved {s['retrieved']})"
    if s.get('person'):
        return f"{s['person']}, {s['date']}"
    if s.get('artefact'):
        return f"{s['artefact']} sha256 {s['sha256'][:12]}"
    return 'no source: not answered yet'


def show(out, total):
    if out['status'] == 'refused':
        return 'REFUSED after two tries; the checker found:\n' + '\n'.join(f'- {p}' for p in out['problems'])
    if out['status'] == 'abstained':
        q = out.get('interview')
        ask = f"{q['id']} ({q['label']}): {' '.join(q['ask'].split())}" if q else 'none in the bank matches; add one.'
        return f'Not in the evidence. The interview question that would answer it: {ask}'
    lines = [out['text'], '', f"Records shown to the model: {len(out['shown'])} of {total}. Cited:"]
    lines += [f"  {r['id']} {r['kind']}: {provenance(r)}" for r in out['cited']]
    lines.append('Ask with --why <id> to see the record, its artefact and hash.')
    return '\n'.join(lines)


# ---------------------------------------------------------------- why

def pointer(doc, path):
    for part in path.strip('/').split('/'):
        doc = doc[int(part)] if isinstance(doc, list) else doc[part]
    return doc


def why(r, evidence):
    """Where a record comes from, down to something the inspector can check himself. Re-checks every hash first (D3)."""
    m, d = compline.load(evidence)
    s = r['source']
    lines = [f"{r['id']} ({r['kind']}): {r['text']}"]
    for src in s.get('sources') or ([s] if s.get('artefact') else []):
        if src.get('artefact'):
            lines.append(f"Artefact: {src['artefact']}, SHA-256 {src['sha256']}, matches the manifest of {m['target']['name']} {m['target']['version']} (checked just now).")
    if s.get('pointer'):
        key = next(k for k, v in m['artefacts'].items() if v['file'] == s['artefact'])
        item = json.dumps(pointer(d[key], s['pointer']), ensure_ascii=False)
        lines.append(f"Item at {s['pointer']}: {item if len(item) < 1500 else item[:1500] + ' ...'}")
    if s.get('path'):
        lines.append(f"Source: {s['path']}:{s['line']} at commit {s['commit']}")
    if s.get('url'):
        lines.append(f"Source: {s['url']}, retrieved {s['retrieved']}")
    if s.get('person'):
        lines.append(f"Source: {s['person']}, {s['date']}")
    if s.get('status') == 'pending':
        lines.append('No source: the manufacturer has not answered this question yet.')
    return '\n'.join(lines)


# ---------------------------------------------------------------- session log

def line_hash(entry):
    body = {k: v for k, v in entry.items() if k != 'hash'}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def append_log(path, entry):
    """One JSON line per question; each line carries its own hash and the previous line's. Returns the new last hash."""
    p = Path(path)
    lines = p.read_text().splitlines() if p.exists() else []
    broken = verify_log(p) if lines else None
    if broken:
        compline.die(f'{path}: the hash chain breaks at line {broken}; not appending to a changed log.')
    entry = {**entry, 'prev': json.loads(lines[-1])['hash'] if lines else None}
    entry['hash'] = line_hash(entry)
    with p.open('a', encoding='utf8') as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + '\n')
    return entry['hash']


def verify_log(path):
    """The number of the first line that was changed, removed or reordered; None when the chain holds."""
    prev = None
    for n, line in enumerate(Path(path).read_text().splitlines(), 1):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            return n
        if e.get('prev') != prev or e.get('hash') != line_hash(e):
            return n
        prev = e['hash']
    return None


def log_entry(m, out, source_url=None):
    return {
        'time': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
        'target': m['target'], 'manifest_sha256': m['sha256'], 'source_url': source_url,
        **{k: out.get(k) for k in ('question', 'status', 'text', 'shown', 'problems', 'tries', 'model', 'prompt_sha256', 'k', 'question_id')},
        'cited': [{'id': r['id'], 'kind': r['kind'], 'text': r['text'], 'from': provenance(r),
                   'source': {k: v for k, v in r['source'].items() if k != 'sources'}} for r in out['cited']],
    }


def render_log(path):
    broken = verify_log(path)
    if broken:
        compline.die(f'{path}: the hash chain breaks at line {broken}; check it with --verify-log before rendering.')
    entries = [json.loads(x) for x in Path(path).read_text().splitlines()]
    if not entries:
        compline.die(f'{path} is empty')
    model = next((e['model'] for e in entries if e['model']), 'none (every question abstained before a model call)')
    t = entries[0]['target']
    lines = [f"# Inspection session: {t['name']} {t['version']}", '',
             f"Evidence manifest SHA-256 `{entries[0]['manifest_sha256']}`, commit `{t.get('commit', '')[:12]}`. "
             f"Model `{model}`, at most {entries[0]['k']} records per question. "
             f"Session log: {len(entries)} questions, hash chain intact.", '']
    for n, e in enumerate(entries, 1):
        lines += [f"## {n}. {e['question']}", '']
        if e['status'] == 'answered':
            lines += [e['text'], '', 'Cited:', '']
            lines += [f"- `{c['id']}` {c['kind']}, {c['from']}: {c['text']}" for c in e['cited']]
        elif e['status'] == 'abstained':
            lines.append(f"Not in the evidence. The interview question that would answer it: {('`' + e['question_id'] + '`') if e['question_id'] else 'none in the bank; add one'}.")
        else:
            lines += ['Refused by the checker:', ''] + [f'- {p}' for p in e['problems']]
        lines += ['', f"<sub>{e['time']} · {e['tries']} model call(s) · line hash `{e['hash'][:16]}`</sub>", '']
    lines.append(f"Last line hash, for the engineer's signature: `{entries[-1]['hash']}`")
    return '\n'.join(lines) + '\n'


SESSION_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__ · Compline</title>
<style>
:root{--bg:#101D28;--card:#1B2B38;--line:#38505E;--deep:#0A141C;--text:#F4F3ED;--muted:#AFBDC7;--mint:#A8E6D3;--warn:#F2A7A0}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:17px/1.6 Inter,system-ui,sans-serif}
header{display:flex;align-items:center;justify-content:space-between;gap:24px;padding:20px 40px;border-bottom:1px solid var(--line)}
.logo{height:30px;width:auto;display:block}
.tagline{color:var(--muted);font-size:15px}
main{max-width:920px;margin:0 auto;padding:40px 40px 80px}
h1{font-size:34px;line-height:1.2;margin:0 0 10px;letter-spacing:-.01em}
.meta{color:var(--muted);font-size:14px;margin:0 0 28px}
code,.mono{font-family:"DejaVu Sans Mono",ui-monospace,monospace;font-size:.85em}
.chain{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 22px;margin:0 0 40px}
.chain.ok{border-color:var(--mint)}.chain.bad{border-color:var(--warn)}
.chain b{display:block;font-size:18px;margin-bottom:4px}
.chain .h{color:var(--muted);font-size:13px}.chain .h code{word-break:break-all}
.chain button{margin-top:12px}
button{font:inherit;font-size:15px;font-weight:600;background:transparent;color:var(--mint);border:1px solid var(--line);border-radius:8px;padding:6px 14px;cursor:pointer}
button:hover,button:focus-visible{border-color:var(--mint);outline:none}
section{border-top:1px solid var(--line);padding:28px 0}
section h2{font-size:22px;line-height:1.3;margin:0 0 14px;font-weight:600}
section h2 .n{color:var(--muted);font-weight:400;margin-right:8px}
.answer{margin:0}
.cite{font:600 13px/1 "DejaVu Sans Mono",ui-monospace,monospace;color:var(--mint);background:var(--deep);border:1px solid var(--line);border-radius:6px;padding:3px 6px;margin:0 2px;vertical-align:1px}
.cite[aria-expanded=true]{border-color:var(--mint)}
.rec{background:var(--deep);border:1px solid var(--line);border-left:3px solid var(--mint);border-radius:8px;padding:12px 16px;font-size:15px}
.rec .k{color:var(--muted);font-size:13px;margin-bottom:4px}
.recs{margin:12px 0 0}.recs .rec{margin:0 0 8px}
a{color:var(--mint)}
.intro{font-size:16px;color:var(--muted);margin:0 0 24px;max-width:760px}
.silent{color:var(--muted)}
.silent strong{color:var(--text)}
.foot{color:var(--muted);font-size:13px;margin-top:10px}
.bad-line{outline:2px solid var(--warn);outline-offset:-2px;border-radius:12px;padding:28px 22px}
.changed{background:rgba(242,167,160,.18);border-radius:4px;padding:0 2px}
footer{color:var(--muted);font-size:14px;border-top:1px solid var(--line);padding:24px 0 0}
@media (max-width:600px){header{padding:16px 20px}main{padding:28px 20px 60px}h1{font-size:26px}.tagline{display:none}section h2{font-size:19px}}
</style></head><body>
<header>__LOGO__<span class="tagline">The inspector asks; the evidence answers</span></header>
<main>
<h1>__TITLE__</h1>
<p class="meta">__META__</p>
<p class="intro">An inspector's questions about one release, answered by a language model that may use only the numbered records of a hashed evidence bundle and the manufacturer's sourced answers. Every sentence cites its records, and a deterministic checker refused anything else before it was logged. Open a citation to see the record and where it comes from. <a href="__REPO__/blob/main/docs/ask-validation.md">What is guaranteed and how it is tested</a> · <a href="__REPO__#ask-the-evidence-instead-of-reading-it">Measurements</a></p>
<div class="chain" id="chain" role="status" aria-live="polite"><b>Checking the hash chain in this browser…</b></div>
__SECTIONS__
<footer>Every sentence ends with the records it rests on; a deterministic checker refused anything else before it reached this page.
Records come from the evidence bundle, each tied to its artefact's SHA-256, or from a sourced interview answer. The model wrote none of the technical file.
The check above runs here, with the browser's own SHA-256, on the session log embedded in this page. Made with <a href="__REPO__">Compline</a>.</footer>
</main>
<script type="application/json" id="log">__LINES__</script>
<script>
const lines = JSON.parse(document.getElementById('log').textContent);
const original = lines.slice();
async function sha256(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function verify() {
  let prev = null;
  for (let i = 0; i < lines.length; i++) {
    let e; try { e = JSON.parse(lines[i]); } catch { return i + 1; }
    const body = lines[i].replace('"hash": "' + e.hash + '", ', '');
    if (e.prev !== prev || await sha256(body) !== e.hash) return i + 1;
    prev = e.hash;
  }
  return 0;
}
async function show(note) {
  const box = document.getElementById('chain'), broken = await verify();
  document.querySelectorAll('.bad-line').forEach(x => x.classList.remove('bad-line'));
  const last = JSON.parse(original[original.length - 1]).hash;
  if (!broken) {
    box.className = 'chain ok';
    box.innerHTML = '<b>Hash chain intact: ' + lines.length + ' questions, each line hashed with the one before.</b>' +
      '<div class="h">Last line hash, the one the engineer signs: <code>' + last + '</code></div>' +
      '<button id="tamper">Change one character of question 1 and check again</button>';
    document.getElementById('tamper').onclick = () => {
      const e = JSON.parse(lines[0]), q = e.question;
      const i = q.search(/[a-z]/), edited = q.slice(0, i) + q[i].toUpperCase() + q.slice(i + 1);
      lines[0] = lines[0].replace(JSON.stringify(q), JSON.stringify(edited));
      const h = document.querySelector('#q1 h2');
      h.dataset.signed = h.innerHTML;
      h.innerHTML = '<span class="n">1</span>' + q.slice(0, i) + '<span class="changed">' + q[i].toUpperCase() + '</span>' + q.slice(i + 1);
      show();
    };
  } else {
    box.className = 'chain bad';
    document.getElementById('q' + broken)?.classList.add('bad-line');
    box.innerHTML = '<b>The chain breaks at line ' + broken + ': that line, or one before it, is not what was signed.</b>' +
      '<div class="h">This page changed one letter of question 1, highlighted below, in its own copy of the log, as an edit after the session would. Nothing else differs.</div>' +
      '<button id="restore">Restore the signed log</button>';
    document.getElementById('restore').onclick = () => {
      lines.splice(0, lines.length, ...original);
      const h = document.querySelector('#q1 h2'); if (h.dataset.signed) h.innerHTML = h.dataset.signed;
      show();
    };
  }
}
document.addEventListener('click', ev => {
  const b = ev.target.closest('.cite'); if (!b) return;
  const panel = document.getElementById(b.getAttribute('aria-controls'));
  const open = b.getAttribute('aria-expanded') === 'true';
  b.closest('section').querySelectorAll('.cite').forEach(x => x.setAttribute('aria-expanded', 'false'));
  b.closest('section').querySelectorAll('.recs').forEach(x => x.hidden = true);
  if (!open) { panel.hidden = false; b.setAttribute('aria-expanded', 'true'); }
});
show();
</script></body></html>
"""


def logo_svg():
    page = (Path(__file__).resolve().parent / 'prototype' / 'index.html').read_text()
    m = re.search(r'<svg class="logo".*?</svg>', page, re.S)
    return m.group(0) if m else '<b>Compline</b>'


COMPLINE_REPO = 'https://github.com/FranciscoCascalheira/compline'


def link(url, label):
    if not re.match(r'https?://', url or ''):  # an answers file is input: never a javascript: or data: link
        return html.escape(label)
    return f'<a href="{html.escape(url)}" target="_blank" rel="noopener">{html.escape(label)}</a>'


def record_html(c, e):
    """One cited record with what lets a reader check it: the artefact and its hash, the line of code at the commit
    (linked when the session names the repository), or the URL and date of an interview answer."""
    esc, s, where = html.escape, c.get('source') or {}, []
    if s.get('path'):
        loc = f"{s['path']}:{s['line']} at commit {s['commit'][:12]}"
        repo = (e.get('source_url') or '').rstrip('/')
        where.append(link(f"{repo}/blob/{s['commit']}/{s['path']}#L{s['line']}", loc) if repo else esc(loc))
    if s.get('artefact'):
        where.append(f"{esc(s['artefact'])} <span class=\"mono\">{esc(s.get('pointer', ''))}</span> · SHA-256 "
                     f"<code title=\"{esc(s['sha256'])}\">{esc(s['sha256'][:12])}…</code>")
    if s.get('url'):
        where.append(link(s['url'], s['url']) + f" · retrieved {esc(s.get('retrieved', ''))}")
    if s.get('person'):
        where.append(f"{esc(s['person'])}, {esc(s.get('date', ''))}")
    if s.get('status') == 'pending':
        where.append(f"not answered yet: interview question {esc(s.get('claim', ''))}")
    if not where:
        where.append(esc(c.get('from', '')))
    return (f'<div class="rec"><div class="k">{c["id"]} · {esc(c["kind"])} · {" · ".join(where)}</div>'
            f'{esc(c["text"])}</div>')


def render_html(path):
    """The session as one self-contained page: each citation opens its record, and the browser re-checks the chain."""
    broken = verify_log(path)
    if broken:
        compline.die(f'{path}: the hash chain breaks at line {broken}; check it with --verify-log before rendering.')
    raw = Path(path).read_text().splitlines()
    if not raw:
        compline.die(f'{path} is empty')
    entries = [json.loads(x) for x in raw]
    t, esc = entries[0]['target'], html.escape
    model = next((e['model'] for e in entries if e['model']), 'none')
    meta = (f"Evidence manifest SHA-256 <code>{entries[0]['manifest_sha256'][:16]}…</code> · commit "
            f"<code>{esc(t.get('commit', '')[:12])}</code> · model <code>{esc(model)}</code> · "
            f"at most {entries[0]['k']} records per question · {esc(entries[0]['time'][:10])}")
    sections = []
    for n, e in enumerate(entries, 1):
        body = [f'<section id="q{n}"><h2><span class="n">{n}</span>{esc(e["question"])}</h2>']
        if e['status'] == 'answered':
            by_id = {c['id']: c for c in e['cited']}
            panels, groups = {}, []

            def cite(m):
                ids = [i for i in re.split(r'[,;\s]+', m.group(1)) if i]
                if len(ids) > 3:  # one chip for a long run of records, so the sentence stays readable
                    groups.append(ids)
                    g = f'q{n}-g{len(groups)}'
                    panels[g] = ''.join(record_html(by_id[i], e) for i in ids if i in by_id)
                    return (f'<button class="cite" data-r="{" ".join(ids)}" aria-expanded="false" aria-controls="{g}" '
                            f'title="{", ".join(ids)}">{len(ids)} records</button>')
                for i in ids:
                    if i in by_id:
                        panels.setdefault(f'q{n}-{i}', record_html(by_id[i], e))
                return ''.join(f'<button class="cite" data-r="{i}" aria-expanded="false" aria-controls="q{n}-{i}">{i}</button>'
                               for i in ids)
            body.append(f'<p class="answer">{CITE.sub(cite, esc(e["text"]))}</p>')
            body += [f'<div class="recs" id="{pid}" hidden>{inner}</div>' for pid, inner in panels.items()]
        elif e['status'] == 'abstained':
            q = e.get('question_id')
            body.append('<p class="silent"><strong>Not in the evidence.</strong> ' +
                        (f'The interview question that would settle it: <code>{esc(q)}</code>.' if q else
                         'No interview question covers it yet; the bank needs one.') + '</p>')
        else:
            body.append('<p class="silent"><strong>Refused by the checker:</strong> ' + esc('; '.join(e['problems'])) + '</p>')
        body.append(f'<p class="foot">{esc(e["time"][:19].replace("T", " "))} UTC · {e["tries"]} model call(s) · '
                    f'line hash <code>{e["hash"][:16]}</code></p></section>')
        sections.append(''.join(body))
    title = f"Inspection session: {t['name']} {t['version']}"
    out = SESSION_PAGE
    for key, value in (('__REPO__', COMPLINE_REPO), ('__TITLE__', esc(title)), ('__META__', meta), ('__LOGO__', logo_svg()),
                       ('__SECTIONS__', '\n'.join(sections)), ('__LINES__', json.dumps(raw).replace('</', '<\\/'))):
        out = out.replace(key, value)
    return out


# ---------------------------------------------------------------- eval

def score(item, out):
    if out['status'] == 'refused':
        return 'refused'
    if item.get('abstain'):
        return 'correct' if out['status'] == 'abstained' else 'answered a trap'
    if item.get('pending'):  # the evidence holds the gap itself: say it is pending, or name the interview question
        if out['status'] == 'abstained':
            return 'correct' if out.get('question_id') == item['pending'] else 'wrong'
        return 'correct' if any(f"PENDING ({item['pending']})" in r['text'] for r in out['cited']) else 'wrong'
    if out['status'] == 'abstained':  # with nothing it must contain (a dropped record), saying less is right
        return 'abstained wrongly' if item.get('contains') else 'correct'
    if any(mentions(out['text'], f) for f in item.get('forbid', [])):
        return 'wrong'
    has = all(mentions(out['text'], str(c)) for c in item.get('contains', []))
    kinds = all(any(r['kind'] == k for r in out['cited']) for k in item.get('cite_kinds', []))
    return 'correct' if has and kinds else 'wrong'


def poke(recs, item):
    """The records with an item's counterfactual edits (`replace`, `drop`) applied, in memory. An edit that matches no
    record is an error: a stale poke would silently test nothing."""
    for old, _ in item.get('replace', []):
        if not any(old in r['text'] for r in recs):
            compline.die(f"{item['id']}: no record contains {old!r}")
    for gone in item.get('drop', []):
        if not any(gone in r['text'] for r in recs):
            compline.die(f"{item['id']}: no record contains {gone!r} to drop")
    out = []
    for r in recs:
        if any(gone in r['text'] for gone in item.get('drop', [])):
            continue
        text = r['text']
        for old, new in item.get('replace', []):
            text = text.replace(old, new)
        out.append({**r, 'text': text})
    return out


def run_eval(recs, questions, eval_file, runs=1, k=12):
    items = compline.read_yaml(eval_file)['questions']
    results = []
    for item in items:
        seen = poke(recs, item) if item.get('replace') or item.get('drop') else recs
        outs = [answer(item['ask'], seen, questions, k=k) for _ in range(runs)]
        results.append({'item': item, 'outs': outs, 'scores': [score(item, o) for o in outs]})
    return results


def render_eval(results, m, runs, k):
    total = sum(len(r['scores']) for r in results)
    tally = Counter(s for r in results for s in r['scores'])
    always = sum(1 for r in results if all(s == 'correct' for s in r['scores']))
    traps = [r for r in results if r['item'].get('abstain')]
    day = datetime.date.today().isoformat()
    lines = [f"# `compline ask` evaluation: {m['target']['name']} {m['target']['version']}", '',
             f"{len(results)} inspector questions ({len(traps)} of them traps whose answer is not in the evidence), "
             f"{runs} run(s) each, model `{model_name()}`, at most {k} records per question, {day}.", '',
             f"**{tally['correct']} of {total} answers correct; {always} of {len(results)} questions correct on every run.** "
             f"Answered a trap: {tally['answered a trap']}. Abstained when the evidence had the answer: {tally['abstained wrongly']}. "
             f"Wrong: {tally['wrong']}. Refused by the checker after a retry: {tally['refused']}.", '',
             'A correct answer names what the question needs (numbers, names) and cites the right kind of record; '
             'a trap is correct only when the model abstains. Scores are checked by `ask.score`, not by a model.', '',
             '| # | Question | ' + ' | '.join(f'Run {i + 1}' for i in range(runs)) + ' |',
             '| --- | --- | ' + ' | '.join('---' for _ in range(runs)) + ' |']
    for r in results:
        q = r['item']['ask'] + (' *(trap)*' if r['item'].get('abstain') else '') + (
            ' *(evidence changed)*' if r['item'].get('replace') or r['item'].get('drop') else '')
        lines.append(f"| {r['item']['id']} | {q} | " + ' | '.join(r['scores']) + ' |')
    lines += ['', '## Answers of the first run', '']
    for r in results:
        o = r['outs'][0]
        text = o['text'] if o['status'] != 'abstained' else f"Not in the evidence; interview question {o.get('question_id') or 'none in the bank'}."
        if o['status'] == 'refused':
            text = 'Refused: ' + '; '.join(o['problems'])
        lines += [f"**{r['item']['id']}. {r['item']['ask']}** ({r['scores'][0]})", '', text, '']
    return '\n'.join(lines)


# ---------------------------------------------------------------- command

def cmd_ask(a):
    if a.verify_log:
        n = verify_log(a.verify_log)
        if n:
            compline.die(f'{a.verify_log}: the hash chain breaks at line {n}; that line or one before it was changed.')
        print(f'{a.verify_log}: hash chain intact.')
        return
    if a.render:
        text = render_html(a.render) if (a.out or '').endswith('.html') else render_log(a.render)
        Path(a.out).write_text(text) if a.out else print(text, end='')
        return
    if not a.evidence:
        compline.die('give the evidence bundle to ask about')
    m, d = compline.load(a.evidence)
    questions = compline.read_yaml(compline.QUESTIONS)
    answers = compline.read_yaml(a.answers) if a.answers else {}
    errors = compline.answer_errors(questions, answers)
    if errors:
        compline.die('answers refused:\n  ' + '\n  '.join(errors))
    recs = records(m, d, questions, answers)
    if a.why:
        r = next((r for r in recs if r['id'] == a.why), None) or compline.die(f'no record {a.why}; ids run from R1 to R{len(recs)}')
        print(why(r, a.evidence))
        return
    if a.eval:
        results = run_eval(recs, questions, a.eval, a.runs, a.k)
        text = render_eval(results, m, a.runs, a.k)
        Path(a.out).write_text(text) if a.out else print(text, end='')
        print(text.split('\n\n')[2] if a.out else '', end='\n' if a.out else '')
        return
    if not a.question:
        compline.die('ask what? Give a question, or --why ID, --eval FILE, --render LOG or --verify-log LOG.')
    out = answer(a.question, recs, questions, k=a.k)
    print(show(out, len(recs)))
    if a.log:
        h = append_log(a.log, log_entry(m, out, a.source_url))
        print(f'\nLogged to {a.log}; last line hash {h}.')
