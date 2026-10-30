"""Compline prototype: bring your code, get the draft technical file.

Runs the real CLI (`compline scan`, then `compline annex`) on a repository given as a .zip or a local path,
and shows what came out. Python standard library only.

    SEMGREP_BIN=... COMPLINE_KEV=kev.json python3 prototype/app.py   # then open http://127.0.0.1:8765
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
import compline  # noqa: E402

PAGE = (HERE / 'index.html').read_bytes()
JOBS = {}  # ponytail: in-memory, one process; a queue and storage when more than one person uses it
ORDER = ['critical', 'high', 'medium', 'low', 'negligible', 'unknown']


def unzip(data, dest):
    """Extracts an uploaded repository; refuses entries that would land outside dest."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            if not (dest / name).resolve().is_relative_to(dest.resolve()):
                raise ValueError(f'unsafe path in zip: {name}')
        z.extractall(dest)
    inner = [p for p in dest.iterdir() if not p.name.startswith('__MACOSX')]
    return inner[0] if len(inner) == 1 and inner[0].is_dir() else dest


def cli(*args):
    r = subprocess.run([sys.executable, str(ROOT / 'compline.py'), *map(str, args)], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr.strip() or r.stdout.strip())
    return r.stdout


def results(bundle, annex_md):
    m, d = compline.load(bundle)
    f = compline.facts(d)
    annex = json.loads(annex_md.with_suffix('.json').read_text())
    vulns = sorted(({'id': compline.vuln_id(x), 'package': x['artifact']['name'], 'version': x['artifact']['version'],
                     'severity': x['vulnerability'].get('severity', 'Unknown').lower(),
                     'fix': ', '.join(x['vulnerability'].get('fix', {}).get('versions', []))} for x in d['grype'].get('matches', [])),
                   key=lambda v: (ORDER.index(v['severity']) if v['severity'] in ORDER else 9, v['package']))
    code = [dict(zip(('severity', 'rule', 'path', 'line', 'message'), c)) for c in compline.code_findings(d['code'])] if 'code' in d else None
    items = [{'id': it['id'], 'title': it['title'],
              'claims': [{'status': c['status'], 'text': c['text'], 'tags': [compline.tag(s) for s in c['sources']]} for c in it['claims']]}
             for it in annex['items']]
    return {
        'target': m['target'], 'seconds': m['seconds'], 'manifest': m['sha256'][:12],
        'components': f['components'], 'runtime': f.get('runtime_components'), 'matches': f['matches'],
        'severity': {s.lower(): n for s, n in f['severity'].items()},
        'vulns': vulns, 'code': code, 'items': items,
        'pending': [c['text'] for it in annex['items'] for c in it['claims'] if c['status'] == 'pending'],
    }


def run(job, target, name):
    work = Path(job['dir'])
    try:
        bundle = work / 'evidence'
        args = ['scan', target, '--out', bundle, '--name', name]
        if os.environ.get('COMPLINE_KEV'):
            args += ['--kev', os.environ['COMPLINE_KEV']]
        job['step'] = 'scan'
        cli(*args)
        job['step'] = 'annex'
        annex = work / 'annex-vii.md'
        cli('annex', bundle, '--out', annex)
        job['annex'] = str(annex)
        job['result'] = results(bundle, annex)
        job['step'] = 'done'
    except Exception as e:  # shown to the user as is: the CLI's own message
        job['step'], job['error'] = 'error', str(e)


class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, ctype='application/json', extra=()):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

    def do_GET(self):
        if self.path == '/':
            return self.send(200, PAGE, 'text/html; charset=utf-8')
        kind, _, jid = self.path.strip('/').partition('/')
        job = JOBS.get(jid)
        if not job:
            return self.send(404, {'error': 'unknown job'})
        if kind == 'status':
            return self.send(200, {k: job.get(k) for k in ('step', 'error', 'result')})
        if kind == 'download' and job.get('annex'):
            return self.send(200, Path(job['annex']).read_bytes(), 'text/markdown; charset=utf-8',
                             [('Content-Disposition', 'attachment; filename="annex-vii-draft.md"')])
        self.send(404, {'error': 'not found'})

    def do_POST(self):
        if self.path != '/scan':
            return self.send(404, {'error': 'not found'})
        data = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        jid = uuid.uuid4().hex[:12]
        job = JOBS[jid] = {'dir': tempfile.mkdtemp(prefix='compline-'), 'step': 'queued'}
        try:
            if self.headers.get('Content-Type') == 'application/zip':
                name = Path(self.headers.get('X-Filename', 'repository.zip')).stem
                target = unzip(data, Path(job['dir']) / 'src')
            else:
                target = Path(os.path.expanduser(json.loads(data)['path'])).absolute()  # keeps the name the user gave
                if not target.is_dir():
                    raise ValueError(f'{target} is not a folder')
                name = target.name
        except Exception as e:
            JOBS.pop(jid)
            return self.send(400, {'error': str(e)})
        threading.Thread(target=run, args=(job, target, name), daemon=True).start()
        self.send(200, {'job': jid})

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 8765))
    print(f'Compline prototype on http://127.0.0.1:{port}')
    ThreadingHTTPServer(('127.0.0.1', port), Handler).serve_forever()
