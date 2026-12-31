"""Tests for ask.py: records, retrieval, the check between the model and the inspector, abstention, why, the log, the eval.

Run: python3 -m unittest -v  (offline: a fake model and a replay cassette; no network)
"""
import html
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ask  # noqa: E402
import compline  # noqa: E402

CODE = HERE / 'evidence' / 'zigbee2mqtt-2.14.2-code'
ANSWERS = HERE / 'interview' / 'answers-zigbee2mqtt.yaml'


def bundle_records():
    m, d = compline.load(CODE)
    return ask.records(m, d, compline.read_yaml(compline.QUESTIONS), compline.read_yaml(ANSWERS))


RECORDS = bundle_records()
BY_KIND = {k: [r for r in RECORDS if r['kind'] == k] for k in ('claim', 'vuln', 'component', 'code', 'signal')}


def rec(id_, text):
    return {'id': id_, 'kind': 'claim', 'text': text, 'source': {}}


class Records(unittest.TestCase):
    def test_every_kind_is_present_and_ids_are_stable(self):
        for kind, rs in BY_KIND.items():
            self.assertTrue(rs, kind)
        self.assertEqual([r['id'] for r in RECORDS], [r['id'] for r in bundle_records()])
        self.assertEqual(len({r['id'] for r in RECORDS}), len(RECORDS))

    def test_a_vuln_record_says_what_the_artefact_shows(self):
        r = next(r for r in BY_KIND['vuln'] if 'fast-uri' in r['text'])
        self.assertIn('3.1.6', r['text'])
        self.assertIn('shipped', r['text'])
        self.assertIn('CISA KEV catalogue', r['text'])
        self.assertNotIn('actively exploited', r['text'])
        self.assertEqual(r['source']['artefact'], 'grype.json')
        self.assertTrue(r['source']['pointer'].startswith('/matches/'))

    def test_a_code_record_carries_path_line_and_commit(self):
        r = BY_KIND['code'][0]
        self.assertRegex(r['text'], r'\S+:\d+')
        self.assertEqual(r['source']['commit'], '5c0c1c60078e1737c5dee5f8217583bca7610e66')
        self.assertIn('line', r['source'])

    def test_pending_questions_are_records_too(self):
        self.assertTrue(any(r['text'].startswith('Annex VII point 4: PENDING (Q-4)') for r in BY_KIND['claim']))


class Retrieve(unittest.TestCase):
    def test_a_cve_question_ranks_that_cve_first_and_k_holds(self):
        cve = next(r for r in BY_KIND['vuln'])['text'].split()[2]
        shown = ask.retrieve(f'What is {cve} and is it fixed?', RECORDS, k=5)
        self.assertLessEqual(len(shown), 5)
        self.assertTrue(shown[0]['text'].startswith(f'Known vulnerability {cve} '))

    def test_a_package_question_finds_its_vulnerabilities(self):
        shown = ask.retrieve('Which vulnerabilities affect fast-uri?', RECORDS)
        wanted = {r['id'] for r in BY_KIND['vuln'] if ' fast-uri ' in r['text']}
        self.assertEqual(len(wanted), 7)
        self.assertLessEqual(wanted, {r['id'] for r in shown})


    def test_a_question_about_shipped_components_reaches_every_shipped_package(self):
        count = ask.retrieve('How many known vulnerabilities did the scan find, and how many are in components that ship?', RECORDS)
        self.assertTrue(any(r['text'].startswith('Annex VII point 2b: 10 of the 18 matches') for r in count))
        for q in ('Which shipped components have known vulnerabilities, and which versions fix them?',
                  'Which shipped components have known vulnerabilities?'):
            text = ' '.join(r['text'] for r in ask.retrieve(q, RECORDS) if r['kind'] in ('vuln', 'claim'))
            self.assertIn('ip-address', text, q)
            self.assertIn('fast-uri', text, q)


class Check(unittest.TestCase):
    shown = [rec('R1', 'Component fast-uri 3.1.6 ships with the product.'), rec('R2', '10 of the 18 matches are in shipped packages.')]

    def test_a_clean_answer_passes(self):
        self.assertEqual(ask.check('fast-uri 3.1.6 ships with the product [R1]. 10 of 18 matches are in shipped packages [R2].', self.shown), [])

    def test_abstention_passes(self):
        self.assertEqual(ask.check('NOT_IN_EVIDENCE', self.shown), [])

    def test_a_sentence_without_ids_is_refused(self):
        self.assertTrue(ask.check('fast-uri ships with the product [R1]. It is maintained upstream.', self.shown))

    def test_an_id_that_was_not_shown_is_refused(self):
        self.assertTrue(any('R9' in p for p in ask.check('fast-uri ships [R9].', self.shown)))

    def test_a_number_absent_from_the_cited_records_is_refused(self):
        problems = ask.check('11 of 18 matches are in shipped packages [R2].', self.shown)
        self.assertTrue(any('11' in p for p in problems))

    def test_a_number_from_another_record_than_the_one_cited_is_refused(self):
        self.assertTrue(ask.check('fast-uri has 18 matches [R1].', self.shown))

    def test_digits_inside_an_identifier_are_not_numbers_but_the_identifier_must_be_in_the_record(self):
        shown = [rec('R1', 'zigbee2mqtt 2.14.2, commit 5c0c1c60078e; advisory GHSA-58mr-gqgx-xq4g.')]
        self.assertEqual(ask.check('The assessed commit is 5c0c1c60078e, advisory GHSA-58mr-gqgx-xq4g [R1].', shown), [])
        self.assertTrue(any('9d9d9d9d' in p for p in ask.check('The assessed commit is 9d9d9d9d [R1].', shown)))

    def test_an_uncited_sentence_hidden_by_markdown_or_a_quote_is_still_refused(self):
        for bad in ('**fast-uri ships.** It is in shipped packages [R1].', 'The page says "fast-uri ships." It is listed [R1].',
                    'Shipped components\nfast-uri 3.1.6 ships with the product [R1].',
                    'The maintainers patch fast. `fast-uri` 3.1.6 ships with the product [R1].',
                    '*The maintainers patch fast.* fast-uri ships with the product [R1].'):
            self.assertTrue(any('cites no record' in p for p in ask.check(bad, self.shown)), bad)

    def test_a_full_stop_inside_code_or_an_abbreviation_does_not_end_the_sentence(self):
        for good in ('The workflow interpolates `${{ ... }}` directly into a shell step [R1].', 'CI runs `go test ./...` on every push [R1].',
                     'The Dockerfile has `COPY . .` as a layer [R1].', 'Some packages ship, e.g. `fast-uri` [R1].'):
            self.assertEqual(ask.check(good, self.shown), [], good)

    def test_review_probes(self):
        self.assertTrue(ask.check('fast-uri 3.1.6 ships with the product [R1]. it is maintained upstream.', self.shown))
        self.assertEqual(ask.check('fast-uri 3.1.6 ships with the product [R1 R2].', self.shown), [])
        self.assertEqual(ask.settle('NOT_IN_EVIDENCE.'), 'NOT_IN_EVIDENCE')
        for bad in ('fast-uri is being exploited [R1].', 'There is active exploitation of fast-uri [R1].',
                    'fast-uri is actively-exploited [R1].', 'The product is considered secure [R1].'):
            self.assertTrue(ask.check(bad, self.shown), bad)

    def test_forbidden_verdicts_are_refused(self):
        for bad in ('The product conforms to Annex I [R1].', 'It is compliant [R1].', 'fast-uri is actively exploited [R1].', 'The product is secure [R1].'):
            self.assertTrue(ask.check(bad, self.shown), bad)


class Answer(unittest.TestCase):
    def test_a_bad_answer_is_retried_once_then_refused(self):
        calls = []

        def fake(system, user):
            calls.append(user)
            return 'It ships [R999].'
        out = ask.answer('Does fast-uri ship?', RECORDS, compline.read_yaml(compline.QUESTIONS), complete=fake)
        self.assertEqual(out['status'], 'refused')
        self.assertEqual(len(calls), 2)
        self.assertIn('R999', calls[1])

    def test_a_retry_that_fixes_the_answer_is_accepted(self):
        replies = iter(['It ships.', None])

        def fake(system, user):
            first = next(replies)
            if first is not None:
                return first
            return f"See the record [{re.search(r'\[(R\d+)\]', user).group(1)}]."
        out = ask.answer('Does fast-uri ship?', RECORDS, compline.read_yaml(compline.QUESTIONS), complete=fake)
        self.assertEqual(out['status'], 'answered')
        self.assertEqual(out['tries'], 2)

    def test_abstention_names_the_interview_question_that_would_answer_it(self):
        out = ask.answer('What is the support period of the product?', RECORDS, compline.read_yaml(compline.QUESTIONS),
                         complete=lambda s, u: 'NOT_IN_EVIDENCE')
        self.assertEqual(out['status'], 'abstained')
        self.assertEqual(out['question_id'], 'Q-4')

    def test_a_bare_abstention_line_counts_even_after_a_note(self):
        out = ask.answer('What is the support period of the product?', RECORDS, compline.read_yaml(compline.QUESTIONS),
                         complete=lambda s, u: 'Rule 6 applies here.\n\nNOT_IN_EVIDENCE')
        self.assertEqual(out['status'], 'abstained')
        self.assertEqual(out['text'], 'NOT_IN_EVIDENCE')

    def test_no_interview_question_is_named_on_a_generic_word_alone(self):
        bank = compline.read_yaml(compline.QUESTIONS)
        self.assertIsNone(ask.nearest_question('Have there been security incidents with this product?', bank))
        self.assertIsNone(ask.nearest_question('How many units were sold in the European Union?', bank))
        self.assertEqual(ask.nearest_question('What is the support period?', bank)['id'], 'Q-4')

    def test_replay_reads_the_cassette_and_fails_loudly_on_a_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            cassette = Path(tmp) / 'c.json'
            cassette.write_text(json.dumps({ask.prompt_key('s', 'u'): {'text': 'NOT_IN_EVIDENCE', 'model': 'm'}}))
            os.environ['COMPLINE_REPLAY'] = str(cassette)
            try:
                self.assertEqual(ask.complete('s', 'u'), 'NOT_IN_EVIDENCE')
                with self.assertRaises(SystemExit):
                    ask.complete('s', 'other')
            finally:
                del os.environ['COMPLINE_REPLAY']


class Why(unittest.TestCase):
    def test_every_kind_prints_its_provenance(self):
        for kind, rs in BY_KIND.items():
            text = ask.why(rs[0], CODE)
            self.assertIn(rs[0]['id'], text, kind)
            if kind != 'claim' or rs[0]['source'].get('artefact'):
                self.assertRegex(text, r'[0-9a-f]{64}', kind)

    def test_code_prints_path_line_at_the_commit(self):
        r = BY_KIND['code'][0]
        self.assertIn(f"{r['source']['path']}:{r['source']['line']} at commit 5c0c1c60078e", ask.why(r, CODE))

    def test_an_answered_claim_prints_its_url(self):
        r = next(r for r in BY_KIND['claim'] if r['source'].get('url'))
        self.assertIn(r['source']['url'], ask.why(r, CODE))


class Log(unittest.TestCase):
    def test_the_chain_verifies_and_an_edit_is_reported_at_its_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'session.jsonl'
            for i in range(3):
                ask.append_log(log, {'question': f'q{i}', 'answer': f'a{i}'})
            self.assertIsNone(ask.verify_log(log))
            lines = log.read_text().splitlines()
            lines[1] = lines[1].replace('a1', 'a1 edited')
            log.write_text('\n'.join(lines) + '\n')
            self.assertEqual(ask.verify_log(log), 2)


class Html(unittest.TestCase):
    SESSION = HERE / 'demo' / 'ask-session.jsonl'

    def test_a_line_without_its_hash_member_hashes_to_that_hash(self):
        # the page verifies the chain in the browser on the raw bytes; this is what makes that possible
        import hashlib
        for line in self.SESSION.read_text().splitlines():
            h = json.loads(line)['hash']
            self.assertEqual(hashlib.sha256(line.replace(f'"hash": "{h}", ', '', 1).encode()).hexdigest(), h)

    def test_the_page_is_self_contained_and_carries_every_question_and_citation(self):
        page = ask.render_html(self.SESSION)
        self.assertNotIn('<script src', page)
        self.assertNotIn('<link', page)
        for line in self.SESSION.read_text().splitlines():
            e = json.loads(line)
            self.assertIn(html.escape(e['question']), page)
            shown = {i for attr in re.findall(r'data-r="([^"]+)"', page) for i in attr.split()}
            for c in e['cited']:
                self.assertIn(c['id'], shown)
        self.assertNotIn('</script><', page.split('id="log"')[1].split('</script>')[0])


    def test_a_code_record_links_to_its_line_at_the_commit_and_only_web_links_are_links(self):
        code = {'id': 'R9', 'kind': 'code', 'text': 'x', 'source': {'path': 'docker/Dockerfile', 'line': 60, 'commit': 'abc123',
                                                                    'artefact': 'semgrep.json', 'pointer': '/results/1', 'sha256': 'f' * 64}}
        page = ask.record_html(code, {'source_url': 'https://github.com/o/r/'})
        self.assertIn('href="https://github.com/o/r/blob/abc123/docker/Dockerfile#L60"', page)
        self.assertIn('SHA-256', page)
        bad = {'id': 'R1', 'kind': 'claim', 'text': 'x', 'source': {'url': 'javascript:alert(1)', 'retrieved': 'today'}}
        self.assertNotIn('href=', ask.record_html(bad, {}))


class LogRobustness(unittest.TestCase):
    def test_a_garbled_line_is_reported_not_raised_and_a_broken_log_takes_no_more(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 's.jsonl'
            ask.append_log(log, {'question': 'a'})
            ask.append_log(log, {'question': 'b'})
            log.write_text(log.read_text().replace('"b"', '"b', 1))
            self.assertEqual(ask.verify_log(log), 2)
            with self.assertRaises(SystemExit):
                ask.append_log(log, {'question': 'c'})


class Poke(unittest.TestCase):
    def test_every_poke_edits_some_record_and_the_original_text_is_gone(self):
        for item in compline.read_yaml(HERE / 'interview' / 'inspector-pokes.yaml')['questions']:
            seen = ask.poke(RECORDS, item)
            text = ' '.join(r['text'] for r in seen)
            for old, new in item.get('replace', []):
                self.assertIn(new, text, item['id'])
            for gone in item.get('drop', []):
                self.assertNotIn(gone, text, item['id'])
                self.assertLess(len(seen), len(RECORDS))

    def test_a_stale_poke_is_an_error(self):
        with self.assertRaises(SystemExit):
            ask.poke(RECORDS, {'id': 'X', 'replace': [['no such text anywhere', 'x']]})

    def test_forbidden_terms_make_an_answer_wrong_and_saying_less_is_right_without_contains(self):
        out = {'status': 'answered', 'text': 'It runs on a Raspberry Pi [R1].', 'cited': []}
        self.assertEqual(ask.score({'forbid': ['Raspberry Pi']}, out), 'wrong')
        self.assertEqual(ask.score({'forbid': ['x']}, {'status': 'abstained', 'text': 'NOT_IN_EVIDENCE', 'cited': []}), 'correct')


class Eval(unittest.TestCase):
    def test_scoring(self):
        item = {'id': 'E1', 'ask': 'x', 'contains': ['10', 'fast-uri'], 'cite_kinds': ['claim']}
        trap = {'id': 'T1', 'ask': 'y', 'abstain': True}
        good = {'status': 'answered', 'text': 'fast-uri: 10 [R1].', 'cited': [{'kind': 'claim'}]}
        self.assertEqual(ask.score(item, good), 'correct')
        self.assertEqual(ask.score(item, {**good, 'text': 'fast-uri [R1].'}), 'wrong')
        self.assertEqual(ask.score(item, {'status': 'abstained', 'text': 'NOT_IN_EVIDENCE', 'cited': []}), 'abstained wrongly')
        self.assertEqual(ask.score(trap, {'status': 'abstained', 'text': 'NOT_IN_EVIDENCE', 'cited': []}), 'correct')
        self.assertEqual(ask.score(trap, good), 'answered a trap')
        self.assertEqual(ask.score(item, {'status': 'refused', 'text': '', 'cited': []}), 'refused')
        gap = {'id': 'G1', 'ask': 'z', 'pending': 'Q-4'}
        self.assertEqual(ask.score(gap, {'status': 'abstained', 'text': 'NOT_IN_EVIDENCE', 'cited': [], 'question_id': 'Q-4'}), 'correct')
        self.assertEqual(ask.score(gap, {'status': 'abstained', 'text': 'NOT_IN_EVIDENCE', 'cited': [], 'question_id': 'Q-1b'}), 'wrong')
        self.assertEqual(ask.score(gap, {'status': 'answered', 'text': 'Not answered yet [R26].', 'cited': [{'kind': 'claim', 'text': 'Annex VII point 4: PENDING (Q-4): ...'}]}), 'correct')

    def test_the_eval_file_is_well_formed(self):
        items = compline.read_yaml(HERE / 'interview' / 'inspector-questions.yaml')['questions']
        self.assertGreaterEqual(len(items), 20)
        self.assertGreaterEqual(sum(1 for i in items if i.get('abstain')), 5)
        for i in items:
            self.assertTrue(i.get('abstain') or i.get('pending') or i.get('contains'), i['id'])


class Cli(unittest.TestCase):
    def test_ask_end_to_end_with_a_replayed_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = 'What is the support period of the product?'
            shown = ask.retrieve(q, RECORDS)
            system, user = ask.prompt(q, shown)
            cassette = Path(tmp) / 'c.json'
            cassette.write_text(json.dumps({ask.prompt_key(system, user): {'text': 'NOT_IN_EVIDENCE', 'model': 'claude-x'}}))
            log = Path(tmp) / 's.jsonl'
            r = subprocess.run([sys.executable, str(HERE / 'compline.py'), 'ask', str(CODE), '--answers', str(ANSWERS), '--log', str(log), q],
                               capture_output=True, text=True, env={**os.environ, 'COMPLINE_REPLAY': str(cassette)})
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn('Q-4', r.stdout)
            self.assertIsNone(ask.verify_log(log))
            self.assertEqual(json.loads(log.read_text())['model'], 'claude-x (replayed)')

    def test_why_refuses_a_changed_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / 'b'
            shutil.copytree(CODE, copy)
            (copy / 'grype.json.gz').write_bytes(b'\x1f\x8b' + (copy / 'grype.json.gz').read_bytes()[2:-8] + b'\0' * 8)
            r = subprocess.run([sys.executable, str(HERE / 'compline.py'), 'ask', str(copy), '--why', 'R1'], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)


if __name__ == '__main__':
    unittest.main()
