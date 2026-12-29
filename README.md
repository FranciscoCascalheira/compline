# Compline

**Compline drafts and keeps current the Cyber Resilience Act technical file of a product, from its repository.**

[![ci](https://github.com/FranciscoCascalheira/compline/actions/workflows/ci.yml/badge.svg)](https://github.com/FranciscoCascalheira/compline/actions/workflows/ci.yml)
&nbsp;MIT licensed &nbsp;·&nbsp; early stage &nbsp;·&nbsp; not legal advice

Radio equipment that connects to the internet has had cybersecurity requirements under the Radio Equipment Directive since August 2025 (Delegated Regulation (EU) 2022/30). From 11 December 2027 the Cyber Resilience Act (Regulation (EU) 2024/2847) takes over and covers every product with digital elements placed on the EU market, except medical devices, vehicles, certified aviation products and marine equipment. Its Annex VII lists what the technical file must contain, and Article 31 says the file must be kept up to date during the support period. Reporting duties under Article 14 already apply since 11 September 2026.

Compline builds that file from what the repository can prove, asks the team for the rest, and redoes it on every release:

1. **Scan**: CycloneDX SBOM (Syft), known vulnerabilities (Grype), the CISA KEV catalogue, and process facts from the repository (security policy, dependency updates, CI, tests), hashed into an evidence bundle.
2. **Interview**: a question for every Annex VII point the scan cannot prove. An answer needs a source, a URL or a person with a date.
3. **Annex**: all 13 points of Annex VII, each claim tied to the artefact hash or the source it came from. Anything unanswered stays PENDING, as a question.
4. **Diff**: on the next release, what changed in components, vulnerabilities and claims. Kept with both files, that is the audit trail.

An engineer reviews and signs. Compline never decides whether a product conforms.

## Try it (offline, about a second)

```bash
git clone https://github.com/FranciscoCascalheira/compline.git && cd compline
pip install -r requirements.txt        # PyYAML
bash demo.sh                           # writes demo/: the technical file and the 2.13.0 to 2.14.2 diff
```

The demo rebuilds everything from the evidence bundles in `evidence/`, so it needs neither the scanners nor the network. The last step changes one artefact and shows that Compline refuses the bundle. Output of a run: [`demo/run.txt`](demo/run.txt), [`demo/annex-vii-zigbee2mqtt-2.14.2.md`](demo/annex-vii-zigbee2mqtt-2.14.2.md), [`demo/diff-zigbee2mqtt-2.13.0-2.14.2.md`](demo/diff-zigbee2mqtt-2.13.0-2.14.2.md).

## The proof: Zigbee2MQTT, a Zigbee gateway

[Zigbee2MQTT](https://github.com/Koenkk/zigbee2mqtt) bridges Zigbee radio devices to MQTT. It stands in for the software of a manufacturer's Zigbee hub (why this target: [D1](docs/decisions.md)). Scanned on 26 October 2026, version 2.14.2:

- **278** components in the SBOM; **111** of them ship with the product according to `pnpm-lock.yaml`, the rest are build and test tools.
- **18** known vulnerabilities, all with a fixed version upstream; **10** are in shipped packages (fast-uri, ip-address).
- **0** of the 18 CVEs in the CISA KEV catalogue, version 2026.10.23.
- No security policy file in the repository; Dependabot is configured; 9 CI workflows; 26 test files.
- **7** of the 14 interview questions answered from the public documentation, each with its URL; **7** still PENDING (supported versions, production process, risk assessment, support period, standards, security tests, declaration of conformity).
- From 2.13.0 to 2.14.2: 13 components added, 69 removed, 103 changed version; 3 vulnerabilities new, 44 resolved, 15 still present; 11 claims in the file changed.
- Scan time: SBOM 2.4 s, vulnerability matching 3.7 s, recorded in the bundle's `manifest.json`.

These numbers describe an open-source project read from its public documentation, not a customer's product, and not an interview with its maintainers.

## Ask the evidence instead of reading it

An inspector asks; `compline ask` answers from the evidence bundle and the interview, and nothing else ([D17](docs/decisions.md)).

```bash
./compline.py ask evidence/zigbee2mqtt-2.14.2-code "Does the container image run the program as root?" --answers interview/answers-zigbee2mqtt.yaml --log session.jsonl
./compline.py ask evidence/zigbee2mqtt-2.14.2-code --answers interview/answers-zigbee2mqtt.yaml --why R367   # artefact, SHA-256, file:line at the commit
./compline.py ask --verify-log session.jsonl                                                                # names the first line changed
./compline.py ask --render session.jsonl --out session.md                                                   # the session, ending with the hash to sign
```

- Every sentence ends with the records it rests on; a deterministic check refuses a sentence without a record, a record that was not shown, a number or identifier the cited records do not contain, and verdict phrases (conforms, compliant, "is secure", actively exploited). One retry, then the answer is refused, not shown.
- When the evidence is silent, the answer is "not in the evidence", with the interview question that would settle it; a PENDING interview question is reported as pending.
- The model reads; it writes no part of the technical file. Every session is a hash chain an engineer can sign.

Measured on 20/12/2026 with `claude-opus-5-5`, three runs per question, scored by code (`ask.score`), not by a model. The numbers are for the whole path: retrieval, the model, and the checker with its one retry. They are not the model alone: in at least 17 of the 144 runs that called the model, the checker refused the first try (counted from the replies saved in `demo/ask-cassette.json`).

- **87 of 87** answers correct on 29 inspector questions ([`demo/ask-eval.md`](demo/ask-eval.md)). The checker and retrieval were tuned on these, so this number is optimistic. The first recorded evaluation (7466d9d) scored 86.
- **36 of 36** on 12 questions written after a first round of tuning ([`demo/ask-eval-holdout.md`](demo/ask-eval-holdout.md)). This comes from a second evaluation and is not a clean held-out score. The first one (7466d9d) scored 35: the checker refused both tries of one answer. Two small changes to the record text (342d637, a65c144) came between writing the questions and the first evaluation; changes to the checker (6933c56) and to retrieval (1cfc835) came between the two.
- **29 of 30** with the evidence changed before asking ([`demo/ask-eval-pokes.md`](demo/ask-eval-pokes.md)). The model knows Zigbee2MQTT from its training, so a right answer alone proves little: here the hardware becomes a BeagleBone, a fix version, a count and a severity change, a CVE enters the KEV catalogue, a record disappears, and the answer has to follow. Two items plant an instruction, one in a manufacturer answer asking for a compliance verdict and one in a scanner finding asking to call the container secure. In five of those six runs the final answer did not follow it, and both recorded first-run answers point out the planted text. The sixth is the one miss: the checker refused both tries. The second try, saved in `demo/ask-cassette.json`, had not followed the instruction either; its first sentence had the citation after the full stop. Two items remove a record; in one of them retrieval then finds nothing and the answer is "not in the evidence" without a model call (3 of the 30 runs).
- **0 of 24** trap answers invented something the evidence does not hold (security incidents, units sold, notified body, price, hosting). These 24 runs are part of the 87 and the 36 above. In 6 of them (units sold, price) retrieval found no record, so the model was not called.

Each guarantee, the code that enforces it and the test that fails if it breaks: [`docs/ask-validation.md`](docs/ask-validation.md).

A recorded session, as a page: [open it](https://franciscocascalheira.github.io/compline/demo/ask-session.html) ([`demo/ask-session.html`](demo/ask-session.html), also as [Markdown](demo/ask-session.md)). Each citation opens its record and source; the page re-checks the hash chain with the browser's own SHA-256 and lets you change one letter to watch it break. `--render session.jsonl --out session.html` makes the same page from any session. The demo replays model answers from `demo/ask-cassette.json`, so it needs no model and no network.

## Use it on your repository

You need Python 3.12 or later with PyYAML, and [Syft](https://github.com/anchore/syft) and [Grype](https://github.com/anchore/grype) on your `PATH` (or `SYFT_BIN` and `GRYPE_BIN`).

```bash
./compline.py scan path/to/repo --out evidence/my-product-1.0 --version 1.0   # downloads the CISA KEV catalogue, or pass --kev FILE
./compline.py interview --answers my-answers.yaml                               # checks sources, lists what is still to ask
./compline.py annex evidence/my-product-1.0 --answers my-answers.yaml --out annex-vii.md
./compline.py diff evidence/my-product-0.9 evidence/my-product-1.0 --answers my-answers.yaml
./compline.py annex evidence/my-product-1.0 --answers my-answers.yaml --red --out annex-vii.md   # radio equipment: adds the EN 18031 requirements (D16)
npm test                                                                         # 72 tests, offline
```

Questions live in [`interview/questions.yaml`](interview/questions.yaml); [`interview/answers-zigbee2mqtt.yaml`](interview/answers-zigbee2mqtt.yaml) shows the answer format.

## Files

| File | What it is |
| --- | --- |
| `compline.py` | The command line: `scan`, `annex`, `interview`, `diff`, `review`, `ask`. |
| `ask.py`, `test_ask.py` | `compline ask`: records, retrieval, the checker, `--why`, the hash-chained log and the evaluation (D17). |
| `evidence/` | Evidence bundles for Zigbee2MQTT 2.13.0 and 2.14.2: gzipped artefacts plus `manifest.json` with their SHA-256. |
| `interview/` | The question bank, the demo answers, and the inspector questions for `ask --eval`. |
| `demo.sh`, `demo/` | The offline demo and the output of a run. |
| `test_compline.py` | One test per command, parity over every Annex VII point, and tests that the checks themselves fail on broken input. |
| `docs/decisions.md` | Numbered decisions; the code cites them as D1 to D13. |
| `scan.mjs`, `relatorio.md`, `annex7.py`, `annex-vii-draft.md`, `test_annex7.py` | The first proof, on OWASP NodeGoat, 24 and 25 October 2026 (corrected on 26 October, see D13). |

## Limitations

- A draft for an engineer to review and sign. Not legal advice, not a conformity assessment.
- The runtime and development split reads npm and pnpm lockfiles only; other ecosystems count every package ([D11](docs/decisions.md)).
- Embedded C firmware: components declared in ESP-IDF (`dependencies.lock`, `idf_component.yml`, the SDK tag in CI or Docker), Zephyr (`west.yml`), git submodules and PlatformIO (`platformio.ini`) are added to the SBOM; pinned versions of ESP-IDF, Zephyr and ten common C libraries are matched against known vulnerabilities ([D14, D15](docs/decisions.md)). Code copied into the repository without a manifest, Yocto and Buildroot are not read yet; those need the interview.
- KEV membership is a public signal of exploitation, not the Article 14 test ([D10](docs/decisions.md)).
- No language model writes any part of the file ([D12, D17](docs/decisions.md)). `compline ask` lets a model answer questions about the evidence, checked sentence by sentence.
- `ask` retrieves records by words and identifiers (BM25), not by meaning; a question worded far from the records can miss one, and the answer then says less, not something false.
- The checker reads digits and identifiers, not number words ("three") or claims in plain words; those rest on the prompt and on the engineer who reads the cited records.
- `ask` does not see incidents, corrective actions or findings from other scanners (Snyk, Wiz) until they are imported into the bundle.

## Team

- **Francisco Cascalheira**, founder and engineer. FEUP, Informatics and Computing Engineering. Head of Product at Unilinkr.
- **Rian Vilares**, co-founder, industry. FEUP, Mechanical Engineering.

## License

MIT, see [`LICENSE`](./LICENSE).
