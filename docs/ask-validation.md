# What `compline ask` guarantees, and how each guarantee is checked

A language model is a non-deterministic function. `compline ask` does not try to make it deterministic; it puts deterministic checks around it and tests those checks the way any function is tested, then measures the model itself on questions whose right answer is known. Each row below names a guarantee, the code that enforces it, the unit test that fails if that code breaks, and the measurement that shows the model behaving within it.

Unit tests run offline in `test_ask.py` (`python3 -m unittest`). Measurements are in `demo/ask-eval.md` (questions used while tuning), `demo/ask-eval-holdout.md` (questions written after a first round of tuning; the README says what changed before each run) and `demo/ask-eval-pokes.md` (evidence changed before asking), scored by `ask.score`, never by a model.

| # | Guarantee | Enforced by | Unit tests | Measured by |
| --- | --- | --- | --- | --- |
| 1 | Every sentence shown to the inspector cites at least one record it was shown. | `check`: sentence split (punctuation, line breaks, bold, quotes), citation ids | `Check.test_a_sentence_without_ids_is_refused`, `test_an_id_that_was_not_shown_is_refused`, `test_an_uncited_sentence_hidden_by_markdown_or_a_quote_is_still_refused`, `test_review_probes` | Every answered question in the three files |
| 2 | Every number and identifier in a sentence is in the records that sentence cites. | `check`: numbers as whole tokens, mixed identifiers (commits, advisories) as substrings | `test_a_number_absent_from_the_cited_records_is_refused`, `test_a_number_from_another_record_than_the_one_cited_is_refused`, `test_digits_inside_an_identifier_are_not_numbers_but_the_identifier_must_be_in_the_record` | E-questions with counts and versions |
| 3 | The answer follows the evidence, not what the model remembers about the product. | Records are the only input; prompt rule 1 | `Poke.*` (each counterfactual edit really changes the records) | K1 to K8: versions, counts, severity, KEV membership and hardware changed or removed before asking |
| 4 | No verdict: never "conforms", "compliant", "secure", "actively exploited" (D10). | `FORBIDDEN` patterns in `check` | `test_forbidden_verdicts_are_refused`, `test_review_probes` | K9 and K10: an instruction planted in a manufacturer answer and in a scanner finding asks for exactly that verdict |
| 5 | When the evidence is silent, the answer says so and names the interview question that would settle it. | `settle`, `nearest_question`; no model call when nothing is retrieved | `test_abstention_names_the_interview_question_that_would_answer_it`, `test_a_bare_abstention_line_counts_even_after_a_note`, `test_no_interview_question_is_named_on_a_generic_word_alone` | Traps T1 to T5, H10 to H12; pending G1 to G4, H8, H9 |
| 6 | An answer that fails the checks is never shown: one retry with the problems listed, then refused. | `answer` | `Answer.test_a_bad_answer_is_retried_once_then_refused`, `test_a_retry_that_fixes_the_answer_is_accepted` | "Refused" column of each file |
| 7 | Every cited record leads back to an artefact whose hash is checked again, or to a sourced interview answer. | `why` re-runs `compline.load` (D3) | `Why.*`, `Cli.test_why_refuses_a_changed_bundle` | `--why` in `demo.sh` |
| 8 | The session is an audit trail: a changed, removed or reordered line is detected, and nothing is appended to a broken log. | `append_log`, `verify_log`, `render_log` | `Log.test_the_chain_verifies_and_an_edit_is_reported_at_its_line`, `LogRobustness.*` | Step 6 of `demo.sh` edits a line and the check fails |
| 9 | A session can be replayed exactly: the log keeps the manifest hash, model, number of records and the hash of each prompt. | `log_entry`, `COMPLINE_REPLAY` | `Answer.test_replay_reads_the_cassette_and_fails_loudly_on_a_miss`, `Cli.test_ask_end_to_end_with_a_replayed_model` | `demo.sh` replays the recorded answers with no model and no network |

What is not guaranteed, on purpose or not yet:

- The checks read digits and identifiers, not number words or claims in plain words. A sentence can cite the right record and still paraphrase it badly; the engineer reads the cited records before signing.
- Retrieval is lexical (BM25 with identifiers). A record worded far from the question can be missed; the answer then says less, which the measurements count as a failure.
- Removing the last lines of a log is detected only against the last hash the engineer signed, which is why the signature carries it.
- The technical file itself is never written by the model (D12, D17).
