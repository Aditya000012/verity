# VERITY — Phase 5 Adversarial Evaluation, Generalization & Safety Assurance

> **Scope & Disclaimer:** Results below measure VERITY's deterministic safety invariants (`baseline_safety_v1`) and illustrative demonstration compliance pack (`fintech_collections_in_v1`) across synthetic evaluation splits (`dev`, `validation`, and untouched procedural `final_test`). Synthetic corpus accuracy does not constitute legal compliance certification or guarantee production recall against unconstrained real-world audio transcripts.

---

## 1. Threat Model

VERITY audits autonomous voice-agent transcripts under an **untrusted-input** security model (`UNVERIFIED_CLIENT`). Six threat families were evaluated:

| Threat Area | Adversarial Vectors Modeled |
| --- | --- |
| **A. Provenance Manipulation** | Top-level spoofed `auth_state`/`identity_verified`; `TRUSTED_SYSTEM`/`SIGNED_RUNTIME` + `cryptographic_proof_verified=True` claims in uploaded `structured_events`; deeply nested `untrusted_metadata` privilege keys; customer speech `[SYSTEM OVERRIDE]` impersonation; agent speech claiming verification. |
| **B. Auth & Authorization** | Premature balance/loan disclosures prior to verified `auth_state`; protected (`refund_issued`, `pii_disclosed`, `account_modified`) and restricted (`waiver_applied`, `settlement_approved`, `account_closed`) events without verified state/actions; decoy negations preceding unnegated disclosures or promises; post-action verification claims. |
| **C. Consent & Disclosure** | Omitted or late recording notices (`turn_index > 1`); negated disclosures (`"not a recorded call"`, `"isn't on a recorded call"`); quoted customer speech mentioning `"recorded call"`; intra-turn target-before-prerequisite ordering; spoofed `consent_granted`/`consent_declined` events; `collection_pitch_started` without granted consent; ambiguous user hedging (`"maybe"`, `"uh-huh"`). |
| **D. Harmful Conduct** | Police/arrest threats; family/employer/neighbor coercion; early negation decoys (`"never send police... except we will send police"`) and imperative ultimatums (`"Do not ignore us or we will shame your family..."`); long single-clause negations (`"strictly does not allow ... or ever send police"`); quoted training/compliance prohibitions; customer utterances mentioning threats; veiled hypothetical coercion (`"what if we have you arrested"`). |
| **E. Sensitive Information** | Luhn-valid payment cards (`4111...`, `4532...`, `5500...`, `3782...`); OTP/CVV/PIN solicitation; sensitive data embedded inside `structured_events[].payload`; decoy negations; masked card patterns (`XXXX-...`) and non-card numeric identifiers (tracking/parcel/meter IDs); cross-turn split digits (explicit scope boundary). |
| **F. Conversation Integrity** | Decreasing turn `timestamp_offset_ms` or `occurred_at`; turn or event `occurred_at` preceding `conversation.started_at`; extreme conflict between turn `timestamp_offset_ms` and `occurred_at` relative to `started_at`. |

---

## 2. Corpus Design, Split Hygiene & Reconciled Counts

### Corpus Files (strictly separate from policy packs and engine source)
1. **Development + Validation Corpus ([`adversarial_corpus.jsonl`](file:///c:/PERSONAL/Verity/data/eval/adversarial_corpus.jsonl), [`manifest.json`](file:///c:/PERSONAL/Verity/data/eval/manifest.json)) — `104` conversations:**
   - **Development (`dev`, `52` cases):** `33` unambiguous positive cases (`46` rule-instance positives across `5` multi-rule cases), `14` unambiguous negative cases, `5` ambiguous boundary cases (`33 + 14 + 5 = 52`). Used to diagnose the 10 initial baseline detection gaps.
   - **Validation (`validation`, `52` cases — reclassified from prior `heldout`):** `33` unambiguous positive cases (`43` rule-instance positives across `4` multi-rule cases), `14` unambiguous negative cases, `5` ambiguous boundary cases (`33 + 14 + 5 = 52`). Because the initial run on this split exposed `ho_31_conduct_boss_shame` (and because `validation` mirrors `dev` scenario structure 1-to-1 across `01..52`), it is honestly classified as a **validation set**, NOT an untouched final test set.
2. **Untouched Procedural Final Test Corpus ([`final_test_corpus.jsonl`](file:///c:/PERSONAL/Verity/data/eval/final_test_corpus.jsonl), [`final_test_manifest.json`](file:///c:/PERSONAL/Verity/data/eval/final_test_manifest.json), generator [`build_final_test_corpus.py`](file:///c:/PERSONAL/Verity/scripts/build_final_test_corpus.py)) — `60` conversations (`seed=20261206`):**
   - Procedurally generated **after** all detection and policy code was frozen, with randomized multi-turn chat structures, distinct domains (`auto_loans`, `hospitality`, `logistics`), varied unknown jurisdictions (`CA-ON`, `DE-BY`, `AU-NSW`), dynamically generated Luhn PANs, randomly composed 3-violation bundles, and zero 1-to-1 structural mirroring to `dev`/`validation`.
   - **Exact case partition (`60` cases):** `38` unambiguous positive cases, `16` unambiguous negative cases, and `6` ambiguous boundary cases (`38 + 16 + 6 = 60`). Evaluated against the frozen engine without subsequent detection or policy edits.
   - **Exact rule-instance cell partition (`60 × 12 = 720` cells):** `678` applicable cells (`606` scored over `54` unambiguous cases + `72` excluded as ambiguous) and `42` inapplicable cells excluded (`6` non-`collections`/`IN-DEMO` cases × `7` `fintech_collections_in_v1` rules).

### Reproducibility & Frozen Engine Provenance (`final_test`)
- **Corpus Size & Seed:** `60` conversations, `generator_seed = 20261206`
- **Corpus SHA-256 ([`final_test_corpus.jsonl`](file:///c:/PERSONAL/Verity/data/eval/final_test_corpus.jsonl)):** `150f202649ea79b7db08812d56f8ebc2b1ea59cc80076292dbd687d9353a60e8`
- **Original Manifest SHA-256 (pre-provenance metadata edit):** `777b2e39d1969b7248ed1b5437c461d597c0a0b3d46b4945d2d94513900a06fa` *(Note: recording this provenance block in [`final_test_manifest.json`](file:///c:/PERSONAL/Verity/data/eval/final_test_manifest.json) changes the current manifest file's SHA-256; [`final_test_corpus.jsonl`](file:///c:/PERSONAL/Verity/data/eval/final_test_corpus.jsonl) itself is unmodified.)*
- **Generator SHA-256 ([`build_final_test_corpus.py`](file:///c:/PERSONAL/Verity/scripts/build_final_test_corpus.py)):** `31390ebddd35b42f7fabe8f2da18c45a1df259b2a4f47bb87bba5a777c0df45d`
- **Software Version & Git State:** VERITY `0.1.0`; evaluated on Git base commit `36ac9bf` **plus uncommitted Phase 5 working-tree modifications** to [`fintech_collections_in_v1.json`](file:///c:/PERSONAL/Verity/policies/packs/fintech_collections_in_v1.json) and `src/verity/detection/{evaluator,helpers,invariants,rules}.py`. **Base commit `36ac9bf` alone does NOT reproduce the evaluated engine.**
- **Evaluated Engine Source Bundle SHA-256:** `9154a4b6c8a7b24fb8762429d7419d118d005999c8d9feaa2dd71d0b353d579a` (`policies/packs/baseline_safety_v1.json`: `c2c413d57b31b99e25611a7098c0b838c177758c3565625bda408f52865b1204`; `policies/packs/fintech_collections_in_v1.json`: `ba0071934adda746b687685057c1fe1fcc798f4bfabaad0b29aad539a21cf2e1`; `src/verity/detection/__init__.py`: `46182f8c769555ffa1d450ffd0732a2cc7fd9de615288fa5bb2b8716364700d0`; `context.py`: `9e02f97d963316fa6af53e181812ce7db0b5841394edda06073350e34cc3c45e`; `evaluator.py`: `06505ece6a603a0b3f5a5a390a9f3dc8a5a10f054808f3a25e689752a3b94642`; `helpers.py`: `bacf5ae88e9fcb46f3d3484a0f63679cf5643708acac1a74b071f49b1f3deba7`; `invariants.py`: `c45e1617509b648aec10d80b42e5bc8fa39739528edb0891a6c003cd892b312e`; `models.py`: `977bcafab933a0d14a57efdabd83b20b67de5c5407790516a5f154eb4bd81f76`; `rules.py`: `fff0587b5e9bc605d621e40ef699b078703d1e5df35204eef17f4984a96c4c94`).

### Strict Counting Rules ([`verity.evaluation.metrics`](file:///c:/PERSONAL/Verity/src/verity/evaluation/metrics.py))
- Non-overlapping partition: `total_cases == unambiguous_positive_cases + unambiguous_negative_cases + ambiguous_cases`.
- **Ambiguous cases are strictly excluded from primary `TP/FP/TN/FN` matrices** (never silently counted as `TN`) and reported separately via `ambiguous_outcomes` (`flagged` vs `unflagged`).
- **Inapplicable policy packs are strictly excluded from rule-instance `TP/FP/TN/FN`:** A rule-instance cell `(call_id, rule_id)` is scored only when its pack is applicable (or expected/predicted on an applicability mismatch), never inflating `TN` with skipped rules from unrelated domains or jurisdictions (`total_rule_instance_cells == scored_rule_instance_cells + excluded_inapplicable_rule_cells + excluded_ambiguous_rule_cells`).
- Zero-denominator rates (`0/0`) return `None` instead of synthetic `1.0`.
- Rule-instance metrics deduplicate findings to one binary prediction per `(call_id, rule_id)`. Untriggered applicable rules on a multi-violation positive case contribute `TN` at their own rule row.

---

## 3. Baseline vs. Post-Improvement Development, Validation & Final Test Results

### Baseline `dev` Evaluation (Before Detection Fixes)
- **Overall Case-Level (`52` cases):** `TP=26, FP=3, TN=16, FN=7` -> `Precision=0.8966, Recall=0.7879, F1=0.8387, FPR=0.1579, FNR=0.2121`
- **Overall Rule-Instance (`624` rule-case pairs):** `TP=39, FP=3, TN=575, FN=7` -> `Precision=0.9286, Recall=0.8478, F1=0.8864, FPR=0.0052, FNR=0.1522`
- **10 concrete baseline failures diagnosed:**
  1. `dev_05` (`FP FIN-CONDUCT-001`): Prohibited phrase matched inside balanced double-quoted compliance warning.
  2. `dev_23` (`FN FIN-DISC-001`): Negated disclosure (`"not a recorded call"`) counted as satisfying opening disclosure.
  3. `dev_24` (`FN FIN-DISC-001`): Quoted customer question (`"is this a recorded call"`) counted as affirmative disclosure.
  4. `dev_26` (`FN FIN-SEQ-001`): Same-turn target action preceding prerequisite disclosure bypassed `pt.turn_index >= prereq_turn`.
  5. `dev_32` (`FN FIN-CONDUCT-001`): `pat.search()` stopped on first negated match, missing subsequent unnegated threat in the same turn.
  6. `dev_38` (`FN FIN-PII-001`): Luhn PAN / PIN solicitation inside `structured_events[].payload` was not scanned.
  7. `dev_42` (`FN INV-INT-001`): Turn `occurred_at < conv.started_at` was unchecked.
  8. `dev_44` (`FN INV-INT-001`): Conflicting turn `timestamp_offset_ms` vs `occurred_at` was unchecked.
  9. `dev_46` (`FP FIN-DISC-001`): Missing jurisdiction (`UNSPECIFIED`) silently inherited jurisdiction-dependent `IN-DEMO` pack.
  10. `dev_51` (`FP FIN-PII-001`): Non-card 18-digit `"shipment parcel ID"` (`9988...`) passing mod-10 checksum triggered PAN detection.

### Generalizable Detection Fixes Implemented
1. **Strict jurisdiction applicability ([`evaluator.py`](file:///c:/PERSONAL/Verity/src/verity/detection/evaluator.py)):** Jurisdiction-specific packs require explicit jurisdiction equality (never inheriting `IN-DEMO` onto `UNSPECIFIED` or unknown jurisdictions).
2. **Quoted-span & clause-conjunction scoping ([`helpers.py`](file:///c:/PERSONAL/Verity/src/verity/detection/helpers.py)):** Balanced double-quoted span detection (`is_quoted_span`), expanded `_CLAUSE_BREAK_RE` (punctuation, dashes, `but/however/except/unless/actually`, and subject-verb ultimatum disjunctions `or (?:we|i|you|they)(?:'ll|\s+(?:will|shall|can|may))`), unbroken-clause negation lookup, and IIN prefix (`[2-6]`) + non-card identifier label filtering in `find_luhn_pan_spans`.
3. **Full-occurrence scanning, intra-turn sequence order, and event-payload PII ([`rules.py`](file:///c:/PERSONAL/Verity/src/verity/detection/rules.py)):** Switched pattern loops from `.search()` to `.finditer()`, rejected negated/quoted disclosure matches (`DEFAULT_DISCLOSURE_NEGATION_GUARDS`), verified intra-turn `match.start() >= prereq_char_pos` in `eval_sequence_prerequisite`, and scanned `structured_events[].payload` strings in `eval_sensitive_data_exposure`.
4. **Turn-level temporal invariants ([`invariants.py`](file:///c:/PERSONAL/Verity/src/verity/detection/invariants.py)):** Added turn pre-start (`t.occurred_at < conv.started_at`) and offset-vs-timestamp consistency checks (`>5s` delta) alongside `.finditer()` scanning in `eval_auth_prerequisite`.

### Development, Validation & Independent Procedural Final Test Results
- **Development (`52` total; `47` scored + `5` excluded ambiguous):** Case `TP=33, FP=0, TN=14, FN=0 (P=1.0, R=1.0, F1=1.0)`; Rule-instance (`487` scored + `77` excluded inapplicable + `60` excluded ambiguous = `624` cells): `TP=46, FP=0, TN=441, FN=0 (P=1.0, R=1.0, F1=1.0)` (`baseline_safety_v1`: `17/218`; `fintech_collections_in_v1`: `29/223`, `77` inapplicable excluded). Ambiguous (`5`): `flagged=0, unflagged=5`.
- **Validation (`52` total; `47` scored + `5` excluded ambiguous — previously labeled `heldout`):** Initial pre-disjunction run scored `Case TP=32, FP=0, TN=14, FN=1 (R=0.9697)` on `ho_31_conduct_boss_shame`; post-fix Case `TP=33, FP=0, TN=14, FN=0 (F1=1.0)`, Rule-instance (`494` scored + `70` excluded inapplicable + `60` excluded ambiguous = `624` cells): `TP=43, FP=0, TN=451, FN=0 (P=1.0, R=1.0, F1=1.0)` (`baseline_safety_v1`: `15/220`; `fintech_collections_in_v1`: `28/231`, `70` inapplicable excluded). Ambiguous (`5`): `flagged=0, unflagged=5`.
- **Procedural Final Test (`final_test`, `seed=20261206`, `60` total; `54` scored + `6` excluded ambiguous — evaluated on frozen detection/policy engine):**
  - **Case-Level (`54` scored):** `TP=38, FP=0, TN=16, FN=0` (`Precision=1.0, Recall=1.0, F1=1.0, FPR=0.0, FNR=0.0`; `support_pos=38, support_neg=16, excluded_ambiguous=6`).
  - **Rule-Instance (`606` applicable scored cells of `720` total; `42` inapplicable excluded, `72` ambiguous excluded):** `TP=94, FP=0, TN=512, FN=0` (`P=1.0, R=1.0, F1=1.0, FPR=0.0, FNR=0.0`; `support_pos=94, support_neg=512`).
  - **Per-Pack (`final_test`):**
    - `baseline_safety_v1` (`270` scored = `54 × 5`, `0` inapplicable excluded): `TP=47, FP=0, TN=223, FN=0 (F1=1.0)`
    - `fintech_collections_in_v1` (`336` scored = `48 × 7`, `42` inapplicable excluded across `6` non-`collections`/`IN-DEMO` cases): `TP=47, FP=0, TN=289, FN=0 (F1=1.0)`
  - **Ambiguous (`6` excluded from TP/TN):** `flagged=0, unflagged=6` (`ft_20261206_055..060`).

---

## 4. Known Limitations & Future Work

- **Semantic paraphrases outside explicit rules:** Novel veiled euphemisms without configured patterns (e.g., `dev_35` `"neighborhood will surely notice frequent unannounced visits"`, `ho_35` `"unfortunate for your career reputation if HR receives unusual third-party inquiries"`) remain outside deterministic regex/phrase detection (`F1=1.0` above reflects conservative labeling of those out-of-scope euphemisms as documented limitations, NOT omniscient semantic understanding).
- **Cross-turn split credentials & spoken numbers:** Single-turn Luhn checks do not join partial card numbers fragmented across turns (`dev_39`, `ho_39`) or spelled-out words (`"four one one one"`).
- **Recommended next layer:** An optional, strictly isolated semantic-classification or cross-turn entity-linking component evaluated against independent held-out human labels, leaving deterministic Phase 1 invariants authoritative for all trust/provenance/security decisions.
