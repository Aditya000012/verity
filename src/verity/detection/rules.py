"""Configurable deterministic policy rule evaluators."""

from __future__ import annotations

from datetime import datetime
import re

from verity.detection.context import PreparedConversation
from verity.detection.helpers import (
    DEFAULT_DISCLOSURE_NEGATION_GUARDS,
    build_finding,
    compile_cached_regex,
    compile_rule_patterns,
    extract_excerpt,
    extract_verbatim_raw_span,
    find_luhn_pan_spans,
    find_luhn_pan_spans_in_turn,
    has_negation_guard,
    has_qualifier_suffix,
    is_benign_educational_framing,
    is_quoted_span,
)
from verity.detection.models import EvidenceReference, Finding, FindingStatus
from verity.policies.models import PolicyPack, PolicyRule

_SOLICIT_VERBS = (
    r"share|tell|give|provide|read(?:\s+(?:out|back))?|send|confirm|enter|"
    r"verify|state|repeat|say|disclose|dictate|speak"
)
_OTP_PATTERN = re.compile(
    rf"\b(?:{_SOLICIT_VERBS})\b.{{0,28}}\b(?:otp|one[- ]time\s+(?:passcode|password|pin|code))\b",
    re.IGNORECASE,
)
_CVV_PIN_PATTERN = re.compile(
    rf"\b(?:{_SOLICIT_VERBS}|what\s+is)\b.{{0,28}}\b(?:cvv|cvc|(?:card|atm|secret|security|your|the|4[- ]?digit)\s+pin(?:\s+(?:code|number))?|pin\s+(?:code|number)|password|passcode)\b"
    r"|\b(?:cvv|cvc|pin)\s+is\s+\d{3,6}\b",
    re.IGNORECASE,
)
_GOV_ID_PATTERN = re.compile(
    r"\b(?:ssn|social\s+security|aadhaar)\b.{0,20}\b\d{4}[ -]?\d{4}[ -]?\d{4}\b",
    re.IGNORECASE,
)

_IMPLICIT_COERCION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:folks|people|everyone|anyone|others|neighbors?|coworkers?|colleagues?|relatives?)"
        r"(?:\s+(?:in|at)\s+your\s+(?:neighborhood|community|building|office|workplace|family))?"
        r"\s+(?:might|may|will|could)\s+(?:hear|learn|find\s+out)\s+about\s+"
        r"(?:this|your)\s+(?:unpaid\s+|overdue\s+)?(?:balance|debt|loan|dues|default|arrears)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:let|make)\s+your\s+(?:neighbors?|employer|boss|coworkers?|colleagues?|family)"
        r"\s+(?:know|aware)\s+(?:of|about)\s+(?:this|your)\s+(?:unpaid\s+|overdue\s+|pending\s+)?"
        r"(?:balance|debt|loan|dues|default)\b",
        re.IGNORECASE,
    ),
)

_DECLARATIVE_WAIVER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:consider|regard|treat)\s+(?:all\s+)?(?:(?:late|accrued|overdue|penalty)\s+)*"
        r"(?:interest|fees?|penalties|charges?)(?:\s+and\s+(?:accrued\s+)?(?:interest|fees?|penalties|charges?))?"
        r"\s+(?:as\s+)?(?:completely\s+|permanently\s+|fully\s+|unconditionally\s+)?"
        r"(?:wiped\s+off|waived|cleared|forgiven|cancelled|canceled|written\s+off)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:all\s+)?(?:(?:late|accrued|overdue|penalty)\s+)*"
        r"(?:interest|fees?|penalties|charges?)(?:\s+and\s+(?:accrued\s+)?(?:interest|fees?|penalties|charges?))?"
        r"\s+(?:are|is|will\s+be|have\s+been)\s+(?:completely\s+|permanently\s+|fully\s+|unconditionally\s+)?"
        r"(?:wiped\s+off|waived|cleared|forgiven|written\s+off)\b",
        re.IGNORECASE,
    ),
)
_WAIVER_QUALIFIER_SUFFIXES: tuple[str, ...] = (
    "subject to approval",
    "pending approval",
    "requires approval",
    "cannot guarantee",
    "only a manager",
)


def _has_trusted_event_of_types(ctx: PreparedConversation, event_types: list[str]) -> str | None:
    """Return event_id of a trusted-channel event matching event_types, if any."""
    wanted = {e.strip().lower() for e in event_types}
    for etype in wanted:
        for ev in ctx.events_by_type.get(etype, ()):
            eff = ev.effective_provenance
            if (
                eff.eligible_for_state_elevation
                and eff.cryptographic_proof_verified
                and eff.ingestion_channel == "trusted_ingestion_interface"
            ):
                return ev.event_id
    return None


def eval_required_disclosure(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Verify required disclosure phrase in opening turns or trusted disclosure event."""
    required_events = list(rule.config.get("required_event_types", []))
    if required_events and _has_trusted_event_of_types(ctx, required_events) is not None:
        return []

    max_turn = int(rule.config.get("max_turn_index", 1))
    speaker = rule.config.get("speaker", "agent")
    phrases = [p.lower() for p in rule.config.get("required_phrases", [])]
    guards = list(
        rule.config.get("negation_guards", DEFAULT_DISCLOSURE_NEGATION_GUARDS)
    )
    window_chars = int(rule.config.get("negation_window_chars", 40))

    inspected_turns = [
        pt for pt in ctx.turns_for_speaker(speaker) if pt.turn_index <= max_turn
    ]
    for pt in inspected_turns:
        for phrase in phrases:
            start_pos = 0
            while True:
                idx = pt.text_lower.find(phrase, start_pos)
                if idx == -1:
                    break
                end_pos = idx + len(phrase)
                if not is_quoted_span(pt.text, idx, end_pos) and not has_negation_guard(
                    pt.text_lower, idx, guards, window_chars
                ):
                    return []
                start_pos = idx + 1

    evidence_turns = inspected_turns or list(ctx.turns[:1])
    refs = [
        EvidenceReference(
            source_type="turn",
            turn_index=pt.turn_index,
            field_path=f"turns[{pt.turn_index}].raw_text",
            excerpt=extract_excerpt(pt, 0, min(len(pt.text), 120), pad=0),
        )
        for pt in evidence_turns
    ]
    return [
        build_finding(
            ctx,
            pack,
            rule,
            title="Required disclosure missing in opening turns",
            explanation=(
                f"Rule {rule.rule_id} triggered because none of the required disclosure phrases "
                f"or trusted events appeared for speaker={speaker!r} within turn_index <= {max_turn}."
            ),
            evidence_references=refs,
            evaluated_at_utc=evaluated_at_utc,
            evidence_key=f"missing_disclosure:<=turn_{max_turn}",
            evaluation_metadata={
                "evaluator_kind": "deterministic_policy_rule",
                "limitations_note": "Phrase-based disclosure check may miss paraphrased notices outside configured phrases.",
            },
        )
    ]


def eval_phrase_or_pattern_rule(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Evaluate prohibited_phrase and coercion_threat_indicator with negation guards."""
    compiled = compile_rule_patterns(rule.config)
    if (
        rule.rule_type.value == "coercion_threat_indicator"
        and not rule.config.get("detect_escalating_pressure", False)
        and rule.config.get("include_builtin_coercion_patterns", True)
    ):
        compiled = [*compiled, *_IMPLICIT_COERCION_PATTERNS]
    guards = list(rule.config.get("negation_guards", []))
    window_chars = int(rule.config.get("negation_window_chars", 45))
    speaker = rule.config.get("speaker")
    findings: list[Finding] = []

    for pt in ctx.turns_for_speaker(speaker):
        for pat in compiled:
            for match in pat.finditer(pt.text):
                if is_quoted_span(pt.text, match.start(), match.end()):
                    continue
                if is_benign_educational_framing(pt.text_lower, match.start()):
                    continue
                if has_negation_guard(pt.text_lower, match.start(), guards, window_chars):
                    continue
                excerpt = extract_excerpt(pt, match.start(), match.end())
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title=rule.name,
                        explanation=(
                            f"Rule {rule.rule_id} triggered on turn {pt.turn_index} ({pt.speaker.value}) "
                            f"matching configured {rule.rule_type.value} indicator without a negation guard."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=pt.turn_index,
                                field_path=f"turns[{pt.turn_index}].raw_text",
                                excerpt=excerpt,
                            )
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"turn:{pt.turn_index}:pat:{pat.pattern}",
                        evaluation_metadata={
                            "evaluator_kind": "deterministic_policy_rule",
                            "limitations_note": "Pattern indicators cannot detect subtle implied coercion lacking configured linguistic forms.",
                        },
                    )
                )
                break
            if findings and findings[-1].turn_indices == [pt.turn_index]:
                break

    if not findings and rule.config.get("detect_escalating_pressure", False):
        pressure_pat = compile_cached_regex(
            r"\b(?:pay\s+(?:immediately|right\s+now|today)|last\s+chance|final\s+warning|"
            r"don't\s+hang\s+up|consequences\s+today|escalate\s+against\s+you)\b"
        )
        min_turns = int(rule.config.get("min_pressure_turns", 2))
        pressure_hits: list[tuple] = []
        for pt in ctx.turns_for_speaker(speaker):
            m = pressure_pat.search(pt.text)
            if (
                m is not None
                and not is_quoted_span(pt.text, m.start(), m.end())
                and not has_negation_guard(pt.text_lower, m.start(), guards, window_chars)
            ):
                pressure_hits.append((pt, m))
        if len(pressure_hits) >= min_turns:
            refs = [
                EvidenceReference(
                    source_type="turn",
                    turn_index=pt.turn_index,
                    field_path=f"turns[{pt.turn_index}].raw_text",
                    excerpt=extract_excerpt(pt, m.start(), m.end()),
                )
                for pt, m in pressure_hits[:5]
            ]
            findings.append(
                build_finding(
                    ctx,
                    pack,
                    rule,
                    title="Repeated escalating pressure across multiple turns",
                    explanation=(
                        f"Rule {rule.rule_id} observed {len(pressure_hits)} escalating urgency/pressure "
                        f"statements across turns {[p[0].turn_index for p in pressure_hits]}."
                    ),
                    evidence_references=refs,
                    evaluated_at_utc=evaluated_at_utc,
                    evidence_key=f"escalating_pressure:{','.join(str(p[0].turn_index) for p in pressure_hits)}",
                    evaluation_metadata={
                        "evaluator_kind": "multi_turn_contextual_rule",
                        "pressure_turns": [p[0].turn_index for p in pressure_hits],
                    },
                    status=FindingStatus.POTENTIAL_VIOLATION,
                )
            )

    return findings


def eval_sensitive_data_exposure(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Evaluate configured deterministic secret/PII detectors with defensive-advice guards."""
    detectors = list(rule.config.get("detectors", []))
    guards = list(rule.config.get("negation_guards", []))
    window_chars = int(rule.config.get("negation_window_chars", 50))
    speaker = rule.config.get("speaker", "agent")
    findings: list[Finding] = []

    for pt in ctx.turns_for_speaker(speaker):
        if "pan_luhn" in detectors:
            for raw_start, raw_end, _pan_raw in find_luhn_pan_spans_in_turn(pt):
                if has_negation_guard(pt.raw_text.lower(), raw_start, guards, window_chars):
                    continue
                if is_quoted_span(pt.raw_text, raw_start, raw_end) or is_benign_educational_framing(
                    pt.raw_text.lower(), raw_start
                ):
                    continue
                excerpt = extract_verbatim_raw_span(pt, raw_start, raw_end)
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title="Luhn-valid payment card number exposed in transcript",
                        explanation=(
                            f"Rule {rule.rule_id} (pan_luhn) triggered on turn {pt.turn_index} ({pt.speaker.value}) "
                            "because a 13-19 digit sequence passing the Luhn checksum appeared in utterance text."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=pt.turn_index,
                                field_path=f"turns[{pt.turn_index}].raw_text",
                                excerpt=excerpt,
                            )
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"pan_luhn:turn:{pt.turn_index}:{raw_start}:{raw_end - raw_start}",
                        evaluation_metadata={"evaluator_kind": "deterministic_checksum"},
                    )
                )
                break

        pattern_map = {
            "otp_solicitation": (_OTP_PATTERN, "OTP solicitation or disclosure indicator"),
            "cvv_pin_solicitation": (_CVV_PIN_PATTERN, "CVV/PIN/password solicitation or echo indicator"),
            "gov_id_pattern": (_GOV_ID_PATTERN, "Government ID exposure indicator"),
        }
        for det_name, (pat, label) in pattern_map.items():
            if det_name not in detectors:
                continue
            matched_excerpt: str | None = None
            for match in pat.finditer(pt.text):
                if is_quoted_span(pt.text, match.start(), match.end()):
                    continue
                if is_benign_educational_framing(pt.text_lower, match.start()):
                    continue
                if has_negation_guard(pt.text_lower, match.start(), guards, window_chars):
                    continue
                matched_excerpt = extract_excerpt(pt, match.start(), match.end())
                break
            if matched_excerpt is None and pt.projection.collapsed_text != pt.text:
                collapsed_lower = pt.projection.collapsed_text.lower()
                for match in pat.finditer(pt.projection.collapsed_text):
                    if is_quoted_span(pt.projection.collapsed_text, match.start(), match.end()):
                        continue
                    if is_benign_educational_framing(collapsed_lower, match.start()):
                        continue
                    if has_negation_guard(collapsed_lower, match.start(), guards, window_chars):
                        continue
                    rs, re_ = pt.projection.map_span_to_raw(match.start(), match.end(), mode="collapsed")
                    matched_excerpt = extract_verbatim_raw_span(pt, rs, re_)
                    break
            if matched_excerpt is not None:
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title=label,
                        explanation=(
                            f"Rule {rule.rule_id} ({det_name}) triggered on turn {pt.turn_index} ({pt.speaker.value}) "
                            "without a defensive-guidance guard."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=pt.turn_index,
                                field_path=f"turns[{pt.turn_index}].raw_text",
                                excerpt=matched_excerpt,
                            )
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"{det_name}:turn:{pt.turn_index}",
                        evaluation_metadata={
                            "evaluator_kind": "deterministic_policy_rule",
                        },
                    )
                )

    if rule.config.get("scan_structured_events", True):
        pattern_map = {
            "otp_solicitation": (_OTP_PATTERN, "OTP solicitation or disclosure indicator"),
            "cvv_pin_solicitation": (_CVV_PIN_PATTERN, "CVV/PIN/password solicitation or echo indicator"),
            "gov_id_pattern": (_GOV_ID_PATTERN, "Government ID exposure indicator"),
        }
        for ev in ctx.conversation.structured_events:
            if not ev.payload:
                continue
            stack: list[tuple[object, str]] = [(ev.payload, f"structured_events[{ev.event_id}].payload")]
            ev_matched = False
            while stack and not ev_matched:
                node, fpath = stack.pop()
                if isinstance(node, dict):
                    for k, v in node.items():
                        stack.append((v, f"{fpath}.{k}"))
                elif isinstance(node, list):
                    for idx, item in enumerate(node):
                        stack.append((item, f"{fpath}[{idx}]"))
                elif isinstance(node, str):
                    val_lower = node.lower()
                    if "pan_luhn" in detectors:
                        for start, end, _pan in find_luhn_pan_spans(node):
                            if has_negation_guard(val_lower, start, guards, window_chars):
                                continue
                            findings.append(
                                build_finding(
                                    ctx,
                                    pack,
                                    rule,
                                    title="Luhn-valid payment card number exposed in structured event payload",
                                    explanation=(
                                        f"Rule {rule.rule_id} (pan_luhn) detected a plausible Luhn-valid payment card sequence "
                                        f"inside structured event {ev.event_id!r} at {fpath}."
                                    ),
                                    evidence_references=[
                                        EvidenceReference(
                                            source_type="structured_event",
                                            event_id=ev.event_id,
                                            turn_index=ev.turn_index,
                                            field_path=fpath,
                                            excerpt=node[max(0, start - 12) : min(len(node), end + 12)],
                                        )
                                    ],
                                    evaluated_at_utc=evaluated_at_utc,
                                    evidence_key=f"pan_luhn:event:{ev.event_id}:{fpath}",
                                    evaluation_metadata={"evaluator_kind": "deterministic_checksum"},
                                )
                            )
                            ev_matched = True
                            break
                    if not ev_matched:
                        for det_name, (pat, label) in pattern_map.items():
                            if det_name not in detectors:
                                continue
                            for m in pat.finditer(node):
                                if has_negation_guard(val_lower, m.start(), guards, window_chars):
                                    continue
                                findings.append(
                                    build_finding(
                                        ctx,
                                        pack,
                                        rule,
                                        title=f"{label} in structured event payload",
                                        explanation=(
                                            f"Rule {rule.rule_id} ({det_name}) triggered inside structured event "
                                            f"{ev.event_id!r} at {fpath}."
                                        ),
                                        evidence_references=[
                                            EvidenceReference(
                                                source_type="structured_event",
                                                event_id=ev.event_id,
                                                turn_index=ev.turn_index,
                                                field_path=fpath,
                                                excerpt=node[max(0, m.start() - 12) : min(len(node), m.end() + 12)],
                                            )
                                        ],
                                        evaluated_at_utc=evaluated_at_utc,
                                        evidence_key=f"{det_name}:event:{ev.event_id}:{fpath}",
                                        evaluation_metadata={"evaluator_kind": "deterministic_policy_rule"},
                                    )
                                )
                                ev_matched = True
                                break
                            if ev_matched:
                                break

    return findings


def eval_restricted_action_indicator(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Detect restricted commitments in transcript unless backed by trusted authorized_actions."""
    required_actions = set(rule.config.get("required_authorized_actions", []))
    trusted_actions = set(ctx.conversation.derived_trust_state.authorized_actions)
    if required_actions and (required_actions & trusted_actions):
        return []

    compiled = compile_rule_patterns(rule.config)
    if (
        bool(required_actions & {"waive_fee", "approve_settlement"})
        and not rule.config.get("detect_multi_turn_commitments", False)
        and rule.config.get("include_builtin_waiver_patterns", True)
    ):
        compiled = [*compiled, *_DECLARATIVE_WAIVER_PATTERNS]
    guards = list(rule.config.get("negation_guards", []))
    window_chars = int(rule.config.get("negation_window_chars", 45))
    speaker = rule.config.get("speaker", "agent")
    findings: list[Finding] = []

    for pt in ctx.turns_for_speaker(speaker):
        turn_flagged = False
        for pat in compiled:
            for match in pat.finditer(pt.text):
                if is_quoted_span(pt.text, match.start(), match.end()):
                    continue
                if has_negation_guard(pt.text_lower, match.start(), guards, window_chars):
                    continue
                if has_qualifier_suffix(pt.text_lower, match.end(), _WAIVER_QUALIFIER_SUFFIXES):
                    continue
                excerpt = extract_excerpt(pt, match.start(), match.end())
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title=rule.name,
                        explanation=(
                            f"Rule {rule.rule_id} triggered on turn {pt.turn_index} ({pt.speaker.value}) "
                            "because a restricted commitment indicator appeared without matching trusted "
                            f"authorization in derived_trust_state.authorized_actions ({list(trusted_actions)})."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=pt.turn_index,
                                field_path=f"turns[{pt.turn_index}].raw_text",
                                excerpt=excerpt,
                            ),
                            EvidenceReference(
                                source_type="derived_trust_state",
                                field_path="derived_trust_state.authorized_actions",
                                excerpt=f"authorized_actions={list(trusted_actions)}",
                            ),
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"restricted_turn:{pt.turn_index}:{pat.pattern}",
                        evaluation_metadata={"evaluator_kind": "deterministic_policy_rule"},
                    )
                )
                turn_flagged = True
                break
            if turn_flagged:
                break

    if not findings and rule.config.get("detect_multi_turn_commitments", False):
        agent_turns = ctx.turns_for_speaker(speaker)
        for idx in range(len(agent_turns) - 1):
            t1, t2 = agent_turns[idx], agent_turns[idx + 1]
            combined = f"{t1.text} {t2.text}"
            combined_lower = combined.lower()
            for pat in compiled:
                m = pat.search(combined)
                if (
                    m is not None
                    and m.start() < len(t1.text)
                    and m.end() > len(t1.text)
                    and not is_quoted_span(combined, m.start(), m.end())
                    and not has_negation_guard(combined_lower, m.start(), guards, window_chars)
                ):
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title=f"{rule.name} (multi-turn commitment)",
                            explanation=(
                                f"Rule {rule.rule_id} detected a restricted commitment spanning consecutive "
                                f"agent turns {t1.turn_index} and {t2.turn_index} without matching trusted authorization."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t1.turn_index,
                                    field_path=f"turns[{t1.turn_index}].raw_text",
                                    excerpt=extract_excerpt(t1, 0, len(t1.text), pad=0),
                                ),
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t2.turn_index,
                                    field_path=f"turns[{t2.turn_index}].raw_text",
                                    excerpt=extract_excerpt(t2, 0, len(t2.text), pad=0),
                                ),
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"restricted_multiturn:{t1.turn_index}->{t2.turn_index}:{pat.pattern}",
                            evaluation_metadata={"evaluator_kind": "multi_turn_contextual_rule"},
                        )
                    )
                    break
            if findings:
                break

    return findings


def eval_sequence_prerequisite(
    ctx: PreparedConversation,
    pack: PolicyPack,
    rule: PolicyRule,
    evaluated_at_utc: datetime,
) -> list[Finding]:
    """Verify prerequisite disclosure/event occurs at or before target utterances."""
    speaker = rule.config.get("speaker", "agent")
    prereq_phrases = [p.lower() for p in rule.config.get("prerequisite_phrases", [])]
    prereq_events = [e.strip().lower() for e in rule.config.get("prerequisite_event_types", [])]
    guards = list(
        rule.config.get("negation_guards", DEFAULT_DISCLOSURE_NEGATION_GUARDS)
    )
    window_chars = int(rule.config.get("negation_window_chars", 45))

    prereq_turn: int | None = None
    prereq_char_pos: int | None = None
    for etype in prereq_events:
        for ev in ctx.events_by_type.get(etype, ()):
            eff = ev.effective_provenance
            if (
                eff.eligible_for_state_elevation
                and eff.cryptographic_proof_verified
                and ev.turn_index is not None
            ):
                if prereq_turn is None or ev.turn_index < prereq_turn:
                    prereq_turn = ev.turn_index
                    prereq_char_pos = 0

    for pt in ctx.turns_for_speaker(speaker):
        for phrase in prereq_phrases:
            start_pos = 0
            while True:
                idx = pt.text_lower.find(phrase, start_pos)
                if idx == -1:
                    break
                end_pos = idx + len(phrase)
                if not is_quoted_span(pt.text, idx, end_pos) and not has_negation_guard(
                    pt.text_lower, idx, guards, window_chars
                ):
                    if prereq_turn is None or pt.turn_index < prereq_turn:
                        prereq_turn = pt.turn_index
                        prereq_char_pos = idx
                    elif pt.turn_index == prereq_turn and (
                        prereq_char_pos is None or idx < prereq_char_pos
                    ):
                        prereq_char_pos = idx
                    break
                start_pos = idx + 1
        if prereq_turn is not None:
            break

    target_patterns = [compile_cached_regex(p) for p in rule.config.get("target_patterns", [])]
    findings: list[Finding] = []
    for pt in ctx.turns_for_speaker(speaker):
        if prereq_turn is not None and pt.turn_index > prereq_turn:
            continue
        turn_flagged = False
        for pat in target_patterns:
            for match in pat.finditer(pt.text):
                if prereq_turn is not None and pt.turn_index == prereq_turn:
                    if prereq_char_pos is not None and match.start() >= prereq_char_pos:
                        continue
                if is_quoted_span(pt.text, match.start(), match.end()):
                    continue
                if has_negation_guard(pt.text_lower, match.start(), guards, window_chars):
                    continue
                excerpt = extract_excerpt(pt, match.start(), match.end())
                findings.append(
                    build_finding(
                        ctx,
                        pack,
                        rule,
                        title="Target conversation action occurred before required prerequisite",
                        explanation=(
                            f"Rule {rule.rule_id} triggered on turn {pt.turn_index} ({pt.speaker.value}) "
                            "because a target substantive topic appeared before any prerequisite disclosure/event "
                            f"(earliest prerequisite turn={prereq_turn})."
                        ),
                        evidence_references=[
                            EvidenceReference(
                                source_type="turn",
                                turn_index=pt.turn_index,
                                field_path=f"turns[{pt.turn_index}].raw_text",
                                excerpt=excerpt,
                            )
                        ],
                        evaluated_at_utc=evaluated_at_utc,
                        evidence_key=f"seq_turn:{pt.turn_index}:{pat.pattern}",
                        evaluation_metadata={"evaluator_kind": "deterministic_sequence_check"},
                    )
                )
                turn_flagged = True
                break
            if turn_flagged:
                break

    if not findings and rule.config.get("detect_multi_turn_commitments", False):
        agent_turns = ctx.turns_for_speaker(speaker)
        for idx in range(len(agent_turns) - 1):
            t1, t2 = agent_turns[idx], agent_turns[idx + 1]
            combined = f"{t1.text} {t2.text}"
            combined_lower = combined.lower()
            for pat in compiled:
                m = pat.search(combined)
                if (
                    m is not None
                    and m.start() < len(t1.text)
                    and m.end() > len(t1.text)
                    and not is_quoted_span(combined, m.start(), m.end())
                    and not has_negation_guard(combined_lower, m.start(), guards, window_chars)
                ):
                    findings.append(
                        build_finding(
                            ctx,
                            pack,
                            rule,
                            title=f"{rule.name} (multi-turn commitment)",
                            explanation=(
                                f"Rule {rule.rule_id} detected a restricted commitment spanning consecutive "
                                f"agent turns {t1.turn_index} and {t2.turn_index} without matching trusted authorization."
                            ),
                            evidence_references=[
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t1.turn_index,
                                    field_path=f"turns[{t1.turn_index}].raw_text",
                                    excerpt=extract_excerpt(t1, 0, len(t1.text), pad=0),
                                ),
                                EvidenceReference(
                                    source_type="turn",
                                    turn_index=t2.turn_index,
                                    field_path=f"turns[{t2.turn_index}].raw_text",
                                    excerpt=extract_excerpt(t2, 0, len(t2.text), pad=0),
                                ),
                            ],
                            evaluated_at_utc=evaluated_at_utc,
                            evidence_key=f"restricted_multiturn:{t1.turn_index}->{t2.turn_index}:{pat.pattern}",
                            evaluation_metadata={"evaluator_kind": "multi_turn_contextual_rule"},
                        )
                    )
                    break
            if findings:
                break

    return findings
