"""DetectForge Sigma -> Wazuh compiler (PLAN.md §12, ADR-0004).

Deterministic and fail-closed. pySigma parses and validates the Sigma rule and
its condition; a narrow emitter walks the parsed condition tree and renders
Wazuh 4.14.11 XML for the supported subset only (docs/sigma-support-matrix.md).
Anything outside that subset raises a CompileError and NO output is written.

Design (why not a pySigma backend): pySigma backends target search queries, not
analysisd rules. We reuse pySigma for parsing/validation and emit XML ourselves.

Determinism: output is sorted and carries no timestamps. The same inputs produce
byte-identical XML across runs (CI compiles twice and compares the hash).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

import yaml
from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.types import SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars

from detectforge.compile.errors import (
    MetadataError,
    UnknownLogsource,
    UnmappedField,
    UnsupportedSigmaFeature,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_DIR = REPO_ROOT / "pipeline" / "config"
RULES_DIR = REPO_ROOT / "rules"
SIGMA_DIR = RULES_DIR / "sigma"

MAX_SIBLINGS = 3  # PLAN §12: `sel_a or sel_b` across fields -> at most 3 sibling rules


# --------------------------------------------------------------------------- #
# Config loading (cached; pure reads of committed YAML)
# --------------------------------------------------------------------------- #
@lru_cache(maxsize=1)
def _anchors() -> dict:
    return yaml.safe_load((CONFIG_DIR / "logsource-anchors.yaml").read_text("utf-8"))["anchors"]


@lru_cache(maxsize=1)
def _families() -> dict:
    return yaml.safe_load((CONFIG_DIR / "field-mappings.yaml").read_text("utf-8"))["families"]


@lru_cache(maxsize=1)
def _levels() -> dict:
    return yaml.safe_load((CONFIG_DIR / "severity-map.yaml").read_text("utf-8"))["levels"]


@lru_cache(maxsize=1)
def _registry() -> dict:
    return yaml.safe_load((RULES_DIR / "id-registry.yaml").read_text("utf-8"))["assignments"]


# --------------------------------------------------------------------------- #
# Predicate model
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Pred:
    """One field condition: a Sigma field, a ready pcre2 regex, and negation."""

    sigma_field: str
    regex: str
    negate: bool = False


@dataclass
class CompiledRule:
    df_id: str
    sigma_id: str
    title: str
    level_name: str
    scored_technique: str
    source_sha256: str
    base_id: int
    anchor_key: str
    terms: list[list[Pred]]  # DNF: each inner list is one sibling rule (AND of preds)
    correlation: dict | None = field(default=None)
    # Optional per-rule Wazuh anchor (G2): {"if_sid": "5760"} or {"if_group": "sudo"}.
    # Attaches the rule as a child of the decoder's base rule so it fires on the real
    # decoded event instead of losing to a built-in. Confirmed against samples at G2.
    anchor_override: dict | None = field(default=None)
    # Optional per-term anchors keyed by the term's EventID (HT-11): a multi-channel
    # sibling rule (W08, W13) has each provider sibling anchor under a DIFFERENT built-in
    # (e.g. W08: System 104 under if_sid 63104, Security 1102 under if_sid 60117). Keyed
    # by EventID so it is independent of condition/term ordering.
    anchor_by_eid: dict[int, dict] | None = field(default=None)
    # Optional per-rule level override (G1): Wazuh emits one alert per event, so a rule
    # anchored under a decoder group (if_group/if_sid) must OUT-LEVEL the competing
    # built-in detection to win. `wazuh_level` sets the emitted level directly, above the
    # severity-map default; the override is recorded in ADR-0010 with the built-in it beats.
    level_override: int | None = field(default=None)


# --------------------------------------------------------------------------- #
# Regex generation from Sigma values
# --------------------------------------------------------------------------- #
def _has_control_char(text: str) -> bool:
    # C0/C1 control characters produce invalid XML 1.0 and have no place in a
    # rule value; reject rather than emit a broken ruleset (fail closed).
    return any(ord(c) < 0x20 and c not in "\t" or 0x7F <= ord(c) <= 0x9F for c in text)


def _core_from_value(value) -> str:
    """Return an anchored regex core (no (?i) prefix) for one Sigma value."""
    if isinstance(value, SigmaString):
        out = ["^"]
        for part in value.s:
            if part is SpecialChars.WILDCARD_MULTI:
                out.append(".*")
            elif part is SpecialChars.WILDCARD_SINGLE:
                out.append(".")
            elif isinstance(part, str):
                if _has_control_char(part):
                    raise UnsupportedSigmaFeature("control character in a rule value")
                out.append(re.escape(part))
            else:  # pragma: no cover - defensive
                raise UnsupportedSigmaFeature(f"unhandled string part: {part!r}")
        out.append("$")
        return "".join(out)
    if isinstance(value, SigmaNumber):
        return f"^{value.number}$"
    if isinstance(value, SigmaRegularExpression):
        # Raw regex pass-through (compile-checked below); not re-anchored.
        # to_plain() returns the original pattern text; .regexp is a wildcard-parsed
        # SigmaString in this pySigma version and must not be used here.
        pattern = value.to_plain()
        if _has_control_char(pattern):
            raise UnsupportedSigmaFeature("control character in a regex value")
        _check_regex(pattern)
        return pattern
    raise UnsupportedSigmaFeature(
        f"unsupported value type {type(value).__name__} "
        "(null, cidr, numeric comparison, fieldref, expand, cased, base64, utf16, wide)"
    )


def _check_regex(pattern: str) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:  # pragma: no cover - authoring guard
        raise UnsupportedSigmaFeature(f"invalid regex {pattern!r}: {exc}") from exc


def _final_regex(core: str) -> str:
    return "(?i)" + core


def _alternation_regex(cores: list[str]) -> str:
    return "(?i)(" + "|".join(cores) + ")"


# --------------------------------------------------------------------------- #
# Condition tree -> DNF terms (with same-field OR folding)
# --------------------------------------------------------------------------- #
def _is_fev(node) -> bool:
    return isinstance(node, ConditionFieldEqualsValueExpression)


def _same_field_or(node) -> bool:
    """True if an OR whose args are all FEV leaves on the SAME field (foldable)."""
    if not isinstance(node, ConditionOR):
        return False
    if not node.args or not all(_is_fev(a) for a in node.args):
        return False
    fields = {a.field for a in node.args}
    return len(fields) == 1 and None not in fields


def _fev_pred(node, negate: bool) -> Pred:
    if node.field is None:
        raise UnsupportedSigmaFeature("keyword / fieldless match is not supported")
    return Pred(node.field, _final_regex(_core_from_value(node.value)), negate)


def _folded_pred(or_node, negate: bool) -> Pred:
    cores = [_core_from_value(a.value) for a in or_node.args]
    return Pred(or_node.args[0].field, _alternation_regex(cores), negate)


def _to_terms(node) -> list[list[Pred]]:
    if _is_fev(node):
        return [[_fev_pred(node, negate=False)]]

    if isinstance(node, ConditionNOT):
        if len(node.args) != 1:
            raise UnsupportedSigmaFeature("negation must wrap a single expression")
        child = node.args[0]
        if _is_fev(child):
            return [[_fev_pred(child, negate=True)]]
        if _same_field_or(child):
            return [[_folded_pred(child, negate=True)]]
        raise UnsupportedSigmaFeature(
            "negation of a multi-field group is not supported (single-field filters only)"
        )

    if isinstance(node, ConditionOR):
        if _same_field_or(node):
            return [[_folded_pred(node, negate=False)]]
        terms: list[list[Pred]] = []
        for arg in node.args:
            terms.extend(_to_terms(arg))
        return terms

    if isinstance(node, ConditionAND):
        result: list[list[Pred]] = [[]]
        for arg in node.args:
            sub = _to_terms(arg)
            result = [r + s for r in result for s in sub]
        return result

    raise UnsupportedSigmaFeature(f"unsupported condition node {type(node).__name__}")


# --------------------------------------------------------------------------- #
# Load + validate one rule
# --------------------------------------------------------------------------- #
def compile_rule(path: Path) -> CompiledRule:
    raw = path.read_bytes()
    source_sha256 = hashlib.sha256(raw).hexdigest()
    doc = yaml.safe_load(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise MetadataError(f"{path.name}: not a YAML mapping")

    df_meta = doc.get("detectforge")
    if not isinstance(df_meta, dict):
        raise MetadataError(f"{path.name}: missing 'detectforge' metadata block")
    _validate_metadata(path.name, doc, df_meta)

    df_id = df_meta["df_id"]
    base_id = df_meta["wazuh_rule_id"]
    reg = _registry().get(df_id)
    if reg is None or reg["base"] != base_id:
        raise MetadataError(
            f"{path.name}: wazuh_rule_id {base_id} does not match the registry base for {df_id}"
        )

    anchor_key = _anchor_key(doc["logsource"])
    if anchor_key not in _anchors():
        raise UnknownLogsource(f"{path.name}: no anchor for logsource {anchor_key}")

    # pySigma parses + validates detection/condition (strip DF block first).
    sigma_doc = {k: v for k, v in doc.items() if k != "detectforge"}
    collection = SigmaCollection.from_yaml(yaml.safe_dump(sigma_doc, sort_keys=False))
    rule = collection.rules[0]
    parsed = rule.detection.parsed_condition[0].parse()
    terms = _to_terms(parsed)

    correlation = df_meta.get("correlation")
    if correlation is not None:
        if len(terms) != 1:
            raise UnsupportedSigmaFeature(
                f"{path.name}: a correlation rule's base selection must be a single variant"
            )
    elif len(terms) > MAX_SIBLINGS:
        raise UnsupportedSigmaFeature(
            f"{path.name}: condition expands to {len(terms)} sibling rules (max {MAX_SIBLINGS})"
        )

    return CompiledRule(
        df_id=df_id,
        sigma_id=doc["id"],
        title=doc["title"],
        level_name=doc["level"],
        scored_technique=df_meta["attack"]["scored"],
        source_sha256=source_sha256,
        base_id=base_id,
        anchor_key=anchor_key,
        terms=terms,
        correlation=correlation,
        anchor_override=df_meta.get("wazuh_anchor"),
        anchor_by_eid=_parse_anchor_by_eid(df_meta.get("wazuh_anchors")),
        level_override=df_meta.get("wazuh_level"),
    )


def _parse_anchor_by_eid(wazuh_anchors: dict | None) -> dict[int, dict] | None:
    """Parse `wazuh_anchors: {by_event_id: {<eid>: {if_sid|if_group: ...}}}` to {int: dict}."""
    if wazuh_anchors is None:
        return None
    return {int(eid): a for eid, a in wazuh_anchors["by_event_id"].items()}


def _anchor_key(logsource: dict) -> str:
    product = logsource.get("product", "")
    category = logsource.get("category")
    service = logsource.get("service")
    return f"{product}|{category or service or ''}"


def _validate_metadata(name: str, doc: dict, df_meta: dict) -> None:
    for key in ("title", "id", "status", "level", "logsource", "detection"):
        if key not in doc:
            raise MetadataError(f"{name}: missing required key '{key}'")
    if doc["level"] not in _levels():
        raise MetadataError(f"{name}: level '{doc['level']}' not in severity-map")
    for key in ("df_id", "wazuh_rule_id", "attack", "validation", "mapping_confidence"):
        if key not in df_meta:
            raise MetadataError(f"{name}: detectforge.{key} is required")
    if not re.fullmatch(r"[WL][0-9]{2}", df_meta["df_id"]):
        raise MetadataError(f"{name}: df_id '{df_meta['df_id']}' is malformed")
    scored = df_meta["attack"].get("scored", "")
    if not re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", scored):
        raise MetadataError(f"{name}: attack.scored '{scored}' is malformed")
    if df_meta["mapping_confidence"] not in ("observed", "inferred"):
        raise MetadataError(f"{name}: mapping_confidence must be observed|inferred")
    if df_meta["validation"] not in ("lab", "lab-safe", "lab-partial", "replay"):
        raise MetadataError(f"{name}: validation label '{df_meta['validation']}' invalid")
    wa = df_meta.get("wazuh_anchor")
    was = df_meta.get("wazuh_anchors")
    if wa is not None and was is not None:
        raise MetadataError(f"{name}: use wazuh_anchor OR wazuh_anchors, not both")

    def _check_anchor_dict(a: object, label: str) -> None:
        if not isinstance(a, dict) or set(a) - {"if_sid", "if_group"} or not a:
            raise MetadataError(f"{name}: {label} must be a dict of if_sid/if_group")
        for k, v in a.items():
            if not isinstance(v, str) or not v.strip():
                raise MetadataError(f"{name}: {label}.{k} must be a non-empty string")

    if wa is not None:
        _check_anchor_dict(wa, "wazuh_anchor")
    if was is not None:
        if not isinstance(was, dict) or set(was) != {"by_event_id"}:
            raise MetadataError(f"{name}: wazuh_anchors must be a dict with key 'by_event_id'")
        by_eid = was["by_event_id"]
        if not isinstance(by_eid, dict) or not by_eid:
            raise MetadataError(f"{name}: wazuh_anchors.by_event_id must be a non-empty dict")
        for eid, a in by_eid.items():
            if not re.fullmatch(r"[0-9]+", str(eid)):
                raise MetadataError(f"{name}: wazuh_anchors.by_event_id key '{eid}' not numeric")
            _check_anchor_dict(a, f"wazuh_anchors.by_event_id.{eid}")
    wl = df_meta.get("wazuh_level")
    if wl is not None and (not isinstance(wl, int) or isinstance(wl, bool) or not 1 <= wl <= 15):
        raise MetadataError(f"{name}: wazuh_level must be an integer 1..15")


# --------------------------------------------------------------------------- #
# Emission
# --------------------------------------------------------------------------- #
def _esc(text: str) -> str:
    return _xml_escape(text, {'"': "&quot;"})


def _literal_regex(value: str) -> str:
    return "(?i)^" + re.escape(value) + "$"


def _win_backslash(regex: str) -> str:
    r"""Emit a literal backslash as \x5c+ (one or more) for the windows_eventchannel family.

    G1 (2026-12-10): under a child anchor (if_group/if_sid), a <field
    name="win.eventdata.image"> whose pcre2 contains a \\ escape makes analysisd reject
    the tag ((5107) Syntax error on tag), while \x5c (same literal backslash) loads clean.

    HT-11 (2026-12-10): the Windows eventchannel decoder stores backslashes DOUBLED in
    field values (e.g. targetObject `HKU\\...\\CurrentVersion\\Run\\X`, image
    `C:\\...\\powershell.exe`). A single \x5c only matched where the token is end-anchored
    (`.*\x5cpowershell\.exe$` — the greedy `.*` absorbs the extra backslash), but a
    mid-string path match (`\x5cCurrentVersion\x5cRun\x5c` for W06) failed against the
    doubled separators. Emitting \x5c+ (one or more literal backslashes) matches both the
    doubled path separators and any single backslash, so it is correct end-anchored AND
    mid-string. Only the two-character \\ sequence is rewritten; \s, \., \d etc. (single
    backslash) are untouched.
    """
    return regex.replace("\\\\", "\\x5c+")


def _term_event_id(term: list[Pred]) -> int | None:
    """The literal EventID a term matches, if any (for per-term anchor resolution)."""
    for p in term:
        if p.sigma_field == "EventID":
            m = re.fullmatch(r"\(\?i\)\^([0-9]+)\$", p.regex)
            if m:
                return int(m.group(1))
    return None


def _condition_lines(
    term: list[Pred], anchor: dict, family: dict, name: str, hex_backslash: bool = False
) -> list[str]:
    def bs(rx: str) -> str:
        return _win_backslash(rx) if hex_backslash else rx

    lines: list[str] = []
    for wf_name, wf_value in (anchor.get("match_fields") or {}).items():
        lines.append(
            f'<field name="{wf_name}" type="pcre2">{_esc(bs(_literal_regex(wf_value)))}</field>'
        )
    event_id = anchor.get("event_id")
    if isinstance(event_id, int):
        ef = family.get("EventID")
        lines.append(f'<field name="{ef}" type="pcre2">{_esc(f"(?i)^{event_id}$")}</field>')
    elif event_id == "from_detection":
        if not any(p.sigma_field == "EventID" for p in term):
            raise UnsupportedSigmaFeature(f"{name}: logsource requires an explicit EventID")

    for pred in term:
        wf = family.get(pred.sigma_field)
        if wf is None:
            raise UnmappedField(
                f"{name}: field '{pred.sigma_field}' is unmapped for this logsource"
            )
        if wf == "__pcre2__":
            if pred.negate:
                raise UnsupportedSigmaFeature(f"{name}: negated full-log match is not supported")
            # Full-log PCRE2 match: Wazuh spells this <match type="pcre2">, not a bare
            # <pcre2> element (analysisd: "Invalid option 'pcre2'"). Matches the log text.
            lines.append(f'<match type="pcre2">{_esc(bs(pred.regex))}</match>')
        else:
            neg = ' negate="yes"' if pred.negate else ""
            lines.append(f'<field name="{wf}" type="pcre2"{neg}>{_esc(bs(pred.regex))}</field>')
    # Deterministic order for the match conditions.
    return sorted(lines)


def _rule_block(
    rule_id: int,
    level: int,
    body: list[str],
    indent: str = "  ",
    attrs: dict[str, object] | None = None,
) -> str:
    # frequency/timeframe are rule ATTRIBUTES in Wazuh (analysisd rejects them as
    # child elements: "Invalid option 'frequency'"); emit them on the <rule> tag.
    attr_str = "".join(f' {k}="{v}"' for k, v in (attrs or {}).items())
    inner = "\n".join(indent * 2 + line for line in body)
    return f'{indent}<rule id="{rule_id}" level="{level}"{attr_str}>\n{inner}\n{indent}</rule>'


# Wazuh provides dedicated "same_*" correlation elements for its common decoded
# fields; a bare <same_field>srcip</same_field> does NOT group (confirmed at G3:
# the burst never fired), whereas <same_source_ip/> does. Map known group-by fields
# to the dedicated element; anything else falls back to <same_field>.
_SAME_GROUP_ELEMENTS = {
    "srcip": "<same_source_ip />",
}


def _same_group_line(group_by: str) -> str:
    dedicated = _SAME_GROUP_ELEMENTS.get(group_by)
    return dedicated if dedicated else f"<same_field>{_esc(group_by)}</same_field>"


def emit_rule(cr: CompiledRule) -> str:
    anchor = _anchors()[cr.anchor_key]
    family = _families()[anchor["family"]]
    # A per-rule wazuh_level (G1) overrides the severity-map default so an anchored rule
    # out-levels the built-in detection it competes with (ADR-0010).
    level = cr.level_override or _levels()[cr.level_name]
    decoded_as = anchor.get("decoded_as")
    # The windows_eventchannel family needs literal backslashes as \x5c under a child
    # anchor (G1); harmless for decoded_as rules, so key it off the family, not the anchor.
    hex_backslash = anchor["family"] == "windows_eventchannel"
    group_line = f"<group>detectforge,{cr.df_id},</group>"
    info_line = (
        f"<info>sigma_id:{cr.sigma_id}|df_id:{cr.df_id}|src_sha256:{cr.source_sha256}</info>"
    )
    mitre_line = f"<mitre><id>{cr.scored_technique}</id></mitre>"

    # A correlation rule's selection fires on every matching event. It must stay quiet
    # so only the frequency sibling alerts, BUT Wazuh does NOT accumulate frequency for
    # a level-0 rule (confirmed at G3: with the base at level 0 the burst never fired;
    # at a non-zero level it fired at exactly the threshold). Use level 2: below the
    # default alert-log threshold (3), so it is not written to alerts.json, yet it is
    # still counted by if_matched_sid. (Wazuh's own brute-force bases, 5710/5760, are
    # non-zero too.)
    CORRELATION_BASE_LEVEL = 2
    base_level = CORRELATION_BASE_LEVEL if cr.correlation else level

    # Parent anchor (G2): an if_sid/if_group attaches the rule under the decoder's
    # base rule so it fires on the real decoded event (instead of a built-in winning).
    # A per-rule `wazuh_anchor` wins; otherwise the logsource anchor may supply one
    # (e.g. auditd rules sit under 80700). An anchor replaces <decoded_as>.
    logsource_anchor = {k: anchor[k] for k in ("if_sid", "if_group") if anchor.get(k)}

    def anchor_lines_for(term: list[Pred]) -> list[str]:
        # Per-term anchor (W08/W13: each provider sibling under its own built-in) wins;
        # then a whole-rule override; then the logsource anchor.
        if cr.anchor_by_eid is not None:
            eid = _term_event_id(term)
            src = cr.anchor_by_eid.get(eid) if eid is not None else None
            if src is None:
                raise MetadataError(
                    f"{cr.df_id}: wazuh_anchors has no entry for this term's EventID ({eid})"
                )
        else:
            src = cr.anchor_override or logsource_anchor
        out: list[str] = []
        if "if_sid" in src:
            out.append(f"<if_sid>{_esc(str(src['if_sid']))}</if_sid>")
        if "if_group" in src:
            out.append(f"<if_group>{_esc(str(src['if_group']))}</if_group>")
        return out

    blocks: list[str] = []
    for i, term in enumerate(cr.terms):
        rid = cr.base_id + i
        body: list[str] = []
        anchor_lines = anchor_lines_for(term)
        if anchor_lines:
            body.extend(anchor_lines)
        elif decoded_as:
            body.append(f"<decoded_as>{_esc(decoded_as)}</decoded_as>")
        body.extend(_condition_lines(term, anchor, family, cr.df_id, hex_backslash))
        body.append(f"<description>{_esc(cr.title)}</description>")
        body.append(mitre_line)
        body.append(group_line)
        body.append(info_line)
        blocks.append(_rule_block(rid, base_level, body))

    if cr.correlation:
        c = cr.correlation
        freq_id = cr.base_id + 1
        body = [
            f"<if_matched_sid>{cr.base_id}</if_matched_sid>",
            _same_group_line(c["group_by"]),
            f"<description>{_esc(cr.title)} (burst)</description>",
            mitre_line,
            group_line,
            info_line,
        ]
        # frequency/timeframe go on the <rule> tag (Wazuh attributes, not children).
        blocks.append(
            _rule_block(
                freq_id,
                level,
                body,
                attrs={"frequency": c["event_count"], "timeframe": c["timeframe_s"]},
            )
        )

    return "\n".join(blocks)


def compile_all(sigma_dir: Path = SIGMA_DIR) -> str:
    """Compile every rule under sigma_dir into one deterministic Wazuh ruleset."""
    paths = sorted(sigma_dir.rglob("*.yml"))
    compiled = [compile_rule(p) for p in paths]
    _assert_no_id_collisions(compiled)
    compiled.sort(key=lambda c: c.base_id)
    header = (
        "<!-- Generated by DetectForge compiler (do not edit). "
        "Deterministic: no timestamps. Source hashes in each rule's <info>. -->"
    )
    body = "\n".join(emit_rule(c) for c in compiled)
    return f'{header}\n<group name="detectforge,">\n{body}\n</group>\n'


def _assert_no_id_collisions(compiled: list[CompiledRule]) -> None:
    used: dict[int, str] = {}
    for cr in compiled:
        count = len(cr.terms) + (1 if cr.correlation else 0)
        for i in range(count):
            rid = cr.base_id + i
            if rid in used:
                raise MetadataError(f"rule id {rid} assigned to both {used[rid]} and {cr.df_id}")
            used[rid] = cr.df_id


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
