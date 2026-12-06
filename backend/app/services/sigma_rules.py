"""Sigma-syntax behavioural rules over the normalized event model.

Scope, stated honestly
----------------------
This evaluates Sigma-*shaped* YAML against the unified event schema the drivers
actually emit (``event_type`` / ``process`` / ``command_line`` / ``target`` /
``pid`` / ``parent_pid``) — **not** raw Sysmon. Community Sigma rules are
authored against Sysmon field names and Sysmon EventIDs, so a community rule
fires only to the extent its fields map (see ``_FIELD_MAP`` / ``_EVENTID_MAP``).
The mapping is deliberately conservative: it never guesses a field across to a
different meaning just to make a rule load.

Anything that cannot be translated is recorded as a :class:`Diagnostic` and
logged — **never silently dropped**. A rule that can never fire is worse than
no rule at all, because it reads as coverage. Callers can surface
:func:`diagnostics` so an operator sees "12 rules loaded, 3 skipped: ParentImage
is not captured" instead of a silently thinner ruleset.

Translated rules become ordinary ``behavior_rules.DetectionRule`` objects, so
they flow through the same ``evaluate()`` and produce identical detections.
There is no second detection schema to keep in sync.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from .behavior_rules import All, Any, DetectionRule, EventSpec, Field

logger = logging.getLogger("smahg.sigma")


# ---------------------------------------------------------------------------
# Field + category mapping
# ---------------------------------------------------------------------------

#: Sigma / Sysmon field name (lower-cased) -> normalized event field.
#: Every entry here is a *faithful* rename; nothing is mapped across meanings.
_FIELD_MAP: dict[str, str] = {
    "image": "process",
    "originalfilename": "process",
    "sourceimage": "process",
    "commandline": "command_line",
    "processcommandline": "command_line",
    "targetfilename": "target",
    "targetobject": "target",
    "targetobjectname": "target",
    "destinationhostname": "target",
    "destinationip": "target",
    "queryname": "target",
    "destinationport": "target",
    "processid": "pid",
    "parentprocessid": "parent_pid",
    "parentpid": "parent_pid",
    "eventtype": "event_type",
}

#: Sysmon EventID -> the normalized event types that correspond to it.
#: Event IDs we have no analogue for (8 CreateRemoteThread, 10 ProcessAccess,
#: 25 ProcessTampering, ...) are intentionally absent: they must be reported,
#: not mapped onto some unrelated event type.
_EVENTID_MAP: dict[int, tuple[str, ...]] = {
    1: ("process_created", "process_attempt"),
    3: ("network_connect",),
    11: ("file_written",),
    12: ("registry_write",),
    13: ("registry_write",),
    22: ("network_dns",),
    23: ("file_deleted",),
    26: ("file_deleted",),
}

#: Sigma ``logsource.category`` -> the event types it may match. Used as an
#: extra guard so a process_creation rule cannot fire on a file event that
#: happens to share a substring.
_CATEGORY_EVENT_TYPES: dict[str, tuple[str, ...]] = {
    "process_creation": ("process_created", "process_attempt"),
    "process_termination": ("process_terminated",),
    "file_event": ("file_opened", "file_written", "file_deleted", "file_renamed"),
    "file_creation": ("file_written",),
    "file_delete": ("file_deleted",),
    "file_rename": ("file_renamed",),
    "registry_set": ("registry_write",),
    "registry_add": ("registry_write",),
    "registry_delete": ("registry_write",),
    "network_connection": ("network_connect",),
    "network_socket": ("network_socket",),
    "dns_query": ("network_dns",),
}

#: Sigma modifiers we can honour exactly.
_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cased"}

_LEVEL_SEVERITY = {
    "informational": "INFO",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}

_LEVEL_CONFIDENCE = {
    "critical": 0.8,
    "high": 0.75,
    "medium": 0.6,
    "low": 0.45,
    "informational": 0.3,
}

_ATTACK_TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

#: Fields whose Sigma meaning is a *full image path*, while our event model
#: stores only the basename (verified against the stored corpus: ``process`` is
#: always ``svchost.exe``, never ``C:\Windows\System32\svchost.exe``). Matching
#: these literally would make every community rule silently inert, so they get
#: basename-aware translation — see :func:`_basename_condition`.
_BASENAME_FIELDS = {"image", "sourceimage", "originalfilename"}

#: Selections matched against these fields when a rule uses bare keyword lists.
_KEYWORD_FIELDS = ("command_line", "target", "process")


def _basename_condition(text: str, modifiers: list[str]) -> object:
    """Match a Sigma image field against a basename-only event value.

    ``Image|endswith: '\\powershell.exe'`` must still fire when the stored
    value is ``powershell.exe``, so a trailing-name match becomes a regex that
    accepts either the bare name or any path ending in it. Constructs that
    genuinely cannot be honoured (a rule naming a directory) are reported
    rather than quietly never matching.
    """
    # A regex is a regex. Handling this first matters: the branch below treats
    # a backslash as a path separator and escapes the value, so `Image|re`
    # used to be silently rewritten — `Image|re: 'a|b'` became an *equality*
    # test and `Image|re: '.*\\x\.exe$'` a literal match. Both never fire.
    if "re" in modifiers:
        return Field("process", "regex" if "cased" in modifiers else "iregex", text)

    separators = "\\/"
    has_separator = any(s in text for s in separators)

    if "endswith" in modifiers or (has_separator and "contains" not in modifiers):
        suffix = text.lstrip(separators)
        if not suffix:
            raise _Unsupported(f"image value {text!r} has no filename part")
        return Field("process", "iregex", r"(^|[\\/])" + re.escape(suffix) + r"$")

    if "contains" in modifiers:
        if has_separator:
            raise _Unsupported(
                f"Image|contains {text!r} names a directory, but the event model "
                "captures only the image basename"
            )
        return Field("process", "icontains", text)

    if has_separator:
        raise _Unsupported(
            f"Image {text!r} is a full path, but the event model captures only "
            "the image basename"
        )
    return Field("process", "eq", text)


def _field_condition(field_name: str, spec: object) -> object:
    """Build a predicate for one ``field: value`` pair inside a selection."""
    # Split ``Field|mod|mod`` into the field name and its modifiers.
    parts = field_name.split("|")
    raw_field = parts[0].strip()
    modifiers = [p.strip().lower() for p in parts[1:] if p.strip()]

    unknown = set(modifiers) - _SUPPORTED_MODIFIERS
    if unknown:
        raise _Unsupported(
            f"modifier(s) {', '.join(sorted(unknown))} are not implemented"
        )

    lowered = raw_field.lower()
    if lowered == "eventid":
        values = spec if isinstance(spec, list) else [spec]
        try:
            numbers = [int(v) for v in values]
        except (TypeError, ValueError):
            raise _Unsupported(f"EventID value {spec!r} is not numeric")
        mapped: list[str] = []
        for number in numbers:
            types = _EVENTID_MAP.get(number)
            if types is None:
                raise _Unsupported(
                    f"EventID {number} has no analogue in the normalized event model"
                )
            mapped.extend(types)
        return Field("event_type", "in", mapped)

    target = _FIELD_MAP.get(lowered)
    if target is None:
        raise _Unsupported(
            f"field {raw_field!r} is not captured by the normalized event model"
        )

    values = spec if isinstance(spec, list) else [spec]
    fold_all = "all" in modifiers
    if lowered in _BASENAME_FIELDS:
        conditions = [_basename_condition(str(_coerce(v)), modifiers) for v in values]
    else:
        op, _ = _op_for(modifiers)
        conditions = [Field(target, op, _coerce(v)) for v in values]
    if fold_all:
        return All(conditions)
    return Any(conditions) if len(conditions) > 1 else conditions[0]


@dataclass
class Diagnostic:
    """A rule that could not be translated, and exactly why."""

    path: str
    rule: str
    reason: str

    def __str__(self) -> str:  # pragma: no cover - display helper
        return f"{self.path} [{self.rule}]: {self.reason}"


# ---------------------------------------------------------------------------
# Predicates the DSL does not provide
# ---------------------------------------------------------------------------


@dataclass
class Not:
    """Negation. ``behavior_rules`` has no ``Not``; Sigma conditions need one."""

    child: object

    def test(self, event: dict) -> bool:
        return not self.child.test(event)

    def __call__(self, event: dict) -> bool:
        return self.test(event)


class Never:
    """Matches nothing — used when a selection failed to translate.

    The rule is dropped anyway; this keeps the predicate tree total so a
    partially-translated rule can never accidentally match everything.
    """

    def test(self, event: dict) -> bool:  # noqa: ARG002
        return False

    def __call__(self, event: dict) -> bool:
        return self.test(event)


# ---------------------------------------------------------------------------
# Value translation
# ---------------------------------------------------------------------------


def _op_for(modifiers: list[str], *, regex: bool = False) -> tuple[str, bool]:
    """Return ``(op, negate)`` for a Sigma modifier list.

    Sigma matching is case-insensitive unless ``|cased`` is given, so the
    case-insensitive ops are the defaults. ``|all`` is handled by the caller
    (it changes the fold, not the operator).
    """
    cased = "cased" in modifiers
    if regex or "re" in modifiers:
        return ("regex" if cased else "iregex"), False
    if "contains" in modifiers:
        return ("contains" if cased else "icontains"), False
    if "startswith" in modifiers:
        return "startswith", False
    if "endswith" in modifiers:
        return "endswith", False
    return "eq", False


def _coerce(value: object) -> object:
    """Sigma scalars arrive as bool/int/str; the DSL compares as text."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


class _Unsupported(Exception):
    """Raised when a construct cannot be represented faithfully."""


def _selection_predicate(name: str, spec: object) -> object:
    """Turn one Sigma selection into a predicate."""
    # A list of maps is OR-of-ANDs (each map is its own alternative).
    if isinstance(spec, list) and spec and all(isinstance(i, dict) for i in spec):
        return Any([_map_predicate(item) for item in spec])
    if isinstance(spec, dict):
        return _map_predicate(spec)
    # A bare list of scalars is a keyword list: match any field, any keyword.
    if isinstance(spec, list):
        return _keyword_predicate(spec)
    if isinstance(spec, str):
        return _keyword_predicate([spec])
    raise _Unsupported(f"selection {name!r} has unsupported shape {type(spec).__name__}")


def _map_predicate(mapping: dict) -> object:
    conditions = [_field_condition(str(k), v) for k, v in mapping.items()]
    if not conditions:
        raise _Unsupported("empty selection")
    return All(conditions) if len(conditions) > 1 else conditions[0]


def _keyword_predicate(values: list) -> object:
    conditions = []
    for value in values:
        text = str(_coerce(value))
        if not text:
            continue
        conditions.append(Any([Field(f, "icontains", text) for f in _KEYWORD_FIELDS]))
    if not conditions:
        raise _Unsupported("keyword selection contained no usable values")
    return Any(conditions) if len(conditions) > 1 else conditions[0]


# ---------------------------------------------------------------------------
# Condition parser
# ---------------------------------------------------------------------------


def _tokenize(condition: str) -> list[str]:
    text = condition.replace("(", " ( ").replace(")", " ) ")
    return [t for t in text.split() if t]


class _ConditionParser:
    """Recursive-descent parser for the Sigma ``condition`` grammar.

    Supports ``and`` / ``or`` / ``not``, parentheses, and the ``N of`` /
    ``all of`` quantifiers with ``*`` globs or ``them``. Aggregations
    (``| count() > 5``) are reported, not guessed at.
    """

    def __init__(self, tokens: list[str], selections: dict[str, object]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.selections = selections

    # -- helpers ---------------------------------------------------------
    def _peek(self, ahead: int = 0) -> str | None:
        index = self.pos + ahead
        return self.tokens[index] if index < len(self.tokens) else None

    def _next(self) -> str:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def _peek_lower(self, ahead: int = 0) -> str:
        token = self._peek(ahead)
        return token.lower() if token else ""

    # -- grammar ---------------------------------------------------------
    def parse(self) -> object:
        node = self._or()
        if self.pos != len(self.tokens):
            raise _Unsupported(
                f"unparsed condition tail {self.tokens[self.pos:]!r}"
            )
        return node

    def _or(self) -> object:
        node = self._and()
        while self._peek_lower() == "or":
            self._next()
            node = Any([node, self._and()])
        return node

    def _and(self) -> object:
        node = self._factor()
        while self._peek_lower() == "and":
            self._next()
            node = All([node, self._factor()])
        return node

    def _factor(self) -> object:
        token = self._peek()
        if token is None:
            raise _Unsupported("condition ended unexpectedly")

        lowered = token.lower()
        if lowered == "not":
            self._next()
            return Not(self._factor())
        if token == "(":
            self._next()
            node = self._or()
            if self._peek() != ")":
                raise _Unsupported("unbalanced parentheses in condition")
            self._next()
            return node
        if lowered == "all" and self._peek_lower(1) == "of":
            self._next()
            self._next()
            return self._quantified(all_of=True)
        if token.isdigit() and self._peek_lower(1) == "of":
            self._next()
            self._next()
            return self._quantified(all_of=False)

        self._next()
        if "|" in token:
            raise _Unsupported(f"condition aggregation {token!r} is not supported")
        return self._selection(token)

    def _quantified(self, *, all_of: bool) -> object:
        target = self._peek()
        if target is None:
            raise _Unsupported("quantifier with no target")
        self._next()

        if target.lower() == "them":
            names = list(self.selections)
        elif "*" in target:
            pattern = re.compile(
                "^" + re.escape(target).replace(r"\*", ".*") + "$", re.IGNORECASE
            )
            names = [n for n in self.selections if pattern.match(n)]
        else:
            names = [target] if target in self.selections else []
        if not names:
            raise _Unsupported(f"quantifier target {target!r} matched no selection")
        children = [self.selections[n] for n in names]
        return All(children) if all_of else Any(children)

    def _selection(self, name: str) -> object:
        if name not in self.selections:
            raise _Unsupported(f"condition references unknown selection {name!r}")
        return self.selections[name]


# ---------------------------------------------------------------------------
# Rule translation
# ---------------------------------------------------------------------------


def _translate(doc: dict, path: Path) -> tuple[DetectionRule | None, str]:
    """Translate one parsed YAML document. Returns ``(rule, reason)``."""
    title = str(doc.get("title") or path.stem)

    status = str(doc.get("status") or "").strip().lower()
    if status in {"deprecated", "unsupported"}:
        return None, f"rule is marked status: {status}"

    detection = doc.get("detection")
    if not isinstance(detection, dict):
        return None, "no `detection:` block"

    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        return None, "no `detection.condition`"

    selections: dict[str, object] = {}
    for name, spec in detection.items():
        if name == "condition":
            continue
        try:
            selections[str(name)] = _selection_predicate(str(name), spec)
        except _Unsupported as exc:
            return None, str(exc)

    if not selections:
        return None, "no selections defined"

    # Constrain by logsource category where we have an analogue, so a
    # process_creation rule cannot fire on an unrelated event type. This is
    # ANDed onto the final predicate — *not* registered as a selection, which
    # would only take effect if the condition happened to name it (it never
    # does; a rule writes `condition: selection`, not `selection and category`).
    category_types: tuple[str, ...] | None = None
    category = str((doc.get("logsource") or {}).get("category") or "").strip().lower()
    if category:
        category_types = _CATEGORY_EVENT_TYPES.get(category)
        if category_types is None:
            logger.info(
                "sigma %s: logsource category %r has no event-type analogue; "
                "the rule will match on its selections alone",
                path.name, category,
            )

    try:
        where = _ConditionParser(_tokenize(condition), selections).parse()
    except _Unsupported as exc:
        return None, str(exc)

    if category_types is not None:
        where = All([where, Field("event_type", "in", list(category_types))])

    level = str(doc.get("level") or "medium").strip().lower()
    severity = _LEVEL_SEVERITY.get(level, "MEDIUM")

    technique = ""
    for tag in doc.get("tags") or []:
        match = _ATTACK_TECHNIQUE_RE.match(str(tag).strip())
        if match:
            technique = match.group(1).upper()
            break

    rule = DetectionRule(
        id=f"SIGMA_{_slug(title)}",
        name=title,
        severity=severity,
        technique=technique or "T0000",
        spec=EventSpec(where=where),
        description=str(doc.get("description") or "").strip(),
        confidence=_LEVEL_CONFIDENCE.get(level, 0.6),
    )
    return rule, ""


def _slug(text: str) -> str:
    """Stable, readable detection id from the rule title.

    Derived from the title rather than the filename so several rules can share
    one YAML file (``---``-separated) without colliding on ``detection_id``.
    """
    return re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").upper()[:60]


def _load_dir(root: Path) -> tuple[list[DetectionRule], list[Diagnostic]]:
    rules: list[DetectionRule] = []
    diagnostics: list[Diagnostic] = []

    if not root.is_dir():
        return rules, diagnostics

    files = sorted(
        [p for p in root.rglob("*") if p.suffix.lower() in (".yml", ".yaml")]
    )
    for path in files:
        try:
            documents = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        except (OSError, yaml.YAMLError) as exc:
            diagnostics.append(Diagnostic(str(path), path.stem, f"unreadable YAML: {exc}"))
            logger.warning("sigma: %s could not be parsed: %s", path, exc)
            continue
        for doc in documents:
            if not isinstance(doc, dict):
                diagnostics.append(
                    Diagnostic(str(path), path.stem, "document is not a mapping")
                )
                continue
            try:
                rule, reason = _translate(doc, path)
            except Exception as exc:  # noqa: BLE001 - one bad rule must not kill the rest
                diagnostics.append(Diagnostic(str(path), path.stem, f"translator error: {exc}"))
                logger.warning("sigma: %s raised during translation: %s", path, exc)
                continue
            if rule is None:
                diagnostics.append(Diagnostic(str(path), path.stem, reason))
                logger.warning("sigma: skipped %s — %s", path.name, reason)
                continue
            rules.append(rule)

    return rules, diagnostics


_cache: tuple[float, list[DetectionRule], list[Diagnostic]] | None = None


def _signature(root: Path) -> float:
    """Newest mtime under ``root``, so edits invalidate the cache."""
    try:
        latest = root.stat().st_mtime
    except OSError:
        return 0.0
    for path in root.rglob("*"):
        if path.suffix.lower() in (".yml", ".yaml"):
            try:
                latest = max(latest, path.stat().st_mtime)
            except OSError:
                continue
    return latest


def load(root: Path | None = None, *, force: bool = False) -> list[DetectionRule]:
    """Return every translated Sigma rule, cached until the files change."""
    global _cache
    from ..config import settings

    root = Path(root) if root is not None else settings.sigma_rules_dir
    signature = _signature(root)
    if not force and _cache is not None and _cache[0] == signature:
        return _cache[1]
    rules, diagnostics = _load_dir(root)
    _cache = (signature, rules, diagnostics)
    if rules or diagnostics:
        logger.info(
            "sigma: %d rule(s) loaded, %d skipped (%s)",
            len(rules), len(diagnostics), root,
        )
    return rules


def diagnostics(root: Path | None = None) -> list[Diagnostic]:
    """Rules that were skipped, with the reason. Never silently empty."""
    load(root)
    return list(_cache[2]) if _cache else []


def translate_text(
    text: str, *, name: str = "<generated>"
) -> tuple[list[DetectionRule], list[Diagnostic]]:
    """Translate YAML text without touching disk.

    Used to round-trip a rule we just *generated*: if our own engine cannot
    parse it, or it does not fire, then it is not deployable — and a rule built
    by string concatenation is exactly the kind that silently is not.
    """
    rules: list[DetectionRule] = []
    diagnostics: list[Diagnostic] = []
    path = Path(name)
    try:
        documents = [d for d in yaml.safe_load_all(text) if d]
    except yaml.YAMLError as exc:
        return rules, [Diagnostic(name, path.stem, f"unreadable YAML: {exc}")]
    for doc in documents:
        if not isinstance(doc, dict):
            diagnostics.append(Diagnostic(name, path.stem, "document is not a mapping"))
            continue
        try:
            rule, reason = _translate(doc, path)
        except Exception as exc:  # noqa: BLE001 - report, never raise
            diagnostics.append(Diagnostic(name, path.stem, f"translator error: {exc}"))
            continue
        if rule is None:
            diagnostics.append(Diagnostic(name, path.stem, reason))
        else:
            rules.append(rule)
    return rules, diagnostics


def event_ids_for(event_type: str) -> list[int]:
    """Sysmon EventIDs that map onto a normalized event type.

    The inverse of :data:`_EVENTID_MAP`, so generated rules reference EventIDs
    through the same table the loader uses to read them back. Keeping one table
    means a generated rule cannot disagree with the engine that validates it.
    """
    return sorted(eid for eid, types in _EVENTID_MAP.items() if event_type in types)


def reset_cache() -> None:
    global _cache
    _cache = None
