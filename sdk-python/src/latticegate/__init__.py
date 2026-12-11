"""LatticeGate Zero-Knowledge Client SDK (Python, standard library only).

Runs the same deterministic aliasing as the gateway vault
(the hosted LatticeGate gateway vault) and the JavaScript SDK (sdk-js/src/index.ts)
locally, before a request leaves the client's infrastructure, so the
edge gateway never sees plaintext secrets. Send masked text with the
``X-Pre-Masked: true`` header and the gateway skips its own masking,
counts the alias tokens, and passes them through untouched; restore
them locally with :meth:`ClientVault.restore` / :class:`SseRehydrator`.
The alias map lives only in memory: never log it, never send it to
the gateway.

Parity contract (must stay identical to the hosted LatticeGate gateway vault):
alias format ``[TYPE_N]`` with per-type counters in first-seen order,
longest-match-first overlap resolution, Luhn-checked credit cards,
date-validated NIK, and private-use placeholders for alias-like
literals already present in the input.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

__all__ = [
    "ClientVault",
    "SseRehydrator",
    "CustomPattern",
    "DetectedEntity",
    "MaskResult",
    "PREMASKED_HEADER",
    "ALIAS_PATTERN",
    "count_aliases",
    "pre_masked_headers",
]

# Header marking a request body as already masked by this SDK.
PREMASKED_HEADER = "X-Pre-Masked"

# Matches one alias token, e.g. "[EMAIL_1]". The type class allows "_"
# because multi-word types (API_KEY, CREDIT_CARD, IP_INTERNAL) contain
# underscores (Fase 4 fix; the pre-fix pattern missed them).
ALIAS_PATTERN = re.compile(r"\[[A-Z][A-Z0-9_]{1,19}_\d+\]")


def _luhn_ok(digits: str) -> bool:
    total = 0
    double = False
    for ch in reversed(digits):
        n = int(ch)
        if double:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        double = not double
    return total % 10 == 0


def _cc_valid(value: str) -> bool:
    digits = re.sub(r"[^0-9]", "", value)
    return 13 <= len(digits) <= 19 and _luhn_ok(digits)


def _nik_valid(value: str) -> bool:
    dd = int(value[6:8])
    mm = int(value[8:10])
    return (1 <= dd <= 31 or 41 <= dd <= 71) and 1 <= mm <= 12


# (type, compiled pattern, optional validator) — same order and patterns
# as the hosted LatticeGate gateway vault and sdk-js/src/index.ts.
_PATTERNS: List[Tuple[str, "re.Pattern[str]", Optional[Callable[[str], bool]]]] = [
    ("API_KEY", re.compile(r"sk-[A-Za-z0-9_-]{20,}"), None),
    ("API_KEY", re.compile(r"AKIA[0-9A-Z]{16}"), None),
    ("API_KEY", re.compile(r"ghp_[A-Za-z0-9]{36}"), None),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), None),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), None),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), _cc_valid),
    ("NIK", re.compile(r"\b\d{16}\b"), _nik_valid),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), None),
    ("IP_INTERNAL", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"), None),
]


class CustomPattern:
    """A user-defined entity type: ``name`` is informational, ``pattern``
    is a compiled regex whose matches become ``CUSTOM`` entities."""

    def __init__(self, name: str, pattern: "re.Pattern[str]") -> None:
        self.name = name
        self.pattern = pattern


class DetectedEntity:
    def __init__(self, value: str, type_: str, alias: str) -> None:
        self.value = value
        self.type = type_
        self.alias = alias

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"DetectedEntity(type={self.type!r}, alias={self.alias!r})"


class MaskResult:
    def __init__(self, masked: str, entities: List[DetectedEntity]) -> None:
        self.masked = masked
        self.entities = entities
        self.count = len(entities)


class ClientVault:
    """In-memory deterministic alias vault for one session.

    Keep one instance per session, like the gateway does: aliases are
    stable within a session (the same value always maps to the same
    alias). Call :meth:`clear` at the end of a session.
    """

    def __init__(self, custom_patterns: Optional[List[CustomPattern]] = None) -> None:
        self._map: Dict[str, DetectedEntity] = {}
        self._counters: Dict[str, int] = {}
        self._literals: Dict[str, str] = {}
        self._literal_by_value: Dict[str, str] = {}
        self._literal_counter = 0
        self._custom: List[CustomPattern] = list(custom_patterns or [])

    @property
    def size(self) -> int:
        return len(self._map)

    def clear(self) -> None:
        """Drop all aliases and literal placeholders (end of session)."""
        self._map.clear()
        self._counters.clear()
        self._literals.clear()
        self._literal_by_value.clear()
        self._literal_counter = 0

    def _alias_for(self, value: str, type_: str) -> str:
        hit = self._map.get(value)
        if hit is not None:
            return hit.alias
        n = self._counters.get(type_, 0) + 1
        self._counters[type_] = n
        alias = f"[{type_}_{n}]"
        self._map[value] = DetectedEntity(value, type_, alias)
        return alias

    def _escape_literals(self, text: str) -> str:
        def _replace(m: "re.Match[str]") -> str:
            lit = m.group(0)
            ph = self._literal_by_value.get(lit)
            if ph is None:
                ph = f"\ue000{self._literal_counter}\ue001"
                self._literal_counter += 1
                self._literal_by_value[lit] = ph
                self._literals[ph] = lit
            return ph

        return ALIAS_PATTERN.sub(_replace, text)

    def _unescape_literals(self, text: str) -> str:
        for ph, orig in self._literals.items():
            if ph in text:
                text = text.replace(ph, orig)
        return text

    def mask(self, text: str) -> MaskResult:
        text = self._escape_literals(text)
        hits: List[Tuple[int, int, str, str]] = []
        for type_, pattern, validate in _PATTERNS:
            for m in pattern.finditer(text):
                if validate is not None and not validate(m.group(0)):
                    continue
                hits.append((m.start(), m.end(), m.group(0), type_))
        for custom in self._custom:
            for m in custom.pattern.finditer(text):
                hits.append((m.start(), m.end(), m.group(0), "CUSTOM"))
        # Earliest start first; longest match wins on a tie.
        hits.sort(key=lambda h: (h[0], -h[1]))
        kept: List[Tuple[int, int, str, str]] = []
        last_end = -1
        for h in hits:
            if h[0] < last_end:
                continue
            kept.append(h)
            last_end = h[1]
        entities: List[DetectedEntity] = []
        out: List[str] = []
        pos = 0
        for start, end, value, type_ in kept:
            out.append(text[pos:start])
            alias = self._alias_for(value, type_)
            out.append(alias)
            entities.append(DetectedEntity(value, type_, alias))
            pos = end
        out.append(text[pos:])
        return MaskResult("".join(out), entities)

    def restore(self, text: str) -> Tuple[str, int]:
        """Restore aliases in a (streamed) response text to original values.

        Returns ``(restored, count)`` where ``count`` is the number of
        distinct aliases replaced.
        """
        count = 0
        for entity in self._map.values():
            if entity.alias in text:
                text = text.replace(entity.alias, entity.value)
                count += 1
        return self._unescape_literals(text), count


class SseRehydrator:
    """Sliding-window SSE re-hydrator. Holds back a trailing unterminated
    ``[``-segment (max 24 chars) so an alias split across two chunks is
    restored whole. ``[DONE]`` passes through untouched."""

    def __init__(self, restore_fn: Callable[[str], Tuple[str, int]]) -> None:
        self._restore_fn = restore_fn
        self._hold = ""
        self.restored_aliases = 0

    def feed(self, chunk: str) -> str:
        buf = self._hold + chunk
        self._hold = ""
        last_open = buf.rfind("[")
        if last_open != -1 and "]" not in buf[last_open:]:
            tail = buf[last_open:]
            if len(tail) <= 24:
                self._hold = tail
                restored, count = self._restore_fn(buf[:last_open])
                self.restored_aliases += count
                return restored
        restored, count = self._restore_fn(buf)
        self.restored_aliases += count
        return restored

    def flush(self) -> str:
        tail = self._hold
        self._hold = ""
        if not tail:
            return ""
        restored, count = self._restore_fn(tail)
        self.restored_aliases += count
        return restored


def count_aliases(text: str) -> int:
    """Number of distinct alias tokens in a pre-masked text."""
    return len(set(ALIAS_PATTERN.findall(text)))


def pre_masked_headers() -> Dict[str, str]:
    """Headers marking a request as pre-masked by this SDK."""
    return {PREMASKED_HEADER: "true"}
