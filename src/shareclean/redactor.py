"""Core redaction engine for ShareClean."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from random import Random

from shareclean.detectors import Rule, SEVERITY_RANK
from shareclean.models import Finding, Location, Position, SanitizeResult


@dataclass(frozen=True, slots=True)
class _Candidate:
    rule: Rule
    start: int
    end: int

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK[self.rule.severity]

    @property
    def span_length(self) -> int:
        return self.end - self.start


@dataclass(slots=True)
class _SelectedNode:
    candidate: _Candidate
    priority: int
    left: _SelectedNode | None = None
    right: _SelectedNode | None = None


def _line_starts(text: str) -> list[int]:
    """Return raw offsets for the start of each logical line."""
    starts = [0]
    length = len(text)
    index = 0
    while index < length:
        char = text[index]
        if char == "\r":
            index += 1
            if index < length and text[index] == "\n":
                index += 1
            starts.append(index)
            continue
        if char == "\n":
            index += 1
            starts.append(index)
            continue
        index += 1
    return starts


def _snap_crlf_offset(text: str, offset: int) -> int:
    """Treat the position between CR and LF as the start of the next line."""
    length = len(text)
    if 0 < offset < length and text[offset - 1] == "\r" and text[offset] == "\n":
        return offset + 1
    return offset


def _position_at(line_starts: list[int], text: str, offset: int) -> Position:
    """Return the 1-based normalized position for a raw string offset."""
    effective_offset = _snap_crlf_offset(text, offset)
    line_index = bisect_right(line_starts, effective_offset) - 1
    line_start = line_starts[line_index]
    return Position(
        line=line_index + 1,
        column=effective_offset - line_start + 1,
    )


def _location_for(line_starts: list[int], text: str, start: int, end: int) -> Location:
    return Location(
        start=_position_at(line_starts, text, start),
        end=_position_at(line_starts, text, end),
    )


def _candidate_key(candidate: _Candidate) -> tuple[int, int, str]:
    return candidate.start, candidate.end, candidate.rule.rule_id


def _overlaps(candidate: _Candidate, other: _Candidate) -> bool:
    return candidate.start < other.end and other.start < candidate.end


def _rotate_left(node: _SelectedNode) -> _SelectedNode:
    right = node.right
    if right is None:
        return node
    node.right = right.left
    right.left = node
    return right


def _rotate_right(node: _SelectedNode) -> _SelectedNode:
    left = node.left
    if left is None:
        return node
    node.left = left.right
    left.right = node
    return left


def _insert_selected(
    node: _SelectedNode | None,
    candidate: _Candidate,
    priority: int,
) -> _SelectedNode:
    if node is None:
        return _SelectedNode(candidate=candidate, priority=priority)

    key = _candidate_key(candidate)
    node_key = _candidate_key(node.candidate)
    if key < node_key:
        node.left = _insert_selected(node.left, candidate, priority)
        if node.left.priority < node.priority:
            node = _rotate_right(node)
    elif key > node_key:
        node.right = _insert_selected(node.right, candidate, priority)
        if node.right.priority < node.priority:
            node = _rotate_left(node)
    return node


def _neighbor_candidates(
    node: _SelectedNode | None,
    candidate: _Candidate,
) -> tuple[_Candidate | None, _Candidate | None]:
    """Return the predecessor and successor around *candidate* in key order."""
    key = _candidate_key(candidate)
    predecessor: _Candidate | None = None
    successor: _Candidate | None = None

    while node is not None:
        node_key = _candidate_key(node.candidate)
        if key < node_key:
            successor = node.candidate
            node = node.left
        elif key > node_key:
            predecessor = node.candidate
            node = node.right
        else:
            predecessor = node.candidate
            successor = node.candidate
            break

    return predecessor, successor


def _tree_to_sorted_list(node: _SelectedNode | None, output: list[_Candidate]) -> None:
    if node is None:
        return
    _tree_to_sorted_list(node.left, output)
    output.append(node.candidate)
    _tree_to_sorted_list(node.right, output)


def _prefilter_passes(text: str, folded_text: str | None, rule: Rule) -> bool:
    if not rule.prefilter_literals:
        return True

    haystack = folded_text if folded_text is not None else text.casefold()
    return any(literal in haystack for literal in rule.prefilter_literals)


def _collect_candidates(text: str, rules: list[Rule]) -> list[_Candidate]:
    candidates: list[_Candidate] = []
    folded_text: str | None = None
    for rule in rules:
        if rule.prefilter_literals:
            if folded_text is None:
                folded_text = text.casefold()
            if not _prefilter_passes(text, folded_text, rule):
                continue
        for match in rule.pattern.finditer(text):
            if not rule.is_valid(match):
                continue
            start, end = rule.redact_span(match)
            if start == end:
                continue
            candidates.append(_Candidate(rule=rule, start=start, end=end))
    return candidates


def _resolve_overlaps(candidates: list[_Candidate]) -> list[_Candidate]:
    """Choose one candidate for each overlapping character range."""
    ranked = sorted(
        candidates,
        key=lambda item: (
            -item.severity_rank,
            -item.rule.specificity,
            -item.span_length,
            item.start,
            item.end,
            item.rule.rule_id,
        ),
    )
    selected_root: _SelectedNode | None = None
    rng = Random(0)
    for candidate in ranked:
        predecessor, successor = _neighbor_candidates(selected_root, candidate)
        if predecessor is not None and _overlaps(candidate, predecessor):
            continue
        if successor is not None and successor is not predecessor and _overlaps(candidate, successor):
            continue
        selected_root = _insert_selected(selected_root, candidate, rng.getrandbits(63))

    selected: list[_Candidate] = []
    _tree_to_sorted_list(selected_root, selected)
    return selected


def sanitize(text: str, rules: list[Rule]) -> SanitizeResult:
    """Apply *rules* to *text* without storing original matched values.

    Detectors run against the original input. When detector spans overlap,
    ShareClean emits one finding using the highest-severity rule; ties choose
    the most specific detector.
    """
    candidates = _resolve_overlaps(_collect_candidates(text, rules))
    if not candidates:
        return SanitizeResult(cleaned_text=text, findings=[])

    line_starts = _line_starts(text)
    findings: list[Finding] = []
    pieces: list[str] = []
    cursor = 0

    for candidate in candidates:
        findings.append(
            Finding(
                rule_id=candidate.rule.rule_id,
                category=candidate.rule.category,
                severity=candidate.rule.severity,
                location=_location_for(
                    line_starts,
                    text,
                    candidate.start,
                    candidate.end,
                ),
                replacement=candidate.rule.replacement,
                explain=candidate.rule.explain(),
            )
        )
        pieces.append(text[cursor:candidate.start])
        pieces.append(candidate.rule.replacement)
        cursor = candidate.end

    pieces.append(text[cursor:])
    return SanitizeResult(cleaned_text="".join(pieces), findings=findings)
