"""seedkeytrace - UDS seed-key algorithm family identifier from traces.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("SK001", 'xor constant recovered', "high", 'key equals seed XOR a constant across pairs'),
    Rule("SK002", 'additive offset recovered', "high", 'key equals seed plus a constant modulo word size'),
    Rule("SK003", 'rotated / shifted seed', "medium", 'key matches a bit rotation or shift of seed'),
    Rule("SK004", 'no consistent family', "info", 'no simple algorithm fits all pairs; may be table-based'),
)
RULE_BY_ID = {r.id: r for r in RULES}


def _pairs_from(text: str):
    data = json.loads(text)
    out = []
    for item in data:
        s = int(str(item.get("seed", "0")), 0)
        k = int(str(item.get("key", "0")), 0)
        width = max(8, (s.bit_length() + 7) // 8 * 8, (k.bit_length() + 7) // 8 * 8)
        out.append((s, k, (1 << width) - 1))
    return out


def audit_text(text: str, source: str = "pairs.json") -> Report:
    try:
        pairs = _pairs_from(text)
    except (ValueError, TypeError) as exc:
        r = Report()
        r.errors.append(str(exc))
        return r
    if not pairs:
        return build_report([], scanned=0)
    findings = []
    # XOR constant: all pairs share seed ^ key
    xors = {s ^ k for s, k, _ in pairs}
    if len(xors) == 1:
        x = xors.pop()
        findings.append(make(RULE_BY_ID, source, 0, "SK001", f"xor=0x{x:X} (matches {len(pairs)}/{len(pairs)} pairs)"))
    # Additive offset mod word size
    adds = {(k - s) & mask for s, k, mask in pairs}
    if len(adds) == 1:
        a = adds.pop()
        findings.append(make(RULE_BY_ID, source, 0, "SK002", f"add=0x{a:X} (matches {len(pairs)}/{len(pairs)} pairs)"))
    # Rotate left by r for some r
    width = max(mask.bit_length() for _, _, mask in pairs)
    for r in range(1, width):
        def rol(v, rr, w=width, m=(1 << width) - 1):
            return ((v << rr) | (v >> (w - rr))) & m
        if all(rol(s, r) == k for s, k, _ in pairs):
            findings.append(make(RULE_BY_ID, source, 0, "SK003", f"rol={r} bits (matches {len(pairs)}/{len(pairs)} pairs)"))
            break
    if not findings:
        findings.append(make(RULE_BY_ID, source, 0, "SK004", "no simple family fits all pairs"))
    return build_report(findings, scanned=len(pairs))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
