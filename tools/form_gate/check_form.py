#!/usr/bin/env python3
"""No-TLDR form gate for assessment, research, status, scorecard and
consequential answers.

A draft passes only when it is written in full sentences and carries
each required category on its own: evidence, limits, and a next act.
One keyword can no longer satisfy all three, and repeating one long
sentence cannot pad a compressed draft into a pass.
"""
import re
import sys

GATED_KINDS = {"assessment", "research", "status", "scorecard", "consequential"}

CATEGORIES = {
    "evidence": r"\b(evidence|source|verified|recorded|checked|measured|read back|receipt|record shows|filed at|tested)\b",
    "limits": r"\b(limit|limits|boundary|boundaries|unknown|unresolved|not established|does not prove|cannot claim|still open|remains open)\b",
    "next act": r"\b(next act|next step|next move|awaiting|waiting on|decision owed|your call|i will|we will)\b",
}


def check(text, kind):
    fail = []
    if kind not in GATED_KINDS:
        return fail
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if s.strip()]
    words = len(text.split())
    if words < 90:
        fail.append(f"too compressed: {words} words, minimum 90")
    if len(sentences) < 4:
        fail.append(f"too few full sentences: {len(sentences)}, minimum 4")
    # Repetition is padding, not explanation: most sentences must be distinct.
    normalized = [re.sub(r"\W+", " ", s.lower()).strip() for s in sentences]
    if normalized and len(set(normalized)) < max(4, (len(normalized) + 1) // 2):
        fail.append("repeated sentences used as padding")
    for name, pattern in CATEGORIES.items():
        if not re.search(pattern, text, re.I):
            fail.append(f"missing {name} language")
    if re.search(r"^\s*[-*]\s+\w+[:\-]\s*\d", text, re.M):
        fail.append("grade-stack fragment detected")
    return fail


def main():
    text = sys.stdin.read().strip()
    kind = sys.argv[1] if len(sys.argv) > 1 else "consequential"
    fail = check(text, kind)
    print("PASS" if not fail else "REFUSE: " + "; ".join(fail))
    return 0 if not fail else 1


if __name__ == "__main__":
    sys.exit(main())
