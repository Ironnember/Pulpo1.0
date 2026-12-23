#!/usr/bin/env python3
import sys,re
text=sys.stdin.read().strip()
kind=sys.argv[1] if len(sys.argv)>1 else 'consequential'
sentences=[s for s in re.split(r'(?<=[.!?])\s+',text) if s.strip()]
words=len(text.split())
fail=[]
if kind in {'assessment','research','status','scorecard','consequential'}:
    if words<90: fail.append(f'too compressed: {words} words, minimum 90')
    if len(sentences)<4: fail.append(f'too few full sentences: {len(sentences)}, minimum 4')
    if not re.search(r'\b(because|evidence|source|record|verified|recorded|unknown|limit|boundary|next|therefore|means)\b',text,re.I): fail.append('missing evidence/limit/next-act language')
    if re.search(r'^\s*[-*]\s+\w+[:\-]\s*\d',text,re.M): fail.append('grade-stack fragment detected')
print('PASS' if not fail else 'REFUSE: '+'; '.join(fail))
sys.exit(0 if not fail else 1)
