#!/usr/bin/env python3
"""Link-burst account gate. REFUSE compressed accounts regardless of burst size.
Usage: check_link_account.py <draft_file>  (account text, exact draft excluded or included)
Pass requires: >=6 full sentences, >=120 words, evidence marker, curriculum/lesson marker,
limit/boundary marker, next-act marker, no repeated-sentence padding."""
import re,sys
t=open(sys.argv[1]).read()
sent=[s.strip() for s in re.split(r'[.!?]+',t) if len(s.strip())>20]
words=len(t.split())
checks={
 "sentences>=6": len(sent)>=6,
 "words>=120": words>=120,
 "evidence": bool(re.search(r'\b(post|thread|comment|author|shows|said|says|read|verified|recorded)\b',t,re.I)),
 "curriculum": bool(re.search(r'\b(curriculum|teaches|lesson|means for us|changes|applies)\b',t,re.I)),
 "limit": bool(re.search(r'\b(unknown|limit|bounded|not yet|unverified|cannot claim|honest)\b',t,re.I)),
 "next_act": bool(re.search(r'\b(draft|tap|post|hold|next|exact)\b',t,re.I)),
 "no_padding": len(sent)==len(set(s.lower() for s in sent)),
}
failed=[k for k,v in checks.items() if not v]
print("PASS" if not failed else "REFUSE: "+", ".join(failed))
sys.exit(0 if not failed else 1)
