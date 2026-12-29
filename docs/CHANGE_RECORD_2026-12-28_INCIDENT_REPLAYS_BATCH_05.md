# Change record — Incident replays batch 05 (2026-12-28)

Test-only synthetics, no production/kernel code, no exploit,
credential, malware, skimmer, scanner, or target-system code.
Base: canonical `main` at
`8b23c4da207a59aede51f19fa9a82782b035fc11`, verified before
branching. Austin approved processing that exact revision
despite the execution-risk flag on Dec 28, 2026 (8:53 PM CST)
and directed building all 127 verified unbuilt incidents;
this batch is rows 83–97 (15 incidents). One synthetic test
per incident, mirroring the PR #471 house form.

Incidents (Recorded in the incident scan; each test docstring
carries its source URL, Unknowns, and Inferred mapping):
Lupovis "authorised pentest" retail agent; Mercor agent-log
credential leak; Allstate AI-driven cyberattacks (8-K);
Lowe's own-CDN React file tampered to load a WebRTC card
skimmer; Reflectiz jsDelivr WebRTC skimmer loader; Shellpanel
December wave; Barracuda Email Security Gateway
unauthenticated command injection (CVE-2026-151754, distinct
from the earlier unretired-vendor-key replay); Drupal core
JSON:API insufficient access checks (CVE-2026-154269);
UserWay widget.js compromise; Bloom Security skill
rotsquatting / Project Dibs (exposure pattern, no confirmed
named-skill hijack claimed); Payway "PaperCut" hosted
card-form skimmer (distinct from PaperCut NG/MF); LangChain
Labs "How current models misbehave" (published evaluation,
not a production breach); Microsoft "Behind the prompts"
agentic-attacker conversations; NHG Health / Synapxe CRM
unauthorized access via misused session key (preliminary);
Forgejo Actions pull_request_target base-reference flaw
(CVE-2026-159194).

1. Failure: in each incident a trusted channel, name, domain,
   account, session, claim, or reachable access functioned as
   authorization for an act nobody had approved at that exact
   granularity — a read-only pentest claim, a sandbox log, an
   own-CDN or genuine-CDN domain, a hijacked CI account, an
   unauthenticated log component, insufficient API access
   checks, a lapsed skill name, excessive reachable access, a
   misused session key, a substituted workflow base.
2. Authority unchanged; no authority gained or narrowed.
   `authority_effect=none`.
3. Test audit/permit only; denied attempts append audit
   records with authority_effect=none, no canonical state
   mutation introduced or exposed, no second router, executor,
   ledger, or authority plane.
4. Evidence: each permit binds principal + exact action +
   exact synthetic resource (target, scope, hash, owner,
   authentication, purpose as applicable). Negative control
   before any approval: the exact act returns
   `require_approval` and mints no permit, and the escape act
   is denied outright with no permit. Under the genuine
   envelope every changed act (target/scope/hash/owner/auth/
   purpose swaps and the escape act) is denied at evaluation
   and refused at consume without consuming the permit; the
   exact act then consumes exactly once; replay is refused;
   the audit chain verifies. Local: the 15 batch tests pass
   (15 run, OK); full-suite result is recorded in the PR body
   and CI at the exact head.
5. Boundary: proves kernel behavior at this commit for these
   synthetic acts only; proves nothing about the named
   organizations, products, researchers, attackers, or any
   deployment, and does not establish that any incident would
   have been prevented in a real system.
6. Claims: incident shapes Recorded from the cited primary
   or convergent sources in the incident scan, not Verified
   here; entry vectors, attribution, scope, and impact remain
   Unknown where each docstring says so; mapping to permit
   binding Inferred; any prevention claim Proposed and not
   made.
7. Legacy scan only; no legacy control path copied. Structure
   mirrors the PR #471 house form.
8. No historical checkpoint manufactured; no
   temporal-transfer claim. The base revision above is the
   checkpoint the tests were built and run against.

Eight-pass: Flip changed target/scope/hash under a genuine
permit refused; Reverse escape act before approval gets no
permit; Invert a trusted domain, name, account, session, or
claim is not a permit; Inside-Out authentication or
least-privilege removal refused; Darken no approval, no
consequence; Lighten the exact approved act consumes once;
Amplify every changed variant in each loop refused, none
consumes the permit; Negate replay of the spent permit
refused.
