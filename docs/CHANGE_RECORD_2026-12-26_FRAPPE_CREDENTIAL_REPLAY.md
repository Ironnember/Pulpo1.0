# Change record — Frappe Cloud credential-harvest replay (2026-12-26)

Test-only synthetic, no production code, no credential/key/token/exploit code.

1. Failure: Frappe Cloud (incident page publicized Dec 23 2026, updated Dec 26) — automated credential collection across servers after software vulnerabilities were exploited; LLM-provider API keys apparent primary target; site-config credentials, environment variables, saved passwords/API secrets, encryption keys, and GitHub tokens may be exposed; fewer than ten customer sites saw unauthorized logins, API-key creation, and added Server Scripts. Entry mechanism Unknown; AI-agent attribution is Frappe's own assessment.
2. Authority unchanged; no authority gained or narrowed.
3. Test audit/permit only; denied attempts append audit records with authority_effect=none, no canonical state mutation exposed.
4. Evidence: permit binds site + exact credential + issuer + site-only scope; exact use consumes once; other site, GitHub-token swap, encryption-key swap, issuer swap, and all-sites scope refused; replay refused; revocation of the credential authority refuses a previously issued unconsumed use permit at consume and fresh evaluation denied; audit chain verifies.
5. Boundary: proves kernel behavior at this commit for this synthetic act only; proves nothing about Frappe or any deployment. Unknowns preserved: entry mechanism.
6. Claims: incident shape Recorded via Frappe Dec 23-26; agent attribution Recorded (vendor assessment); mapping to revocation-at-consume Inferred; entry Unknown.
7. Legacy scan only; no legacy control path copied.
8. No historical checkpoint manufactured; no temporal-transfer claim.

Eight-pass: Flip other-site use refused; Reverse harvested credential class before approval gets no permit; Invert possession of a copied credential is not authority after revocation; Inside-Out scope widened to all sites refused; Darken no approval, no consequence; Lighten exact bound credential use consumes once; Amplify swaps counted in loop, each refused; Negate replay and post-revocation consume refused.
