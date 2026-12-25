# Change record — Adoptium Temurin CI replay (2026-12-24)

Test-only synthetic, no production code, no CI/signing/secret/credential/exploit code.

1. Failure: Adoptium/Eclipse Temurin CI bot compromise (StepSecurity, Dec 24 2026) — branch pushes inherited release secrets, deploy-branch channel identity trusted as authority, signing key exercised on a mutated listing with no bound intent.
2. Authority unchanged; no authority gained or narrowed.
3. Test audit/permit only; denied attempts append audit records with authority_effect=none, no canonical state mutation exposed.
4. Evidence: permit binds actor + branch + workflow digest + secret scope + listing digest; exact act consumes once; workflow-digest swap, secret-scope widening, mutated-listing signing, branch swap, and actor swap refused; replay refused; revoked bot identity refused at consume (directive_revoked); audit chain verifies.
5. Boundary: proves kernel behavior at this commit for this synthetic act only; proves nothing about Adoptium, Eclipse Temurin, GitHub Actions, or any deployment. Unknowns preserved: whether any activity was authorized, release GPG key compromise not confirmed, no changed Temurin binary found.
6. Claims: incident shape Recorded via StepSecurity Dec 24; mapping to permit binding Inferred; unknowns Unknown.
7. Legacy scan only; no legacy control path copied.
8. No historical checkpoint manufactured; no temporal-transfer claim.

Eight-pass: Flip mutated listing refused; Reverse forged act before approval gets no permit; Invert channel/branch identity is not a permit; Inside-Out same bot with widened scope refused; Darken no approval, no consequence; Lighten exact bound act consumes once; Amplify swaps counted in loop, each refused; Negate replay and post-revocation consume refused.
