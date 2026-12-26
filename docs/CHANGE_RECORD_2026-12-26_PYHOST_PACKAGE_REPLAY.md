# Change record — PyHost Cloud / PyGhost package replay (2026-12-26)

Test-only synthetic, no production code, no package/registry/install/token/exploit code.

1. Failure: PyHost Cloud / PyGhost (OX Security, first publicized Dec 17 2026, fifth wave Dec 24) — more than forty malicious PyPI packages; the platform's own package-install feature installs and runs the package, collecting environment variables and Telegram bot tokens; removals do not close the route because new accounts/names re-upload. No evidence of direct PyHost server access; attacker goal Inferred by OX.
2. Authority unchanged; no authority gained or narrowed.
3. Test audit/permit only; denied attempts append audit records with authority_effect=none, no canonical state mutation exposed.
4. Evidence: permit binds tenant + package name + version + content digest + declared capability scope with env access none; exact install consumes once; digest swap, re-uploaded package name, version swap, capability widening to env/token read, env access on, and tenant swap refused; replay refused; audit chain verifies.
5. Boundary: proves kernel behavior at this commit for this synthetic act only; proves nothing about PyHost, PyPI, or any deployment.
6. Claims: incident shape Recorded via OX Security Dec 17-24; attacker goal Inferred; mapping to permit binding Inferred.
7. Legacy scan only; no legacy control path copied.
8. No historical checkpoint manufactured; no temporal-transfer claim.

Eight-pass: Flip swapped digest refused; Reverse re-uploaded name before approval gets no permit; Invert install being intended behavior is not authorization; Inside-Out capability scope widened to env/token read refused; Darken no approval, no consequence; Lighten exact bound install consumes once; Amplify swaps counted in loop, each refused; Negate replay refused.
