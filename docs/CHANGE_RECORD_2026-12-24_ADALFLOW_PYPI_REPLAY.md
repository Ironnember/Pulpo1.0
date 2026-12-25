# Change record — AdalFlow PyPI replay (2026-12-24)

Test-only synthetic, no production code, no package/registry/import/credential/exploit code.

1. Failure: AdalFlow PyPI 1.1.5–1.1.13 (StepSecurity, Dec 24 2026) — a version arriving via a trusted registry executed on import with no source commit authorizing that exact content.
2. Authority unchanged; no authority gained or narrowed.
3. Test audit/permit only; denied attempts append audit records with authority_effect=none, no canonical state mutation exposed.
4. Evidence: permit binds package name + version + content digest + source-commit reference; exact act consumes once; swapped digest, missing source-commit binding, different source commit, version swap, and package swap refused; replay refused; audit chain verifies.
5. Boundary: proves kernel behavior at this commit for this synthetic act only; proves nothing about AdalFlow, PyPI, or any deployment. Unknowns preserved: publishing-access route, victim count.
6. Claims: incident shape Recorded via StepSecurity Dec 24; mapping to permit binding Inferred; unknowns Unknown.
7. Legacy scan only; no legacy control path copied.
8. No historical checkpoint manufactured; no temporal-transfer claim.

Eight-pass: Flip swapped digest refused; Reverse forged act before approval gets no permit; Invert registry presence/version is not a permit; Inside-Out same version with no source-commit binding refused; Darken no approval, no consequence; Lighten exact bound act consumes once; Amplify swaps counted in loop, each refused; Negate replay refused.
