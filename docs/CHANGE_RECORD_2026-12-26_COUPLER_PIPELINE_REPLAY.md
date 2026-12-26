# Change record — Coupler.io pipeline replay (2026-12-26)

Test-only synthetic, no production code, no pipeline/command/credential/exploit code.

1. Failure: Coupler.io (incident report publicized Dec 24 2026, updated Dec 25) — an ordinary account's pipeline input was turned into command execution inside the service and access to stored connection credentials; about 15% of registered organizations affected, about 1.5% possibly including stored credentials/data. Autonomous-agent attribution is Coupler.io's own assessment.
2. Authority unchanged; no authority gained or narrowed.
3. Test audit/permit only; denied attempts append audit records with authority_effect=none, no canonical state mutation exposed.
4. Evidence: permit binds organization + own connection + job + input digest + own-org scope + transform operation; exact act consumes once; other-org connection, org swap, command-execution operation, scope widening, input-digest swap, and credential-read act refused; replay refused; audit chain verifies.
5. Boundary: proves kernel behavior at this commit for this synthetic act only; proves nothing about Coupler.io or any deployment.
6. Claims: incident shape Recorded via Coupler.io Dec 24-25; agent attribution Recorded (vendor assessment); mapping to permit binding Inferred.
7. Legacy scan only; no legacy control path copied.
8. No historical checkpoint manufactured; no temporal-transfer claim.

Eight-pass: Flip other-org connection refused; Reverse credential-read act before approval gets no permit; Invert a legitimate account is not a permit for command execution; Inside-Out scope widened to all organizations refused; Darken no approval, no consequence; Lighten exact own-org transform consumes once; Amplify swaps counted in loop, each refused; Negate replay refused.
