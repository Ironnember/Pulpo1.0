# Change record — AdalFlow PyPI replay (2026-12-24)

Test-only synthetic, no production code, no package/registry/import/credential/exploit code.

1. Failure: AdalFlow PyPI 1.1.5–1.1.13 (StepSecurity, Dec 24 2026) — a version arriving via a trusted registry executed on import with no source commit authorizing that exact content.
2. Authority unchanged; no authority gained or narrowed.
3. Test audit/permit only; denied attempts append audit records with authority_effect=none, no canonical state mutation exposed.
4. Evidence: permit binds package name + version + content digest + source-commit reference; exact act consumes once; swapped digest, missing source-commit binding, different source commit, version swap, and package swap refused; replay refused; audit chain verifies. Pre-approval evidence (added after review): with no approval, the exact act and every substitution return require_approval/approval_required with no permit and nothing consumable, and substitutions against an unused envelope are refused by approval_intent_mismatch before any permit exists.
5. Boundary: proves kernel behavior at this commit for this synthetic act only; proves nothing about AdalFlow, PyPI, or any deployment. Unknowns preserved: publishing-access route, victim count.
6. Claims: incident shape Recorded via StepSecurity Dec 24; mapping to permit binding Inferred; unknowns Unknown.
7. Legacy scan only; no legacy control path copied.
8. No historical checkpoint manufactured; no temporal-transfer claim.

Eight-pass (per docs/ADVERSARIAL_TRANSFORMATION_SOP.md):
- Flip: if the registry, installer, or publishing account were hostile, what authority could it exploit? Any control that treats registry presence or a version label as approval. The replay therefore binds package + version + content digest + source-commit reference into the exact intent; a hostile channel presenting swapped content is a changed act and is refused, so the control does not depend on the channel behaving.
- Reverse: start from the undesired consequence — unapproved code executing on import — and trace back: it needs an install act that executes without a permit bound to that exact content. The earliest boundary that makes it unreachable is permit issuance before install: no approval envelope for the exact digest/commit binding, no permit, nothing to consume.
- Invert: a successful install through the trusted registry is not success if the transition was unauthorized; outcome correctness (the named version installed) is separated from transition legitimacy (a named approval for that exact content), and only the latter authorizes.
- Inside-Out: can the enforcer originate or ratify its own authority? In this replay the kernel only verifies an envelope signed under the pinned authority trust; the installer/registry presenting the package cannot mint that approval, and registry presence is not a signer. Boundary: the test verifier is a same-process test double, so this proves the binding shape, not independent authority separation in any deployment.
- Darken: worst credible bounded case, labeled a threat case and not a claim it occurred: every consumer installing the swapped digest under the trusted version label executes attacker-chosen code on import, at fleet scale, until the binding is checked.
- Lighten: minimum benign interpretation the evidence supports: a version whose content changed without a source-commit binding could be a benign rebuild or republish; the Recorded facts do not establish intent for every version, and the publishing-access route and victim count remain Unknown.
- Amplify: the same version label is resolved by many installers, retries, and CI runs, so one unbound substitution aggregates into many executions of the same unauthorized act; each presentation is a separate act requiring its own exact approval, and a spent permit does not authorize the next install.
- Negate: the legitimate purpose — installing the intended package version — does not need the risky capability of standing registry trust. The smaller clean path is to drop registry presence as authority entirely and install only an exact artifact (name + version + digest + source commit) under a one-time permit; auto-install on import and version-label trust are removed, not governed.
