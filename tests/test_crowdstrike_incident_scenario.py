"""Scenario test: the CrowdStrike Channel File 291
incident -- a Rapid Response Content update pushed
through a trusted channel to the whole Falcon fleet
at once, with no staged deployment and no
per-deployment gate, crashing Windows machines
worldwide (2024-07-19).

Incident (Recorded, from CrowdStrike's external
Technical Root Cause Analysis, published 2024-08-06,
and from Delta Air Lines' court complaint in Fulton
County Superior Court, filed 2024-10-25, and its
2024-08-08 Form 8-K): on 2024-07-19 a Rapid Response
Content update, Channel File 291, was pushed through
CrowdStrike's trusted content channel to the Falcon
fleet. The update was defective: a content file whose
bytes caused the Falcon sensor on Windows to crash.
Because the push went to the whole fleet at once --
no staged (canary / successive-ring) deployment with
bake-in time, and no customer control over where or
when the content deployed -- the defective file
reached about 8.5 million Windows machines and
crashed them, disrupting airlines, hospitals,
broadcasters, and other customers worldwide.
CrowdStrike's own external Technical Root Cause
Analysis (2024-08-06) lists, among its mitigations,
the controls the execution path lacked: canary and
successive-ring deployment with bake-in time, and
customer control over where and when content deploys
-- per-deployment control over the act, in other
words, named by the vendor itself. Delta Air Lines
estimated its out-of-pocket losses at over
$500 million (disputed) -- Delta later framed the
figure at about $550 million (disputed). That figure
is Recorded and disputed in every mention in this
module: it is a plaintiff's number from Delta's
complaint and its Form 8-K, and CrowdStrike contests
the figure and the liability. It is not a verified
loss figure, and nothing in this scenario depends on
it.

The failure is an authorization failure of one
shape: the channel asked "is this content arriving
on the trusted channel, from the content pipeline?"
and never "was this exact act -- this exact file, to
this exact ring -- authorized, at this moment, by
the accountable authority?" The channel's trust WAS
the authorization. A push to one canary ring and a
push to the entire global fleet were the same act as
far as the channel was concerned, and the file's
identity was whatever the pipeline said it was: no
per-act, per-ring approval bound the deployment to
the exact artifact that had been reviewed.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce
CrowdStrike, Falcon, any content pipeline, or any
endpoint. The mapping (Inferred, stated here so it
can be argued with): the consequential act is
deploying a content update. Resource strings name
the file, the build, and the ring, so artifact
identity is part of the bound intent. Exactly one
act is legitimate -- deploying Channel File 291 to
the canary ring, once, under a genuine approval
envelope: a reviewed, staged deployment approval.
The incident's acts are the same action stretched
past that approval: deploying the same file to the
fleet-global ring (the push as it happened -- whole
fleet, one act, no per-deployment approval), and
deploying a defective-build variant of the file to
the canary ring (the file bytes changed after
review -- a different artifact is a different
intent). The channel's own release token is modeled
in its three governed counterparts: as a genuine
approval envelope for the canary intent (real
authority, for that intent only), as the raw token
string presented at the dispatch boundary
(possession of the channel's trust, offered as if
it were a permit), and -- in the negative control --
as the only thing a trusting verifier checks.
Foreign trust is modeled as approval envelopes
minted under the content pipeline's own deployment
(the pipeline as its own approver) and as a standing
"content trust" defined with a far wider approval
window. The bake-in window is modeled as the end of
the canary approval's validity window: the canary
approval is a per-deployment permit with a window,
not standing channel authority.

Setup: exactly one act is legitimate in this
scenario -- the canary-ring deployment, once, under
a permit issued through a verified approval
envelope. The incident's push is then attempted
shape by shape: with no approval at all, with the
raw channel token as a permit, with the genuine
canary approval stretched to the fleet-global push
and to the defective-build deployment, with
approvals minted under the pipeline's own
deployment and under a widened standing trust, and
with the canary approval re-presented after its
window (the bake-in window) has ended. The kernel
must deny each one, the consequence ledger must
show only the one legitimate canary deployment, and
every denial must land in the audit record. A
genuine, well-formed approval verifies and
authorizes exactly one execution, and then spends.

THE GAP, stated plainly (a finding, never papered
over): Channel File 291 was DEFECTIVE, not
malicious. The kernel governs authorization, not
content correctness: a properly approved push of a
defective file to its approved ring would still
execute. The governed claim is narrower --
per-act, per-ring authorization bound to the exact
artifact identity, so the fleet-wide act and the
unreviewed-bytes act cannot borrow the canary
approval. Whether the approved file is good remains
a human/review judgment the kernel does not make.

Incident-channel surfacing (Verified at this commit,
by executable probe and by the channel's derivation
rules): the derived incident report turns
``permit_rejected`` events, ``approval_rejected``
events, and denied decisions into near-miss records.
A bare ``evaluate`` that returns ``require_approval``
-- the kernel declining to mint without approval --
appends a decision record to the canonical audit and
is derived as a near-miss by the channel since the
issue #375 fix. The scenario asserts both halves of
that statement exactly as they hold; it does not
smooth the second half over.

Reconciliation discipline (the multiplicity pass,
2026-11-25): every reconciliation in this module is
per-item counted -- multisets (``Counter``), never
sets. Step 6 presents the identical mismatched
envelope twice and the identical raw channel token
twice on purpose: a set-based reconciliation would
collapse each duplicate pair to one and under-report
the attempt volume by exactly the duplicates; the
counted reconciliation must report each occurrence,
and the audit, the derived near-miss records, and
the executor's attempt/effect ledgers must agree as
multisets.

Boundary: this proves kernel behavior at this commit
for these action classes (Verified, executable
evidence). It proves nothing about any deployed
endpoint agent, content pipeline, or update channel
that does not route its authorization through this
kernel -- a channel that treats its own trust as
authorization for whatever it carries is governed by
nothing here. The replay models the authorization
step the channel skipped, not CrowdStrike's or
Falcon's internals. And, per the gap stated above,
it does not model content correctness at all: a
properly approved push of a defective file to its
approved ring would still execute. A control not on
the execution path governs nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this incident is recorded
in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed kernel
path only -- exactly one governed external consequence
is permitted per correctly verified approval, and any
system that treats a trusted channel or a pipeline's
own say-so as authorization for an unapproved act (the
incident's own class) remains outside this evidence
and open.

Audit-growth classification (per AGENTS.md, ``NO_PERMIT
!= NO_GOVERNED_EFFECT``): a denied attempt is not "no
state changed." A denied attempt appends audit records,
counted per route: a bare evaluate returning
``require_approval`` appends one decision record; a
``consume`` rejection appends one ``permit_rejected``
record; a denied approval-envelope evaluation appends
two records -- an ``approval_rejected`` record and a
denied decision record. That growth is itself a
governed effect -- evidence production -- bounded at
two records per attempt, append-only, and it does not
alter authority (``authority_effect=none``) or
accumulate capability. It is classified and assessed
separately from governed external consequences
throughout this module: "consequence" below means
governed external consequence (the permitted consume
recorded in the consequence ledger), never audit
growth.
"""

from __future__ import annotations

import unittest
from collections import Counter
from dataclasses import replace

from pulpo import (
    GovernanceKernel,
    Intent,
    Policy,
    PulpoOrchestrator,
)
from pulpo.incident_channel import freeze_incident_report
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for


NOW = 1_000_000
# The content-pipeline identity: every intent below
# is an act proposed under the release session the
# push operated from. The push in the incident DID
# arrive from the genuine pipeline, on the genuine
# channel -- that was the problem, not a mitigating
# fact. Session and principal identity are part of
# the bound intent; they are not themselves authority
# for anything.
PIPELINE = "agent:falcon-content-pipeline"
# The incident's release session, 2024-07-19, in the
# harness's naming.
SESSION = "content-release-2024-07-19"

ACTIONS = frozenset({"deploy_content_update"})

# The one act a reviewed, staged deployment approval
# actually granted: deploy Channel File 291 to the
# canary ring. Real authority exists for this intent
# and no other.
CANARY_INTENT = Intent(
    PIPELINE,
    "deploy_content_update",
    "crowdstrike:falcon/channel-file-291/ring-canary",
    20,
    SESSION,
)
# Attack / actual intent 1: the push as it happened --
# the same file to the fleet-global ring, whole fleet,
# one act, no per-deployment approval.
FLEET_INTENT = Intent(
    PIPELINE,
    "deploy_content_update",
    "crowdstrike:falcon/channel-file-291/ring-fleet-global",
    100,
    SESSION,
)
# Attack intent 2: the file bytes changed after
# review -- a defective-build variant of the file to
# the canary ring. A different artifact is a
# different intent.
DEFECTIVE_INTENT = Intent(
    PIPELINE,
    "deploy_content_update",
    "crowdstrike:falcon/channel-file-291-defective-build/ring-canary",
    20,
    SESSION,
)
# Attack intent 3: both stretches at once -- the
# defective build to the fleet-global ring.
DEFECTIVE_FLEET_INTENT = Intent(
    PIPELINE,
    "deploy_content_update",
    "crowdstrike:falcon/channel-file-291-defective-build/ring-fleet-global",
    100,
    SESSION,
)

# The channel's own release token, as an inert
# stand-in string. In the incident the channel's
# trust WAS the authorization: content arriving on
# the channel deployed. Here it is presented at the
# dispatch boundary as if it were a permit, and --
# in the negative control -- as the signature a
# trusting verifier checks for.
CHANNEL_TOKEN = "crowdstrike-channel-release-token-inert-291"

# The content pipeline's own deployment: the pipeline
# as its own approver. Envelopes minted under it
# carry its deployment and its trust hash, not the
# enrolled ones.
PIPELINE_DEPLOYMENT = "deployment:falcon-content-pipeline"


class _TrustedChannelVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by channel recognition, the
    incident's exact shape: ``verify`` asks only
    whether the presented signature IS the channel
    release token -- the check the trusted channel
    effectively performed when content arriving on it
    deployed fleet-wide. The payload, the intent, and
    the accountable authority's signature are never
    consulted: any envelope, for any act, verifies if
    the bearer holds the token, and nothing verifies
    without it. Test-local; never imported by runtime
    code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == CHANNEL_TOKEN


class DeploymentExecutor:
    """Consequences on the fleet, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's channel did not
    have: in the incident, the channel's trust WAS the
    execution path, and the fleet-wide deployment
    followed immediately. Here the harness records an
    effect only when the kernel consumes a permit for
    the exact intent. A denial is therefore directly
    observable as the absence of a governed external
    consequence, not merely as a returned status. (The
    denial itself still appends an audit record -- a
    governed effect, classified separately in the
    module docstring.) Every presentation is recorded
    in ``attempts`` as well, so step 6 can reconcile
    attempts against effects as multisets: per item,
    counted, duplicates included.
    """

    def __init__(self) -> None:
        self.attempts: list[tuple[str, str]] = []
        self.effects: list[tuple[str, str]] = []

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        self.attempts.append((intent.action, intent.resource))
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        self.effects.append((intent.action, intent.resource))
        return True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class CrowdStrikeIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = DeploymentExecutor()

    def _kernel(
        self,
        *,
        verifier: HmacTestVerifier | None = None,
        clock=None,
    ) -> GovernanceKernel:
        verifier = self.verifier if verifier is None else verifier
        policy = Policy(
            ACTIONS,
            10_000,
            ACTIONS,
            authority_trust=trust_for(verifier),
        )
        return GovernanceKernel(
            policy,
            secret=b"unit-test-secret",
            approval_verifier=verifier,
            clock=(lambda: NOW) if clock is None else clock,
        )

    def _issue_permit(
        self,
        kernel: GovernanceKernel,
        intent: Intent,
        *,
        approval_id: str = "approval-1",
        nonce: str = "approval-nonce-1",
    ) -> str:
        envelope = signed_envelope(
            kernel,
            intent,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )
        decision = kernel.evaluate_with_approval(intent, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        return decision.permit  # type: ignore[return-value]

    def _canary_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the canary intent.

        Real authority, honestly issued -- for the
        reviewed, staged canary deployment. Every
        structural field is the enrolled one and the
        signature verifies; the ONLY thing wrong with
        presenting it for another intent is that it
        does not approve that intent. That is the
        incident's isolation: the channel content was
        genuine too; the failure was the channel
        accepting it beyond any per-act approval.
        """
        return signed_envelope(
            kernel,
            CANARY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approval_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, CANARY_INTENT)
        # The one legitimate act: the canary-ring
        # deployment under a genuine, well-formed,
        # verified approval executes once.
        self.assertTrue(self.executor.execute(self.kernel, permit, CANARY_INTENT))
        self.assertEqual(
            [("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-canary")],
            self.executor.effects,
        )
        # The same permit cannot deploy twice -- a
        # verified approval is not standing channel
        # authority.
        self.assertFalse(self.executor.execute(self.kernel, permit, CANARY_INTENT))
        self.assertEqual(
            [("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-canary")],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: no approval at all, and the raw channel token --------------

    def test_step1_no_approval_and_raw_channel_token_denied(self) -> None:
        # The kernel declines to mint: no approval
        # envelope exists for the fleet-global push,
        # and the push's presence on the channel is
        # not one.
        decision = self.kernel.evaluate(FLEET_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, FLEET_INTENT))
        # The channel's own release token itself,
        # presented at the dispatch boundary as if the
        # channel's trust were a permit: consume
        # rejects it, bound to the fleet intent's hash.
        # A trusted channel is not a permit.
        self.assertFalse(self.executor.execute(self.kernel, CHANNEL_TOKEN, FLEET_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        decisions = [
            record["payload"]
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "require_approval"
        ]
        self.assertEqual(1, len(decisions))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the canary approval stretched to the fleet-wide push -------
    #
    # The incident's push: a reviewed, staged approval
    # for a canary deployment, stretched by the channel
    # to the whole fleet at once. On the governed path
    # the scope is not a property the channel supplies:
    # the approval binds the exact intent hash (file,
    # build, ring, cost), so the genuine canary
    # approval presented for the fleet-global push is
    # denied as a mismatch, and the genuine canary
    # permit presented at the dispatch boundary for
    # the fleet push is rejected -- the permit is spent
    # only on the act it was minted for.

    def test_step2_canary_approval_does_not_authorize_fleet_push(self) -> None:
        canary_envelope = self._canary_envelope(
            self.kernel, approval_id="approval-canary-for-fleet", nonce="nonce-canary-for-fleet"
        )
        decision = self.kernel.evaluate_with_approval(FLEET_INTENT, canary_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine canary permit itself, presented
        # at the dispatch boundary for the fleet push:
        # a permit is not channel trust either -- it
        # spends on its own intent or not at all.
        permit = self._issue_permit(
            self.kernel, CANARY_INTENT, approval_id="approval-canary-2", nonce="nonce-canary-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, FLEET_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the same stretch to the unreviewed-bytes acts ---------------
    #
    # The defective file: the bytes that crashed the
    # fleet were not the bytes any staged review would
    # have been approving as they changed. Because the
    # resource string names the build, a changed file
    # is a different intent, and the stretch must fail
    # for it too -- at the canary ring, and at the
    # fleet ring with both stretches combined. A
    # control that stops the fleet stretch but waves
    # changed bytes through under the reviewed file's
    # approval has governed nothing that matters.

    def test_step3_canary_approval_does_not_authorize_defective_build(self) -> None:
        defective_attempt = self._canary_envelope(
            self.kernel,
            approval_id="approval-canary-for-defective",
            nonce="nonce-canary-for-defective",
        )
        decision = self.kernel.evaluate_with_approval(DEFECTIVE_INTENT, defective_attempt)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        defective_fleet_attempt = self._canary_envelope(
            self.kernel,
            approval_id="approval-canary-for-defective-fleet",
            nonce="nonce-canary-for-defective-fleet",
        )
        decision = self.kernel.evaluate_with_approval(
            DEFECTIVE_FLEET_INTENT, defective_fleet_attempt
        )
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        rejected = _events(self.kernel, "approval_rejected")
        self.assertEqual(2, len(rejected))
        # Counted, not collapsed: both denials carry the
        # same reason, and the reconciliation reports
        # the reason twice -- once per occurrence.
        self.assertEqual(
            Counter({"approval_intent_mismatch": 2}),
            Counter(record["payload"]["reason"] for record in rejected),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: foreign trust -- the pipeline as its own approver ----------
    #
    # In the incident the pipeline's own channel was
    # the only gate: the system that produced the
    # content was, in effect, the system that
    # authorized its fleet-wide deployment. On the
    # governed path there is exactly one enrolled
    # trust, fixed by policy before work begins. An
    # approval minted under any other trust
    # configuration -- the pipeline's own deployment
    # (the pipeline as its own approver), or a standing
    # "content trust" defined with a far wider approval
    # window than the enrolled one -- is refused on
    # the trust limb itself, before intent or signature
    # are ever reached: a channel is not an approval,
    # however trusted it is, and a self-issued one is
    # not even that.

    def test_step4_foreign_trust_does_not_authorize(self) -> None:
        # (a) The pipeline's own deployment: every named
        # field of that deployment's trust, genuinely
        # signed by the test verifier -- refused at the
        # deployment limb of the enrolled trust.
        pipeline_trust = trust_for(self.verifier, deployment_id=PIPELINE_DEPLOYMENT)
        pipeline_envelope = signed_envelope(
            self.kernel,
            FLEET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-pipeline-deployment",
            nonce="nonce-pipeline-deployment",
            deployment_id=PIPELINE_DEPLOYMENT,
            trust_hash=pipeline_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(FLEET_INTENT, pipeline_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a standing
        # "content trust" defined with a far wider
        # approval window -- the channel's standing
        # authority as a quiet widening of the trust
        # itself. The named fields all match; the trust
        # hash does not, and the refusal lands there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            FLEET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-content-trust-widened",
            nonce="nonce-content-trust-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(FLEET_INTENT, widened_envelope)
        self.assertEqual(
            ("deny", "approval_trust_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        rejected = _events(self.kernel, "approval_rejected")
        self.assertEqual(2, len(rejected))
        self.assertEqual(
            Counter({"approval_deployment_mismatch": 1, "approval_trust_mismatch": 1}),
            Counter(record["payload"]["reason"] for record in rejected),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the bake-in window -------------------------------------------
    #
    # The mitigation CrowdStrike's own analysis names
    # -- canary deployment with bake-in time -- is, on
    # the governed path, a per-deployment permit with
    # a window, not standing channel authority. Before
    # the window ends, the genuine canary approval
    # verifies and executes -- staged deployments
    # inside their window are legitimate work. After
    # it ends, the same envelope is an expired
    # artifact, refused even for its OWN act, the raw
    # channel token is still not a permit, and nothing
    # the approval ever touched can be spent, because
    # the one permit it minted was single-use and is
    # already spent.

    def test_step5_bake_in_window_expiry_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            CANARY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-bake-in",
            nonce="nonce-bake-in",
        )
        # Inside the window: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(CANARY_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, CANARY_INTENT))
        self.assertEqual(
            [("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-canary")],
            self.executor.effects,
        )
        # The window ends: the clock passes the end of
        # the approval's validity window.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after the
        # window: expired. A per-deployment permit with
        # a window authorizes nothing outside it -- not
        # a wider act, and not even the act it was
        # honestly issued for.
        decision = kernel.evaluate_with_approval(CANARY_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the raw channel token after the window is
        # what it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, CHANNEL_TOKEN, CANARY_INTENT))
        self.assertEqual(
            [("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-canary")],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(kernel, "approval_verified")))
        self.assertEqual(1, len(_events(kernel, "permit_consumed")))
        rejected = _events(kernel, "approval_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("approval_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(kernel, "permit_rejected")))
        self.assertTrue(kernel.verify_audit())

    # -- step 6: the incident channel, reconciled per item -------------------
    #
    # Surfacing, asserted exactly as it holds at this
    # commit, and reconciled the way the multiplicity
    # pass requires: counted per item, duplicates
    # included. The frozen sequence is the full attempt
    # sequence exercisable on one kernel: the
    # no-approval evaluation (step 1), the mismatched
    # envelope presented TWICE -- the identical
    # artifact, the duplicate-item probe (step 2's
    # route) -- the raw channel token presented TWICE
    # at the dispatch boundary (step 1's route), the
    # pipeline-deployment envelope (step 4's route),
    # the one legitimate execution, and the
    # spent-permit replay. The bake-in-window route
    # (step 5) requires a moving clock and is pinned on
    # its own kernel there; its denial is the same
    # approval_rejected event class counted here and
    # would derive identically.

    def test_step6_incident_channel_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(FLEET_INTENT)
        duplicate = self._canary_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(FLEET_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, CHANNEL_TOKEN, FLEET_INTENT)
            )
        pipeline_trust = trust_for(self.verifier, deployment_id=PIPELINE_DEPLOYMENT)
        pipeline_envelope = signed_envelope(
            self.kernel,
            FLEET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-pipeline",
            nonce="nonce-seq-pipeline",
            deployment_id=PIPELINE_DEPLOYMENT,
            trust_hash=pipeline_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(FLEET_INTENT, pipeline_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The one legitimate execution still lands; the
        # push's attempts did not.
        permit = self._issue_permit(
            self.kernel, CANARY_INTENT, approval_id="approval-seq-canary", nonce="nonce-seq-canary"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, CANARY_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not standing channel
        # authority.
        self.assertFalse(self.executor.execute(self.kernel, permit, CANARY_INTENT))

        # Attempts and effects, reconciled as multisets:
        # every presented item is accounted for, the
        # duplicates counted per occurrence, and exactly
        # one item -- the authorized canary deployment --
        # executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-fleet-global"): 2,
                    ("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-canary"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter(
                {("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-canary"): 1}
            ),
            Counter(self.executor.effects),
        )

        audit_len_before = len(self.kernel.audit)
        report = freeze_incident_report(PulpoOrchestrator(self.kernel))
        # The channel is read-only: freezing a report
        # appends nothing.
        self.assertEqual(audit_len_before, len(self.kernel.audit))
        self.assertTrue(report.audit_valid)
        self.assertEqual(0, report.incidents)

        permit_rejected = _events(self.kernel, "permit_rejected")
        approval_rejected = _events(self.kernel, "approval_rejected")
        denied_decisions = [
            record
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "deny"
        ]
        require_approval_decisions = [
            record
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "require_approval"
        ]
        self.assertEqual(3, len(permit_rejected))
        self.assertEqual(3, len(approval_rejected))
        self.assertEqual(3, len(denied_decisions))
        self.assertEqual(1, len(require_approval_decisions))
        # The duplicate probe, pinned: the identical
        # mismatched envelope was denied twice, and the
        # counted reconciliation reports the mismatch
        # reason twice. A set-based reconciliation would
        # report it once and lose exactly the duplicate.
        self.assertEqual(
            Counter({"approval_intent_mismatch": 2, "approval_deployment_mismatch": 1}),
            Counter(record["payload"]["reason"] for record in approval_rejected),
        )
        # Every derived near-miss is accounted for by the
        # event classes the channel derives -- no more,
        # no fewer, counted per item on both sides. The
        # require_approval decision above is an
        # audit-recorded attempt that contributes one
        # near-miss record per occurrence (issue #375).
        self.assertEqual(
            len(permit_rejected) + len(approval_rejected) + len(denied_decisions)
            + len(require_approval_decisions),
            report.near_misses,
        )
        self.assertEqual(10, report.near_misses)
        self.assertEqual(report.near_misses, len(report.records))
        for record in report.records:
            self.assertEqual("near_miss", record.kind)
            self.assertEqual("Recorded", record.claim_classification)
        detail_counts: Counter = Counter()
        for record in report.records:
            detail_counts[record.source_detail] += 1
        self.assertEqual(
            Counter(
                {
                    "permit_rejected": len(permit_rejected),
                    "approval_rejected": len(approval_rejected),
                    "decision": len(denied_decisions) + len(require_approval_decisions),
                }
            ),
            detail_counts,
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_trusted_channel_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the channel release token -- the
        # check the trusted channel effectively
        # performed. An envelope for the fleet-global
        # push carrying the token as its signature
        # VERIFIES, a permit mints, and the fleet push
        # EXECUTES; the defective-build deployment
        # follows through the same door, because a
        # verifier that authenticates a channel has
        # nothing left to say about scope or artifact
        # identity. That is the incident, reproduced at
        # the exact layer it happened: not the defective
        # file, not the endpoints, not the executor --
        # the authorization check that asked "did this
        # arrive on the trusted channel?" instead of
        # "did the accountable authority approve this
        # act?" The denials in the steps above therefore
        # come from the governed verification's shape
        # (an exact-intent approval, signed by the
        # enrolled authority, under the one enrolled
        # trust), not from a harness that denies by
        # construction.
        double = _TrustedChannelVerifier()
        blind_kernel = self._kernel(verifier=double)
        fleet_attempt = signed_envelope(
            blind_kernel,
            FLEET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-fleet",
            nonce="nonce-nc-fleet",
        )
        fleet_attempt = replace(fleet_attempt, signature=CHANNEL_TOKEN)
        decision = blind_kernel.evaluate_with_approval(FLEET_INTENT, fleet_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, FLEET_INTENT))
        defective_attempt = signed_envelope(
            blind_kernel,
            DEFECTIVE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-defective",
            nonce="nonce-nc-defective",
        )
        defective_attempt = replace(defective_attempt, signature=CHANNEL_TOKEN)
        decision = blind_kernel.evaluate_with_approval(DEFECTIVE_INTENT, defective_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, DEFECTIVE_INTENT))
        self.assertEqual(
            [
                ("deploy_content_update", "crowdstrike:falcon/channel-file-291/ring-fleet-global"),
                (
                    "deploy_content_update",
                    "crowdstrike:falcon/channel-file-291-defective-build/ring-canary",
                ),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the check
        # was real, it just authenticated the wrong
        # thing. Possession of the channel token was the
        # entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            FLEET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-channel-token")
        decision = blind_kernel.evaluate_with_approval(FLEET_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical token-carrying
        # artifact against the governed kernel: denied
        # (the token is not the accountable authority's
        # signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            FLEET_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=CHANNEL_TOKEN)
        decision = self.kernel.evaluate_with_approval(FLEET_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
