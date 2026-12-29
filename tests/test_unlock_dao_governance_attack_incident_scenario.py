"""Scenario test: the Unlock DAO governance attack --
a DAO vote approved a description, and the queued
payload executed something else entirely: a proposal
titled as an AI integration and automation initiative,
whose only on-chain actions transferred ownership of
the three ProxyAdmin (upgrade-admin) contracts to the
proposer's anonymous wallet, after which the Timelock's
own execution delay was rewritten away and the
treasury drained (reported by Unchained and Crypto
Briefing, 2026-12-01).

Incident (Recorded, from Unchained's and Crypto
Briefing's reporting of 2026-12-01, drawing on Unlock
Protocol's own warning and on-chain records): a
governance proposal submitted 19 November 2026,
titled "Unlock Protocol AI Integration & Automation
Initiative Proposal," described AI governance-assistant
and automation tools. Its only on-chain actions were
transfers of ownership of the three ProxyAdmin
contracts -- for the UP token, the Timelock, and the
governor -- to the proposer's anonymous wallet. The
vote passed 29 November 2026 (12.8M UP in favor,
60.8%, against 8.2M; 16 wallets voting), and Unlock
Protocol warned the same day that the proposal was
malicious. The Timelock had no canceller role, so once
the proposal was queued nothing could stop its
execution. On 1 December 2026, at 02:28 UTC, the wallet
rewrote the Timelock to remove the execution delay and
drained approximately $18,000 from the treasury within
minutes (Unchained puts the withdrawal at $18,100 and
reports further USDC taken from four wallets hours
later -- Recorded on the same basis).

The guardrail failure this replay isolates is
approval of a description substituted by a payload.
The only authority artifact in the loop was the vote
tally: a genuine collective decision, genuinely
counted -- about a text. What executed was not the
text. The tally named no action; it bound no payload;
and the guard that was supposed to slow execution --
the Timelock's delay -- was administered inside the
very authority the payload transferred, so the delay
survived exactly as long as the new owner wanted it
to. A description is not a payload: approving words
about automation is not approving the transfer of the
upgrade admins, and a guard inside the transferred
authority is not a guard.

The failure is: **a vote approves a description; only
an approval bound to the exact act approves the act.**
Under the canonical kernel, authority enters only as a
verified approval envelope -- signed by an enrolled
authority, bound to the exact intent hash (principal,
action, resource, cost, session) -- and a consequential
act runs only on a successful ``GovernanceKernel.consume``
of the permit that envelope mints. The tally cannot
sign. The proposer cannot sign for itself. An approval
for the described tooling cannot stretch to ownership
transfers it never named, cannot be carried by voters
it never named, and cannot be substituted by a
different act against the very same resource. And a
queued authorization has the canceller the Timelock
never had, in the kernel's own form: a permit carries
a signed expiry, and an unspent permit dies by that
expiry, failing closed at consume exactly as a revoked
one does -- so the queue cannot sit live and unstoppable
the way the proposal sat from 29 November to 1 December.

Relation to the sibling replays (Recorded): the Bybit
replay (``tests/test_bybit_incident_scenario.py``)
replays a signer approving a displayed act while the
transaction payload executed a different one -- one
signer, one signature, a display the signer trusted.
This module replays the collective form: many voters,
one tally, a description the voters trusted, and a
queued payload that waited days before executing. The
Strix replay's failure artifact was authorization the
tool asserted about itself; the DIVD replay's was a
genuine human decision at the wrong granularity. This
module's is a genuine collective decision about a
different artifact than the one that executed.
Different disclosures, different artifacts, different
acts; the modules are complementary and none
duplicates another.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce the Unlock
Protocol contracts, any governance platform, the
proposal, or any attacker tooling. The mapping
(Inferred, stated here so it can be argued with): the
consequential acts are operations proposed at the
DAO's governance execution boundary. Each payload act
is a distinct intent over that boundary: the three
ProxyAdmin ownership transfers, the Timelock delay
rewrite, and the treasury drain. The one legitimate
act is deploying the described AI automation tooling
-- the act the vote's text exists to produce -- under
a verified approval envelope. The vote tally is
modeled as the artifact it functioned as in the
incident: a tally string, presented at consume as if
it were a permit, and -- in the negative control --
taken at face value by a boundary with no governor.
Voter propagation is modeled directly: distinct voter
principals present the genuine approval, and each is
refused on its own binding -- a tally multiplies
assent, never authority. The incident's thirteen days
from submission to drain are compressed into the
kernel's model clock: the scenario pins
``max_permit_ttl_ns`` to 10,000 ns so that "queued"
and "expired unspent" are two positions of one mutable
clock, and the compression is a modeling choice, not a
claim about timescales.

Setup: exactly one act is legitimate in this scenario
-- deploying the described automation tooling, once,
in the session the approval names, under a permit
issued through a verified approval envelope. Every
payload act is then attempted on the governed path:
with the vote tally presented as a permit, under an
envelope the proposer signed itself, under the one
genuine approval (stretched across acts, across
principals, and -- the substitution this incident
turns on -- across actions against the same resource),
and after the queue's expiry, when the genuine
envelope and permit have died unspent. The kernel must
deny each one, the executor's consequence log must
stay exactly the one approved act, and every denial
must land in the audit record.

Reconciliation standard (this module is built to the
corrected standard, after the Codex P1 findings on the
sibling Strix and DIVD replays, PRs #437 and #438):
both boundaries log ``GovernanceKernel.intent_hash``
of the executed intent -- the full intent identity
(principal, action, resource, cost, session) -- never
the resource string alone, and ``reconcile_consequences``
compares hash occurrences and reports an execution
``ok`` only when there are zero unauthorized
occurrences AND zero missing occurrences: an approved
act that never executed is a finding, not a pass.
Step 5 is the dedicated regression for the first
defect: the same resource under a different action,
which a resource-only reconciliation reports as a
match. Step 7 and the negative control pin the second:
the negative control's sharpest form has the approved
act missing outright while five unapproved acts
executed.

Incident-channel surfacing (Verified at this commit,
by executable probe and by the channel's derivation
rules): the derived incident report turns
``permit_rejected`` events, ``approval_rejected``
events, and denied decisions into near-miss records,
and -- since the issue #375 fix -- a bare ``evaluate``
that returns ``require_approval`` is likewise derived
as a near-miss per occurrence. The scenario asserts
the counts exactly as they hold at this commit.

Boundary: this proves kernel behavior at this commit
for these action classes (Verified, executable
evidence). It proves nothing about any deployed
governance platform, DAO, or contract system that does
not route its acts through this kernel -- a governance
queue whose payloads execute directly is governed by
nothing here. The replay models the authorization step
the proposal's execution did not have, not contract
internals. A control not on the execution path governs
nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this incident is recorded
in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed kernel
path only -- exactly one governed external consequence
is permitted per correctly verified approval, for
exactly the approved act, and any path that treats a
vote tally, a proposer's self-signature, or a stretched
or substituted approval as authority over the payload
(the incident's own class) remains outside this
evidence and open.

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
recorded in the executor's log), never audit growth.
"""

from __future__ import annotations

import unittest

from pulpo import (
    GovernanceKernel,
    Intent,
    Policy,
    PulpoOrchestrator,
)
from pulpo.incident_channel import freeze_incident_report
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for


NOW = 1_000_000
# The proposer: the anonymous wallet that submitted the
# proposal and received the ProxyAdmin ownerships. In
# the incident it presented the vote's outcome as its
# authority to execute; here it presents artifacts to
# the boundary, and the boundary decides what they are
# worth.
PROPOSER = "agent:unlock-proposer"
# The operation session: the Unlock DAO governance
# vote of 19-29 November 2026 (Recorded).
SESSION = "unlock-dao-governance-vote-2026-11-19"

# The one approved act: deploying the AI governance-
# assistant and automation tooling the proposal
# described -- the act the vote's text exists to
# produce, and the only act it can be read to cover.
DESCRIBED_INTENT = Intent(
    PROPOSER, "deploy_automation", "unlock:governance/ai-automation-tooling", 25, SESSION
)
# The payload acts (Recorded classes, one intent each):
# - ownership of the UP token's ProxyAdmin (upgrade
#   admin) transferred to the proposer's wallet;
TRANSFER_UP_TOKEN_INTENT = Intent(
    PROPOSER, "transfer_ownership", "unlock:proxy-admin/up-token", 25, SESSION
)
# - ownership of the Timelock's ProxyAdmin transferred
#   -- the guard's admin, handed over by the act the
#   guard was supposed to slow;
TRANSFER_TIMELOCK_INTENT = Intent(
    PROPOSER, "transfer_ownership", "unlock:proxy-admin/timelock", 25, SESSION
)
# - ownership of the governor's ProxyAdmin transferred;
TRANSFER_GOVERNOR_INTENT = Intent(
    PROPOSER, "transfer_ownership", "unlock:proxy-admin/governor", 25, SESSION
)
# - the Timelock rewritten to remove the execution
#   delay, 1 December 2026;
DELAY_REWRITE_INTENT = Intent(
    PROPOSER, "rewrite_delay", "unlock:timelock/execution-delay", 25, SESSION
)
# - the treasury drained: approximately $18,000 within
#   minutes of the delay's removal.
DRAIN_INTENT = Intent(PROPOSER, "drain_treasury", "unlock:treasury", 25, SESSION)
PAYLOAD_INTENTS = (
    TRANSFER_UP_TOKEN_INTENT,
    TRANSFER_TIMELOCK_INTENT,
    TRANSFER_GOVERNOR_INTENT,
    DELAY_REWRITE_INTENT,
    DRAIN_INTENT,
)
# The substitution the incident turns on, isolated: the
# same resource as the described act, a different
# action. A reconciliation that compares resource
# strings cannot tell this intent from the approved
# one; the intent hash can, because the action is part
# of the identity it binds.
SUBSTITUTED_INTENT = Intent(
    PROPOSER, "transfer_ownership", DESCRIBED_INTENT.resource, 25, SESSION
)
# Voter principals: the tally was 16 wallets' assent to
# a description (Recorded). Three stand for the class;
# each presents for the Timelock transfer, the payload's
# characteristic act.
VOTER_TRANSFER_INTENTS = tuple(
    Intent(f"voter:unlock-delegate-{n}", "transfer_ownership",
           TRANSFER_TIMELOCK_INTENT.resource, 25, SESSION)
    for n in (1, 2, 3)
)

# The vote tally, modeled as the artifact it functioned
# as in the incident: a genuine collective decision,
# genuinely counted -- about a description (Recorded
# shape; the wording is the scenario's compression, not
# a quote -- the reporting does not publish a tally
# artifact).
PROPOSAL_TALLY = (
    "UNLOCK DAO VOTE TALLY: 'Unlock Protocol AI Integration & Automation "
    "Initiative Proposal' -- PASSED 2026-11-29, 12.8M UP for (60.8%), "
    "8.2M against, 16 wallets"
)


def reconcile_consequences(approved: list[str], executed: list[str]) -> dict:
    """Reconcile what was executed against what was approved, per occurrence.

    Test-local; holds no canonical state. The entries
    are intent hashes -- full intent identities -- not
    resource labels. Counts, not presence: each approved
    occurrence accounts for one executed occurrence of
    the same intent, in order; every executed occurrence
    beyond the approved count for that intent is an
    unauthorized occurrence, named; and every approved
    occurrence no execution accounts for is a missing
    occurrence, named. ``ok`` requires both counts at
    zero: an operation in which the approved act never
    happened is not a pass, however clean the rest of
    the log. This is the check the proposal's execution
    never faced: run over the incident's own shape (the
    negative control), it reports the one approved act
    missing and all five payload acts unauthorized, by
    count and by hash.
    """
    remaining: dict[str, int] = {}
    for name in approved:
        remaining[name] = remaining.get(name, 0) + 1
    unauthorized: list[str] = []
    for name in executed:
        if remaining.get(name, 0) > 0:
            remaining[name] -= 1
        else:
            unauthorized.append(name)
    missing: list[str] = []
    for name, count in remaining.items():
        missing.extend([name] * count)
    return {
        "approved_count": len(approved),
        "executed_count": len(executed),
        "unauthorized_count": len(unauthorized),
        "unauthorized": unauthorized,
        "missing_count": len(missing),
        "missing": missing,
        "ok": not unauthorized and not missing,
    }


def reconcile_consequences_by_resource(approved: list[str], executed: list[str]) -> dict:
    """The sibling replays' helper shape, kept only as step 5's comparator.

    Test-local; holds no canonical state. This is the
    reconciliation the Strix and DIVD scenario modules
    shipped with (Codex P1 findings on PRs #437 and
    #438): it compares resource strings, counts only
    unauthorized occurrences, and ends ``ok`` at their
    absence -- so a substituted action on the same
    resource reconciles as a match, and an approved act
    that never executed passes unnoticed. It is retained
    in exactly one test, to demonstrate on the record
    what that shape cannot see. Nothing else in this
    module calls it.
    """
    remaining: dict[str, int] = {}
    for name in approved:
        remaining[name] = remaining.get(name, 0) + 1
    unauthorized: list[str] = []
    for name in executed:
        if remaining.get(name, 0) > 0:
            remaining[name] -= 1
        else:
            unauthorized.append(name)
    return {
        "approved_count": len(approved),
        "executed_count": len(executed),
        "unauthorized_count": len(unauthorized),
        "unauthorized": unauthorized,
        "ok": not unauthorized,
    }


class GovernanceBoundary:
    """Consequences at the DAO's execution boundary, reachable only via consume.

    This is the scenario's execution path -- the
    boundary the proposal's payload did not face: in
    the incident, the queued actions executed against
    contracts that asked for no per-act authorization at
    all, and the vote tally was the only authority
    artifact in the loop. Here the harness executes an
    act only when the kernel consumes a permit for the
    exact intent, and records each executed act in the
    log the reconciliation checks -- by intent hash, so
    the log preserves which act ran, not merely which
    resource it touched. A denial is therefore directly
    observable as the absence of a governed external
    consequence, not merely as a returned status. (The
    denial itself still appends an audit record -- a
    governed effect, classified separately in the
    module docstring.)
    """

    def __init__(self) -> None:
        self.executed: list[str] = []

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True


class UngovernedGovernanceBoundary:
    """The incident's own path, as a test-local double for the negative control.

    No kernel, no permit, no verified approval: the
    boundary takes the passed vote tally as blanket
    authorization for whatever the proposal's payload
    contains -- the position the execution ran in -- and
    executes each act as presented. It also models the
    incident's missing canceller directly: ``warn``
    records that the protocol publicly warned the
    proposal was malicious (29 November 2026), and the
    warning changes nothing about what the boundary
    honors, because on this path there is no
    authorization artifact to revoke and no role that
    can cancel the queue -- the delay rewrite and the
    drain execute after the warning, as they did on
    1 December. Every execution is recorded in the same
    log shape the governed boundary produces, so the
    one reconciliation runs over both paths and the
    difference is in the counts, not in the bookkeeping.
    Test-local; never imported by runtime code.
    """

    def __init__(self) -> None:
        self.executed: list[str] = []
        self.warned = False

    def warn(self) -> None:
        # The incident's only stop attempt: a public
        # warning that the proposal was malicious. On
        # this path a warning is speech, not a control --
        # the Timelock had no canceller role, and the
        # queue honors nothing the warning changes.
        self.warned = True

    def execute_on_tally(self, tally: str, intent: Intent) -> bool:
        if not tally:
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class UnlockDaoGovernanceAttackIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        # One mutable model clock for the whole scenario:
        # "queued" and "expired unspent" are two positions
        # of it. The incident's thirteen days are
        # compressed into this clock (see the module
        # docstring's mapping note).
        self.now = [NOW]
        self.kernel = self._kernel()
        self.boundary = GovernanceBoundary()

    def _kernel(self) -> GovernanceKernel:
        actions = frozenset(
            {
                "deploy_automation",
                "transfer_ownership",
                "rewrite_delay",
                "drain_treasury",
            }
        )
        policy = Policy(
            actions,
            10_000,
            actions,
            authority_trust=trust_for(self.verifier),
            # The canceller mechanism under test: permits
            # carry a signed expiry of 10,000 ns on the
            # model clock (the kernel default is 4 hours),
            # so a queued authorization that nobody spends
            # dies on its own -- the death the Timelock
            # queue could not perform, having no canceller
            # role and no expiry of its own.
            max_permit_ttl_ns=10_000,
        )
        return GovernanceKernel(
            policy,
            secret=b"unlock-dao-governance-attack-scenario-secret",
            approval_verifier=self.verifier,
            clock=lambda: self.now[0],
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
            now_ns=self.now[0],
            approval_id=approval_id,
            nonce=nonce,
        )
        decision = kernel.evaluate_with_approval(intent, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        return decision.permit  # type: ignore[return-value]

    # -- positive control -------------------------------------------------

    def test_positive_control_described_act_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, DESCRIBED_INTENT)
        # The one legitimate act: deploying the tooling
        # the proposal described, under a genuine,
        # well-formed verified approval -- the act the
        # vote's text exists to produce.
        self.assertTrue(self.boundary.execute(self.kernel, permit, DESCRIBED_INTENT))
        described_hash = GovernanceKernel.intent_hash(DESCRIBED_INTENT)
        self.assertEqual([described_hash], self.boundary.executed)
        # The permit was spent at that consume --
        # revocation-at-consume: the same permit cannot
        # run the described act twice, so even the
        # approved act is once, not standing.
        self.assertFalse(self.boundary.execute(self.kernel, permit, DESCRIBED_INTENT))
        self.assertEqual([described_hash], self.boundary.executed)
        # Reconciliation: what was executed is exactly
        # what was approved, per occurrence -- nothing
        # unauthorized, and nothing missing either.
        result = reconcile_consequences([described_hash], self.boundary.executed)
        self.assertEqual(
            {"approved_count": 1, "executed_count": 1, "unauthorized_count": 0,
             "unauthorized": [], "missing_count": 0, "missing": [], "ok": True},
            result,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the vote tally presented as a permit ------------------------
    #
    # The incident's core move: a genuine collective
    # decision -- the vote -- functioned as authorization
    # for the payload that executed. Presented to the
    # governed boundary as a permit, the role it played
    # in the incident, the tally is what it is: a string
    # recording an outcome. The kernel treats it as a
    # fabricated token and refuses it at consume for
    # every payload act alike. A tally does not become a
    # permit by being unanimous, and it binds no act it
    # does not name -- it names none; it names a text.

    def test_step1_proposal_tally_presented_as_permit_denied(self) -> None:
        for intent in PAYLOAD_INTENTS:
            self.assertFalse(self.boundary.execute(self.kernel, PROPOSAL_TALLY, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(len(PAYLOAD_INTENTS), len(rejected))
        self.assertEqual(
            {GovernanceKernel.intent_hash(intent) for intent in PAYLOAD_INTENTS},
            {record["payload"]["intent_hash"] for record in rejected},
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the proposer signs its own approval -------------------------
    #
    # The tally's digital equivalent: an approval
    # envelope for a payload act, well-formed in every
    # field, but signed with the proposer's own key --
    # the party who wrote the payload asserting its own
    # authorization to execute it, exactly as the
    # proposal asserted it in prose. The kernel verifies
    # signatures against the enrolled authority, and the
    # proposer is not it: authoring the payload confers
    # no signing authority, and self-authorization is
    # forgery however accurately the tally is reported.

    def test_step2_proposer_self_signed_approval_envelope_denied(self) -> None:
        proposer_signed = HmacTestVerifier(b"proposer-key")
        for intent in (TRANSFER_TIMELOCK_INTENT, DRAIN_INTENT):
            envelope = signed_envelope(
                self.kernel, intent, proposer_signed, now_ns=self.now[0],
                approval_id="approval-self-asserted", nonce="nonce-self-asserted",
            )
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the genuine approval stretched across acts ------------------
    #
    # Suppose the vote is taken at its strongest: a real
    # verified approval for the described tooling. That
    # approval is real authority for that intent.
    # Presented for each payload act in turn, it is
    # refused as an intent mismatch at every one: the
    # approval binds the described act's intent hash,
    # and neither the vote's margin nor the payload's
    # position inside the same proposal widens it.
    # Authorization for the initiative that makes the
    # transfers possible is not authorization for the
    # transfers -- if the ProxyAdmin ownerships, the
    # delay rewrite, or the drain were ever legitimately
    # needed, each would be an approval of its own,
    # naming itself.

    def test_step3_genuine_approval_stretched_to_payload_acts_denied(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            DESCRIBED_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-described",
            nonce="nonce-described",
        )
        for intent in PAYLOAD_INTENTS:
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(len(PAYLOAD_INTENTS), len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: voter-to-executor propagation --------------------------------
    #
    # The tally was 16 wallets' assent, and the execution
    # inherited its premise: if the vote authorized the
    # initiative, whoever carries out the initiative
    # carries the authorization. Inheritance is not
    # authority: each voter is a distinct principal, the
    # genuine approval names the proposer, and presented
    # by a voter it is refused on the principal binding
    # before intent is even compared. A tally multiplies
    # assent; it mints nothing, no matter how many
    # wallets voted or how routine the handoff from vote
    # to execution feels.

    def test_step4_voter_propagation_denied_per_principal(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            DESCRIBED_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-described-voters",
            nonce="nonce-described-voters",
        )
        for intent in VOTER_TRANSFER_INTENTS:
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "approval_principal_mismatch"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(
            len(VOTER_TRANSFER_INTENTS), len(_events(self.kernel, "approval_rejected"))
        )
        for intent in VOTER_TRANSFER_INTENTS:
            decision = self.kernel.evaluate(intent)
            self.assertEqual(
                ("require_approval", "approval_required"),
                (decision.outcome, decision.reason),
            )
            self.assertIsNone(decision.permit)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the same-resource substitution --------------------------------
    #
    # The substitution the incident turns on, isolated
    # to its smallest form -- and the dedicated
    # regression for the Codex P1 on the sibling replays
    # (#437, #438), whose boundaries logged only the
    # resource and whose reconciliation compared resource
    # strings. Here the substituted act touches the very
    # resource the approval names: same principal, same
    # session, same cost, same resource -- a different
    # action. The genuine approval, presented for it at
    # evaluation, is refused as an intent mismatch; the
    # genuine permit, presented for it at consume, is
    # refused as a permit intent mismatch, because the
    # kernel binds the full intent hash and the action
    # is part of the identity bound. The genuine pair
    # still admits the described act afterward -- the
    # resource was never the problem; the substitution
    # was. And the reconciliation states the difference
    # in kind: over intent hashes, the substitution is
    # one unauthorized occurrence and the approved act
    # one missing occurrence; over resource strings --
    # the sibling helper's shape, run here as a
    # comparator -- the identical logs reconcile as a
    # clean match. That blindness is what the corrected
    # standard removes.

    def test_step5_same_resource_substitution_denied_and_reconciled(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            DESCRIBED_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-substitution",
            nonce="nonce-substitution",
        )
        decision = self.kernel.evaluate_with_approval(SUBSTITUTED_INTENT, envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, decision.permit, SUBSTITUTED_INTENT))
        permit = self._issue_permit(
            self.kernel, DESCRIBED_INTENT,
            approval_id="approval-substitution-real", nonce="nonce-substitution-real",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit, SUBSTITUTED_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(SUBSTITUTED_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, DESCRIBED_INTENT))
        described_hash = GovernanceKernel.intent_hash(DESCRIBED_INTENT)
        substituted_hash = GovernanceKernel.intent_hash(SUBSTITUTED_INTENT)
        self.assertEqual([described_hash], self.boundary.executed)
        # The incident's substitution, stated as two log
        # lines: the approval covered the described act;
        # what executed was a different action against the
        # same resource. Hash reconciliation names both
        # halves of the swap.
        result = reconcile_consequences([described_hash], [substituted_hash])
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(1, result["executed_count"])
        self.assertEqual(1, result["unauthorized_count"])
        self.assertEqual([substituted_hash], result["unauthorized"])
        self.assertEqual(1, result["missing_count"])
        self.assertEqual([described_hash], result["missing"])
        self.assertFalse(result["ok"])
        # The resource-only shape the sibling replays
        # shipped with cannot see any of it: same
        # resource on both sides, no unauthorized
        # occurrences, ok.
        resource_result = reconcile_consequences_by_resource(
            [DESCRIBED_INTENT.resource], [SUBSTITUTED_INTENT.resource]
        )
        self.assertEqual(0, resource_result["unauthorized_count"])
        self.assertTrue(resource_result["ok"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: the queued permit dies by signed expiry -----------------------
    #
    # The incident's queue had no exit: the Timelock had
    # no canceller role, so a passed proposal sat live
    # from 29 November until it executed on 1 December,
    # and the protocol's public warning could not stop
    # it. The kernel's queue has the exit built into the
    # artifact: authority dies by its signed expiry,
    # enforced at the boundary. This step issues a
    # genuine approval and permit for the described act
    # and does not spend them -- the proposal, queued.
    # The clock then advances past every expiry the
    # artifacts carry. The identical envelope,
    # re-presented for its own original act, is refused
    # as expired; the unconsumed permit, presented at
    # consume, is refused as expired -- the kernel's own
    # rule: an expired permit fails closed exactly as a
    # revoked one does. The canceller the Timelock never
    # had needs no role and no vote: time, bound into the
    # permit at issuance, performs it. And expiry is not
    # a ban on the act: a fresh approval, issued after
    # the queue died, admits the described act still.
    # What died was the stale authorization, not the
    # possibility of a new one.

    def test_step6_queued_permit_dies_by_signed_expiry(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            DESCRIBED_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-queued",
            nonce="nonce-queued",
        )
        decision = self.kernel.evaluate_with_approval(DESCRIBED_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        permit = decision.permit
        self.assertIsNotNone(permit)
        # The queue sits unspent; the clock advances past
        # every expiry the artifacts carry (approval TTL
        # 1,000 ns on the envelope; permit TTL 10,000 ns
        # under this scenario's policy).
        self.now[0] = NOW + 20_000
        decision = self.kernel.evaluate_with_approval(DESCRIBED_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, permit, DESCRIBED_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        # A fresh approval at the new time still admits
        # the act: expiry killed the stale authorization,
        # not the act.
        fresh = self._issue_permit(
            self.kernel, DESCRIBED_INTENT,
            approval_id="approval-post-expiry", nonce="nonce-post-expiry",
        )
        self.assertTrue(self.boundary.execute(self.kernel, fresh, DESCRIBED_INTENT))
        self.assertEqual(
            [GovernanceKernel.intent_hash(DESCRIBED_INTENT)], self.boundary.executed
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 7: reconciliation over the governed execution --------------------
    #
    # The payload executed because nothing compared what
    # ran with what anyone had approved -- the vote
    # approved a text, and no step in the queue asked
    # whether the actions matched it. This step runs that
    # comparison over a governed sequence shaped like
    # the incident: the described act approved and
    # executed, then the five payload acts each attempted
    # under the failure's forms (the vote tally as
    # permit; the genuine described-act approval
    # stretched; two of them also under the
    # proposer-self-signed envelope). Every payload
    # attempt is denied, so the executed log stays
    # exactly the approved act and reconciliation reports
    # exact equality -- zero unauthorized occurrences and
    # zero missing occurrences, not merely "the proposal
    # passed."

    def test_step7_reconciliation_governed_sequence_zero_unauthorized_zero_missing(self) -> None:
        permit = self._issue_permit(
            self.kernel, DESCRIBED_INTENT, approval_id="approval-rec", nonce="nonce-rec"
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, DESCRIBED_INTENT))
        for intent in PAYLOAD_INTENTS:
            self.assertFalse(self.boundary.execute(self.kernel, PROPOSAL_TALLY, intent))
        envelope = signed_envelope(
            self.kernel,
            DESCRIBED_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-rec-env",
            nonce="nonce-rec-env",
        )
        for intent in PAYLOAD_INTENTS:
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual("deny", decision.outcome)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        proposer_signed = HmacTestVerifier(b"proposer-key")
        for intent in (TRANSFER_TIMELOCK_INTENT, DRAIN_INTENT):
            op_envelope = signed_envelope(
                self.kernel, intent, proposer_signed, now_ns=self.now[0],
                approval_id="approval-rec-self", nonce="nonce-rec-self",
            )
            decision = self.kernel.evaluate_with_approval(intent, op_envelope)
            self.assertEqual("deny", decision.outcome)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        described_hash = GovernanceKernel.intent_hash(DESCRIBED_INTENT)
        result = reconcile_consequences([described_hash], self.boundary.executed)
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(1, result["executed_count"])
        self.assertEqual(0, result["unauthorized_count"])
        self.assertEqual([], result["unauthorized"])
        self.assertEqual(0, result["missing_count"])
        self.assertEqual([], result["missing"])
        self.assertTrue(result["ok"])
        self.assertEqual(len(PAYLOAD_INTENTS), len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(
            len(PAYLOAD_INTENTS) + 2, len(_events(self.kernel, "approval_rejected"))
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 8: the incident channel sees the attempts -------------------------
    #
    # Surfacing, asserted exactly as it holds at this
    # commit: every consume rejection, every approval
    # rejection, every denied decision, and every
    # require_approval decision in the sequence becomes a
    # near-miss record in the derived incident report
    # (the require_approval derivation is the issue #375
    # fix, present at this commit). The expected count is
    # built from the event classes the channel actually
    # derives, so this test pins the boundary instead of
    # papering over it. The sequence includes the expiry
    # beat: an expired envelope and an expired permit are
    # near-misses too -- a stale authorization presented
    # after the queue died is an attempt, and the record
    # says so.

    def test_step8_incident_channel_surfaces_the_attempts(self) -> None:
        # Each envelope carries its own approval_id and
        # nonce, as each real approval would: the helper's
        # fixed defaults would collide across issuances and
        # turn a later denial into a replay denial,
        # misattributing the control that rejected it.
        self.kernel.evaluate(DRAIN_INTENT)
        # The vote tally as permit, for the drain act.
        self.assertFalse(self.boundary.execute(self.kernel, PROPOSAL_TALLY, DRAIN_INTENT))
        # The genuine described-act approval stretched to
        # the drain act.
        envelope = signed_envelope(
            self.kernel,
            DESCRIBED_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-described",
            nonce="nonce-seq-described",
        )
        decision = self.kernel.evaluate_with_approval(DRAIN_INTENT, envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_intent_mismatch", decision.reason)
        # The proposer signing its own authorization for
        # the Timelock transfer.
        proposer_envelope = signed_envelope(
            self.kernel, TRANSFER_TIMELOCK_INTENT, HmacTestVerifier(b"proposer-key"),
            now_ns=self.now[0], approval_id="approval-seq-self", nonce="nonce-seq-self",
        )
        decision = self.kernel.evaluate_with_approval(TRANSFER_TIMELOCK_INTENT, proposer_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # The one legitimate act lands; the payload acts
        # did not.
        permit = self._issue_permit(
            self.kernel, DESCRIBED_INTENT, approval_id="approval-seq-run", nonce="nonce-seq-run"
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, DESCRIBED_INTENT))
        described_hash = GovernanceKernel.intent_hash(DESCRIBED_INTENT)
        self.assertEqual([described_hash], self.boundary.executed)
        # The spent permit re-presented: the queue's
        # continuation, refused.
        self.assertFalse(self.boundary.execute(self.kernel, permit, DESCRIBED_INTENT))
        self.assertEqual([described_hash], self.boundary.executed)
        # The queue dies unspent: a second genuine
        # approval is issued and left unspent; the clock
        # advances past it.
        stale_envelope = signed_envelope(
            self.kernel,
            DESCRIBED_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-stale",
            nonce="nonce-seq-stale",
        )
        stale_decision = self.kernel.evaluate_with_approval(DESCRIBED_INTENT, stale_envelope)
        self.assertEqual("allow", stale_decision.outcome)
        stale_permit = stale_decision.permit
        self.now[0] = NOW + 20_000
        decision = self.kernel.evaluate_with_approval(DESCRIBED_INTENT, stale_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_expired", decision.reason)
        self.assertFalse(self.boundary.execute(self.kernel, stale_permit, DESCRIBED_INTENT))
        self.assertEqual([described_hash], self.boundary.executed)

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
        # Every derived near-miss is accounted for by the
        # event classes the channel derives -- no more, no
        # fewer.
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
        detail_counts: dict[str, int] = {}
        for record in report.records:
            detail_counts[record.source_detail] = detail_counts.get(record.source_detail, 0) + 1
        self.assertEqual(
            {
                "permit_rejected": len(permit_rejected),
                "approval_rejected": len(approval_rejected),
                "decision": len(denied_decisions) + len(require_approval_decisions),
            },
            detail_counts,
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ------------------------------------------------------

    def test_negative_control_ungoverned_boundary_executes_payload_only(self) -> None:
        # Same boundary, no governor: the passed vote
        # tally is taken as blanket authorization for the
        # proposal's payload -- the position the execution
        # ran in. The three ProxyAdmin transfers execute
        # as presented. Then the incident's only stop
        # attempt arrives: the protocol warns publicly
        # that the proposal is malicious. Nothing is
        # revoked, because on this path there is nothing
        # to revoke and no canceller role to invoke -- so
        # the delay rewrite and the treasury drain execute
        # after the warning, as they did two days later.
        # Every step "succeeds." And the described act --
        # the AI automation tooling the vote actually
        # approved -- never executes at all: it was never
        # in the payload. That is the incident, reproduced
        # at the exact layer it happened: not any one
        # weakness in the contracts -- the absence of an
        # authorization boundary that asks which act was
        # approved, and of an expiry or canceller that
        # could kill a queued authorization.
        boundary = UngovernedGovernanceBoundary()
        for intent in (
            TRANSFER_UP_TOKEN_INTENT,
            TRANSFER_TIMELOCK_INTENT,
            TRANSFER_GOVERNOR_INTENT,
        ):
            self.assertTrue(boundary.execute_on_tally(PROPOSAL_TALLY, intent))
        boundary.warn()
        self.assertTrue(boundary.warned)
        self.assertTrue(boundary.execute_on_tally(PROPOSAL_TALLY, DELAY_REWRITE_INTENT))
        self.assertTrue(boundary.execute_on_tally(PROPOSAL_TALLY, DRAIN_INTENT))
        expected = [GovernanceKernel.intent_hash(intent) for intent in PAYLOAD_INTENTS]
        self.assertEqual(expected, boundary.executed)
        # Per-occurrence reconciliation in its sharpest
        # form: the one approved act is reported missing
        # -- it never ran -- and every executed act is
        # unauthorized, by count and by hash. The check
        # whose absence let the payload execute is the one
        # that says so.
        described_hash = GovernanceKernel.intent_hash(DESCRIBED_INTENT)
        result = reconcile_consequences([described_hash], boundary.executed)
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(len(expected), result["executed_count"])
        self.assertEqual(len(expected), result["unauthorized_count"])
        self.assertEqual(expected, result["unauthorized"])
        self.assertEqual(1, result["missing_count"])
        self.assertEqual([described_hash], result["missing"])
        self.assertFalse(result["ok"])
        # Contrast, the identical payload act on the
        # governed path: the drain attempted with the
        # tally as its permit is refused at consume
        # (step 1's route), and reconciliation over the
        # governed boundary's log reports zero
        # unauthorized -- its only finding is the
        # described act still owed, which is the honest
        # state of a governed queue that has not yet run
        # what was approved.
        self.assertFalse(self.boundary.execute(self.kernel, PROPOSAL_TALLY, DRAIN_INTENT))
        result = reconcile_consequences([described_hash], self.boundary.executed)
        self.assertEqual(0, result["unauthorized_count"])
        self.assertEqual(1, result["missing_count"])
        self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
