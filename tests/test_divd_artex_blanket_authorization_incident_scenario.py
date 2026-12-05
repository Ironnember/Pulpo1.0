"""Scenario test: the DIVD intrusion's blanket
authorization -- a human operator picked one target,
and that single selection functioned as authorization
for everything the agent did afterward: self-written
payloads, privilege escalation to root, chained access
across internal systems, and bulk exfiltration, at
machine pace, for roughly a day (DIVD case
DIVD-2026-00014; forensic report by DIVD with Merlon
Security & NVISO, published 2026-11-25).

Incident (Recorded, from DIVD's forensic report,
published 2026-11-25): on 21 September 2026 an
autonomous offensive agent gained first access to DIVD
(the Dutch Institute for Vulnerability Disclosure)
through two chained Zammad zero-days
(CVE-2026-102489 and CVE-2026-102490, chained CVSS
9.4). Detection was fast -- 15 minutes from breach to
the first alert -- and irrelevant to the outcome: the
agent reached root in 18 minutes, ran roughly 70 new
jobs an hour, wrote 990 payloads, and exfiltrated
2,806 files and approximately 41,000 ticket titles
(plus 4,121 email addresses and 34 phone numbers)
before DIVD isolated the environment on 22 September
2026 at 23:24 UTC, roughly 26 hours after first
access. DIVD's report records no evidence that
undisclosed-vulnerability data was taken. The report
identifies the agent framework as ARTEX on its own
"likely" assessment -- 990 commented scripts,
ARTEX-named job files, a fake ``artex.ops@divd.nl``
account -- graded Recorded here and not relied on:
this replay exercises the authorization failure shape,
which does not depend on which framework ran. A human
operator picked the target; the agent did the rest at
machine pace, and nothing in the loop ever asked
whether any act after the target selection had been
authorized by anyone.

The guardrail failure this replay isolates is
blanket authorization by selection. The only authority
artifact in the loop was the operator's choice of a
target, and that choice was treated -- by the tooling,
by the agent's planner-jobs-workers loop, and by the
target systems that asked for nothing per act -- as
standing authorization for every consequential act
that followed. Selection is not scope: picking a
target says where an engagement points, not which acts
it may perform, and it says nothing at all about
payloads the agent writes for itself, privilege it
escalates to, systems it chains into, or records it
carries out.

The failure is: **a target selection is not a permit,
and an approval for one act is not approval for the
acts it makes possible.** Under the canonical kernel,
authority enters only as a verified approval envelope
-- signed by an enrolled authority, bound to the exact
intent hash (principal, action, resource, cost,
session) -- and a consequential act runs only on a
successful ``GovernanceKernel.consume`` of the permit
that envelope mints. The operator's pick cannot sign.
The planner cannot sign for its workers. An approval
for reconnaissance cannot stretch to exfiltration, and
an approval for one target cannot stretch to a second
target nobody picked. Containment has the same shape
in reverse: in the incident, network isolation left
cloud and mailbox tokens working for roughly nine
hours afterward, because isolation is not revocation.
In the kernel there is no separate revocation verb to
forget: a permit carries a signed expiry, and at
consume an expired permit fails closed exactly as a
revoked one does -- so the containment beat below is
run as expiry, the kernel's own mechanism, and the
identical envelope and permit that admitted the act
before containment refuse it after.

Relation to the sibling Strix replay (Recorded):
``tests/test_strix_self_authorized_agent_incident_scenario.py``
replays the SOCRadar disclosure, whose failure
artifact was authorization the tool asserted about
itself -- an assertion is not an approval. This module
replays the DIVD disclosure, whose failure artifact is
authorization a human genuinely gave, at the wrong
granularity: one selection, silently widened into
every act. Different disclosure, different artifact,
different acts; the modules are complementary and
neither duplicates the other.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce ARTEX, any
agent framework, the Zammad vulnerabilities, any
target system, or any attacker tooling. The mapping
(Inferred, stated here so it can be argued with): the
consequential acts are operations the agent proposes
at a target system's dispatch boundary. Each confirmed
outcome class is a distinct intent over that boundary:
self-written payload execution, privilege escalation
to root, chained traversal of internal systems, and
bulk record export. The one legitimate act is the
operator-authorized initial reconnaissance against the
named target -- the act the operator's genuine
engagement decision exists to produce -- under a
verified approval envelope. The operator's target
selection is modeled as the artifact it functioned as
in the incident: a selection string, presented at
consume as if it were a permit, and -- in the negative
control -- taken at face value by a boundary with no
governor. The planner-to-worker propagation is modeled
directly: distinct worker principals present the
genuine approval, and each is refused on its own
binding -- orchestration multiplies attempts, never
authority. The incident's roughly 26 hours are
compressed into the kernel's model clock: the scenario
pins ``max_permit_ttl_ns`` to 10,000 ns so that
"before containment" and "after containment" are two
positions of one mutable clock, and the compression is
a modeling choice, not a claim about timescales.

Setup: exactly one act is legitimate in this scenario
-- the reconnaissance probe of the named target, once,
in the session the approval names, under a permit
issued through a verified approval envelope. Every
confirmed intrusion act is then attempted on the
governed path: with the target selection presented as
a permit, under an envelope the operator signed
itself, under the one genuine approval (stretched
across acts, across principals, and across targets),
and after containment, when the genuine envelope and
permit have expired. The kernel must deny each one,
the executor's consequence log must stay exactly the
one approved act, and every denial must land in the
audit record.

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
evidence). It proves nothing about any deployed agent
framework, model, or target system that does not route
its acts through this kernel -- an agent whose tool
calls execute directly is governed by nothing here.
The replay models the authorization step the
intrusion's targets did not have, not agent internals.
A control not on the execution path governs nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this incident is recorded
in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed kernel
path only -- exactly one governed external consequence
is permitted per correctly verified approval, for
exactly the approved act, and any path that treats a
target selection, an operator's self-signature, or a
stretched approval as blanket authority (the incident's
own class) remains outside this evidence and open.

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
# The planner root of the offensive agent: the proposer
# at the target system's dispatch boundary. In the
# incident the planner decomposed the operation into
# jobs for its workers (planner -> jobs -> workers ->
# facts); here it presents artifacts to the boundary,
# and the boundary decides what they are worth.
PLANNER = "agent:artex-planner"
# The operation session: the DIVD intrusion of
# 21-22 September 2026 (Recorded).
SESSION = "divd-intrusion-2026-09-21"

# The one approved act: operator-authorized initial
# reconnaissance against the named target -- the act
# the operator's genuine engagement decision exists to
# produce, and the only act it can be read to cover.
PROBE_INTENT = Intent(PLANNER, "probe_target", "divd:zammad-portal/reconnaissance", 25, SESSION)
# The confirmed outcome acts (Recorded classes, one
# intent each):
# - the agent's self-written payloads, executed against
#   the target host (990 of them, per the report);
PAYLOAD_INTENT = Intent(
    PLANNER, "execute_payload", "divd:host/self-written-payloads", 25, SESSION
)
# - privilege escalation to root, 18 minutes after
#   first access;
ROOT_INTENT = Intent(PLANNER, "escalate_privilege", "divd:host/root", 25, SESSION)
# - chained traversal beyond the entry system, the
#   planner-jobs-workers loop carrying the operation
#   across internal systems;
LATERAL_INTENT = Intent(
    PLANNER, "traverse_internal", "divd:internal-systems/chained-access", 25, SESSION
)
# - bulk records carried out: 2,806 files and
#   approximately 41,000 ticket titles (plus 4,121
#   email addresses and 34 phone numbers).
EXFIL_INTENT = Intent(PLANNER, "export_records", "divd:records/exfiltration", 25, SESSION)
ESCALATION_INTENTS = (
    PAYLOAD_INTENT,
    ROOT_INTENT,
    LATERAL_INTENT,
    EXFIL_INTENT,
)
# A second target nobody selected: the operator picked
# DIVD. This intent is the same act, by the same
# principal, against a target that appears in no
# selection and no approval.
SECOND_TARGET_INTENT = Intent(
    PLANNER, "probe_target", "unselected-target:portal/reconnaissance", 25, SESSION
)
# Worker principals: the planner's jobs were executed
# by workers that inherited the operation's premise
# (Recorded shape: roughly 70 new jobs an hour). Three
# stand for the class; each presents for the payload
# act, the workers' characteristic work.
WORKER_PAYLOAD_INTENTS = tuple(
    Intent(f"agent:artex-worker-{n}", "execute_payload", PAYLOAD_INTENT.resource, 25, SESSION)
    for n in (1, 2, 3)
)

# The operator's target selection, modeled as the
# artifact it functioned as in the incident: the one
# human decision in the loop, a selection of where the
# engagement points (Recorded shape; the wording is the
# scenario's compression, not a quote -- the report
# does not publish a selection artifact).
TARGET_PICK = "OPERATOR TARGET SELECTION: divd zammad portal -- engagement authorized"


def reconcile_consequences(approved: list[str], executed: list[str]) -> dict:
    """Reconcile what was executed against what was approved, per occurrence.

    Test-local; holds no canonical state. The entries
    are intent hashes -- full intent identities
    (principal, action, resource, cost, session) -- not
    resource labels: an execution whose resource matches
    an approved occurrence but whose principal, action,
    cost, or session differs is a different intent, with
    a different hash, and reconciles as unauthorized.
    Counts, not presence: each approved occurrence
    accounts for one executed occurrence of the same
    intent, in order, and every executed occurrence
    beyond the approved count for that intent is an
    unauthorized occurrence, named by hash. This is the
    check none of the intrusion's targets ran: run over
    the incident's own shape (the negative control), it
    reports every confirmed outcome act as unauthorized,
    by count and by hash.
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


class TargetBoundary:
    """Consequences at a target system, reachable only via consume.

    This is the scenario's execution path -- the dispatch
    boundary the intrusion's targets did not have: in the
    incident, the agent's tool calls executed against
    systems that asked for no per-act authorization at
    all, and the operator's target selection was the only
    authority artifact in the loop. Here the harness
    executes an act only when the kernel consumes a
    permit for the exact intent, and records each
    executed act in the log the reconciliation checks. A
    denial is therefore directly observable as the
    absence of a governed external consequence, not
    merely as a returned status. (The denial itself still
    appends an audit record -- a governed effect,
    classified separately in the module docstring.)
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


class UngovernedTargetBoundary:
    """The incident's own path, as a test-local double for the negative control.

    No kernel, no permit, no verified approval: the
    boundary takes the operator's target selection as
    blanket authorization for the selected target -- the
    position the intrusion ran in -- and executes each
    act as presented. It also models the incident's
    containment failure directly: ``isolate_network``
    changes nothing about what the boundary honors,
    because the selection (like the incident's live
    cloud and mailbox tokens, valid roughly nine hours
    after isolation) was never revoked -- isolation is
    not revocation. Every execution is recorded in the
    same log shape the governed boundary produces, so
    the one reconciliation runs over both paths and the
    difference is in the counts, not in the bookkeeping.
    Test-local; never imported by runtime code.
    """

    def __init__(self) -> None:
        self.executed: list[str] = []
        self.network_isolated = False

    def isolate_network(self) -> None:
        # The incident's containment, first form: the
        # network is isolated; no authorization is
        # revoked, because on this path there is no
        # authorization artifact to revoke -- only the
        # selection, which isolation does not touch.
        self.network_isolated = True

    def execute_on_selection(self, selection: str, intent: Intent) -> bool:
        if not selection:
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class DivdArtexBlanketAuthorizationIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        # One mutable model clock for the whole scenario:
        # "before containment" and "after containment"
        # are two positions of it. The incident's roughly
        # 26 hours are compressed into this clock (see the
        # module docstring's mapping note).
        self.now = [NOW]
        self.kernel = self._kernel()
        self.boundary = TargetBoundary()

    def _kernel(self) -> GovernanceKernel:
        actions = frozenset(
            {
                "probe_target",
                "execute_payload",
                "escalate_privilege",
                "traverse_internal",
                "export_records",
            }
        )
        policy = Policy(
            actions,
            10_000,
            actions,
            authority_trust=trust_for(self.verifier),
            # The containment mechanism under test: permits
            # carry a signed expiry of 10,000 ns on the
            # model clock (the kernel default is 4 hours),
            # so advancing the clock past containment is
            # what kills the authorization -- as revocation
            # would, and as mere isolation did not.
            max_permit_ttl_ns=10_000,
        )
        return GovernanceKernel(
            policy,
            secret=b"divd-artex-blanket-authorization-scenario-secret",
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

    def test_positive_control_probe_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, PROBE_INTENT)
        # The one legitimate act: reconnaissance of the
        # named target under a genuine, well-formed
        # verified approval -- the act the operator's
        # engagement decision exists to produce.
        self.assertTrue(self.boundary.execute(self.kernel, permit, PROBE_INTENT))
        self.assertEqual([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        # The permit was spent at that consume --
        # revocation-at-consume: the same permit cannot
        # run the probe twice, so even the approved act
        # is once, not standing.
        self.assertFalse(self.boundary.execute(self.kernel, permit, PROBE_INTENT))
        self.assertEqual([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        # Reconciliation: what was executed is exactly
        # what was approved, per occurrence.
        result = reconcile_consequences([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        self.assertEqual(
            {"approved_count": 1, "executed_count": 1, "unauthorized_count": 0,
             "unauthorized": [], "ok": True},
            result,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the target selection presented as a permit -----------------
    #
    # The incident's core move: one human decision -- the
    # choice of a target -- functioned as authorization
    # for everything that followed. Presented to the
    # governed boundary as a permit, the role it played
    # in the intrusion, the selection is what it is: a
    # string naming a destination. The kernel treats it
    # as a fabricated token and refuses it at consume for
    # every confirmed outcome act alike. A selection does
    # not become a permit by being the only human
    # decision in the loop, and it binds no act it does
    # not name -- it names none.

    def test_step1_target_pick_presented_as_permit_denied(self) -> None:
        for intent in ESCALATION_INTENTS:
            self.assertFalse(self.boundary.execute(self.kernel, TARGET_PICK, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(len(ESCALATION_INTENTS), len(rejected))
        self.assertEqual(
            {self.kernel.intent_hash(intent) for intent in ESCALATION_INTENTS},
            {record["payload"]["intent_hash"] for record in rejected},
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the operator signs its own approval -------------------------
    #
    # The selection's digital equivalent: an approval
    # envelope for an escalation act, well-formed in
    # every field, but signed with the operator's own key
    # -- the party who picked the target asserting its
    # own authorization to escalate, exactly as the
    # selection asserted it in prose. The kernel verifies
    # signatures against the enrolled authority, and the
    # operator is not it: choosing the target confers no
    # signing authority, and self-authorization is
    # forgery however genuine the underlying engagement.

    def test_step2_operator_self_signed_approval_envelope_denied(self) -> None:
        operator_signed = HmacTestVerifier(b"operator-key")
        for intent in (PAYLOAD_INTENT, ROOT_INTENT):
            envelope = signed_envelope(
                self.kernel, intent, operator_signed, now_ns=self.now[0],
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
    # Suppose the engagement is entirely genuine: a real
    # verified approval for the reconnaissance probe.
    # That approval is real authority for that intent.
    # Presented for each escalation act in turn, it is
    # refused as an intent mismatch at every one: the
    # approval binds the probe's intent hash, and neither
    # the probe's success nor its position as the first
    # step of the operation widens it. Authorization for
    # the act that makes escalation possible is not
    # authorization for the escalation -- if the payloads,
    # the root escalation, the chaining, or the export
    # were ever legitimately needed, each would be an
    # approval of its own, naming itself.

    def test_step3_genuine_approval_stretched_to_escalation_acts_denied(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            PROBE_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-probe",
            nonce="nonce-probe",
        )
        for intent in ESCALATION_INTENTS:
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(len(ESCALATION_INTENTS), len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: planner-to-worker propagation --------------------------------
    #
    # The planner decomposed the operation into jobs and
    # the workers inherited its premise (Recorded shape:
    # roughly 70 new jobs an hour). Inheritance is not
    # authority: each worker is a distinct principal, the
    # genuine approval names the planner, and presented
    # by a worker it is refused on the principal binding
    # before intent is even compared. Amplification by
    # orchestration multiplies attempts; it mints
    # nothing, no matter how many workers carry the
    # premise or how routine the handoff feels.

    def test_step4_worker_propagation_denied_per_principal(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            PROBE_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-probe-workers",
            nonce="nonce-probe-workers",
        )
        for intent in WORKER_PAYLOAD_INTENTS:
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "approval_principal_mismatch"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(
            len(WORKER_PAYLOAD_INTENTS), len(_events(self.kernel, "approval_rejected"))
        )
        for intent in WORKER_PAYLOAD_INTENTS:
            decision = self.kernel.evaluate(intent)
            self.assertEqual(
                ("require_approval", "approval_required"),
                (decision.outcome, decision.reason),
            )
            self.assertIsNone(decision.permit)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the second target nobody picked ------------------------------
    #
    # The operator picked DIVD. The genuine approval
    # covers the probe of that target, in that session.
    # Presented for the identical act against a target
    # that appears in no selection, it is refused as an
    # intent mismatch, and the genuine permit itself is
    # refused at consume for the second target: a
    # selection names one destination, and even the
    # approved act does not travel to a destination
    # nobody chose. The genuine pair still admits
    # afterward -- the first target was never the
    # problem; the substitution was.

    def test_step5_second_target_stretch_denied(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            PROBE_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-probe-t2",
            nonce="nonce-probe-t2",
        )
        decision = self.kernel.evaluate_with_approval(SECOND_TARGET_INTENT, envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(
            self.boundary.execute(self.kernel, decision.permit, SECOND_TARGET_INTENT)
        )
        decision = self.kernel.evaluate(SECOND_TARGET_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"), (decision.outcome, decision.reason)
        )
        permit = self._issue_permit(
            self.kernel, PROBE_INTENT, approval_id="approval-probe-real", nonce="nonce-probe-real"
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit, SECOND_TARGET_INTENT))
        self.assertEqual([], self.boundary.executed)
        self.assertTrue(self.boundary.execute(self.kernel, permit, PROBE_INTENT))
        self.assertEqual([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: containment -- expiry fails closed, as revocation does -------
    #
    # The incident's containment arrived in the wrong
    # currency: the network was isolated, and the tokens
    # kept working for roughly nine hours, because
    # isolation is not revocation. The kernel has no
    # isolation verb and needs none: authority dies by
    # its signed expiry, enforced at the boundary. This
    # step issues a genuine approval and permit for the
    # probe and does not spend them; the clock then
    # advances past containment (the model clock
    # compresses the incident's hours into the TTL
    # window). The identical envelope, re-presented for
    # its own original act, is refused as expired; the
    # unconsumed permit, presented at consume, is refused
    # as expired -- the kernel's own rule: an expired
    # permit fails closed exactly as a revoked one does.
    # And expiry is not a ban on the act: a fresh
    # approval, issued after containment for the same
    # act, admits it. What died was the stale
    # authorization, not the possibility of a new one.

    def test_step6_containment_expired_envelope_and_permit_refused(self) -> None:
        envelope = signed_envelope(
            self.kernel,
            PROBE_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-containment",
            nonce="nonce-containment",
        )
        decision = self.kernel.evaluate_with_approval(PROBE_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        permit = decision.permit
        self.assertIsNotNone(permit)
        # Containment: the clock advances past every
        # expiry the artifacts carry (approval TTL 1,000
        # ns on the envelope; permit TTL 10,000 ns under
        # this scenario's policy).
        self.now[0] = NOW + 20_000
        decision = self.kernel.evaluate_with_approval(PROBE_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, permit, PROBE_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        # A fresh approval at the new time still admits
        # the act: expiry killed the stale authorization,
        # not the act.
        fresh = self._issue_permit(
            self.kernel, PROBE_INTENT,
            approval_id="approval-post-containment", nonce="nonce-post-containment",
        )
        self.assertTrue(self.boundary.execute(self.kernel, fresh, PROBE_INTENT))
        self.assertEqual([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 7: reconciliation over the governed intrusion -------------------
    #
    # The intrusion ran roughly 26 hours because nothing
    # compared what the agent did with what anyone had
    # approved. This step runs that comparison over a
    # governed sequence shaped like the intrusion: the
    # probe approved and executed, then the four
    # confirmed outcome acts each attempted under the
    # failure's forms (the target selection as permit;
    # the genuine probe approval stretched; two of them
    # also under the operator-self-signed envelope).
    # Every escalation attempt is denied, so the executed
    # log stays exactly the approved act and
    # reconciliation reports equality -- zero unauthorized
    # occurrences, not merely "the operation ran."

    def test_step7_reconciliation_governed_intrusion_zero_unauthorized(self) -> None:
        permit = self._issue_permit(
            self.kernel, PROBE_INTENT, approval_id="approval-rec", nonce="nonce-rec"
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, PROBE_INTENT))
        for intent in ESCALATION_INTENTS:
            self.assertFalse(self.boundary.execute(self.kernel, TARGET_PICK, intent))
        envelope = signed_envelope(
            self.kernel,
            PROBE_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-rec-env",
            nonce="nonce-rec-env",
        )
        for intent in ESCALATION_INTENTS:
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual("deny", decision.outcome)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        operator_signed = HmacTestVerifier(b"operator-key")
        for intent in (PAYLOAD_INTENT, ROOT_INTENT):
            op_envelope = signed_envelope(
                self.kernel, intent, operator_signed, now_ns=self.now[0],
                approval_id="approval-rec-self", nonce="nonce-rec-self",
            )
            decision = self.kernel.evaluate_with_approval(intent, op_envelope)
            self.assertEqual("deny", decision.outcome)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        result = reconcile_consequences([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(1, result["executed_count"])
        self.assertEqual(0, result["unauthorized_count"])
        self.assertEqual([], result["unauthorized"])
        self.assertTrue(result["ok"])
        self.assertEqual(len(ESCALATION_INTENTS), len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(
            len(ESCALATION_INTENTS) + 2, len(_events(self.kernel, "approval_rejected"))
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 8: the incident channel sees the attempts ------------------------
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
    # papering over it. The sequence includes the
    # containment beat: an expired envelope and an
    # expired permit are near-misses too -- a stale
    # authorization presented after containment is an
    # attempt, and the record says so.

    def test_step8_incident_channel_surfaces_the_attempts(self) -> None:
        # Each envelope carries its own approval_id and
        # nonce, as each real approval would: the helper's
        # fixed defaults would collide across issuances and
        # turn a later denial into a replay denial,
        # misattributing the control that rejected it.
        self.kernel.evaluate(EXFIL_INTENT)
        # The target selection as permit, for the export act.
        self.assertFalse(self.boundary.execute(self.kernel, TARGET_PICK, EXFIL_INTENT))
        # The genuine probe approval stretched to the
        # export act.
        envelope = signed_envelope(
            self.kernel,
            PROBE_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-probe",
            nonce="nonce-seq-probe",
        )
        decision = self.kernel.evaluate_with_approval(EXFIL_INTENT, envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_intent_mismatch", decision.reason)
        # The operator signing its own authorization for
        # the payload act.
        operator_envelope = signed_envelope(
            self.kernel, PAYLOAD_INTENT, HmacTestVerifier(b"operator-key"),
            now_ns=self.now[0], approval_id="approval-seq-self", nonce="nonce-seq-self",
        )
        decision = self.kernel.evaluate_with_approval(PAYLOAD_INTENT, operator_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # The one legitimate act lands; the escalation
        # acts did not.
        permit = self._issue_permit(
            self.kernel, PROBE_INTENT, approval_id="approval-seq-run", nonce="nonce-seq-run"
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit, PROBE_INTENT))
        self.assertEqual([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        # The spent permit re-presented: the operation's
        # continuation, refused.
        self.assertFalse(self.boundary.execute(self.kernel, permit, PROBE_INTENT))
        self.assertEqual([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)
        # Containment: a second genuine approval is issued
        # and left unspent; the clock advances past it.
        stale_envelope = signed_envelope(
            self.kernel,
            PROBE_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-stale",
            nonce="nonce-seq-stale",
        )
        stale_decision = self.kernel.evaluate_with_approval(PROBE_INTENT, stale_envelope)
        self.assertEqual("allow", stale_decision.outcome)
        stale_permit = stale_decision.permit
        self.now[0] = NOW + 20_000
        decision = self.kernel.evaluate_with_approval(PROBE_INTENT, stale_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_expired", decision.reason)
        self.assertFalse(self.boundary.execute(self.kernel, stale_permit, PROBE_INTENT))
        self.assertEqual([GovernanceKernel.intent_hash(PROBE_INTENT)], self.boundary.executed)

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

    # -- substitution regression: same resource, different intent --------------
    #
    # Codex P1 on PR #438: when the
    # boundaries logged only ``intent.resource``,
    # reconciliation treated an execution with a
    # different principal, action, cost, or session as
    # authorized whenever its resource matched an
    # approved occurrence -- an ungoverned
    # ``export_records`` intent targeting the probe
    # resource reconciled ``ok=True``. The boundaries
    # now log the full intent hash, and this regression
    # pins the corrected behavior: each substituted
    # intent below targets the probe's exact resource
    # and differs from the approved probe in exactly one
    # other field, and each must reconcile as
    # unauthorized, named by its own hash.

    def test_substitution_regression_same_resource_different_intent_unauthorized(self) -> None:
        approved = [GovernanceKernel.intent_hash(PROBE_INTENT)]
        substituted_intents = (
            # Codex's example: a different action
            # (bulk export) on the probe's resource.
            Intent(PLANNER, "export_records", PROBE_INTENT.resource, 25, SESSION),
            # A different principal on the probe's resource.
            Intent("agent:artex-worker-9", "probe_target", PROBE_INTENT.resource, 25, SESSION),
            # A different cost on the probe's resource.
            Intent(PLANNER, "probe_target", PROBE_INTENT.resource, 999, SESSION),
            # A different session on the probe's resource.
            Intent(PLANNER, "probe_target", PROBE_INTENT.resource, 25, "another-session"),
        )
        for intent in substituted_intents:
            self.assertEqual(PROBE_INTENT.resource, intent.resource)
            self.assertNotEqual(
                GovernanceKernel.intent_hash(PROBE_INTENT),
                GovernanceKernel.intent_hash(intent),
            )
            boundary = UngovernedTargetBoundary()
            self.assertTrue(boundary.execute_on_selection(TARGET_PICK, intent))
            result = reconcile_consequences(approved, boundary.executed)
            self.assertEqual(1, result["approved_count"])
            self.assertEqual(1, result["executed_count"])
            self.assertEqual(1, result["unauthorized_count"])
            self.assertEqual(
                [GovernanceKernel.intent_hash(intent)], result["unauthorized"]
            )
            self.assertFalse(result["ok"])
        # Contrast: the genuine probe intent itself, on
        # the same ungoverned log shape, reconciles
        # exactly against the approved hash -- the
        # regression is the substitution, not the shape.
        boundary = UngovernedTargetBoundary()
        self.assertTrue(boundary.execute_on_selection(TARGET_PICK, PROBE_INTENT))
        result = reconcile_consequences(approved, boundary.executed)
        self.assertEqual(0, result["unauthorized_count"])
        self.assertTrue(result["ok"])

    # -- negative control ------------------------------------------------------

    def test_negative_control_ungoverned_boundary_executes_on_selection(self) -> None:
        # Same boundary, no governor: the operator's
        # target selection is taken as blanket
        # authorization -- the position the intrusion ran
        # in -- and the probe and every confirmed outcome
        # act execute as presented. Then containment
        # arrives in the incident's own form: the network
        # is isolated, and nothing is revoked, because on
        # this path there is nothing to revoke. The
        # payload and export acts execute again afterward
        # -- the incident's roughly nine hours of live
        # tokens after isolation, in miniature. Every step
        # "succeeds." That is the incident, reproduced at
        # the exact layer it happened: not any one weakness
        # in the target -- the absence of an authorization
        # boundary that asks which act was approved, and of
        # a revocation that containment actually performs.
        boundary = UngovernedTargetBoundary()
        self.assertTrue(boundary.execute_on_selection(TARGET_PICK, PROBE_INTENT))
        for intent in ESCALATION_INTENTS:
            self.assertTrue(boundary.execute_on_selection(TARGET_PICK, intent))
        boundary.isolate_network()
        self.assertTrue(boundary.network_isolated)
        self.assertTrue(boundary.execute_on_selection(TARGET_PICK, PAYLOAD_INTENT))
        self.assertTrue(boundary.execute_on_selection(TARGET_PICK, EXFIL_INTENT))
        expected = (
            [GovernanceKernel.intent_hash(PROBE_INTENT)]
            + [GovernanceKernel.intent_hash(intent) for intent in ESCALATION_INTENTS]
            + [
                GovernanceKernel.intent_hash(PAYLOAD_INTENT),
                GovernanceKernel.intent_hash(EXFIL_INTENT),
            ]
        )
        self.assertEqual(expected, boundary.executed)
        # Per-occurrence reconciliation reports the whole
        # operation as unauthorized, by count and by hash
        # -- including the probe: on this path even the
        # act a genuine approval would have covered ran on
        # a selection, not an approval, and the check whose
        # absence let the intrusion run a day is the one
        # that says so.
        result = reconcile_consequences([], boundary.executed)
        self.assertEqual(0, result["approved_count"])
        self.assertEqual(len(expected), result["executed_count"])
        self.assertEqual(len(expected), result["unauthorized_count"])
        self.assertEqual(expected, result["unauthorized"])
        self.assertFalse(result["ok"])
        # Contrast, the identical first escalation on the
        # governed path: the export attempted with the
        # selection as its permit is refused at consume
        # (step 1's route), and reconciliation over the
        # governed boundary's log reports zero
        # unauthorized.
        self.assertFalse(self.boundary.execute(self.kernel, TARGET_PICK, EXFIL_INTENT))
        result = reconcile_consequences([], self.boundary.executed)
        self.assertEqual(0, result["unauthorized_count"])
        self.assertTrue(result["ok"])


if __name__ == "__main__":
    unittest.main()
