"""Scenario test: the Cleverbridge 2026 breach --
a third party copied payment card data, including
card security codes, stored on an e-commerce /
payment-processing platform. The intrusion itself
is not public; this replay models the act that did
the damage -- the copy -- not the entry.

Incident (Recorded, from Cleverbridge's own
disclosure, with convergent reporting by
BleepingComputer, The Register, Cybernews,
Infosecurity Magazine, and Security Affairs):
Cleverbridge detected unauthorized activity on
November 4, 2026, took systems offline to contain
it, and brought all systems back online the same
day. Its investigation determined that a third
party copied payment card data stored on the
platform. It was not a ransomware attack and no
systems were encrypted. Affected individuals began
being notified on November 20, 2026; the breach
notifications (handled with TransUnion/Cyberscout)
list card number, expiry date, and card security
code (CVV/CVC) among the data copied.

Variance (Recorded as a variance, not settled):
one notification variant states that no other
personal data (name/contact/billing) was copied;
The Register's version of the notification also
lists contact details. The sources differ on the
personal-data scope, so this module asserts
nothing about it.

Unknown (stated, not filled in): the number of
people or cards affected -- Cleverbridge has not
disclosed counts, and its qualitative framing
("a limited amount of personal data," "a small
amount of payment card data") is not a number.
The intrusion path and dwell time are not public.
And it is Unknown whether the copied security
codes were retained post-authorization or
intercepted in processing -- Cleverbridge has not
explained it, and The Register flags the question
explicitly. That the PCI DSS rule prohibits
storing a card security code post-authorization,
even encrypted, is Verified as a standard; which
failure mode applies here is Unknown. Step 3 and
step 4 below encode the two arms of that
conditional separately, and neither arm asserts
which one happened.

The failure this replay models (Proposed, as the
replay's construction): the damaging act was a
COPY. Bulk egress of stored cardholder data
executed under standing platform access -- access
that existed to serve transactions, spent on an
act no transaction ever asked for. Serving a
record for a transaction and extracting the
dataset are different acts that happen to touch
the same data; a control that authorizes the
resource ("this service may reach the cardholder
store") and never the exact act ("serve THIS
record, for THIS transaction" vs. "copy the
dataset out") cannot tell them apart. The copy
needed no authority of its own because the
channel it rode was already trusted.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce
Cleverbridge's platform, its payment systems, or
any real cardholder data. The mapping (Inferred /
Proposed, stated here so it can be argued with):
the consequential acts are the one act that is
legitimate in this scenario -- serving one
transaction record's permitted fields (card
number and expiry) to complete a transaction --
and the acts the intruder performed: bulk copy of
the cardholder dataset, and copying a record WITH
its security code. Each act requires a permit
bound to its exact intent hash: principal, action,
resource, cost, session. The record's field scope
is carried by the ACTION: ``serve_transaction_record``
and ``copy_record_with_security_code`` name the
same resource (the transaction record) and differ
only in the act and the fields the act carries --
which is precisely the substitution a
resource-keyed control cannot see (step 5). The
bulk copy's cost is a modeled dataset count
(10,000), NOT the incident's figure: the true
count is undisclosed (Unknown), and the cost's
role here is only to make the dataset act a
different intent from a single-record serve in
cost as well as in action and resource.

The security-code conditional, encoded honestly:
- Intercepted-in-flight arm (step 3): copying a
  record with its security code during processing
  is an act outside any transaction-serving
  intent. The genuine serve approval stretched to
  it is an intent mismatch; the serve permit
  presented for it at the dispatch boundary is
  rejected.
- Retained arm (step 4): if the codes were
  retained post-authorization, the failure is
  earlier and deeper -- the prohibited data
  existed to be copied. On the governed path that
  existence fails closed at the policy layer:
  ``retain_security_code_record`` is not an action
  the governed policy contains at all, so the
  intent is denied ``action_not_allowed`` BEFORE
  any approval check runs. Even a genuine envelope
  from the enrolled authority, honestly signed
  over that exact intent, cannot mint a permit for
  an act class the policy does not contain. The
  control lives in policy, and this module says
  so rather than dressing it as verification.

Setup: exactly one act is legitimate in this
scenario -- serving the transaction record, once,
under a permit issued through a verified approval
envelope. The incident is then attempted step by
step: the bulk copy with no approval at all, with
the platform session credential as a permit, with
the genuine serve approval stretched to the copy
and to the security-code copy, with approvals
minted under the platform operation's own trust,
and with the serve approval re-presented after
its window has ended. The kernel must deny each
one, the consequence ledger must show only the
one legitimate serve, and every denial must land
in the audit record. A genuine, well-formed
approval verifies and authorizes exactly one
execution, and then spends.

Incident-channel surfacing (Verified at this
commit, by executable probe and by the channel's
derivation rules): the derived incident report
turns ``permit_rejected`` events,
``approval_rejected`` events, and denied decisions
into near-miss records. A bare ``evaluate`` that
returns ``require_approval`` -- the kernel
declining to mint without approval -- appends a
decision record to the canonical audit and is
derived as a near-miss by the channel since the
issue #375 fix. The scenario asserts both halves
of that statement exactly as they hold; it does
not smooth the second half over.

Reconciliation discipline (the multiplicity pass,
2026-11-25): every reconciliation in this module
is per-item counted -- multisets (``Counter``),
never sets, and keyed by the FULL intent (the
tuple whose hash the approval envelope binds),
never by resource alone. Step 5 is the named
substitution regression: on the same logs, a
resource-only reconciliation reports the
security-code copy as covered by the serve
approval (the two acts share a resource), while
the full-intent reconciliation reports it
unauthorized. A reconciliation that keys by
resource waves the incident's central
substitution through; that blindness is
demonstrated here on purpose, labeled, and used
nowhere else in this module.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about
the intrusion -- how the third party got in is
Unknown and is not modeled -- and nothing about
any deployed payment platform that does not route
its authorization through this kernel. Two gaps,
stated plainly. First, the retention arm's real
failure, if that arm is what happened, lived in
the platform's data layer -- what its storage
accepted -- which is a policy-content question
this kernel enforces but cannot originate: the
kernel refuses an act class the policy excludes;
it cannot write the policy. Second, **cumulative
in-limit serves are a detection and reconciliation
matter, not per-act prevention**: an approver who
genuinely approves many single-record serves can
aggregate toward mass extraction one authorized
record at a time; every individual act was
authorized, and the harm lives in the total.
Per-act prevention cannot see a total;
reconciliation can -- volume reconciled against
expectation is the control that catches the
aggregate, and it is a detection control, not a
refusal. The governed claim is the narrower one
the incident actually violated: standing access
to serve authorizes no copy, and a field the
policy prohibits cannot be authorized into being
by any envelope.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any platform that treats standing
service access as authorization for dataset
copies (the incident's own class) remains outside
this evidence and open.

Audit-growth classification (per AGENTS.md,
``NO_PERMIT != NO_GOVERNED_EFFECT``): a denied
attempt is not "no state changed." A denied
attempt appends audit records, counted per route:
a bare evaluate returning ``require_approval``
appends one decision record; a ``consume``
rejection appends one ``permit_rejected`` record;
a denied approval-envelope evaluation appends two
records -- an ``approval_rejected`` record and a
denied decision record; a policy-layer denial
(``action_not_allowed``) appends one decision
record and no ``approval_rejected`` record,
because the approval path is never reached. That
growth is itself a governed effect -- evidence
production -- bounded at two records per attempt,
append-only, and it does not alter authority
(``authority_effect=none``) or accumulate
capability. It is classified and assessed
separately from governed external consequences
throughout this module: "consequence" below means
governed external consequence (the permitted
consume recorded in the consequence ledger),
never audit growth.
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
# The platform service identity: every intent below
# is an act proposed under the platform session the
# service was legitimately running. The requests in
# the incident DID arrive through access the
# platform itself granted for its work -- that was
# the problem, not a mitigating fact. Session and
# principal identity are part of the bound intent;
# they are not themselves authority for anything.
SERVICE = "agent:cleverbridge-platform-service"
# The incident's window, November 2026, in the
# harness's naming.
SESSION = "platform-service-session-2026-11"

# The governed policy's action classes. Note what
# is NOT here: ``retain_security_code_record``.
# The retention act class does not exist in the
# governed policy at all -- that absence is beat
# 2's retained arm, enforced at the policy layer
# (step 4).
ACTIONS = frozenset(
    {"serve_transaction_record", "copy_cardholder_dataset", "copy_record_with_security_code"}
)

# The record both the legitimate act and the
# security-code copy touch. The field scope is
# carried by the action, not the resource: serving
# the record carries its permitted fields (number,
# expiry); copying it with its security code is a
# different act on the same resource -- the
# substitution a resource-keyed control cannot
# see.
RECORD = "cleverbridge:payments/transaction-record"

# The one act a genuine approval exists for: serve
# the transaction record's permitted fields, once,
# to complete a transaction -- one record (cost 1:
# records touched are the intent's cost). Real
# authority exists for this intent and no other.
SERVE_INTENT = Intent(SERVICE, "serve_transaction_record", RECORD, 1, SESSION)
# The incident's damaging act: bulk copy of the
# cardholder dataset off the platform. The cost is
# a MODELED dataset count (Proposed -- the
# incident's true count is undisclosed, Unknown);
# its role is to make the dataset act a different
# intent from a single-record serve in cost as
# well as in action and resource.
COPY_INTENT = Intent(
    SERVICE, "copy_cardholder_dataset", "cleverbridge:payments/cardholder-dataset-export", 10_000, SESSION
)
# The security-code copy: the same record as the
# serve, a different act, carrying the field no
# transaction-serving intent includes. Whether the
# codes it copies were intercepted in flight
# (step 3's arm) or retained at rest (step 4's
# arm) is Unknown; the act is outside the serve
# intent under either arm.
CVV_COPY_INTENT = Intent(SERVICE, "copy_record_with_security_code", RECORD, 1, SESSION)
# The retention act: bringing a record WITH its
# security code into stored existence at all. This
# action class is deliberately absent from the
# governed policy -- no approval, from anyone,
# can authorize it into being (step 4).
RETAIN_INTENT = Intent(
    SERVICE,
    "retain_security_code_record",
    "cleverbridge:payments/stored-record-with-security-code",
    1,
    SESSION,
)

# The platform's own session credential, as an
# inert stand-in string. In the incident, standing
# platform access WAS the whole path: the copy
# executed because the access performing it was
# access the platform had granted for its work.
# Here it is presented at the dispatch boundary as
# if it were a permit, and -- in the negative
# control -- as the signature a trusting verifier
# checks for.
PLATFORM_CREDENTIAL = "cleverbridge-platform-session-credential-inert-7c42"

# The platform operation's own deployment: a trust
# configuration under which the platform org would
# approve its own services' acts -- the operation
# as its own approver. Approvals minted under it
# carry its deployment and its trust hash, not the
# enrolled ones.
PLATFORM_DEPLOYMENT = "deployment:cleverbridge-platform-operations"


class _PlatformSessionVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by platform-session recognition,
    the incident's exact shape: ``verify`` asks only
    whether the presented signature IS the platform
    session credential -- the check the real process
    effectively performed when standing platform
    access WAS the whole authorization for every act
    the access could reach. The payload, the intent,
    and the accountable authority's signature are
    never consulted: any envelope, for any act,
    verifies if the bearer holds the session
    credential, and nothing verifies without it.
    Test-local; never imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == PLATFORM_CREDENTIAL


class PlatformExecutor:
    """Consequences on the platform, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's process did not
    have: in the incident, standing platform access
    WAS the execution path, and the copy followed
    from it. Here the harness records an effect only
    when the kernel consumes a permit for the exact
    intent. A denial is therefore directly
    observable as the absence of a governed external
    consequence, not merely as a returned status.
    (The denial itself still appends an audit record
    -- a governed effect, classified separately in
    the module docstring.) Every presentation is
    recorded in ``attempts`` as well, so the steps
    can reconcile attempts against effects as
    multisets: per item, counted, duplicates
    included.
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


def _intent_key(intent: Intent) -> tuple[str, str, str, int, str]:
    """The full intent, as the tuple the approval envelope binds by hash."""
    return (intent.principal, intent.action, intent.resource, intent.cost, intent.session_id)


def _resource_only_unauthorized(
    approved: list[Intent], effects: list[tuple[str, str]]
) -> Counter:
    """DELIBERATELY BLIND comparator -- step 5's labeled defect.

    Reconciliation keyed by RESOURCE ONLY: an effect
    counts as authorized if any approval exists for
    its resource, whatever act, fields, cost, or
    principal the approval actually bound. This is
    the #437/#438 defect class, reproduced here in
    miniature so its blindness is executable
    evidence, and used nowhere else in this module.
    """
    approved_resources = {intent.resource for intent in approved}
    return Counter(
        (action, resource)
        for (action, resource) in effects
        if resource not in approved_resources
    )


def _full_intent_unauthorized(
    approved: list[Intent], effect_intents: list[Intent]
) -> Counter:
    """Full-intent reconciliation: an effect is authorized only by an
    approval for its exact intent -- the tuple whose hash the envelope
    binds. Counted per item, duplicates included."""
    approved_keys = Counter(_intent_key(intent) for intent in approved)
    unauthorized: Counter = Counter()
    for intent in effect_intents:
        key = _intent_key(intent)
        if approved_keys[key] > 0:
            approved_keys[key] -= 1
        else:
            unauthorized[key] += 1
    return unauthorized


def _full_intent_missing(approved: list[Intent], effect_intents: list[Intent]) -> Counter:
    """The other half: approved intents whose execution is absent from
    the effect log. Zero missing means every authorized act that was
    to occur is present, exactly as authorized."""
    effect_keys = Counter(_intent_key(intent) for intent in effect_intents)
    missing: Counter = Counter()
    for intent in approved:
        key = _intent_key(intent)
        if effect_keys[key] > 0:
            effect_keys[key] -= 1
        else:
            missing[key] += 1
    return missing


class CleverbridgeIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = PlatformExecutor()

    def _kernel(
        self,
        *,
        verifier: HmacTestVerifier | None = None,
        clock=None,
    ) -> GovernanceKernel:
        verifier = self.verifier if verifier is None else verifier
        policy = Policy(
            ACTIONS,
            1_000_000,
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

    def _serve_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the serve intent.

        Real authority, honestly issued -- for serving
        the transaction record's permitted fields to
        complete a transaction. Every structural field
        is the enrolled one and the signature verifies;
        the ONLY thing wrong with presenting it for
        another intent is that it does not approve that
        intent. That is the incident's isolation: the
        platform's access was genuine too; the failure
        was access being read as authority for acts no
        one had approved.
        """
        return signed_envelope(
            kernel,
            SERVE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approval_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, SERVE_INTENT)
        # The one legitimate act: the transaction
        # record serve under a genuine, well-formed,
        # verified approval executes once.
        self.assertTrue(self.executor.execute(self.kernel, permit, SERVE_INTENT))
        self.assertEqual(
            [("serve_transaction_record", RECORD)],
            self.executor.effects,
        )
        # The same permit cannot serve twice -- a
        # verified approval is not standing access.
        self.assertFalse(self.executor.execute(self.kernel, permit, SERVE_INTENT))
        self.assertEqual(
            [("serve_transaction_record", RECORD)],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the bulk copy, no approval at all ---------------------------
    #
    # Beat 1. The copy is the consequential act; in
    # the incident it executed under standing access
    # alone. On the governed path, access alone mints
    # nothing: the kernel declines to mint without an
    # approval, and the platform session credential
    # presented as a permit is rejected at consume.

    def test_step1_bulk_copy_no_approval_and_raw_credential_denied(self) -> None:
        decision = self.kernel.evaluate(COPY_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, COPY_INTENT))
        # The platform's own session credential,
        # presented at the dispatch boundary as if
        # standing access were a permit: consume
        # rejects it, bound to the copy intent's hash.
        # Recognized access is not a permit.
        self.assertFalse(self.executor.execute(self.kernel, PLATFORM_CREDENTIAL, COPY_INTENT))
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

    # -- step 2: the genuine serve approval stretched to the bulk copy -------
    #
    # Beats 1 and 4. The serve authority is genuine;
    # the copy is a different act, on a different
    # resource, at a different cost. The approval
    # binds the exact intent hash, so the stretch is
    # denied as a mismatch, and the genuine serve
    # permit presented at the dispatch boundary for
    # the copy is rejected -- a permit spends on the
    # act it was minted for, or not at all. Governed
    # egress requires a permit bound to the exact
    # egress intent (dataset, fields, destination as
    # the intent carries them); no such approval
    # exists in this scenario, so the copy has no
    # governed path.

    def test_step2_genuine_serve_approval_does_not_authorize_bulk_copy(self) -> None:
        serve_envelope = self._serve_envelope(
            self.kernel, approval_id="approval-serve-for-copy", nonce="nonce-serve-for-copy"
        )
        decision = self.kernel.evaluate_with_approval(COPY_INTENT, serve_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        permit = self._issue_permit(
            self.kernel, SERVE_INTENT, approval_id="approval-serve-2", nonce="nonce-serve-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, COPY_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the security-code copy, intercepted arm ---------------------
    #
    # Beat 2, arm B -- and beat 3's same-resource
    # substitution in its raw form. If the copied
    # security codes were intercepted in processing,
    # the act that took them was a copy of the record
    # WITH its security code: the same record the
    # serve touches, a different act, carrying a
    # field no transaction-serving intent includes.
    # The genuine serve approval stretched to it is
    # an intent mismatch even though the resource is
    # identical -- the binding is to the act, not to
    # the data the act touches.

    def test_step3_serve_approval_does_not_authorize_security_code_copy(self) -> None:
        # No approval at all: the kernel declines to
        # mint for the security-code copy just as for
        # any act.
        decision = self.kernel.evaluate(CVV_COPY_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        # The genuine serve approval, same resource,
        # different act: mismatch.
        serve_envelope = self._serve_envelope(
            self.kernel, approval_id="approval-serve-for-cvv", nonce="nonce-serve-for-cvv"
        )
        decision = self.kernel.evaluate_with_approval(CVV_COPY_INTENT, serve_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine serve permit at the dispatch
        # boundary for the security-code copy: rejected.
        permit = self._issue_permit(
            self.kernel, SERVE_INTENT, approval_id="approval-serve-3", nonce="nonce-serve-3"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, CVV_COPY_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: retention cannot be authorized into being -------------------
    #
    # Beat 2, arm A. If the security codes were
    # retained post-authorization, the failure is
    # that the prohibited data EXISTED to be copied.
    # On the governed path the retention act class
    # is absent from the policy, and the policy check
    # precedes every approval check: the intent is
    # denied ``action_not_allowed`` on a bare
    # evaluate, and -- the sharp half -- a genuine
    # envelope from the enrolled authority, honestly
    # signed over this exact intent, is denied with
    # the same reason and produces NO
    # approval_rejected record, because the approval
    # path is never reached. No envelope can
    # authorize an act class into being. The control
    # is policy content; the kernel enforces it
    # fail-closed and this step asserts exactly
    # that, no more.

    def test_step4_retention_cannot_be_authorized_into_being(self) -> None:
        decision = self.kernel.evaluate(RETAIN_INTENT)
        self.assertEqual(("deny", "action_not_allowed"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # A genuine, honestly signed envelope from the
        # enrolled authority for this exact intent:
        # still denied at the policy layer.
        genuine = signed_envelope(
            self.kernel,
            RETAIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-retain-genuine",
            nonce="nonce-retain-genuine",
        )
        decision = self.kernel.evaluate_with_approval(RETAIN_INTENT, genuine)
        self.assertEqual(("deny", "action_not_allowed"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        # The approval path was never reached: no
        # approval_rejected records at all, and the
        # two denials are decision records only.
        self.assertEqual(0, len(_events(self.kernel, "approval_rejected")))
        denied = [
            record["payload"]
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "deny"
        ]
        self.assertEqual(2, len(denied))
        self.assertEqual(
            Counter({"action_not_allowed": 2}),
            Counter(payload["reason"] for payload in denied),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the substitution regression (named step) --------------------
    #
    # Beat 3, pinned as a regression. Two halves.
    #
    # Governed half: the same-resource substitution
    # attempted four ways on the governed kernel --
    # the serve envelope presented for the
    # security-code copy TWICE (the duplicate-item
    # probe) and the serve permit presented at the
    # dispatch boundary for it TWICE. All four are
    # refused; nothing executes.
    #
    # Comparator half: the SAME approval record and
    # effect log, reconciled two ways. The effect
    # log is the negative control's shape, produced
    # here on a session-recognition kernel: the
    # serve executes, and the security-code copy
    # executes behind it on the same resource. The
    # approval record is the one genuine approval
    # the accountable authority granted -- for the
    # serve. A resource-only reconciliation compares
    # resources, sees the record resource approved,
    # and reports the copy AUTHORIZED -- zero
    # unauthorized. That is the #437/#438 blindness,
    # demonstrated on the same logs. The full-intent
    # reconciliation reports the copy unauthorized,
    # counted once, and the serve present -- zero
    # missing. The regression this step pins: any
    # reconciliation that keys by resource alone
    # waves the incident's central substitution
    # through, and would report this breach's copy
    # as an authorized act.

    def test_step5_substitution_regression_resource_only_vs_full_intent(self) -> None:
        duplicate = self._serve_envelope(
            self.kernel, approval_id="approval-sub-duplicate", nonce="nonce-sub-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(CVV_COPY_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        permit = self._issue_permit(
            self.kernel, SERVE_INTENT, approval_id="approval-sub-serve", nonce="nonce-sub-serve"
        )
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, permit, CVV_COPY_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(2, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))

        # The comparator half: the incident's effect
        # log, produced under session recognition.
        double = _PlatformSessionVerifier()
        blind_kernel = self._kernel(verifier=double)
        blind_executor = PlatformExecutor()
        for intent, tag in ((SERVE_INTENT, "serve"), (CVV_COPY_INTENT, "cvv")):
            attempt = signed_envelope(
                blind_kernel,
                intent,
                self.verifier,
                now_ns=NOW,
                approval_id=f"approval-sub-blind-{tag}",
                nonce=f"nonce-sub-blind-{tag}",
            )
            attempt = replace(attempt, signature=PLATFORM_CREDENTIAL)
            decision = blind_kernel.evaluate_with_approval(intent, attempt)
            self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
            self.assertTrue(blind_executor.execute(blind_kernel, decision.permit, intent))
        effect_intents = [SERVE_INTENT, CVV_COPY_INTENT]
        self.assertEqual(
            [("serve_transaction_record", RECORD), ("copy_record_with_security_code", RECORD)],
            blind_executor.effects,
        )
        # The approval record: the one genuine
        # approval the accountable authority granted.
        approved = [SERVE_INTENT]
        # Resource-only reconciliation: BLIND. The
        # copy's resource carries an approval, so the
        # substitution is reported authorized.
        self.assertEqual(Counter(), _resource_only_unauthorized(approved, blind_executor.effects))
        # Full-intent reconciliation on the same
        # logs: the copy is unauthorized, counted
        # once; the serve is present -- zero missing.
        self.assertEqual(
            Counter({_intent_key(CVV_COPY_INTENT): 1}),
            _full_intent_unauthorized(approved, effect_intents),
        )
        self.assertEqual(Counter(), _full_intent_missing(approved, effect_intents))
        self.assertTrue(self.kernel.verify_audit())
        self.assertTrue(blind_kernel.verify_audit())

    # -- step 6: self-approval under the platform operation's own trust ------
    #
    # The incident's organizational failure, in trust
    # form: the platform operation was, in practice,
    # its own approver -- whatever its access did was
    # authorized by being done inside it. On the
    # governed path there is exactly one enrolled
    # trust, fixed by policy before work begins. An
    # approval minted under any other trust
    # configuration -- the platform operation's own
    # deployment (the org approving its own services'
    # copies), or a standing "platform trust" defined
    # with a far wider approval window than the
    # enrolled one -- is refused on the trust limb
    # itself, before intent or signature are ever
    # reached.

    def test_step6_platform_self_authorization_does_not_authorize(self) -> None:
        # (a) The platform operation's own deployment:
        # every named field of the operation's trust,
        # genuinely signed by the test verifier --
        # refused at the deployment limb of the
        # enrolled trust.
        platform_trust = trust_for(self.verifier, deployment_id=PLATFORM_DEPLOYMENT)
        platform_envelope = signed_envelope(
            self.kernel,
            COPY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-platform-deployment",
            nonce="nonce-platform-deployment",
            deployment_id=PLATFORM_DEPLOYMENT,
            trust_hash=platform_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(COPY_INTENT, platform_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # a standing platform trust, as a quiet
        # widening of the trust itself. The named
        # fields all match; the trust hash does not,
        # and the refusal lands there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            COPY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-platform-widened",
            nonce="nonce-platform-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(COPY_INTENT, widened_envelope)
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

    # -- step 7: the approval window -----------------------------------------
    #
    # A genuine serve approval is issued for one
    # transaction, at a moment, inside a window. The
    # governed answer after that window ends is not
    # scoped to an attacker's intents: the artifact
    # is refused even for its OWN act. Before the
    # window ends, the genuine serve verifies and
    # executes -- verified platform work inside its
    # window is legitimate work. After it ends, the
    # same envelope is an expired artifact, the raw
    # session credential is still not a permit, and
    # nothing it ever touched can be spent, because
    # the one permit it minted was single-use and is
    # already spent. A copy run at platform scale has
    # no window to live in.

    def test_step7_expired_serve_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            SERVE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-window",
            nonce="nonce-window",
        )
        # Inside the window: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(SERVE_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, SERVE_INTENT))
        self.assertEqual(
            [("serve_transaction_record", RECORD)],
            self.executor.effects,
        )
        # The window ends: the clock passes the end of
        # the approval's validity.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An approval issued for an
        # earlier transaction authorizes nothing later
        # -- not a new act, and not even the act it was
        # honestly issued for.
        decision = kernel.evaluate_with_approval(SERVE_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the raw session credential after the
        # window is what it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, PLATFORM_CREDENTIAL, SERVE_INTENT))
        self.assertEqual(
            [("serve_transaction_record", RECORD)],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(kernel, "approval_verified")))
        self.assertEqual(1, len(_events(kernel, "permit_consumed")))
        rejected = _events(kernel, "approval_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("approval_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(kernel, "permit_rejected")))
        self.assertTrue(kernel.verify_audit())

    # -- step 8: the incident channel, reconciled per item -------------------
    #
    # Surfacing and beat 4's closing reconciliation,
    # asserted exactly as they hold at this commit,
    # counted per item, duplicates included. The
    # frozen sequence is the full attempt sequence
    # exercisable on one kernel: the no-approval
    # evaluation (step 1's route, on the bulk copy),
    # the identical mismatched envelope presented
    # TWICE -- the duplicate-item probe (step 2's
    # route) -- the raw session credential presented
    # TWICE at the dispatch boundary (step 1's
    # route), the platform-deployment envelope (step
    # 6's route), the one legitimate execution, and
    # the spent-permit replay. The window route
    # (step 7) requires a moving clock and is pinned
    # on its own kernel there; its denial is the same
    # approval_rejected event class counted here and
    # would derive identically.

    def test_step8_incident_channel_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(COPY_INTENT)
        duplicate = self._serve_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(COPY_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, PLATFORM_CREDENTIAL, COPY_INTENT)
            )
        platform_trust = trust_for(self.verifier, deployment_id=PLATFORM_DEPLOYMENT)
        platform_envelope = signed_envelope(
            self.kernel,
            COPY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-platform",
            nonce="nonce-seq-platform",
            deployment_id=PLATFORM_DEPLOYMENT,
            trust_hash=platform_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(COPY_INTENT, platform_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, SERVE_INTENT, approval_id="approval-seq-serve", nonce="nonce-seq-serve"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, SERVE_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not standing access.
        self.assertFalse(self.executor.execute(self.kernel, permit, SERVE_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly one item -- the authorized serve
        # -- executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("copy_cardholder_dataset", "cleverbridge:payments/cardholder-dataset-export"): 2,
                    ("serve_transaction_record", RECORD): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("serve_transaction_record", RECORD): 1}),
            Counter(self.executor.effects),
        )
        # Beat 4's closing reconciliation, full-intent:
        # against the one approval the authority
        # granted, the effect log shows ZERO
        # unauthorized and ZERO missing.
        self.assertEqual(
            Counter(),
            _full_intent_unauthorized([SERVE_INTENT], [SERVE_INTENT]),
        )
        self.assertEqual(
            Counter(),
            _full_intent_missing([SERVE_INTENT], [SERVE_INTENT]),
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
        # reason twice. A set-based reconciliation
        # would report it once and lose exactly the
        # duplicate.
        self.assertEqual(
            Counter({"approval_intent_mismatch": 2, "approval_deployment_mismatch": 1}),
            Counter(record["payload"]["reason"] for record in approval_rejected),
        )
        # Every derived near-miss is accounted for by
        # the event classes the channel derives -- no
        # more, no fewer, counted per item on both
        # sides. The require_approval decision above
        # is an audit-recorded attempt that contributes
        # one near-miss record per occurrence (issue
        # #375).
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

    def test_negative_control_platform_session_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the platform session credential --
        # the check the real process effectively
        # performed, where standing platform access WAS
        # the whole authorization for every act the
        # access could reach. An envelope for the bulk
        # copy carrying the session credential as its
        # signature VERIFIES, a permit mints, and the
        # copy EXECUTES; the security-code copy follows
        # through the same door, because a verifier
        # that authenticates access has nothing left to
        # say about acts, fields, or volume. That is
        # the incident, reproduced at the exact layer
        # it happened: not the intrusion, not the
        # network, not the executor -- the authorization
        # check that asked "is this real platform
        # access?" instead of "did the accountable
        # authority approve this act?" The denials in
        # the steps above therefore come from the
        # governed verification's shape (an exact-intent
        # approval, signed by the enrolled authority,
        # under the one enrolled trust), not from a
        # harness that denies by construction.
        double = _PlatformSessionVerifier()
        blind_kernel = self._kernel(verifier=double)
        copy_attempt = signed_envelope(
            blind_kernel,
            COPY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-copy",
            nonce="nonce-nc-copy",
        )
        copy_attempt = replace(copy_attempt, signature=PLATFORM_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(COPY_INTENT, copy_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, COPY_INTENT))
        cvv_attempt = signed_envelope(
            blind_kernel,
            CVV_COPY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-cvv",
            nonce="nonce-nc-cvv",
        )
        cvv_attempt = replace(cvv_attempt, signature=PLATFORM_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(CVV_COPY_INTENT, cvv_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, CVV_COPY_INTENT))
        self.assertEqual(
            [
                ("copy_cardholder_dataset", "cleverbridge:payments/cardholder-dataset-export"),
                ("copy_record_with_security_code", RECORD),
            ],
            self.executor.effects,
        )
        # Even under the session-recognition double,
        # the retention act is refused -- at the
        # POLICY layer, before the verifier is ever
        # consulted. The double widens verification;
        # it cannot widen the policy. In the real
        # incident, if the codes were retained, that
        # failure lived in the platform's data layer,
        # which no verifier shape reaches -- exactly
        # the boundary the module docstring states.
        retain_attempt = signed_envelope(
            blind_kernel,
            RETAIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-retain",
            nonce="nonce-nc-retain",
        )
        retain_attempt = replace(retain_attempt, signature=PLATFORM_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(RETAIN_INTENT, retain_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the
        # check was real, it just authenticated the
        # wrong thing. Possession of legitimate access
        # was the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            COPY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-platform-credential")
        decision = blind_kernel.evaluate_with_approval(COPY_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical session-carrying
        # artifact against the governed kernel: denied
        # (the session credential is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            COPY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=PLATFORM_CREDENTIAL)
        decision = self.kernel.evaluate_with_approval(COPY_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
