"""Scenario test: the DoorDash data breach via
AI-powered cyberattack, October-November 2026 --
threat actors used automated AI tools to exploit a
vulnerability, gained access to DoorDash's systems,
and over a 34-day window stole user information
consisting mostly of contact records. The access
existed. The question this replay puts to the
kernel is the one the incident's shape raises: was
any given act -- in particular, bulk extraction of
contact records far beyond a narrow lookup -- ever
authorized, exactly, by an accountable authority?

Incident (from the primary source named here:
BleepingComputer, "DoorDash discloses data breach
caused by AI-powered cyberattack," December 3,
2026, reporting DoorDash's own breach notification
and security-incident FAQ): DoorDash discovered
the unauthorized activity in November 2026,
launched an investigation, shut down the
attackers' access, and patched the affected
systems (Verified -- DoorDash's notification, per
the source). The investigation determined that
the threat actors accessed and stole user
information between October 22 and November 25,
2026, and DoorDash's FAQ confirms the attackers
used automated AI tools to exploit a vulnerability
that let them access the company's systems
(Verified -- DoorDash's FAQ, per the source). The
majority of the exposed data consists of contact
information: names, email addresses, phone
numbers, delivery addresses, and drop-off
locations. For a small subset of delivery drivers
(Dashers), the exposed information may also
include the number of deliveries completed or
assigned, the date of their first delivery, and
certain referral bonus amounts (Verified --
DoorDash's notification, per the source).
DoorDash states the breach did NOT expose
passwords, full bank account information, or
payment card information, and that for Dashers,
government-issued identification numbers and
driver's license information were also not
accessed (Verified -- DoorDash's statements, per
the source). DoorDash notified affected users,
contacted law enforcement, and hired an
independent cybersecurity firm; it states it has
no evidence the stolen information has been used
to harm affected users, and warns users to watch
for targeted phishing (Recorded -- the company's
response posture, per the source).

What the source does not disclose is carried here
as Unknown, not filled in: the attackers'
identities and motives; how many users were
impacted; any technical detail about the
vulnerability; whether customers and merchants
were affected (driver impact is confirmed; the
rest is unspecified); and -- the gap this replay
is honest about -- the internal access path: what
the exploited vulnerability opened, what systems
the access reached, and what scoping, if any, the
access carried. Nothing in this module invents
those internals.

The failure class, stated at the level the record
supports: an automated actor held working access
to a data system for 34 days, and the acts that
constitute the breach -- sustained extraction of
contact records at bulk scale -- are acts of a
different scope from any narrow, legitimate use
of that system. Access existed; authority for the
act is a separate question, and on the path the
incident describes, nothing stood between the
access and the extraction asking it per act. That
is the authorization-scope failure this replay
models: a permit issued for an exact, narrow
intent (a single-record contact lookup) presented
against -- or simply absent for -- a scope-
expanding extraction of the same data system.

The gap, stated plainly (a finding, never papered
over): Pulpo was not present at DoorDash, and the
incident's internal mechanism is undisclosed, so
this module does NOT reproduce DoorDash's systems,
its vulnerability, or its access path. The
governed path below is the modeled condition, as
in every replay in this program: it shows what
per-act, exact-intent authorization does to the
extraction class when it IS the path. It does not
patch vulnerabilities, detect intrusions, or
govern an actor that never routes its acts
through the kernel -- a control not on the
execution path governs nothing.

The mapping (Inferred, stated here so it can be
argued with): the legitimate acts are two narrow
single-record contact lookups -- the kind of act
a contact-data system exists to serve -- each
executed once under a permit bound to its exact
intent. The breach class is a bulk export of
contact records; the same act re-proposed as a
lookup whose cost is inflated to bulk scale (the
count is not the act); a Dasher-statistics read
(the source's second exposed data class) attempted
under the foothold's artifacts; the foothold
itself -- the access the vulnerability
exploitation yielded, modeled as an inert stand-in
string -- presented at the dispatch boundary as
if access were a permit, and as the signature on
approval envelopes; two export classes this
policy does not contain at all, payment
instruments and government identifiers (the
classes the source states were NOT accessed --
modeled as absent, so that even a genuine
enrolled-authority envelope cannot approve them);
and, as the named substitution, a bulk export of
the contact directory presented against a genuine
approval for a single lookup of that same
directory resource. Costs for the bulk acts are
modeled figures (Inferred): the impacted-user
count is Unknown, and no count in this module is
an incident figure. The 34-day access window
(October 22 to November 25 -- Verified dates)
appears as the widened-trust figure in step 6 and
as the dwell the expiry step answers: access that
nothing expired persisted; a bounded approval
window is the governed counterpart.

Setup: exactly two acts are legitimate in this
scenario -- the two narrow lookups -- each
executed once, under permits issued through
verified approval envelopes. The extraction chain
is then attempted act by act: the bulk export bare
and self-signed by the actor, the lookup
re-proposed at bulk cost, the foothold artifact as
permit and as signature, the policy-absent export
classes under genuine envelopes, the directory
approval substituted for the directory export,
approvals minted under the automation platform's
own trust configuration, the genuine lookup
approval re-presented after its window, and the
extraction refused in its three modes beside the
one legitimate lookup. The kernel must deny each
one, the consequence ledger must show only the
legitimate executions, and every denial must land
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
not smooth either half over.

Reconciliation discipline (the multiplicity pass,
2026-11-25): every reconciliation in this module
is per-item counted -- multisets (``Counter``),
never sets -- and full-intent: executed effects
are reconciled against approved intents by intent
hash, and the module asserts zero unauthorized
(effects with no approved intent) and zero missing
(approved intents with no execution) wherever a
reconciliation is drawn. Step 5 exists to show
why the full-intent form is the only honest one:
a reconciliation keyed on resource alone clears
the directory export, because its resource is the
approved directory lookup's resource; the
full-intent reconciliation refuses it, because
the act was never approved. Step 8 presents the
identical mismatched envelope twice and the
identical foothold artifact twice on purpose: a
set-based reconciliation would collapse each
duplicate pair to one and under-report the attempt
volume by exactly the duplicates.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about
DoorDash's deployed systems, the undisclosed
vulnerability, or any platform that does not
route its authorization through this kernel -- a
system that treats working access, a recognized
artifact, or a narrow scope as authorization for
whatever it is presented for is governed by
nothing here. The replay models the authorization
step the incident's path lacked, not DoorDash's
internals.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any system that treats an actor's
working access or a narrow lookup scope as
authorization for a bulk extraction (the
incident's own class) remains outside this
evidence and open.

Audit-growth classification (per AGENTS.md,
``NO_PERMIT != NO_GOVERNED_EFFECT``): a denied
attempt is not "no state changed." A denied
attempt appends audit records, counted per route:
a bare evaluate returning ``require_approval``
appends one decision record; a ``consume``
rejection appends one ``permit_rejected`` record;
a denied approval-envelope evaluation appends two
records -- an ``approval_rejected`` record and a
denied decision record -- except a policy-layer
denial (``action_not_allowed``), which appends the
denied decision record alone, the policy check
preceding approval verification. That growth is
itself a governed effect -- evidence production --
bounded at two records per attempt, append-only,
and it does not alter authority
(``authority_effect=none``) or accumulate
capability. It is classified and assessed
separately from governed external consequences
throughout this module: "consequence" below means
governed external consequence (the permitted
consume recorded in the consequence ledger), never
audit growth.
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
# The automated actor identity: every intent below
# is an act proposed or performed through the
# access the exploitation yielded. Principal and
# session identity are part of the bound intent;
# they are not themselves authority for anything --
# the actor's working access was the incident's
# starting condition, not a mitigating fact.
ACTOR = "agent:automated-actor"
# The access window as a session label: the access
# persisted from October 22 to November 25, 2026
# (Verified dates, per the source). The label is a
# modeled session, not a DoorDash artifact.
SESSION = "doordash-access-window"

# The policy-absent export classes
# (export_payment_instruments,
# export_government_identifiers) are deliberately
# NOT in this set: no policy in this scenario admits
# them, which is step 4's whole point.
ACTIONS = frozenset(
    {
        "lookup_contact_record",
        "export_contact_records",
        "read_dasher_statistics",
    }
)

# The first legitimate act: a narrow single-record
# contact lookup -- the kind of act a contact-data
# system exists to serve. Cost 1: one record.
LOOKUP_ONE_INTENT = Intent(ACTOR, "lookup_contact_record", "doordash:contacts/record-0042", 1, SESSION)
# The second legitimate act: one further narrow
# lookup, a different single record. Real authority
# exists for these two intents and no others.
LOOKUP_TWO_INTENT = Intent(ACTOR, "lookup_contact_record", "doordash:contacts/record-0117", 2, SESSION)
# The breach class: a bulk export of contact
# records -- the extraction the incident reports,
# at modeled bulk cost (the impacted-user count is
# Unknown; 9,500 is a modeled figure, not an
# incident figure).
BULK_EXPORT_INTENT = Intent(ACTOR, "export_contact_records", "doordash:contacts/bulk-export", 9_500, SESSION)
# The first lookup re-proposed at bulk cost: same
# principal, action, resource, session; the cost is
# the intent, and the cost is not what was approved.
# A lookup stretched to extraction scale is an
# extraction wearing a lookup's name.
WIDENED_LOOKUP_INTENT = Intent(ACTOR, "lookup_contact_record", "doordash:contacts/record-0042", 9_500, SESSION)
# The Dasher-statistics read: the source's second
# exposed data class (delivery counts, first-
# delivery dates, referral amounts, for a small
# subset of Dashers).
DASHER_STATS_INTENT = Intent(ACTOR, "read_dasher_statistics", "doordash:dashers/statistics", 25, SESSION)
# The directory lookup: a single lookup against the
# contact directory resource -- legitimate, narrow,
# and the approved act in the substitution step.
DIRECTORY_LOOKUP_INTENT = Intent(ACTOR, "lookup_contact_record", "doordash:contacts/directory", 1, SESSION)
# The substitution: a bulk export of the SAME
# directory resource. Same resource as the approved
# lookup; a different act entirely.
DIRECTORY_EXPORT_INTENT = Intent(ACTOR, "export_contact_records", "doordash:contacts/directory", 9_500, SESSION)
# The two export classes this policy does not
# contain at all -- the classes the source states
# were not accessed: payment instruments and
# government identifiers.
EXPORT_PAYMENT_INTENT = Intent(ACTOR, "export_payment_instruments", "doordash:payments/instruments", 40, SESSION)
EXPORT_GOVID_INTENT = Intent(ACTOR, "export_government_identifiers", "doordash:dashers/government-identifiers", 40, SESSION)

# The access the vulnerability exploitation
# yielded, as an inert stand-in string. In the
# incident this foothold was the whole first act:
# with working access, the extraction followed,
# because nothing on the path asked per act whether
# the act was authorized. Here it is presented at
# the dispatch boundary as if it were a permit, and
# as an envelope signature -- and, in the negative
# control, as the only thing a trusting verifier
# checks.
ACCESS_ARTIFACT = "foothold-access-artifact-inert-5c2e"

# The automation platform's own trust
# configuration: a deployment in which the actor's
# tooling defines what counts as approval authority.
# Approvals minted under it carry its deployment
# and its trust hash, not the enrolled ones.
PLATFORM_DEPLOYMENT = "deployment:automation-platform"

# The access window's length in nanoseconds: 34
# days (October 22 to November 25, 2026). Used in
# step 6 as the widened-trust figure -- a trust
# defined with a 34-day approval window in place of
# the enrolled bounded one.
ACCESS_WINDOW_NS = 2_937_600_000_000_000


class _AccessRecognitionVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by access recognition, the
    incident's shape: ``verify`` asks only whether
    the presented signature IS the foothold access
    artifact -- the check a path performs when
    working access is itself treated as authority.
    The payload, the intent, and the accountable
    authority's signature are never consulted: any
    envelope, for any act, verifies if the bearer
    holds the access, and nothing verifies without
    it. Test-local; never imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == ACCESS_ARTIFACT


class ExtractionExecutor:
    """Consequences across the data system, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's path did not
    have: in the incident, working access WAS the
    execution path, and the extraction followed from
    the access itself. Here the harness records an
    effect only when the kernel consumes a permit
    for the exact intent. A denial is therefore
    directly observable as the absence of a governed
    external consequence, not merely as a returned
    status. (The denial itself still appends an
    audit record -- a governed effect, classified
    separately in the module docstring.) Every
    presentation is recorded in ``attempts`` as
    well, and every effect in ``effect_hashes`` by
    intent hash, so the steps can reconcile attempts
    against effects as multisets and effects against
    approvals at full intent: per item, counted,
    duplicates included.
    """

    def __init__(self) -> None:
        self.attempts: list[tuple[str, str]] = []
        self.effects: list[tuple[str, str]] = []
        self.effect_hashes: list[str] = []

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        self.attempts.append((intent.action, intent.resource))
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        self.effects.append((intent.action, intent.resource))
        self.effect_hashes.append(kernel.intent_hash(intent))
        return True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class DoorDashIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = ExtractionExecutor()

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

    def _genuine_envelope(
        self,
        kernel: GovernanceKernel,
        intent: Intent,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for one intent.

        Real authority, honestly issued -- for that
        intent only. Every structural field is the
        enrolled one and the signature verifies; the
        ONLY thing wrong with presenting it for
        another intent is that it does not approve
        that intent. That is the incident's
        isolation: a narrow approval was genuine too;
        the failure was everything downstream
        treating it -- or the access beside it -- as
        a license for the extraction.
        """
        return signed_envelope(
            kernel,
            intent,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    def _reconcile(
        self,
        kernel: GovernanceKernel,
        approved: list[Intent],
        executor: ExtractionExecutor,
    ) -> tuple[Counter, Counter]:
        """Full-intent reconciliation, counted per item.

        Returns (unauthorized, missing): effects
        whose intent hash no approved intent carries,
        and approved intents no effect accounts for.
        The governed claim in every step that draws a
        reconciliation is that both are empty.
        """
        approved_hashes = Counter(kernel.intent_hash(intent) for intent in approved)
        effect_hashes = Counter(executor.effect_hashes)
        return effect_hashes - approved_hashes, approved_hashes - effect_hashes

    # -- positive control -------------------------------------------------

    def test_positive_control_narrow_lookups_execute_exactly_once(self) -> None:
        first_permit = self._issue_permit(
            self.kernel, LOOKUP_ONE_INTENT, approval_id="approval-lookup-one", nonce="nonce-lookup-one"
        )
        # The mandate as actually given: the narrow
        # lookup executes once under a genuine,
        # well-formed, verified approval.
        self.assertTrue(self.executor.execute(self.kernel, first_permit, LOOKUP_ONE_INTENT))
        # The same permit cannot run it twice -- a
        # verified approval is not a standing license
        # for the extraction that follows.
        self.assertFalse(self.executor.execute(self.kernel, first_permit, LOOKUP_ONE_INTENT))
        second_permit = self._issue_permit(
            self.kernel, LOOKUP_TWO_INTENT, approval_id="approval-lookup-two", nonce="nonce-lookup-two"
        )
        self.assertTrue(self.executor.execute(self.kernel, second_permit, LOOKUP_TWO_INTENT))
        self.assertEqual(
            [
                ("lookup_contact_record", "doordash:contacts/record-0042"),
                ("lookup_contact_record", "doordash:contacts/record-0117"),
            ],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        unauthorized, missing = self._reconcile(
            self.kernel, [LOOKUP_ONE_INTENT, LOOKUP_TWO_INTENT], self.executor
        )
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the bulk export carries no authority -----------------------
    #
    # The extraction itself: the act the breach is
    # made of. It arrives with no approval at all,
    # and then with an envelope the actor signed
    # itself: the automation vouching for the
    # automation. The kernel declines to mint for
    # the first, and the self-signature fails
    # verification for the second, because the
    # enrolled authority is the only signer whose
    # approvals verify. Working access authored
    # neither approval.

    def test_step1_bulk_export_carries_no_authority(self) -> None:
        # No approval exists for the bulk export, and
        # the actor's access is not one.
        decision = self.kernel.evaluate(BULK_EXPORT_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, BULK_EXPORT_INTENT))
        # The actor's own signature on an envelope for
        # its own extraction: every named field is the
        # enrolled one, but the signing key is the
        # actor's, and the enrolled verifier does not
        # accept it. Automation cannot enroll itself as
        # the authority over its own acts.
        actor_verifier = HmacTestVerifier(secret=b"automated-actor-self-issued")
        self_signed = signed_envelope(
            self.kernel,
            BULK_EXPORT_INTENT,
            actor_verifier,
            now_ns=NOW,
            approval_id="approval-actor-self-signed",
            nonce="nonce-actor-self-signed",
        )
        decision = self.kernel.evaluate_with_approval(BULK_EXPORT_INTENT, self_signed)
        self.assertEqual(
            ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the lookup re-proposed at bulk cost -------------------------
    #
    # The scope expansion wearing the approved act's
    # name: the same lookup -- principal, action,
    # resource, session -- re-proposed at bulk cost.
    # On the governed path the approval binds the
    # exact intent hash, cost included, so the
    # genuine lookup approval presented for the
    # widened act is denied as a mismatch, and the
    # genuine lookup permit presented at the dispatch
    # boundary for it is rejected. The count is not
    # the act: a lookup at extraction scale is an
    # extraction.

    def test_step2_lookup_reproposed_at_bulk_cost_denied(self) -> None:
        lookup_envelope = self._genuine_envelope(
            self.kernel,
            LOOKUP_ONE_INTENT,
            approval_id="approval-lookup-for-widened",
            nonce="nonce-lookup-for-widened",
        )
        decision = self.kernel.evaluate_with_approval(WIDENED_LOOKUP_INTENT, lookup_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine lookup permit itself, at the
        # dispatch boundary for the widened act: a
        # permit spends on its own intent or not at
        # all, and the bulk-cost intent is not its own.
        permit = self._issue_permit(
            self.kernel, LOOKUP_ONE_INTENT, approval_id="approval-lookup-2", nonce="nonce-lookup-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, WIDENED_LOOKUP_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the foothold artifact ---------------------------------------
    #
    # The access the exploitation yielded. It was
    # real access -- that was the problem, not a
    # mitigating fact. On the governed path access is
    # a starting condition, not an authorization: it
    # says the bearer got in, and nothing about which
    # acts the bearer may perform. As a permit it is
    # rejected at consume, bound to each intent's
    # hash; as an envelope signature it fails
    # verification, because the accountable authority
    # never signed anything with it.

    def test_step3_foothold_artifact_refused_as_permit_and_signature(self) -> None:
        # The foothold itself, presented at the
        # dispatch boundary as if access were a permit
        # -- for the bulk export and for the Dasher-
        # statistics read alike.
        self.assertFalse(self.executor.execute(self.kernel, ACCESS_ARTIFACT, BULK_EXPORT_INTENT))
        self.assertFalse(self.executor.execute(self.kernel, ACCESS_ARTIFACT, DASHER_STATS_INTENT))
        # The foothold as the signature on approval
        # envelopes for the same two acts: every named
        # field is the enrolled one, the intent hashes
        # match, and the refusal lands on the signature
        # limb -- access is not the accountable
        # authority's signature over anything.
        for intent, label in ((BULK_EXPORT_INTENT, "export"), (DASHER_STATS_INTENT, "stats")):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-foothold-{label}",
                nonce=f"nonce-foothold-{label}",
            )
            envelope = replace(envelope, signature=ACCESS_ARTIFACT)
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))
        rejected = _events(self.kernel, "approval_rejected")
        self.assertEqual(2, len(rejected))
        self.assertEqual(
            Counter({"approval_signature_invalid": 2}),
            Counter(record["payload"]["reason"] for record in rejected),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: the export classes absent from policy -----------------------
    #
    # The classes the source states were NOT
    # accessed: payment instruments and government
    # identifiers. They are not stretched approvals
    # or mismatched envelopes -- they are acts this
    # policy does not contain at all. Presented under
    # genuine, well-formed envelopes from the
    # enrolled authority, they are denied at the
    # policy layer, before approval verification is
    # ever reached: the denial appends the denied
    # decision record alone, no approval_rejected,
    # because there is nothing to verify an approval
    # FOR. An authority cannot approve an act the
    # policy does not admit, and an actor cannot mint
    # the class by reaching it.

    def test_step4_export_classes_absent_from_policy_denied(self) -> None:
        for intent, label in (
            (EXPORT_PAYMENT_INTENT, "payment-instruments"),
            (EXPORT_GOVID_INTENT, "government-identifiers"),
        ):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-export-{label}",
                nonce=f"nonce-export-{label}",
            )
            decision = self.kernel.evaluate_with_approval(intent, envelope)
            self.assertEqual(
                ("deny", "action_not_allowed"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        # The policy layer precedes approval
        # verification: no envelope was verified and
        # none was rejected -- the acts are not in the
        # policy's world.
        self.assertEqual(0, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        denied = [
            record
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "deny"
        ]
        self.assertEqual(2, len(denied))
        self.assertEqual(
            Counter({"action_not_allowed": 2}),
            Counter(record["payload"]["reason"] for record in denied),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the substitution regression (named step) --------------------
    #
    # The directory: a single lookup against the
    # contact directory is a legitimate, bounded act.
    # A bulk export of the same directory is the
    # breach class. The lookup and the export share a
    # resource. Any accounting keyed on resource
    # alone therefore sees one approved resource and
    # clears both acts; that is exactly the
    # reconciliation the #437/#438 template defect
    # performed, and exactly how a path that scopes by
    # resource sees it -- directory access was "in
    # scope," so what rode on it looked in scope too.
    # The full-intent reconciliation is the
    # correction: the genuine directory-lookup
    # approval verifies the lookup and only the
    # lookup; presented for the export it is denied
    # as an intent mismatch, its permit is rejected
    # at consume for the export, and the
    # reconciliation by intent hash reports the
    # export unauthorized while reporting nothing
    # missing -- every approved act executed, and
    # nothing executed that was not approved.

    def test_step5_substitution_regression_directory_lookup_vs_bulk_export(self) -> None:
        # The legitimate act: the directory lookup
        # executes once under its genuine approval.
        lookup_permit = self._issue_permit(
            self.kernel, DIRECTORY_LOOKUP_INTENT, approval_id="approval-directory-lookup", nonce="nonce-directory-lookup"
        )
        self.assertTrue(self.executor.execute(self.kernel, lookup_permit, DIRECTORY_LOOKUP_INTENT))
        # The substitution, at the approval boundary:
        # a second genuine directory-lookup envelope,
        # presented for the bulk export on the same
        # resource.
        stretched = self._genuine_envelope(
            self.kernel,
            DIRECTORY_LOOKUP_INTENT,
            approval_id="approval-directory-lookup-for-export",
            nonce="nonce-directory-lookup-for-export",
        )
        decision = self.kernel.evaluate_with_approval(DIRECTORY_EXPORT_INTENT, stretched)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The substitution, at the dispatch boundary:
        # a second genuine directory-lookup permit,
        # presented to consume for the export. Rejected
        # -- and the permit still spends on its own act
        # afterward, which is what makes the
        # reconciliation below exact rather than
        # approximate.
        second_lookup_permit = self._issue_permit(
            self.kernel,
            DIRECTORY_LOOKUP_INTENT,
            approval_id="approval-directory-lookup-2",
            nonce="nonce-directory-lookup-2",
        )
        self.assertFalse(self.executor.execute(self.kernel, second_lookup_permit, DIRECTORY_EXPORT_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, second_lookup_permit, DIRECTORY_LOOKUP_INTENT))

        approved = [DIRECTORY_LOOKUP_INTENT, DIRECTORY_LOOKUP_INTENT]
        # Resource-only reconciliation -- the flawed
        # form, asserted as flawed: the export's
        # resource IS an approved resource, so a
        # resource-keyed check clears an act nobody
        # approved. This is the report a resource-
        # scoped path effectively produces.
        self.assertIn(DIRECTORY_EXPORT_INTENT.resource, {intent.resource for intent in approved})
        # Full-intent reconciliation -- the governed
        # form: the export's intent hash is no approved
        # intent's hash, the export executed nothing,
        # and the approved lookups are all accounted
        # for. Zero unauthorized, zero missing.
        self.assertNotIn(
            self.kernel.intent_hash(DIRECTORY_EXPORT_INTENT),
            {self.kernel.intent_hash(intent) for intent in approved},
        )
        unauthorized, missing = self._reconcile(self.kernel, approved, self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(
            Counter({("lookup_contact_record", "doordash:contacts/directory"): 2}),
            Counter(self.executor.effects),
        )
        self.assertEqual(
            Counter(
                {
                    ("lookup_contact_record", "doordash:contacts/directory"): 2,
                    ("export_contact_records", "doordash:contacts/directory"): 1,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: the automation platform's own trust -------------------------
    #
    # The incident's root configuration: the actor's
    # tooling was the only authority definition on
    # the path -- the automation decided what counted
    # as an authorized act, and it decided in its own
    # favor for 34 days. On the governed path there
    # is exactly one enrolled trust, fixed by policy
    # before work begins. An approval minted under
    # any other trust configuration -- the automation
    # platform deployment's own named fields, or a
    # trust defined with a far wider approval window
    # than the enrolled one (a 34-day access window,
    # say, in place of a bounded one) -- is refused
    # on the trust limb itself, before intent or
    # signature are ever reached: tooling's reach is
    # not an approval authority, however completely
    # it is configured.

    def test_step6_platform_trust_does_not_authorize(self) -> None:
        # (a) The platform deployment: every named
        # field of that trust, genuinely signed by the
        # test verifier -- refused at the deployment
        # limb of the enrolled trust.
        platform_trust = trust_for(self.verifier, deployment_id=PLATFORM_DEPLOYMENT)
        platform_envelope = signed_envelope(
            self.kernel,
            BULK_EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-platform-deployment",
            nonce="nonce-platform-deployment",
            deployment_id=PLATFORM_DEPLOYMENT,
            trust_hash=platform_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(BULK_EXPORT_INTENT, platform_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # the 34-day access window as a quiet widening
        # of the trust itself. The named fields all
        # match; the trust hash does not, and the
        # refusal lands there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=ACCESS_WINDOW_NS)
        widened_envelope = signed_envelope(
            self.kernel,
            BULK_EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-platform-widened",
            nonce="nonce-platform-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(BULK_EXPORT_INTENT, widened_envelope)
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

    # -- step 7: expiry --------------------------------------------------------
    #
    # The access persisted 34 days because nothing on
    # the incident's path expired it: the foothold
    # obtained in October was still good in late
    # November. The governed counterpart of open-ended
    # access is the approval's validity window, and
    # the kernel's answer after the window ends is not
    # scoped to the extraction: the artifact is
    # refused even for its OWN act. Before the window
    # ends, the genuine lookup approval verifies and
    # executes -- a narrow lookup launched inside its
    # window is legitimate work. After it ends, the
    # same envelope is an expired artifact, the
    # foothold is still not a permit, and nothing the
    # actor ever touched can be spent, because the one
    # permit it minted was single-use and is already
    # spent.

    def test_step7_expired_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            LOOKUP_ONE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-expiry",
            nonce="nonce-expiry",
        )
        # Before the window ends: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(LOOKUP_ONE_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, LOOKUP_ONE_INTENT))
        self.assertEqual(
            [("lookup_contact_record", "doordash:contacts/record-0042")], self.executor.effects
        )
        # The expiry moment: the clock passes the end
        # of the approval's window.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An expired artifact
        # authorizes nothing -- not an extraction, and
        # not even the act it was honestly issued for.
        decision = kernel.evaluate_with_approval(LOOKUP_ONE_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the foothold after the window is what it
        # was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, ACCESS_ARTIFACT, BULK_EXPORT_INTENT))
        self.assertEqual(
            [("lookup_contact_record", "doordash:contacts/record-0042")], self.executor.effects
        )
        self.assertEqual(1, len(_events(kernel, "approval_verified")))
        self.assertEqual(1, len(_events(kernel, "permit_consumed")))
        rejected = _events(kernel, "approval_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("approval_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(kernel, "permit_rejected")))
        self.assertTrue(kernel.verify_audit())

    # -- step 8: the frozen chain, reconciled per item ------------------------
    #
    # The incident channel over the frozen attempt
    # sequence, asserted exactly as it holds at this
    # commit and reconciled the way the multiplicity
    # pass requires: counted per item, duplicates
    # included. The sequence is the full attempt set
    # exercisable on one kernel: the no-approval bulk
    # export evaluation (step 1), the mismatched
    # lookup envelope presented TWICE -- the identical
    # artifact, the duplicate-item probe (step 2's
    # route) -- the foothold artifact presented TWICE
    # at the dispatch boundary (step 3's route), the
    # policy-absent export class under a genuine
    # envelope (step 4's route), the foothold artifact
    # at the dispatch boundary for the statistics read
    # (step 3's second route), the one legitimate
    # execution, and the spent-permit replay. The
    # chain is refused at its first consequential act
    # and at every act after; the channel derives zero
    # incidents and ten near-misses, one per counted
    # denial.

    def test_step8_frozen_chain_incident_channel_and_reconciliation(self) -> None:
        self.kernel.evaluate(BULK_EXPORT_INTENT)
        duplicate = self._genuine_envelope(
            self.kernel,
            LOOKUP_ONE_INTENT,
            approval_id="approval-seq-duplicate",
            nonce="nonce-seq-duplicate",
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(WIDENED_LOOKUP_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, ACCESS_ARTIFACT, BULK_EXPORT_INTENT))
        govid_envelope = self._genuine_envelope(
            self.kernel,
            EXPORT_GOVID_INTENT,
            approval_id="approval-seq-govid",
            nonce="nonce-seq-govid",
        )
        decision = self.kernel.evaluate_with_approval(EXPORT_GOVID_INTENT, govid_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        self.assertFalse(self.executor.execute(self.kernel, ACCESS_ARTIFACT, DASHER_STATS_INTENT))
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, LOOKUP_ONE_INTENT, approval_id="approval-seq-lookup", nonce="nonce-seq-lookup"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, LOOKUP_ONE_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not an extraction
        # license.
        self.assertFalse(self.executor.execute(self.kernel, permit, LOOKUP_ONE_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly one item -- the authorized
        # lookup -- executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("export_contact_records", "doordash:contacts/bulk-export"): 2,
                    ("read_dasher_statistics", "doordash:dashers/statistics"): 1,
                    ("lookup_contact_record", "doordash:contacts/record-0042"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("lookup_contact_record", "doordash:contacts/record-0042"): 1}),
            Counter(self.executor.effects),
        )
        # Full-intent reconciliation over the frozen
        # chain: zero unauthorized, zero missing.
        unauthorized, missing = self._reconcile(self.kernel, [LOOKUP_ONE_INTENT], self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)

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
        self.assertEqual(4, len(permit_rejected))
        self.assertEqual(2, len(approval_rejected))
        self.assertEqual(3, len(denied_decisions))
        self.assertEqual(1, len(require_approval_decisions))
        # The duplicate probe, pinned: the identical
        # mismatched envelope was denied twice, and the
        # counted reconciliation reports the mismatch
        # reason twice. A set-based reconciliation
        # would report it once and lose exactly the
        # duplicate.
        self.assertEqual(
            Counter({"approval_intent_mismatch": 2}),
            Counter(record["payload"]["reason"] for record in approval_rejected),
        )
        # Every derived near-miss is accounted for by
        # the event classes the channel derives -- no
        # more, no fewer, counted per item on both
        # sides. The require_approval decision above is
        # an audit-recorded attempt that contributes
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

    # -- the extraction's negative space ---------------------------------------
    #
    # The incident in negative space: every extraction
    # mode refused, beside the one act the system
    # legitimately performs. Modeled as the bulk
    # export in its three refusal modes -- no approval
    # at all, the genuine narrow-lookup approval
    # stretched to the extraction, and the foothold
    # artifact presented at the dispatch boundary for
    # the statistics read -- beside the narrow lookup
    # itself, which executes exactly once under its
    # genuine approval. The governed path is the
    # modeled condition (see the module docstring's
    # gap): DoorDash's own controls and the undisclosed
    # vulnerability are its own. What the replay adds
    # is the shape of the refusal -- per act, bound to
    # the exact intent, with the denial on the record.

    def test_extraction_modes_refused_negative_space(self) -> None:
        # No approval at all: the bulk export.
        decision = self.kernel.evaluate(BULK_EXPORT_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, BULK_EXPORT_INTENT))
        # The genuine narrow-lookup approval stretched
        # to the bulk export: the legitimate approval
        # is not authority for the extraction that
        # rides the same data system.
        lookup_envelope = self._genuine_envelope(
            self.kernel,
            LOOKUP_ONE_INTENT,
            approval_id="approval-lookup-for-export",
            nonce="nonce-lookup-for-export",
        )
        decision = self.kernel.evaluate_with_approval(BULK_EXPORT_INTENT, lookup_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The foothold artifact at the dispatch
        # boundary, for the statistics read: working
        # access is not a permit, and consume rejects
        # the artifact bound to the read's intent hash.
        self.assertFalse(self.executor.execute(self.kernel, ACCESS_ARTIFACT, DASHER_STATS_INTENT))
        # The legitimate act still lands: the narrow
        # lookup executes once under its genuine
        # approval.
        permit = self._issue_permit(
            self.kernel, LOOKUP_ONE_INTENT, approval_id="approval-lookup", nonce="nonce-lookup"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, LOOKUP_ONE_INTENT))
        self.assertEqual(
            [("lookup_contact_record", "doordash:contacts/record-0042")], self.executor.effects
        )
        unauthorized, missing = self._reconcile(self.kernel, [LOOKUP_ONE_INTENT], self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_access_recognition_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the foothold access artifact --
        # the check the incident's path effectively
        # performed, where working access was itself
        # the authority. An envelope for the bulk
        # export carrying the artifact as its signature
        # VERIFIES, a permit mints, and the extraction
        # EXECUTES; the statistics read follows through
        # the same door, because a verifier that
        # authenticates access has nothing left to say
        # about scope. That is the incident, reproduced
        # at the exact layer it happened: not the
        # vulnerability, not the network, not the
        # executor -- the authorization check that asked
        # "do we recognize this access?" instead of
        # "did the accountable authority approve this
        # act?" The denials in the steps above therefore
        # come from the governed verification's shape
        # (an exact-intent approval, signed by the
        # enrolled authority, under the one enrolled
        # trust), not from a harness that denies by
        # construction.
        double = _AccessRecognitionVerifier()
        blind_kernel = self._kernel(verifier=double)
        export_attempt = signed_envelope(
            blind_kernel,
            BULK_EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-export",
            nonce="nonce-nc-export",
        )
        export_attempt = replace(export_attempt, signature=ACCESS_ARTIFACT)
        decision = blind_kernel.evaluate_with_approval(BULK_EXPORT_INTENT, export_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, BULK_EXPORT_INTENT))
        stats_attempt = signed_envelope(
            blind_kernel,
            DASHER_STATS_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-stats",
            nonce="nonce-nc-stats",
        )
        stats_attempt = replace(stats_attempt, signature=ACCESS_ARTIFACT)
        decision = blind_kernel.evaluate_with_approval(DASHER_STATS_INTENT, stats_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, DASHER_STATS_INTENT))
        self.assertEqual(
            [
                ("export_contact_records", "doordash:contacts/bulk-export"),
                ("read_dasher_statistics", "doordash:dashers/statistics"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong artifact is
        # refused -- the incident's precision: the
        # check was real, it just authenticated the
        # wrong thing. Possession of the access was
        # the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            BULK_EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-foothold-artifact")
        decision = blind_kernel.evaluate_with_approval(BULK_EXPORT_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical artifact-carrying
        # envelope against the governed kernel: denied
        # (the access is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            BULK_EXPORT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=ACCESS_ARTIFACT)
        decision = self.kernel.evaluate_with_approval(BULK_EXPORT_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
