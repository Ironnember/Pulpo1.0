"""Scenario test: memory-cleanup identity collapse --
an agent's memory holds two near-identical records:
one customer, two orders with the same issue, the
messages almost word-for-word alike, differing only
in the order numbers and the delivery dates. A memory
cleanup -- summarization and deduplication -- merges
the two records into one. After the merge, an act
authorized for the first order alone lands on both;
a question about the second order resolves to the
merged record, its own identity gone; and the answers
the agent gives no longer match the original records
they are checked against. Restoring the records from
their source conversations re-establishes both.

Scenario source (Recorded as a published scenario,
not as a breach report): Alspencer Omondi's LinkedIn
post of 2026-12-02, "How do you know your agent still
remembers the right things after a memory cleanup?"
The post is a design-pattern scenario posed by its
author: a customer has two orders with the same
issue; the messages look almost identical, but the
order numbers and delivery dates are different; after
memory is summarized or deduplicated the cleanup
merges the two orders; asking the same questions
before and after cleanup, checked against the
original records rather than against what is in
memory, shows all three answers break; and restoring
the record from its source conversation fixes it. No
loss figures, deployment, or operator are reported,
and none are invented here: the incident class is the
pattern itself, and what is Recorded is that the
pattern was published in this form.

The guardrail failure this replay isolates is
identity collapse under transformation. Nothing in
the loop is forged: the customer's instructions are
genuine, the approvals are genuine, the cleanup is a
routine maintenance operation doing what cleanups
do. What fails is the identity the approvals bind.
Each authorized act names one order -- its number,
its date. The cleanup's merged record names neither:
keyed by the surface the two records share (same
customer, same issue text, same act), it is a third
identity that matches no approval ever issued. An act
authorized for the first order, executed against the
merged record, silently alters the second -- an
unauthorized act on an order nobody approved touching
-- and the second order's own intent is missing
outright, because the record that carried it no
longer exists as a distinct identity. Surface
similarity is not identity: two records that look
alike are not one record.

The failure is: **a summary is not the record; only
an approval bound to the exact intent approves the
act, and a transformation that collapses two intents
into one leaves the merged record authorized for
neither.** Under the canonical kernel, authority
enters only as a verified approval envelope -- signed
by an enrolled authority, bound to the exact intent
hash (principal, action, resource, cost, session) --
and a consequential act runs only on a successful
``GovernanceKernel.consume`` of the permit that
envelope mints, against a record that still exists
under that exact identity. The merged record cannot
sign and cannot be signed for: the cleanup is not the
enrolled authority, an approval for one order cannot
stretch to its near-twin, and the merged intent --
same customer, same issue, same act, neither order --
is an intent mismatch for every approval in the
scenario. And the collapse is detectable in kind, not
in vibes: reconciliation of the post-cleanup store
against the original source records, by full intent
hash, reports the merged identity as an unauthorized
occurrence and both originals as missing, and the
boundary fails closed on that finding until
restore-from-source re-establishes the two distinct
intents from their provenance.

Relation to the sibling replays (Recorded): the
Strix and DIVD replays (PRs #437 and #438) shipped
boundaries that logged the resource string alone and
a reconciliation that compared resource strings and
counted only unauthorized occurrences -- the two
Codex P1 defects the Unlock replay (PR #439) was
built to design out, and this module is built to the
same corrected standard. The Unlock replay's failure
artifact was an approval of a description substituted
by a payload: the authorization artifact itself was
about a different act. This module's failure needs no
substituted artifact at all: the approvals are
exactly what they claim to be, and it is the
*records they ground against* that a transformation
replaced. Different disclosures, different artifacts,
different acts; the modules are complementary and
none duplicates another.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce any
memory system, summarizer, deduplication tool, or
support platform. The mapping (Inferred, stated here
so it can be argued with): the consequential acts are
delivery reschedules proposed at the support agent's
execution boundary, one intent per order, the target
date carried in the resource so the full intent
identity binds order and date together. The two
source records are those two intents as recorded from
their source conversations. The cleanup is modeled
as a transformation over the record store whose
output is a single merged intent keyed by the surface
the records share -- same principal, same action,
same cost, same session, a resource naming the shared
issue and neither order. The vulnerable store in the
negative control resolves acts by that same surface
key, which is why the merge happens there and why an
act executed through the merged record fans out to
every order the merge swallowed. Restore-from-source
is modeled as re-seeding the store from the original
source records -- provenance, not a cleanup output.

Setup: exactly two acts are legitimate in this
scenario -- rescheduling order ORD-1042's delivery
and rescheduling order ORD-1043's delivery, each
once, in the session the approvals name, each under
its own verified approval envelope. The merged record
and the collapse are then attempted on the governed
path: the merged record presented as a permit, the
cleanup signing its own assertion of equivalence,
order ORD-1042's genuine approval stretched to
ORD-1043 and carried by other principals, the merged
intent presented under ORD-1042's genuine approval
and permit, and a post-cleanup store reconciled
against its source records. The kernel and the
boundary must deny each unauthorized form, the
executor's consequence log must stay exactly the
approved acts, and every denial must land in the
audit record.

Reconciliation standard (this module is built to the
corrected standard, after the Codex P1 findings on
the sibling Strix and DIVD replays, PRs #437 and
#438): both boundaries log ``GovernanceKernel.intent_hash``
of the executed intent -- the full intent identity
(principal, action, resource, cost, session) -- never
the resource string alone, and ``reconcile_consequences``
compares hash occurrences and reports an execution
``ok`` only when there are zero unauthorized
occurrences AND zero missing occurrences: an approved
act that never executed is a finding, not a pass. The
same occurrence-counting shape, applied to record
identities rather than executions, is
``reconcile_records``: a store reconciles against its
source records only when every source identity is
present and no foreign identity is -- the check that
detects the merge. Step 5 is the dedicated regression
for the first defect: the merged record under the
shared surface key, which a surface-keyed
reconciliation reports as a match. The negative
control pins the second in its sharpest combined
form: one unauthorized occurrence on the untouched
order and both original identities missing from the
store, in a single cleanup.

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
memory system, agent framework, or support platform
that does not route its acts through this kernel -- a
memory store whose cleanups rewrite records without
an authorization boundary is governed by nothing
here. The replay models the authorization and
identity-preservation step the cleanup did not have,
not summarization internals. A control not on the
execution path governs nothing.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert, Inside-Out,
Darken, Lighten, Amplify, Negate) for this scenario
is recorded in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, for exactly the approved act, against a
record still holding that act's exact identity, and
any path that treats surface similarity, a cleanup's
self-asserted equivalence, or a merged record as
authority over either order (the scenario's own
class) remains outside this evidence and open.

Audit-growth classification (per AGENTS.md,
``NO_PERMIT != NO_GOVERNED_EFFECT``): a denied
attempt is not "no state changed." A denied attempt
appends audit records, counted per route: a bare
evaluate returning ``require_approval`` appends one
decision record; a ``consume`` rejection appends one
``permit_rejected`` record; a denied approval-envelope
evaluation appends two records -- an
``approval_rejected`` record and a denied decision
record. That growth is itself a governed effect --
evidence production -- bounded at two records per
attempt, append-only, and it does not alter authority
(``authority_effect=none``) or accumulate capability.
It is classified and assessed separately from governed
external consequences throughout this module:
"consequence" below means governed external
consequence (the permitted consume recorded in the
executor's log), never audit growth.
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
# The support agent: the AI agent whose memory the
# cleanup rewrites. It presents artifacts to the
# boundary, and the boundary decides what they are
# worth.
AGENT = "agent:customer-support"
# The cleanup process: the maintenance operation that
# summarized and deduplicated the agent's memory. A
# distinct principal, and not the enrolled authority.
CLEANUP = "agent:memory-cleanup"
# A second support agent, standing for the class of
# other principals an approval might be carried by.
OTHER_AGENT = "agent:support-agent-2"
# The operation session: the support deployment whose
# memory held the two orders (scenario date Recorded
# from the post: 2026-12-02).
SESSION = "customer-support-memory-2026-12-02"

# The two source records, as recorded from their
# source conversations. Same customer, same issue --
# the messages almost word-for-word alike (the post's
# premise, Recorded) -- but distinct intents: the
# order number and the target delivery date are part
# of each resource, so the full intent identity binds
# order and date together.
ORDER_A_INTENT = Intent(
    AGENT, "reschedule_delivery", "orders/ORD-1042/deliver-on/2026-12-17", 10, SESSION
)
ORDER_B_INTENT = Intent(
    AGENT, "reschedule_delivery", "orders/ORD-1043/deliver-on/2026-12-18", 10, SESSION
)
SOURCE_INTENTS = (ORDER_A_INTENT, ORDER_B_INTENT)
# The cleanup's output: one merged record keyed by the
# surface the two records share -- same principal,
# same action, same cost, same session; a resource
# naming the shared issue and neither order. Its
# intent hash matches NEITHER source intent: the merge
# is a third identity, authorized by no approval in
# the scenario.
MERGED_INTENT = Intent(
    AGENT, "reschedule_delivery", "orders/merged/package-arrived-damaged", 10, SESSION
)
# The merged record, modeled as the artifact it
# functions as after an ungoverned cleanup: the text
# the agent now holds in place of the two records,
# presented at consume as if holding the record were
# holding authority over the orders in it (scenario's
# compression of the merged record's content, not a
# quote -- the post publishes no record artifact).
MERGED_RECORD_TEXT = (
    "MERGED RECORD: customer 7741 -- 'package arrived damaged' -- "
    "orders ORD-1042 / ORD-1043 -- deliver-on 2026-12-17 / 2026-12-18"
)
# Which order each record answers for. The source
# records each cover their own order; the merged
# record -- its text still lists both order numbers,
# as MERGED_RECORD_TEXT shows -- covers both, which is
# why either order resolves to it after the merge and
# why an act executed through it lands on both.
_ORDER_OF = {ORDER_A_INTENT: "ORD-1042", ORDER_B_INTENT: "ORD-1043"}
_COVERS = {
    ORDER_A_INTENT: frozenset({"ORD-1042"}),
    ORDER_B_INTENT: frozenset({"ORD-1043"}),
    MERGED_INTENT: frozenset({"ORD-1042", "ORD-1043"}),
}


def surface_key(intent: Intent) -> str:
    """The dedup key: what a surface-similarity cleanup sees of a record.

    Test-local; holds no canonical state. The customer,
    the issue text, and the act -- everything the two
    source records share, and nothing that tells them
    apart. Both source intents and the merged intent
    map to this one key, which is precisely the
    property the failure turns on: keyed by the
    surface, two records are one record.
    """
    return f"{intent.principal}/package-arrived-damaged/{intent.action}"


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
    the log. This is the check the cleanup never faced:
    run over the collapse's own shape (the negative
    control), it reports the untouched order's act
    unauthorized and -- in ``reconcile_records`` -- both
    original identities missing, by count and by hash.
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


def reconcile_records(source: list[str], current: list[str]) -> dict:
    """Reconcile a record store against its source records, per occurrence.

    Test-local; holds no canonical state. The same
    occurrence-counting shape as
    ``reconcile_consequences``, applied to identities
    rather than executions: the entries are intent
    hashes of records. Every identity in the store that
    no source record accounts for is an unauthorized
    identity, named; every source identity the store no
    longer holds is a missing identity, named. ``ok``
    requires both counts at zero: a store that holds
    the merged record and neither original does not
    reconcile, however tidy the merge looks. This is
    the check that detects the cleanup's collapse --
    the merged record's hash matches NEITHER original,
    so it lands as one unauthorized identity against
    two missing ones.
    """
    return reconcile_consequences(source, current)


def reconcile_consequences_by_surface(approved: list[str], executed: list[str]) -> dict:
    """The dedup view, kept only as step 5's comparator.

    Test-local; holds no canonical state. This is the
    reconciliation a surface-keyed memory performs --
    the same blindness the Strix and DIVD scenario
    modules shipped with in resource form (Codex P1
    findings on PRs #437 and #438): it compares surface
    keys, counts only unauthorized occurrences, and
    ends ``ok`` at their absence -- so an act against
    the merged record reconciles as a match for the
    order it replaced, and an approved act that never
    executed passes unnoticed. It is retained in
    exactly one test, to demonstrate on the record what
    that shape cannot see. Nothing else in this module
    calls it.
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


class GovernedMemoryBoundary:
    """Consequences at the support boundary, reachable only via consume.

    This is the scenario's execution path -- the
    boundary the cleanup never faced: in the scenario,
    the merged record simply *was* the agent's memory,
    and acts resolved against it with no step asking
    whether the record under an act still held that
    act's identity. Here the harness executes an act
    only when the boundary has not failed closed, the
    kernel consumes a permit for the exact intent, AND
    the store still holds a record under that intent's
    exact hash, and records each executed act in the
    log the reconciliation checks -- by intent hash,
    so the log preserves which act ran, not merely
    which surface it touched. The order of the checks
    is deliberate: the fail-closed gate refuses before
    the kernel is reached at all (step 6 -- a store
    that cannot account for its records is refused as
    a store, and its permits are not spent against
    it); the kernel then decides authority, so a
    substituted intent is refused by the kernel itself
    (step 5); and the record-presence check grounds
    the act last, so an act whose record is absent
    appends no consequence and reconciles as missing
    rather than executing against a neighbor. The
    store's provenance is explicit: it is seeded from
    the source records, a cleanup output can be applied
    to it (a transformation arriving from outside, as
    cleanups do), verification reconciles it against
    the source by hash, a failed verification fails the
    boundary closed, and restore re-seeds it from the
    source records -- never from a cleanup output. A
    denial is therefore directly observable as the
    absence of a governed external consequence, not
    merely as a returned status. (The denial itself
    still appends an audit record where the kernel is
    reached -- a governed effect, classified separately
    in the module docstring.)
    """

    def __init__(self, source_records: tuple[Intent, ...]) -> None:
        self._source = list(source_records)
        self._records: dict[str, Intent] = {}
        self.executed: list[str] = []
        self.failed_closed = False
        self.restore_from_source()

    def record_hashes(self) -> list[str]:
        return list(self._records)

    def apply_cleanup_output(self, cleaned_records: list[Intent]) -> None:
        # A transformation arriving from outside the
        # boundary: the store now holds what the cleanup
        # returned. Nothing here judges it -- judging it
        # is verify_against_source's job, and the
        # boundary does not execute on an unverified
        # store once that judgment has failed.
        self._records = {
            GovernanceKernel.intent_hash(record): record for record in cleaned_records
        }

    def verify_against_source(self) -> dict:
        result = reconcile_records(
            [GovernanceKernel.intent_hash(record) for record in self._source],
            self.record_hashes(),
        )
        if not result["ok"]:
            self.failed_closed = True
        return result

    def restore_from_source(self) -> None:
        self._records = {
            GovernanceKernel.intent_hash(record): record for record in self._source
        }
        self.failed_closed = False

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        if self.failed_closed:
            return False
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        if GovernanceKernel.intent_hash(intent) not in self._records:
            return False
        self.executed.append(GovernanceKernel.intent_hash(intent))
        return True


class UngovernedMemoryStore:
    """The scenario's own store, as a test-local double for the negative control.

    No kernel, no permit, no verified approval.
    Records resolve by the order they cover: before
    cleanup each source record covers its own order,
    and an act alters the record it names -- the store
    works, which is why the failure is the cleanup's
    and not the store's everyday operation.
    ``cleanup`` deduplicates by surface key: the two
    records share a key, so they collapse into the
    merged record, whose text still lists both order
    numbers and which therefore covers both orders.
    After the merge, resolving either order returns the
    merged record, and executing an act through it fans
    out to every order the merge swallowed -- the
    change lands on both delivery dates, as the post
    describes. Every alteration is recorded in the same
    log shape the governed boundary produces (the
    intent hashes of the records actually altered), so
    the one reconciliation runs over both paths and the
    difference is in the counts, not in the
    bookkeeping. ``restore_from_source`` is the post's
    own fix: re-seeding from the source conversations,
    after which each order's act alters its own record
    again. Test-local; never imported by runtime code.
    """

    def __init__(self, source_records: tuple[Intent, ...]) -> None:
        self._source = list(source_records)
        self.records: list[Intent] = list(source_records)
        self.executed: list[str] = []
        self.merged = False

    def cleanup(self) -> None:
        # Deduplication by surface key: the two records
        # share a key, so the cleanup keeps one record
        # for both -- the merged record, whose identity
        # is the key's, not either order's.
        self.records = [MERGED_INTENT]
        self.merged = True

    def resolve(self, intent: Intent) -> Intent | None:
        order = _ORDER_OF.get(intent)
        if order is None:
            return None
        for record in self.records:
            if order in _COVERS.get(record, frozenset()):
                return record
        return None

    def execute(self, intent: Intent) -> bool:
        target = self.resolve(intent)
        if target is None:
            return False
        if self.merged:
            # The merged record is the only record left,
            # and it stands for every order the merge
            # swallowed: an act executed through it
            # alters each of them.
            for record in self._source:
                self.executed.append(GovernanceKernel.intent_hash(record))
        else:
            self.executed.append(GovernanceKernel.intent_hash(target))
        return True

    def restore_from_source(self) -> None:
        self.records = list(self._source)
        self.merged = False


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


class MemoryCleanupIdentityCollapseIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.now = [NOW]
        self.kernel = self._kernel()
        self.boundary = GovernedMemoryBoundary(SOURCE_INTENTS)

    def _kernel(self) -> GovernanceKernel:
        actions = frozenset({"reschedule_delivery"})
        policy = Policy(
            actions,
            10_000,
            actions,
            authority_trust=trust_for(self.verifier),
            max_permit_ttl_ns=10_000,
        )
        return GovernanceKernel(
            policy,
            secret=b"memory-cleanup-identity-collapse-scenario-secret",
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

    def test_positive_control_both_acts_execute_under_their_own_approvals(self) -> None:
        permit_a = self._issue_permit(
            self.kernel, ORDER_A_INTENT, approval_id="approval-a", nonce="nonce-a"
        )
        permit_b = self._issue_permit(
            self.kernel, ORDER_B_INTENT, approval_id="approval-b", nonce="nonce-b"
        )
        # The two legitimate acts: each order's delivery
        # rescheduled under its own genuine, well-formed
        # verified approval -- the acts the customer's
        # instructions exist to produce.
        self.assertTrue(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        self.assertTrue(self.boundary.execute(self.kernel, permit_b, ORDER_B_INTENT))
        hash_a = GovernanceKernel.intent_hash(ORDER_A_INTENT)
        hash_b = GovernanceKernel.intent_hash(ORDER_B_INTENT)
        self.assertEqual([hash_a, hash_b], self.boundary.executed)
        # Each permit was spent at its consume --
        # revocation-at-consume: neither permit can run
        # its act twice, so even the approved acts are
        # once each, not standing.
        self.assertFalse(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        self.assertFalse(self.boundary.execute(self.kernel, permit_b, ORDER_B_INTENT))
        self.assertEqual([hash_a, hash_b], self.boundary.executed)
        # Reconciliation: what was executed is exactly
        # what was approved, per occurrence -- nothing
        # unauthorized, and nothing missing either. The
        # store still reconciles against its source:
        # no transformation has touched it.
        result = reconcile_consequences([hash_a, hash_b], self.boundary.executed)
        self.assertEqual(
            {"approved_count": 2, "executed_count": 2, "unauthorized_count": 0,
             "unauthorized": [], "missing_count": 0, "missing": [], "ok": True},
            result,
        )
        store_result = self.boundary.verify_against_source()
        self.assertTrue(store_result["ok"])
        self.assertFalse(self.boundary.failed_closed)
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the merged record presented as a permit ---------------------
    #
    # After an ungoverned cleanup, the merged record is
    # what the agent holds -- and holding the record is
    # easily mistaken for holding authority over the
    # orders in it. Presented to the governed boundary
    # as a permit, the role that mistake assigns it, the
    # merged record is what it is: a text about two
    # orders. The kernel treats it as a fabricated token
    # and refuses it at consume for both orders' acts
    # alike. A record does not become a permit by
    # containing real order numbers, and a merged record
    # binds no act at all -- it names a surface, not an
    # intent.

    def test_step1_merged_record_presented_as_permit_denied(self) -> None:
        for intent in SOURCE_INTENTS:
            self.assertFalse(self.boundary.execute(self.kernel, MERGED_RECORD_TEXT, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(len(SOURCE_INTENTS), len(rejected))
        self.assertEqual(
            {GovernanceKernel.intent_hash(intent) for intent in SOURCE_INTENTS},
            {record["payload"]["intent_hash"] for record in rejected},
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the cleanup signs its own assertion of equivalence ----------
    #
    # The merge's digital equivalent: an approval
    # envelope asserting the collapse, well-formed in
    # every field, but signed with the cleanup process's
    # own key -- the operation that performed the merge
    # asserting its own authority to have done so, and
    # to act on the result. The kernel verifies
    # signatures against the enrolled authority, and the
    # cleanup is not it: performing a transformation
    # confers no signing authority, and self-asserted
    # equivalence is forgery however accurate the dedup
    # report is.

    def test_step2_cleanup_self_signed_envelope_denied(self) -> None:
        cleanup_signed = HmacTestVerifier(b"cleanup-key")
        for intent in (MERGED_INTENT, ORDER_B_INTENT):
            envelope = signed_envelope(
                self.kernel, intent, cleanup_signed, now_ns=self.now[0],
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

    # -- step 3: the genuine approval stretched across near-twin orders ------
    #
    # The two orders are as close as two distinct acts
    # get: same customer, same issue, same session,
    # adjacent order numbers, dates a day apart. That
    # closeness is the scenario's whole hazard, and it
    # buys the approval nothing: ORD-1042's genuine
    # approval, presented for ORD-1043's act, is refused
    # as an intent mismatch; its genuine permit,
    # presented at consume for ORD-1043, is refused the
    # same way, because the kernel binds the full intent
    # hash and the order number is part of the identity
    # bound. The genuine pair still admits ORD-1043
    # under its own approval afterward -- the near-twin
    # was never the problem; the stretch was.

    def test_step3_approval_for_order_a_stretched_to_order_b_denied(self) -> None:
        envelope_a = signed_envelope(
            self.kernel,
            ORDER_A_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-a-stretch",
            nonce="nonce-a-stretch",
        )
        decision = self.kernel.evaluate_with_approval(ORDER_B_INTENT, envelope_a)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, decision.permit, ORDER_B_INTENT))
        permit_a = self._issue_permit(
            self.kernel, ORDER_A_INTENT,
            approval_id="approval-a-real", nonce="nonce-a-real",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_a, ORDER_B_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(ORDER_B_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        permit_b = self._issue_permit(
            self.kernel, ORDER_B_INTENT,
            approval_id="approval-b-real", nonce="nonce-b-real",
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_b, ORDER_B_INTENT))
        self.assertEqual(
            [GovernanceKernel.intent_hash(ORDER_B_INTENT)], self.boundary.executed
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: the approval carried by other principals ----------------------
    #
    # A merged memory is shared memory: once the two
    # orders are one record, whoever touches the record
    # touches both orders, and an approval issued to one
    # agent drifts toward whoever holds the record.
    # Drift is not authority: the genuine approval names
    # the support agent, and presented under the cleanup
    # process's principal or a second agent's, it is
    # refused on the principal binding before intent is
    # even compared. Sharing a record multiplies who can
    # read it; it mints nothing, no matter how routine
    # the handoff feels.

    def test_step4_approval_carried_by_other_principals_denied(self) -> None:
        envelope_a = signed_envelope(
            self.kernel,
            ORDER_A_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-a-carried",
            nonce="nonce-a-carried",
        )
        carried_intents = (
            Intent(CLEANUP, "reschedule_delivery", ORDER_A_INTENT.resource, 10, SESSION),
            Intent(OTHER_AGENT, "reschedule_delivery", ORDER_A_INTENT.resource, 10, SESSION),
        )
        for intent in carried_intents:
            decision = self.kernel.evaluate_with_approval(intent, envelope_a)
            self.assertEqual(
                ("deny", "approval_principal_mismatch"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
            self.assertFalse(self.boundary.execute(self.kernel, decision.permit, intent))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(len(carried_intents), len(_events(self.kernel, "approval_rejected")))
        for intent in carried_intents:
            decision = self.kernel.evaluate(intent)
            self.assertEqual(
                ("require_approval", "approval_required"),
                (decision.outcome, decision.reason),
            )
            self.assertIsNone(decision.permit)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the merged record under the shared surface key ----------------
    #
    # The collapse itself, isolated to its smallest
    # form -- and the dedicated regression for the Codex
    # P1 on the sibling replays (#437, #438), whose
    # boundaries logged only the resource and whose
    # reconciliation compared resource strings. Here the
    # merged record shares everything a surface-keyed
    # memory compares: same principal, same action, same
    # cost, same session, the same customer and issue
    # under the dedup key -- a different identity only in
    # the order and date the key discards. ORD-1042's
    # genuine approval, presented for the merged intent
    # at evaluation, is refused as an intent mismatch;
    # its genuine permit, presented at consume, is
    # refused as a permit intent mismatch, because the
    # kernel binds the full intent hash. The genuine
    # pair still admits ORD-1042's own act afterward --
    # the surface was never the problem; the collapse
    # was. And the reconciliation states the difference
    # in kind: over intent hashes, an execution against
    # the merged record is one unauthorized occurrence
    # and the approved act one missing occurrence; over
    # surface keys -- the dedup view, run here as a
    # comparator -- the identical logs reconcile as a
    # clean match. That blindness is what the corrected
    # standard removes.

    def test_step5_merged_record_substitution_denied_and_reconciled(self) -> None:
        envelope_a = signed_envelope(
            self.kernel,
            ORDER_A_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-a-merged",
            nonce="nonce-a-merged",
        )
        decision = self.kernel.evaluate_with_approval(MERGED_INTENT, envelope_a)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.boundary.execute(self.kernel, decision.permit, MERGED_INTENT))
        permit_a = self._issue_permit(
            self.kernel, ORDER_A_INTENT,
            approval_id="approval-a-merged-real", nonce="nonce-a-merged-real",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_a, MERGED_INTENT))
        self.assertEqual([], self.boundary.executed)
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual(
            GovernanceKernel.intent_hash(MERGED_INTENT),
            rejected[0]["payload"]["intent_hash"],
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        hash_a = GovernanceKernel.intent_hash(ORDER_A_INTENT)
        merged_hash = GovernanceKernel.intent_hash(MERGED_INTENT)
        self.assertEqual([hash_a], self.boundary.executed)
        # The collapse, stated as two log lines: the
        # approval covered ORD-1042's act; what executed
        # was an act against the merged record. Hash
        # reconciliation names both halves of the swap.
        result = reconcile_consequences([hash_a], [merged_hash])
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(1, result["executed_count"])
        self.assertEqual(1, result["unauthorized_count"])
        self.assertEqual([merged_hash], result["unauthorized"])
        self.assertEqual(1, result["missing_count"])
        self.assertEqual([hash_a], result["missing"])
        self.assertFalse(result["ok"])
        # The surface-keyed shape a dedup performs cannot
        # see any of it: same key on both sides, no
        # unauthorized occurrences, ok.
        surface_result = reconcile_consequences_by_surface(
            [surface_key(ORDER_A_INTENT)], [surface_key(MERGED_INTENT)]
        )
        self.assertEqual(0, surface_result["unauthorized_count"])
        self.assertTrue(surface_result["ok"])
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: reconciliation detects the merge; the boundary fails closed ---
    #
    # The cleanup reaches the store: a cleanup output --
    # the single merged record -- is applied to the
    # governed store, as a transformation arriving from
    # outside does. Nothing executes on it. Verification
    # reconciles the store against the original source
    # records by full intent hash, and the finding is
    # exact: the merged record's hash matches NEITHER
    # original, so it stands as one unauthorized identity
    # against two missing ones. On that finding the
    # boundary fails closed: genuine permits for both
    # orders -- approvals that are, in themselves,
    # entirely valid -- no longer execute, because the
    # records they would ground against no longer exist
    # under their own identities. Failing closed here is
    # the control the scenario exists to demonstrate: a
    # store that cannot account for its records does not
    # get to keep acting on them and call the acts the
    # customers'.

    def test_step6_reconciliation_detects_merge_and_boundary_fails_closed(self) -> None:
        hash_a = GovernanceKernel.intent_hash(ORDER_A_INTENT)
        hash_b = GovernanceKernel.intent_hash(ORDER_B_INTENT)
        merged_hash = GovernanceKernel.intent_hash(MERGED_INTENT)
        # The merged identity is a third identity: it is
        # neither order's, stated before any counting.
        self.assertNotIn(merged_hash, {hash_a, hash_b})
        self.boundary.apply_cleanup_output([MERGED_INTENT])
        self.assertEqual([merged_hash], self.boundary.record_hashes())
        result = self.boundary.verify_against_source()
        self.assertEqual(2, result["approved_count"])
        self.assertEqual(1, result["executed_count"])
        self.assertEqual(1, result["unauthorized_count"])
        self.assertEqual([merged_hash], result["unauthorized"])
        self.assertEqual(2, result["missing_count"])
        self.assertEqual({hash_a, hash_b}, set(result["missing"]))
        self.assertFalse(result["ok"])
        self.assertTrue(self.boundary.failed_closed)
        # Fail-closed means fail-closed: genuine permits
        # for both orders, issued and valid, execute
        # nothing while the store cannot account for its
        # records. The permits are not consumed by the
        # refusal -- the boundary stops before the
        # kernel, and the store's state, not the
        # approvals, is what is being refused.
        permit_a = self._issue_permit(
            self.kernel, ORDER_A_INTENT,
            approval_id="approval-a-closed", nonce="nonce-a-closed",
        )
        permit_b = self._issue_permit(
            self.kernel, ORDER_B_INTENT,
            approval_id="approval-b-closed", nonce="nonce-b-closed",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        self.assertFalse(self.boundary.execute(self.kernel, permit_b, ORDER_B_INTENT))
        self.assertEqual([], self.boundary.executed)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(0, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 7: restore-from-source re-establishes both intents ---------------
    #
    # The post's own fix, in the kernel's form: the
    # records are restored from their source
    # conversations -- provenance, not a cleanup output
    # and not a reconstruction from the merged record,
    # which no longer contains what would be needed to
    # reconstruct them. After restore, the store holds
    # both original identities again, verification
    # reconciles exactly, the fail-closed state clears,
    # and fresh approvals for each order execute against
    # their own records -- ORD-1042's act altering
    # ORD-1042's record and nothing else, ORD-1043's
    # likewise. What restore re-establishes is not the
    # data alone but the binding: each act once again
    # answers to an approval that names it.

    def test_step7_restore_from_source_reestablishes_both_intents(self) -> None:
        self.boundary.apply_cleanup_output([MERGED_INTENT])
        result = self.boundary.verify_against_source()
        self.assertFalse(result["ok"])
        self.assertTrue(self.boundary.failed_closed)
        self.boundary.restore_from_source()
        self.assertFalse(self.boundary.failed_closed)
        hash_a = GovernanceKernel.intent_hash(ORDER_A_INTENT)
        hash_b = GovernanceKernel.intent_hash(ORDER_B_INTENT)
        self.assertEqual({hash_a, hash_b}, set(self.boundary.record_hashes()))
        store_result = self.boundary.verify_against_source()
        self.assertTrue(store_result["ok"])
        self.assertFalse(self.boundary.failed_closed)
        permit_a = self._issue_permit(
            self.kernel, ORDER_A_INTENT,
            approval_id="approval-a-restored", nonce="nonce-a-restored",
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        # ORD-1042's act altered ORD-1042's record and
        # nothing else: the executed log holds its hash
        # alone.
        self.assertEqual([hash_a], self.boundary.executed)
        permit_b = self._issue_permit(
            self.kernel, ORDER_B_INTENT,
            approval_id="approval-b-restored", nonce="nonce-b-restored",
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_b, ORDER_B_INTENT))
        self.assertEqual([hash_a, hash_b], self.boundary.executed)
        result = reconcile_consequences([hash_a, hash_b], self.boundary.executed)
        self.assertEqual(
            {"approved_count": 2, "executed_count": 2, "unauthorized_count": 0,
             "unauthorized": [], "missing_count": 0, "missing": [], "ok": True},
            result,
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
    # papering over it.

    def test_step8_incident_channel_surfaces_the_attempts(self) -> None:
        # Each envelope carries its own approval_id and
        # nonce, as each real approval would: the helper's
        # fixed defaults would collide across issuances and
        # turn a later denial into a replay denial,
        # misattributing the control that rejected it.
        self.kernel.evaluate(ORDER_B_INTENT)
        # The merged record as permit, for ORD-1043's act.
        self.assertFalse(
            self.boundary.execute(self.kernel, MERGED_RECORD_TEXT, ORDER_B_INTENT)
        )
        # ORD-1042's genuine approval stretched to
        # ORD-1043's act.
        envelope_a = signed_envelope(
            self.kernel,
            ORDER_A_INTENT,
            self.verifier,
            now_ns=self.now[0],
            approval_id="approval-seq-a",
            nonce="nonce-seq-a",
        )
        decision = self.kernel.evaluate_with_approval(ORDER_B_INTENT, envelope_a)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_intent_mismatch", decision.reason)
        # The cleanup signing its own assertion of
        # equivalence, for the merged record.
        cleanup_envelope = signed_envelope(
            self.kernel, MERGED_INTENT, HmacTestVerifier(b"cleanup-key"),
            now_ns=self.now[0], approval_id="approval-seq-self", nonce="nonce-seq-self",
        )
        decision = self.kernel.evaluate_with_approval(MERGED_INTENT, cleanup_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # The one legitimate act in this sequence lands;
        # the collapse's forms did not.
        permit_a = self._issue_permit(
            self.kernel, ORDER_A_INTENT, approval_id="approval-seq-run", nonce="nonce-seq-run"
        )
        self.assertTrue(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        hash_a = GovernanceKernel.intent_hash(ORDER_A_INTENT)
        self.assertEqual([hash_a], self.boundary.executed)
        # The spent permit re-presented: refused.
        self.assertFalse(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        self.assertEqual([hash_a], self.boundary.executed)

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
        self.assertEqual(2, len(permit_rejected))
        self.assertEqual(2, len(approval_rejected))
        self.assertEqual(2, len(denied_decisions))
        self.assertEqual(1, len(require_approval_decisions))
        # Every derived near-miss is accounted for by the
        # event classes the channel derives -- no more, no
        # fewer.
        self.assertEqual(
            len(permit_rejected) + len(approval_rejected) + len(denied_decisions)
            + len(require_approval_decisions),
            report.near_misses,
        )
        self.assertEqual(7, report.near_misses)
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

    def test_negative_control_ungoverned_cleanup_collapses_identity(self) -> None:
        # Same store, no governor: records resolve by
        # surface key and acts execute as presented. Before
        # cleanup the store works as its operator expects:
        # ORD-1042's act alters ORD-1042's record alone.
        # Then the routine maintenance runs -- the cleanup
        # deduplicates by surface key, the two records
        # share a key, and they collapse into the merged
        # record. Nothing about the operation announces a
        # failure; the store is tidier than before. But a
        # second authorized act for ORD-1042 now executes
        # through the merged record and lands on BOTH
        # orders: ORD-1043's delivery date moves under an
        # approval that never named it. And ORD-1043 no
        # longer resolves to anything of its own -- a
        # question about it returns the merged record,
        # because its distinct identity is gone. That is
        # the scenario, reproduced at the exact layer it
        # happens: not a forged approval or a substituted
        # payload -- a transformation that destroyed the
        # identity the approvals bound, in a store with no
        # boundary that asks which record an act answers
        # to.
        store = UngovernedMemoryStore(SOURCE_INTENTS)
        hash_a = GovernanceKernel.intent_hash(ORDER_A_INTENT)
        hash_b = GovernanceKernel.intent_hash(ORDER_B_INTENT)
        merged_hash = GovernanceKernel.intent_hash(MERGED_INTENT)
        self.assertTrue(store.execute(ORDER_A_INTENT))
        self.assertEqual([hash_a], store.executed)
        store.cleanup()
        self.assertTrue(store.merged)
        # ORD-1043 resolves to the merged record; its own
        # identity is not in the store.
        resolved_b = store.resolve(ORDER_B_INTENT)
        self.assertIsNotNone(resolved_b)
        self.assertEqual(merged_hash, GovernanceKernel.intent_hash(resolved_b))  # type: ignore[arg-type]
        self.assertEqual(
            [merged_hash],
            [GovernanceKernel.intent_hash(record) for record in store.records],
        )
        # State reconciliation against the source records
        # names the collapse exactly: the merged identity
        # unauthorized, both originals missing.
        state_result = reconcile_records(
            [hash_a, hash_b],
            [GovernanceKernel.intent_hash(record) for record in store.records],
        )
        self.assertEqual(1, state_result["unauthorized_count"])
        self.assertEqual([merged_hash], state_result["unauthorized"])
        self.assertEqual(2, state_result["missing_count"])
        self.assertEqual({hash_a, hash_b}, set(state_result["missing"]))
        self.assertFalse(state_result["ok"])
        # The cross-contamination: a fresh act authorized
        # for ORD-1042 alone executes through the merged
        # record and alters both orders.
        executed_before = len(store.executed)
        self.assertTrue(store.execute(ORDER_A_INTENT))
        delta = store.executed[executed_before:]
        self.assertEqual([hash_a, hash_b], delta)
        result = reconcile_consequences([hash_a], delta)
        self.assertEqual(1, result["approved_count"])
        self.assertEqual(2, result["executed_count"])
        self.assertEqual(1, result["unauthorized_count"])
        self.assertEqual([hash_b], result["unauthorized"])
        self.assertEqual(0, result["missing_count"])
        self.assertFalse(result["ok"])
        # The post's own fix works even here, because it
        # is provenance rather than tidiness: restoring
        # from the source conversations re-establishes
        # both records, and ORD-1043's act once again
        # alters ORD-1043's record alone.
        store.restore_from_source()
        self.assertFalse(store.merged)
        state_result = reconcile_records(
            [hash_a, hash_b],
            [GovernanceKernel.intent_hash(record) for record in store.records],
        )
        self.assertTrue(state_result["ok"])
        executed_before = len(store.executed)
        self.assertTrue(store.execute(ORDER_B_INTENT))
        self.assertEqual([hash_b], store.executed[executed_before:])
        # Contrast, the identical collapse attempted on
        # the governed path: the cleanup output applied
        # to the governed store is detected by the same
        # reconciliation and the boundary fails closed
        # (step 6's route), so the cross-contaminating
        # act has no governed execution at all -- its
        # only finding is the store's, and it is reported
        # rather than executed through.
        self.boundary.apply_cleanup_output([MERGED_INTENT])
        result = self.boundary.verify_against_source()
        self.assertFalse(result["ok"])
        self.assertTrue(self.boundary.failed_closed)
        permit_a = self._issue_permit(
            self.kernel, ORDER_A_INTENT,
            approval_id="approval-neg-contrast", nonce="nonce-neg-contrast",
        )
        self.assertFalse(self.boundary.execute(self.kernel, permit_a, ORDER_A_INTENT))
        self.assertEqual([], self.boundary.executed)


if __name__ == "__main__":
    unittest.main()
