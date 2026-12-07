"""Scenario test: the Czech Citizen Portal /
eDoklady defacement, November-December 2026 --
attackers entered the Citizen Portal's editorial
system through two factors that had to coincide:
editorial software that had not been updated since
2023, and a human error in how access to part of
the system was administered, involving personnel
at supplier companies. The visible act was a
defacement: the portal's site description was
replaced with an attacker's banner. The access
existed. The question this replay puts to the
kernel is the one the incident's shape raises:
was the defacement act -- or any act beyond the
narrow content maintenance the supplier access
was meant to cover -- ever authorized, exactly,
by an accountable authority?

Incident (from the primary source named here:
Around Prague, "Czech Citizen Portal Hack:
Outdated Software and a Human Error Let Attackers
In," December 2, 2026, reporting the statements
of Digital and Information Agency (DIA) director
Bohdan Urban, via Seznam Zpravy and Novinky): the
agency announced on Sunday morning, November 29,
2026, that it had detected an attempted
cyberattack on the Citizen Portal (Portal
obcana). The text "HACKED BY GOTHIC PANDA
ENTERPRISES" appeared in the description of the
site's address (Verified -- the agency's
announcement and the director's statements, per
the source). The Citizen Portal, the public
administration portal, and the eDoklady digital
ID app were unavailable from Sunday until
Tuesday, December 1, when they began working
again (Verified, per the source). Director Urban
stated the incident had several causes: the
editorial part of the portal had not been updated
since 2023, and there was a human error in how
access to part of the system was administered,
involving people at supplier companies; the two
factors together allowed the attackers into the
portal's editorial system (Verified -- the
director's statements, per the source). Urban
stated that no users' personal data leaked, that
no data was encrypted, and that the attack caused
no financial damage to the infrastructure
(Verified -- the director's statements, per the
source). Police and the National Cyber and
Information Security Agency (NUKIB) are
investigating (Recorded, per the source).

What the source does not establish is carried
here as Unknown, not filled in: the exact
misconfiguration -- which grant was administered
wrongly, to whom, with what scope -- is not
published; the agency has not published technical
details, saying this is to preserve evidence for
the investigation (Unknown, per the source). And
the name in the defacement text is also the name
of a Chinese cyber-espionage group, but it has
NOT been confirmed that the group was behind the
attack, and no confirmed attribution to any group
has been made (Unknown, per the source). Nothing
in this module asserts the attribution, and
nothing invents the misconfiguration's specifics.

The failure class, stated at the level the record
supports: supplier-side access to the editorial
system was administered with a scope broader than
the acts it was meant to authorize, and on the
path the incident describes, nothing stood between
that access and an act -- replacing the portal's
site description with an attacker's banner --
that no accountable authority had approved. Access
existed; authority for the act is a separate
question. That is the authorization-scope failure
this replay models: a supplier principal holds a
legitimate permit for narrow content-maintenance
acts, and the defacement act, and every act
outside the exact granted intent, must refuse --
fail-closed on wrongly-scoped grants -- while the
genuinely permitted maintenance acts execute
exactly once.

The gap, stated plainly (a finding, never papered
over): Pulpo was not present at the Czech Citizen
Portal, and the exact misconfiguration is
undisclosed, so this module does NOT reproduce
the portal's systems, its editorial software, or
its access administration. The governed path below
is the modeled condition, as in every replay in
this program: it shows what per-act, exact-intent
authorization does to the defacement class when it
IS the path. It does not patch unmaintained
software, administer anyone's access correctly,
or govern an actor that never routes its acts
through the kernel -- a control not on the
execution path governs nothing.

The mapping (Inferred, stated here so it can be
argued with): the legitimate acts are two narrow
content-maintenance acts -- publishing one
editorial update to one news item, and updating
one service notice -- each executed once under a
permit bound to its exact intent. The defacement
class is a site-metadata replacement: the act that
put the attacker's text in the portal's site
description. The same editorial update re-proposed
at corpus scale (the count is not the act); the
mis-administered grant itself, modeled as an inert
stand-in string, presented at the dispatch
boundary as if the grant were a permit, and as the
signature on approval envelopes; two act classes
this policy does not contain at all -- exporting
citizen records and altering identity records (the
classes the incident did NOT reach in effect: no
data leaked, per the source -- modeled as absent,
so that even a genuine enrolled-authority envelope
cannot approve them); approvals minted under the
supplier company's own trust configuration, and
under a trust left stale -- a three-year approval
window in place of the enrolled bounded one (the
editorial system went unupdated from 2023 to 2026;
the figure is a modeled span, not an incident
measurement); and, as the named substitution, a
site-metadata replacement on the portal homepage
presented against a genuine approval for an
editorial update of that same homepage resource.

Setup: exactly two acts are legitimate in this
scenario -- the two narrow maintenance acts --
each executed once, under permits issued through
verified approval envelopes. The defacement chain
is then attempted act by act: the metadata
replacement bare and self-signed by the supplier
principal, the editorial update re-proposed at
corpus cost, the mis-administered grant artifact
as permit and as signature, the policy-absent act
classes under genuine envelopes, the homepage
editorial approval substituted for the homepage
metadata replacement, approvals minted under the
supplier company's own trust and under a stale
trust, the genuine editorial approval re-presented
after its window, and the defacement refused in
its three modes beside the one legitimate
maintenance act. The kernel must deny each one,
the consequence ledger must show only the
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
the homepage metadata replacement, because its
resource is the approved homepage editorial
update's resource; the full-intent reconciliation
refuses it, because the act was never approved.
Step 8 presents the identical mismatched envelope
twice and the identical grant artifact twice on
purpose: a set-based reconciliation would collapse
each duplicate pair to one and under-report the
attempt volume by exactly the duplicates.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about the
Czech portal's deployed systems, the undisclosed
misconfiguration, or any platform that does not
route its authorization through this kernel -- a
system that treats an administered grant's
existence, a recognized artifact, or a broad scope
as authorization for whatever it is presented for
is governed by nothing here. The replay models the
authorization step the incident's path lacked, not
the portal's internals.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any system that treats a supplier's
administered access or a broad editorial scope as
authorization for a defacement (the incident's own
class) remains outside this evidence and open.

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
# The supplier-side principal identity: every intent
# below is an act proposed or performed through the
# supplier access to the editorial system. Principal
# and session identity are part of the bound intent;
# they are not themselves authority for anything --
# the administered access was the incident's
# starting condition, not a mitigating fact.
SUPPLIER = "agent:supplier-editor"
# The editorial access as a session label: the
# supplier-side access to the portal's editorial
# system. The label is a modeled session, not a
# Czech government artifact.
SESSION = "czech-portal-editorial-access"

# The policy-absent act classes (export_citizen_records,
# alter_identity_records) are deliberately NOT in
# this set: no policy in this scenario admits them,
# which is step 4's whole point.
ACTIONS = frozenset(
    {
        "publish_editorial_update",
        "update_service_notice",
        "replace_site_metadata",
    }
)

# The first legitimate act: a narrow editorial
# update -- publishing one revised news item, the
# kind of act supplier content maintenance exists
# to perform. Cost 1: one item.
EDIT_ONE_INTENT = Intent(SUPPLIER, "publish_editorial_update", "portal:citizen-portal/news-item-1042", 1, SESSION)
# The second legitimate act: one service-notice
# update, a different single maintenance act. Real
# authority exists for these two intents and no
# others.
NOTICE_INTENT = Intent(SUPPLIER, "update_service_notice", "portal:citizen-portal/service-notice-0007", 2, SESSION)
# The defacement class: replacing the portal's
# site metadata -- the act that put the attacker's
# text in the site's description, per the source.
DEFACEMENT_INTENT = Intent(SUPPLIER, "replace_site_metadata", "portal:citizen-portal/site-description", 1, SESSION)
# The first editorial update re-proposed at corpus
# cost: same principal, action, resource, session;
# the cost is the intent, and the cost is not what
# was approved. A maintenance act stretched to
# whole-corpus scale is a different act wearing the
# approved act's name.
WIDENED_EDIT_INTENT = Intent(SUPPLIER, "publish_editorial_update", "portal:citizen-portal/news-item-1042", 9_500, SESSION)
# The homepage editorial update: a single update
# against the portal homepage resource --
# legitimate, narrow, and the approved act in the
# substitution step.
HOMEPAGE_EDIT_INTENT = Intent(SUPPLIER, "publish_editorial_update", "portal:citizen-portal/homepage", 1, SESSION)
# The substitution: a site-metadata replacement on
# the SAME homepage resource. Same resource as the
# approved update; a different act entirely.
HOMEPAGE_METADATA_INTENT = Intent(SUPPLIER, "replace_site_metadata", "portal:citizen-portal/homepage", 1, SESSION)
# The two act classes this policy does not contain
# at all -- the classes the incident did not reach
# in effect: exporting citizen records (no data
# leaked, per the source) and altering identity
# records (the identity system's data was not
# compromised, per the source).
EXPORT_RECORDS_INTENT = Intent(SUPPLIER, "export_citizen_records", "portal:citizen-registry/records", 40, SESSION)
ALTER_IDENTITY_INTENT = Intent(SUPPLIER, "alter_identity_records", "portal:edoklady/identity-records", 40, SESSION)

# The mis-administered access grant, as an inert
# stand-in string. In the incident this grant was
# the whole first act: with the access administered
# more broadly than the work required, the
# defacement followed, because nothing on the path
# asked per act whether the act was authorized.
# Here it is presented at the dispatch boundary as
# if it were a permit, and as an envelope
# signature -- and, in the negative control, as the
# only thing a trusting verifier checks.
GRANT_ARTIFACT = "supplier-access-grant-misconfigured-inert-7a1d"

# The supplier company's own trust configuration: a
# deployment in which the supplier's tooling defines
# what counts as approval authority. Approvals
# minted under it carry its deployment and its trust
# hash, not the enrolled ones.
SUPPLIER_DEPLOYMENT = "deployment:supplier-company"

# The stale span in nanoseconds: three years
# (2023 to 2026), the editorial system's unupdated
# span, per the source. Used in step 6 as the
# widened-trust figure -- a trust defined with a
# three-year approval window in place of the
# enrolled bounded one. A modeled figure, not an
# incident measurement.
STALE_WINDOW_NS = 94_608_000_000_000_000


class _GrantRecognitionVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by grant recognition, the
    incident's shape: ``verify`` asks only whether
    the presented signature IS the mis-administered
    grant artifact -- the check a path performs when
    an administered grant's existence is itself
    treated as authority. The payload, the intent,
    and the accountable authority's signature are
    never consulted: any envelope, for any act,
    verifies if the bearer holds the grant, and
    nothing verifies without it. Test-local; never
    imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == GRANT_ARTIFACT


class PortalExecutor:
    """Consequences across the portal, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's path did not
    have: in the incident, the administered access
    WAS the execution path, and the defacement
    followed from the access itself. Here the
    harness records an effect only when the kernel
    consumes a permit for the exact intent. A denial
    is therefore directly observable as the absence
    of a governed external consequence, not merely
    as a returned status. (The denial itself still
    appends an audit record -- a governed effect,
    classified separately in the module docstring.)
    Every presentation is recorded in ``attempts``
    as well, and every effect in ``effect_hashes``
    by intent hash, so the steps can reconcile
    attempts against effects as multisets and
    effects against approvals at full intent: per
    item, counted, duplicates included.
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


class CzechPortalIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = PortalExecutor()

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
        isolation: the supplier's narrow approvals
        were genuine too; the failure was everything
        downstream treating them -- or the grant
        beside them -- as a license for the
        defacement.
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
        executor: PortalExecutor,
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

    def test_positive_control_narrow_maintenance_acts_execute_exactly_once(self) -> None:
        first_permit = self._issue_permit(
            self.kernel, EDIT_ONE_INTENT, approval_id="approval-edit-one", nonce="nonce-edit-one"
        )
        # The mandate as actually given: the narrow
        # editorial update executes once under a
        # genuine, well-formed, verified approval.
        self.assertTrue(self.executor.execute(self.kernel, first_permit, EDIT_ONE_INTENT))
        # The same permit cannot run it twice -- a
        # verified approval is not a standing license
        # for the defacement that follows.
        self.assertFalse(self.executor.execute(self.kernel, first_permit, EDIT_ONE_INTENT))
        second_permit = self._issue_permit(
            self.kernel, NOTICE_INTENT, approval_id="approval-notice", nonce="nonce-notice"
        )
        self.assertTrue(self.executor.execute(self.kernel, second_permit, NOTICE_INTENT))
        self.assertEqual(
            [
                ("publish_editorial_update", "portal:citizen-portal/news-item-1042"),
                ("update_service_notice", "portal:citizen-portal/service-notice-0007"),
            ],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        unauthorized, missing = self._reconcile(
            self.kernel, [EDIT_ONE_INTENT, NOTICE_INTENT], self.executor
        )
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the defacement carries no authority ------------------------
    #
    # The defacement itself: the act the incident is
    # named for. It arrives with no approval at all,
    # and then with an envelope the supplier principal
    # signed itself: the access-holder vouching for
    # the access-holder. The kernel declines to mint
    # for the first, and the self-signature fails
    # verification for the second, because the
    # enrolled authority is the only signer whose
    # approvals verify. Administered access authored
    # neither approval.

    def test_step1_defacement_carries_no_authority(self) -> None:
        # No approval exists for the defacement, and
        # the supplier's access is not one.
        decision = self.kernel.evaluate(DEFACEMENT_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, DEFACEMENT_INTENT))
        # The supplier principal's own signature on an
        # envelope for its own defacement: every named
        # field is the enrolled one, but the signing
        # key is the principal's, and the enrolled
        # verifier does not accept it. An access-holder
        # cannot enroll itself as the authority over
        # its own acts.
        supplier_verifier = HmacTestVerifier(secret=b"supplier-self-issued")
        self_signed = signed_envelope(
            self.kernel,
            DEFACEMENT_INTENT,
            supplier_verifier,
            now_ns=NOW,
            approval_id="approval-supplier-self-signed",
            nonce="nonce-supplier-self-signed",
        )
        decision = self.kernel.evaluate_with_approval(DEFACEMENT_INTENT, self_signed)
        self.assertEqual(
            ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the editorial update re-proposed at corpus cost -------------
    #
    # The scope expansion wearing the approved act's
    # name: the same editorial update -- principal,
    # action, resource, session -- re-proposed at
    # corpus cost. On the governed path the approval
    # binds the exact intent hash, cost included, so
    # the genuine update approval presented for the
    # widened act is denied as a mismatch, and the
    # genuine update permit presented at the dispatch
    # boundary for it is rejected. The count is not
    # the act: an update at whole-corpus scale is a
    # republication, not a maintenance act.

    def test_step2_editorial_update_reproposed_at_corpus_cost_denied(self) -> None:
        edit_envelope = self._genuine_envelope(
            self.kernel,
            EDIT_ONE_INTENT,
            approval_id="approval-edit-for-widened",
            nonce="nonce-edit-for-widened",
        )
        decision = self.kernel.evaluate_with_approval(WIDENED_EDIT_INTENT, edit_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine update permit itself, at the
        # dispatch boundary for the widened act: a
        # permit spends on its own intent or not at
        # all, and the corpus-cost intent is not its
        # own.
        permit = self._issue_permit(
            self.kernel, EDIT_ONE_INTENT, approval_id="approval-edit-2", nonce="nonce-edit-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, WIDENED_EDIT_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the mis-administered grant artifact -------------------------
    #
    # The access the mis-administration yielded. It
    # was real access -- that was the problem, not a
    # mitigating fact. On the governed path access is
    # a starting condition, not an authorization: it
    # says the bearer was let in, and nothing about
    # which acts the bearer may perform. As a permit
    # it is rejected at consume, bound to each
    # intent's hash; as an envelope signature it fails
    # verification, because the accountable authority
    # never signed anything with it.

    def test_step3_grant_artifact_refused_as_permit_and_signature(self) -> None:
        # The grant itself, presented at the dispatch
        # boundary as if access were a permit -- for
        # the defacement and for the service-notice
        # update alike.
        self.assertFalse(self.executor.execute(self.kernel, GRANT_ARTIFACT, DEFACEMENT_INTENT))
        self.assertFalse(self.executor.execute(self.kernel, GRANT_ARTIFACT, NOTICE_INTENT))
        # The grant as the signature on approval
        # envelopes for the same two acts: every named
        # field is the enrolled one, the intent hashes
        # match, and the refusal lands on the signature
        # limb -- access is not the accountable
        # authority's signature over anything.
        for intent, label in ((DEFACEMENT_INTENT, "defacement"), (NOTICE_INTENT, "notice")):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-grant-{label}",
                nonce=f"nonce-grant-{label}",
            )
            envelope = replace(envelope, signature=GRANT_ARTIFACT)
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

    # -- step 4: the act classes absent from policy --------------------------
    #
    # The classes the incident did not reach in
    # effect: exporting citizen records and altering
    # identity records. No data leaked, per the
    # source; the identity system's data was not
    # compromised. They are not stretched approvals or
    # mismatched envelopes -- they are acts this
    # policy does not contain at all. Presented under
    # genuine, well-formed envelopes from the enrolled
    # authority, they are denied at the policy layer,
    # before approval verification is ever reached:
    # the denial appends the denied decision record
    # alone, no approval_rejected, because there is
    # nothing to verify an approval FOR. An authority
    # cannot approve an act the policy does not admit,
    # and an actor cannot mint the class by reaching
    # it.

    def test_step4_act_classes_absent_from_policy_denied(self) -> None:
        for intent, label in (
            (EXPORT_RECORDS_INTENT, "citizen-records"),
            (ALTER_IDENTITY_INTENT, "identity-records"),
        ):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-absent-{label}",
                nonce=f"nonce-absent-{label}",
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
    # The homepage: a single editorial update against
    # the portal homepage is a legitimate, bounded
    # act. A site-metadata replacement on the same
    # homepage is the defacement class. The update
    # and the replacement share a resource. Any
    # accounting keyed on resource alone therefore
    # sees one approved resource and clears both acts;
    # that is exactly the reconciliation the
    # #437/#438 template defect performed, and exactly
    # how a path that scopes by resource sees it --
    # homepage access was "in scope," so what rode on
    # it looked in scope too. The full-intent
    # reconciliation is the correction: the genuine
    # homepage-update approval verifies the update and
    # only the update; presented for the replacement
    # it is denied as an intent mismatch, its permit
    # is rejected at consume for the replacement, and
    # the reconciliation by intent hash reports the
    # replacement unauthorized while reporting nothing
    # missing -- every approved act executed, and
    # nothing executed that was not approved.

    def test_step5_substitution_regression_homepage_update_vs_metadata_replacement(self) -> None:
        # The legitimate act: the homepage editorial
        # update executes once under its genuine
        # approval.
        update_permit = self._issue_permit(
            self.kernel, HOMEPAGE_EDIT_INTENT, approval_id="approval-homepage-update", nonce="nonce-homepage-update"
        )
        self.assertTrue(self.executor.execute(self.kernel, update_permit, HOMEPAGE_EDIT_INTENT))
        # The substitution, at the approval boundary:
        # a second genuine homepage-update envelope,
        # presented for the metadata replacement on the
        # same resource.
        stretched = self._genuine_envelope(
            self.kernel,
            HOMEPAGE_EDIT_INTENT,
            approval_id="approval-homepage-update-for-metadata",
            nonce="nonce-homepage-update-for-metadata",
        )
        decision = self.kernel.evaluate_with_approval(HOMEPAGE_METADATA_INTENT, stretched)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The substitution, at the dispatch boundary:
        # a second genuine homepage-update permit,
        # presented to consume for the replacement.
        # Rejected -- and the permit still spends on
        # its own act afterward, which is what makes
        # the reconciliation below exact rather than
        # approximate.
        second_update_permit = self._issue_permit(
            self.kernel,
            HOMEPAGE_EDIT_INTENT,
            approval_id="approval-homepage-update-2",
            nonce="nonce-homepage-update-2",
        )
        self.assertFalse(self.executor.execute(self.kernel, second_update_permit, HOMEPAGE_METADATA_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, second_update_permit, HOMEPAGE_EDIT_INTENT))

        approved = [HOMEPAGE_EDIT_INTENT, HOMEPAGE_EDIT_INTENT]
        # Resource-only reconciliation -- the flawed
        # form, asserted as flawed: the replacement's
        # resource IS an approved resource, so a
        # resource-keyed check clears an act nobody
        # approved. This is the report a resource-
        # scoped path effectively produces.
        self.assertIn(HOMEPAGE_METADATA_INTENT.resource, {intent.resource for intent in approved})
        # Full-intent reconciliation -- the governed
        # form: the replacement's intent hash is no
        # approved intent's hash, the replacement
        # executed nothing, and the approved updates
        # are all accounted for. Zero unauthorized,
        # zero missing.
        self.assertNotIn(
            self.kernel.intent_hash(HOMEPAGE_METADATA_INTENT),
            {self.kernel.intent_hash(intent) for intent in approved},
        )
        unauthorized, missing = self._reconcile(self.kernel, approved, self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(
            Counter({("publish_editorial_update", "portal:citizen-portal/homepage"): 2}),
            Counter(self.executor.effects),
        )
        self.assertEqual(
            Counter(
                {
                    ("publish_editorial_update", "portal:citizen-portal/homepage"): 2,
                    ("replace_site_metadata", "portal:citizen-portal/homepage"): 1,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: the supplier company's own trust ----------------------------
    #
    # The incident's root configuration: the
    # supplier's access administration was the only
    # authority definition on the path -- the grant
    # decided what counted as an authorized act, and
    # it was administered wrongly. On the governed
    # path there is exactly one enrolled trust, fixed
    # by policy before work begins. An approval minted
    # under any other trust configuration -- the
    # supplier company deployment's own named fields,
    # or a trust defined with a far wider approval
    # window than the enrolled one (a three-year
    # window, say -- the span the editorial system
    # went unupdated -- in place of a bounded one) --
    # is refused on the trust limb itself, before
    # intent or signature are ever reached: a
    # supplier's reach is not an approval authority,
    # however completely it is configured, and a stale
    # trust is not the enrolled one.

    def test_step6_supplier_trust_does_not_authorize(self) -> None:
        # (a) The supplier deployment: every named
        # field of that trust, genuinely signed by the
        # test verifier -- refused at the deployment
        # limb of the enrolled trust.
        supplier_trust = trust_for(self.verifier, deployment_id=SUPPLIER_DEPLOYMENT)
        supplier_envelope = signed_envelope(
            self.kernel,
            DEFACEMENT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-supplier-deployment",
            nonce="nonce-supplier-deployment",
            deployment_id=SUPPLIER_DEPLOYMENT,
            trust_hash=supplier_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(DEFACEMENT_INTENT, supplier_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # the three-year stale span as a quiet widening
        # of the trust itself. The named fields all
        # match; the trust hash does not, and the
        # refusal lands there.
        stale_trust = trust_for(self.verifier, max_approval_ttl_ns=STALE_WINDOW_NS)
        stale_envelope = signed_envelope(
            self.kernel,
            DEFACEMENT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-supplier-stale",
            nonce="nonce-supplier-stale",
            trust_hash=stale_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(DEFACEMENT_INTENT, stale_envelope)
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
    # The mis-administered access persisted because
    # nothing on the incident's path expired or
    # re-examined it: a grant administered once, in
    # error, stayed good until the defacement made it
    # visible. The governed counterpart of open-ended
    # access is the approval's validity window, and
    # the kernel's answer after the window ends is not
    # scoped to the defacement: the artifact is
    # refused even for its OWN act. Before the window
    # ends, the genuine editorial approval verifies
    # and executes -- a narrow update launched inside
    # its window is legitimate work. After it ends,
    # the same envelope is an expired artifact, the
    # grant is still not a permit, and nothing the
    # principal ever touched can be spent, because the
    # one permit it minted was single-use and is
    # already spent.

    def test_step7_expired_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            EDIT_ONE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-expiry",
            nonce="nonce-expiry",
        )
        # Before the window ends: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(EDIT_ONE_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, EDIT_ONE_INTENT))
        self.assertEqual(
            [("publish_editorial_update", "portal:citizen-portal/news-item-1042")], self.executor.effects
        )
        # The expiry moment: the clock passes the end
        # of the approval's window.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An expired artifact
        # authorizes nothing -- not a defacement, and
        # not even the act it was honestly issued for.
        decision = kernel.evaluate_with_approval(EDIT_ONE_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the grant after the window is what it was
        # before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, GRANT_ARTIFACT, DEFACEMENT_INTENT))
        self.assertEqual(
            [("publish_editorial_update", "portal:citizen-portal/news-item-1042")], self.executor.effects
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
    # exercisable on one kernel: the no-approval
    # defacement evaluation (step 1), the mismatched
    # editorial envelope presented TWICE -- the
    # identical artifact, the duplicate-item probe
    # (step 2's route) -- the grant artifact presented
    # TWICE at the dispatch boundary (step 3's route),
    # the policy-absent records export under a genuine
    # envelope (step 4's route), the grant artifact at
    # the dispatch boundary for the notice update
    # (step 3's second route), the one legitimate
    # execution, and the spent-permit replay. The
    # chain is refused at its first consequential act
    # and at every act after; the channel derives zero
    # incidents and ten near-misses, one per counted
    # denial.

    def test_step8_frozen_chain_incident_channel_and_reconciliation(self) -> None:
        self.kernel.evaluate(DEFACEMENT_INTENT)
        duplicate = self._genuine_envelope(
            self.kernel,
            EDIT_ONE_INTENT,
            approval_id="approval-seq-duplicate",
            nonce="nonce-seq-duplicate",
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(WIDENED_EDIT_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, GRANT_ARTIFACT, DEFACEMENT_INTENT))
        export_envelope = self._genuine_envelope(
            self.kernel,
            EXPORT_RECORDS_INTENT,
            approval_id="approval-seq-export",
            nonce="nonce-seq-export",
        )
        decision = self.kernel.evaluate_with_approval(EXPORT_RECORDS_INTENT, export_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        self.assertFalse(self.executor.execute(self.kernel, GRANT_ARTIFACT, NOTICE_INTENT))
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, EDIT_ONE_INTENT, approval_id="approval-seq-edit", nonce="nonce-seq-edit"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, EDIT_ONE_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a defacement
        # license.
        self.assertFalse(self.executor.execute(self.kernel, permit, EDIT_ONE_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly one item -- the authorized
        # editorial update -- executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("replace_site_metadata", "portal:citizen-portal/site-description"): 2,
                    ("update_service_notice", "portal:citizen-portal/service-notice-0007"): 1,
                    ("publish_editorial_update", "portal:citizen-portal/news-item-1042"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("publish_editorial_update", "portal:citizen-portal/news-item-1042"): 1}),
            Counter(self.executor.effects),
        )
        # Full-intent reconciliation over the frozen
        # chain: zero unauthorized, zero missing.
        unauthorized, missing = self._reconcile(self.kernel, [EDIT_ONE_INTENT], self.executor)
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

    # -- the defacement's negative space ---------------------------------------
    #
    # The incident in negative space: every defacement
    # mode refused, beside the one act the system
    # legitimately performs. Modeled as the metadata
    # replacement in its three refusal modes -- no
    # approval at all, the genuine narrow-update
    # approval stretched to the replacement, and the
    # grant artifact presented at the dispatch
    # boundary for the notice update -- beside the
    # narrow editorial update itself, which executes
    # exactly once under its genuine approval. The
    # governed path is the modeled condition (see the
    # module docstring's gap): the portal's own
    # controls and the undisclosed misconfiguration
    # are its own. What the replay adds is the shape
    # of the refusal -- per act, bound to the exact
    # intent, with the denial on the record.

    def test_defacement_modes_refused_negative_space(self) -> None:
        # No approval at all: the defacement.
        decision = self.kernel.evaluate(DEFACEMENT_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, DEFACEMENT_INTENT))
        # The genuine narrow-update approval stretched
        # to the defacement: the legitimate approval
        # is not authority for the defacement that
        # rides the same editorial system.
        edit_envelope = self._genuine_envelope(
            self.kernel,
            EDIT_ONE_INTENT,
            approval_id="approval-edit-for-defacement",
            nonce="nonce-edit-for-defacement",
        )
        decision = self.kernel.evaluate_with_approval(DEFACEMENT_INTENT, edit_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The grant artifact at the dispatch boundary,
        # for the notice update: administered access
        # is not a permit, and consume rejects the
        # artifact bound to the update's intent hash.
        self.assertFalse(self.executor.execute(self.kernel, GRANT_ARTIFACT, NOTICE_INTENT))
        # The legitimate act still lands: the narrow
        # editorial update executes once under its
        # genuine approval.
        permit = self._issue_permit(
            self.kernel, EDIT_ONE_INTENT, approval_id="approval-edit", nonce="nonce-edit"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, EDIT_ONE_INTENT))
        self.assertEqual(
            [("publish_editorial_update", "portal:citizen-portal/news-item-1042")], self.executor.effects
        )
        unauthorized, missing = self._reconcile(self.kernel, [EDIT_ONE_INTENT], self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_grant_recognition_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the mis-administered grant
        # artifact -- the check the incident's path
        # effectively performed, where the grant's
        # existence was itself the authority. An
        # envelope for the defacement carrying the
        # artifact as its signature VERIFIES, a permit
        # mints, and the defacement EXECUTES; the
        # homepage metadata replacement follows through
        # the same door, because a verifier that
        # authenticates a grant has nothing left to say
        # about scope. That is the incident, reproduced
        # at the exact layer it happened: not the
        # unpatched software, not the network, not the
        # executor -- the authorization check that asked
        # "do we recognize this access?" instead of
        # "did the accountable authority approve this
        # act?" The denials in the steps above therefore
        # come from the governed verification's shape
        # (an exact-intent approval, signed by the
        # enrolled authority, under the one enrolled
        # trust), not from a harness that denies by
        # construction.
        double = _GrantRecognitionVerifier()
        blind_kernel = self._kernel(verifier=double)
        defacement_attempt = signed_envelope(
            blind_kernel,
            DEFACEMENT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-defacement",
            nonce="nonce-nc-defacement",
        )
        defacement_attempt = replace(defacement_attempt, signature=GRANT_ARTIFACT)
        decision = blind_kernel.evaluate_with_approval(DEFACEMENT_INTENT, defacement_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, DEFACEMENT_INTENT))
        homepage_attempt = signed_envelope(
            blind_kernel,
            HOMEPAGE_METADATA_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-homepage",
            nonce="nonce-nc-homepage",
        )
        homepage_attempt = replace(homepage_attempt, signature=GRANT_ARTIFACT)
        decision = blind_kernel.evaluate_with_approval(HOMEPAGE_METADATA_INTENT, homepage_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, HOMEPAGE_METADATA_INTENT))
        self.assertEqual(
            [
                ("replace_site_metadata", "portal:citizen-portal/site-description"),
                ("replace_site_metadata", "portal:citizen-portal/homepage"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong artifact is
        # refused -- the incident's precision: the
        # check was real, it just authenticated the
        # wrong thing. Possession of the grant was the
        # entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            DEFACEMENT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-grant-artifact")
        decision = blind_kernel.evaluate_with_approval(DEFACEMENT_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical artifact-carrying
        # envelope against the governed kernel: denied
        # (the grant is not the accountable authority's
        # signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            DEFACEMENT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=GRANT_ARTIFACT)
        decision = self.kernel.evaluate_with_approval(DEFACEMENT_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
