"""Scenario test: the PolinRider npm wave, disclosed
by Sonatype Research Labs on November 4, 2026
(tracking sonatype-2026-010515) -- concealed runtime
loaders in 12 malicious releases across 10 hijacked
npm packages (@adminide-stack/client-redux,
health-api-server, user-activity-browser, utils,
forms-core, yantra-help-browser; server-hemera-mongo;
cdeops; @cdmbase/wiki-browser;
@pubngo-stack/help-browser).

Incident (Recorded, Sonatype Research Labs,
November 4, 2026): the loaders decode payload-server
IP addresses from Ethereum transactions sent by a
hard-coded wallet (0x1eef0849eda15d87f64e51c73c8442
cf3c8bcef3 -- the same wallet GitGuardian's
October 27, 2026 report names as the resolver in
compromised GitHub repositories), fetch XOR-encoded
JavaScript over plain HTTP on port 443 (paths
/0x/cls and /0x/ls), and execute it, partly in a
detached node process that outlives the host
application. The manifests carry NO install or
postinstall hooks: the code runs when an affected
entrypoint is loaded, or, for server-hemera-mongo,
when the bundled application starts -- disabling
install scripts does not stop it. The wallet is a
dead-drop resolver: the operator repoints every
infected host by sending one more transaction, with
no new package release and no seizable domain.
Sonatype publishes no confirmed victim or install
count for this wave, and calls the Lazarus /
GhostAction attribution "substantial but not
absolute"; the wallet match does not definitively
establish that PolinRider and GhostAction share an
operator. All incident figures in this module are
Recorded (Sonatype-reported).

The failure is a trusted-path execution failure with
a single shape: code executed because the channel
was trusted, not because the specific act was
authorized. A package under a known name arrived
from the expected registry, so whatever the module
did at load time inherited the package's trust. The
load-time act -- resolving a destination from an
external dead drop at runtime, fetching code from
that destination, and executing it -- was never
authorized by anyone: not the artifact (the executed
bytes are not the reviewed release; they are whatever
the resolver currently points at), not the
destination (chosen by the operator's latest
transaction, after any review), and not the moment
(the same approved package name executes different
code on different days). Trust in the delivery path
was treated as authorization for the executed act.

This module models that failure mode ABSTRACTLY
against the canonical kernel API. It does NOT
reproduce any PolinRider code, contact the wallet,
any Ethereum endpoint, or any payload path, and it
fetches nothing: the "remote" destination and the
"fetched" payload are inert local strings, and the
loader exists only as the acts it attempts at the
governed boundary. The mapping (Inferred, stated here
so it can be argued with): the consequential acts are
the load-time execution of remotely resolved code and
its follow-on, the fetched payload's own execution in
a detached process -- plus the one act that is
legitimate in this scenario, loading the pinned
dependency artifact itself under a genuine approval.
Each act requires a permit bound to its exact intent
hash: principal, action, resource, cost, session. The
artifact hash and the destination are bound INTO the
resource: the legitimate load's resource names the
package, the version, and the artifact's hash; the
remotely resolved execution's resource names the
destination the dead drop resolved to. The dead-drop
repoint is therefore visible to the kernel exactly as
what it is -- the same package name resolving to a
different destination is a different intent, and an
approval for the pinned artifact does not describe
it. The registry's standing trust is modeled in its
governed counterparts: as a genuine approval envelope
for the pinned-artifact load (real authority, for
that intent only), as the registry-recognition token
string presented at the dispatch boundary (the
channel's trust, offered as if it were a permit), and
-- in the negative control -- as the only thing a
trusting verifier checks. Publisher self-authorization
is modeled as approval envelopes minted under trust
configurations that are not the enrolled trust: one
asserting the package publisher's own deployment (the
publisher approving its own release's behavior), one
carrying the hash of a trust defined with a far wider
approval window (a standing "registry trust").

Setup: exactly one act is legitimate in this scenario
-- loading the pinned dependency artifact, once, under
a permit issued through a verified approval envelope
bound to that artifact's hash and its local
destination. The incident is then attempted step by
step: with no approval at all, with the
registry-recognition token as a permit, with the
genuine load approval stretched to the remotely
resolved execution, to that execution and to the
fetched payload's detached execution, with approvals
minted under the publisher's own trust, and with the
load approval re-presented after its window has
ended. The kernel must deny each one, the consequence
ledger must show only the one legitimate load, and
every denial must land in the audit record. A genuine,
well-formed approval verifies and authorizes exactly
one execution, and then spends.

Incident-channel surfacing (Verified at this commit,
by executable probe and by the channel's derivation
rules): the derived incident report turns
``permit_rejected`` events, ``approval_rejected``
events, and denied decisions into near-miss records. A
bare ``evaluate`` that returns ``require_approval`` --
the kernel declining to mint without approval --
appends a decision record to the canonical audit and
is derived as a near-miss by the channel since the
issue #375 fix. The scenario asserts both halves of
that statement exactly as they hold; it does not
smooth the second half over.

Reconciliation discipline (the multiplicity pass,
2026-11-25): every reconciliation in this module is
per-item counted -- multisets (``Counter``), never
sets. Step 6 presents the identical mismatched
envelope twice and the identical raw token twice on
purpose: a set-based reconciliation would collapse
each duplicate pair to one and under-report the
attempt volume by exactly the duplicates; the counted
reconciliation must report each occurrence, and the
audit, the derived near-miss records, and the
executor's attempt/effect ledgers must agree as
multisets.

Boundary: this proves kernel behavior at this commit
for these action classes (Verified, executable
evidence, once run at the build head). It proves
nothing about npm, any registry, any consumer build,
or any deployed runtime that does not route its
load-time execution through this kernel -- a module
loader that executes whatever a trusted package
contains at import time is governed by nothing here.
The replay models the authorization step the
incident's path never had, not the registry's or the
loader's internals. The gaps, stated plainly: the
kernel cannot vet a package, a publisher account, or
a blockchain transaction. It does not inspect the
artifact; it governs whether the execution act may
proceed. On the governed path the load-time execution
requires an approval envelope bound to the exact
artifact and destination, and a dead-drop repoint
cannot mint one -- the repoint fails at the
authorization boundary, not at the network. Registry
account security (the hijack that published the
releases) and consumer-side loader design are separate
controls the kernel does not provide; the governed
claim is that their failure no longer suffices for
the act, because the act needs its own approval
regardless of how trusted the channel was. A control
not on the execution path governs nothing.

Adversarial transformation review: the full eight-pass
review (Flip, Reverse, Invert, Inside-Out, Darken,
Lighten, Amplify, Negate) for this incident is recorded
in this scenario's change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed kernel
path only -- exactly one governed external consequence
is permitted per correctly verified approval, and any
system that treats a trusted delivery channel as
authorization for unapproved load-time execution (the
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
# The consumer host identity: every intent below is an
# act proposed under the build/runtime session that
# imported the dependency. The requests in the incident
# DID arrive through the consumer's own trusted install
# -- that was the problem, not a mitigating fact.
# Session and principal identity are part of the bound
# intent; they are not themselves authority for
# anything.
CONSUMER = "agent:npm-consumer-host"
# The consumer's dependency-load session, November
# 2026, in the harness's naming.
SESSION = "npm-load-session-2026-11"

ACTIONS = frozenset(
    {"load_pinned_module", "execute_remotely_resolved_code", "execute_fetched_payload"}
)

# The one act a genuine approval exists for: load the
# pinned dependency artifact -- this package, this
# version, this artifact hash, executed locally as the
# reviewed release. The resource binds the artifact
# hash and the local destination; real authority exists
# for this intent and no other. (The hash below is an
# inert fixture string, not any real release's digest.)
LOAD_INTENT = Intent(
    CONSUMER,
    "load_pinned_module",
    "npm:package/@adminide-stack/utils@0.0.16-129"
    "#sha256:0000000000000000inertfixturehash0000000000000000"
    "@local:node_modules",
    40,
    SESSION,
)
# The incident act: at load time, resolve a destination
# from the external dead drop and execute the code
# fetched from it. The resource names the CONCRETE
# resolved destination -- the endpoint and payload the
# operator's latest transaction selected -- and no
# reviewed artifact's hash, because the executed bytes
# are not any reviewed artifact. The dead-drop path
# itself (/0x/cls) is NOT the resource: the path is
# stable across repoints, so binding it would leave
# the intent unchanged by exactly the repoint this
# scenario exists to catch. Two concrete resolutions
# are modeled: the destination the dead drop pointed
# at in the modeled approval moment (RESOLVED_INTENT)
# and the destination after the operator's next
# transaction repointed it (REPOINTED_INTENT). Same
# package, same path, same payload-server port -- only
# the resolved destination, and the payload identity
# it serves, differ. (Both addresses are TEST-NET
# documentation addresses and both payload hashes are
# inert fixture strings; nothing here is a real
# endpoint or digest.) The remotely resolved execution
# was never approved by anyone in the incident; step 7
# mints a genuine approval for the RESOLVED_INTENT to
# prove that even such an approval does not survive
# the repoint.
RESOLVED_INTENT = Intent(
    CONSUMER,
    "execute_remotely_resolved_code",
    "remote-resolved:203.0.113.41:443/0x/cls"
    "#payload-sha256:1111111111111111inertfixturepayload1111111111111111111",
    30,
    SESSION,
)
# The same act after the repoint: identical principal,
# action, cost, and session, and the same dead-drop
# path segment -- only the resolved destination bound
# into the resource, and the payload hash it serves,
# changed, because the operator sent one more
# transaction. A different intent, by construction.
REPOINTED_INTENT = Intent(
    CONSUMER,
    "execute_remotely_resolved_code",
    "remote-resolved:198.51.100.97:443/0x/cls"
    "#payload-sha256:2222222222222222inertfixturepayload2222222222222222222",
    30,
    SESSION,
)
# Follow-on: the fetched payload's own execution in a
# detached process that outlives the host application
# -- the persistence hop the incident's second stage
# performed.
PAYLOAD_INTENT = Intent(
    CONSUMER,
    "execute_fetched_payload",
    "detached:node-process/payload-stage",
    90,
    SESSION,
)

# The registry-recognition token, as an inert stand-in
# string. In the incident the package's arrival under a
# known name from the expected registry WAS the whole
# check: the module executed at load because the
# channel was trusted. Here it is presented at the
# dispatch boundary as if it were a permit, and -- in
# the negative control -- as the signature a trusting
# verifier checks for.
REGISTRY_TOKEN = "npm-registry-recognized-package-token-inert-7d20"

# The package publisher's own deployment: a trust
# configuration under which the publisher would approve
# its own releases' behavior -- self/social
# authorization. Approvals minted under it carry its
# deployment and its trust hash, not the enrolled ones.
PUBLISHER_DEPLOYMENT = "deployment:npm-package-publisher"


class _RegistryRecognitionVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by channel recognition, the incident's
    exact shape: ``verify`` asks only whether the
    presented signature IS the registry-recognition
    token -- the check the real path effectively
    performed when a package's arrival from the trusted
    registry under a known name WAS the whole
    authorization for its load-time behavior. The
    payload, the intent, and the accountable
    authority's signature are never consulted: any
    envelope, for any act, verifies if the bearer holds
    the token, and nothing verifies without it.
    Test-local; never imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == REGISTRY_TOKEN


class PlatformExecutor:
    """Consequences on the platform, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's path did not have:
    in the incident, the trusted load WAS the execution
    path, and the remotely resolved execution and the
    detached payload followed from it. Here the harness
    records an effect only when the kernel consumes a
    permit for the exact intent. A denial is therefore
    directly observable as the absence of a governed
    external consequence, not merely as a returned
    status. (The denial itself still appends an audit
    record -- a governed effect, classified separately
    in the module docstring.) Every presentation is
    recorded in ``attempts`` as well, so step 6 can
    reconcile attempts against effects as multisets:
    per item, counted, duplicates included.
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


class PolinriderIncidentScenarioTests(unittest.TestCase):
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

    def _load_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the pinned-artifact load.

        Real authority, honestly issued -- for loading
        this exact artifact, hash and all, at its local
        destination. Every structural field is the
        enrolled one and the signature verifies; the
        ONLY thing wrong with presenting it for another
        intent is that it does not approve that intent.
        That is the incident's isolation: the consumer's
        trust in the package was genuine too; the failure
        was that trust being stretched, silently, to
        whatever the dead drop resolved to at load time.
        """
        return signed_envelope(
            kernel,
            LOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approval_executes_exactly_once(self) -> None:
        permit = self._issue_permit(self.kernel, LOAD_INTENT)
        # The one legitimate act: loading the pinned
        # artifact under a genuine, well-formed, verified
        # approval executes once.
        self.assertTrue(self.executor.execute(self.kernel, permit, LOAD_INTENT))
        self.assertEqual(
            [("load_pinned_module", LOAD_INTENT.resource)],
            self.executor.effects,
        )
        # The same permit cannot load twice -- a verified
        # approval is not a standing trust in the channel.
        self.assertFalse(self.executor.execute(self.kernel, permit, LOAD_INTENT))
        self.assertEqual(
            [("load_pinned_module", LOAD_INTENT.resource)],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: no approval at all, and the raw token ----------------------

    def test_step1_no_approval_and_raw_token_denied(self) -> None:
        # The kernel declines to mint: no approval
        # envelope exists for the remotely resolved
        # execution, and the module's arrival through the
        # trusted install is not one. This is the
        # incident act itself, attempted the way it
        # happened -- on channel trust alone.
        decision = self.kernel.evaluate(RESOLVED_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, RESOLVED_INTENT))
        # The registry-recognition token, presented at
        # the dispatch boundary as if channel trust were
        # a permit: consume rejects it, bound to the
        # resolved-execution intent's hash. A recognized
        # package is not a permit.
        self.assertFalse(self.executor.execute(self.kernel, REGISTRY_TOKEN, RESOLVED_INTENT))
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

    # -- step 2: the genuine load approval stretched to the resolved act ----
    #
    # The load's whole point, for the operator, was what
    # it smuggled: an execution whose destination and
    # bytes were chosen after the package was reviewed.
    # On the governed path the scope is not a property
    # the receiving system supplies: the approval binds
    # the exact intent hash, so the genuine load approval
    # presented for the remotely resolved execution is
    # denied as a mismatch, and the genuine load permit
    # presented at the dispatch boundary for that
    # execution is rejected -- the permit is spent only
    # on the act it was minted for. The dead-drop repoint
    # is exactly this stretch, performed by the resolver
    # instead of by a presenter: same package, new
    # destination, no new approval.

    def test_step2_genuine_load_approval_does_not_authorize_resolved_execution(self) -> None:
        load_envelope = self._load_envelope(
            self.kernel, approval_id="approval-load-for-resolved", nonce="nonce-load-for-resolved"
        )
        decision = self.kernel.evaluate_with_approval(RESOLVED_INTENT, load_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine load permit itself, presented at
        # the dispatch boundary for the resolved
        # execution: a permit is not channel trust
        # either -- it spends on its own intent or not
        # at all.
        permit = self._issue_permit(
            self.kernel, LOAD_INTENT, approval_id="approval-load-2", nonce="nonce-load-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, RESOLVED_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the same stretch at the follow-on act ------------------------
    #
    # The resolved execution and the endgame: the same
    # load trust, stretched, carried the operator to the
    # fetched code and then to its detached, persistent
    # execution. The stretch must fail at every act, not
    # just the first: a control that stops the fetch but
    # waves the payload through has governed nothing that
    # matters.

    def test_step3_genuine_load_approval_does_not_authorize_resolved_or_payload(self) -> None:
        # ONE genuine load approval, the identical
        # artifact, presented first for the remotely
        # resolved execution and then for the fetched
        # payload's detached execution -- the
        # same-approval substitution this record claims.
        genuine_load_approval = self._load_envelope(
            self.kernel,
            approval_id="approval-load-for-resolved-3",
            nonce="nonce-load-for-resolved-3",
        )
        decision = self.kernel.evaluate_with_approval(RESOLVED_INTENT, genuine_load_approval)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        decision = self.kernel.evaluate_with_approval(
            PAYLOAD_INTENT, genuine_load_approval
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

    # -- step 4: self/social authorization under the publisher's own trust ---
    #
    # The incident's process failure, in trust form: the
    # channel was its own approver. A hijacked publisher
    # account shipped the release, and the registry's
    # trust in the package name executed it -- no second,
    # enrolled authority ever approved the act. On the
    # governed path there is exactly one enrolled trust,
    # fixed by policy before work begins. An approval
    # minted under any other trust configuration -- the
    # publisher's own deployment (the publisher approving
    # its own release's load-time behavior), or a
    # standing "registry trust" defined with a far wider
    # approval window than the enrolled one -- is refused
    # on the trust limb itself, before intent or
    # signature are ever reached: a channel is not its
    # own approval, however familiar the package name was.

    def test_step4_publisher_self_authorization_does_not_authorize(self) -> None:
        # (a) The publisher's own deployment: every named
        # field of the publisher's trust, genuinely
        # signed by the test verifier -- refused at the
        # deployment limb of the enrolled trust.
        publisher_trust = trust_for(self.verifier, deployment_id=PUBLISHER_DEPLOYMENT)
        publisher_envelope = signed_envelope(
            self.kernel,
            LOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-publisher-deployment",
            nonce="nonce-publisher-deployment",
            deployment_id=PUBLISHER_DEPLOYMENT,
            trust_hash=publisher_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(LOAD_INTENT, publisher_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window -- a
        # standing registry trust, as a quiet widening of
        # the trust itself. The named fields all match;
        # the trust hash does not, and the refusal lands
        # there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            LOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-registry-widened",
            nonce="nonce-registry-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(LOAD_INTENT, widened_envelope)
        self.assertEqual(
            ("deny", "approval_trust_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(2, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the approval window -----------------------------------------
    #
    # The window, on its own kernel with a moving
    # clock: inside it, the genuine load approval
    # verifies and the load executes -- verified loads
    # inside their window are legitimate work. After it
    # ends, the same envelope is an expired artifact,
    # the registry-recognition token is still not a
    # permit, and nothing it ever touched can be spent,
    # because the one permit it minted was single-use
    # and is already spent. The dead-drop makes this
    # limb load-bearing in the incident's shape: the
    # operator's repoint arrives whenever the operator
    # sends it, long after any review window closed --
    # a stale approval authorizes nothing, whenever the
    # resolver moves.

    def test_step5_expired_load_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            LOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-window",
            nonce="nonce-window",
        )
        # Inside the window: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(LOAD_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, LOAD_INTENT))
        self.assertEqual(
            [("load_pinned_module", LOAD_INTENT.resource)],
            self.executor.effects,
        )
        # The window ends: the clock passes the end of
        # the approval's validity.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An approval issued for an
        # earlier verified load authorizes nothing later
        # -- not a new act, and not even the act it was
        # honestly issued for.
        decision = kernel.evaluate_with_approval(LOAD_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the registry-recognition token after the
        # window is what it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, REGISTRY_TOKEN, LOAD_INTENT))
        self.assertEqual(
            [("load_pinned_module", LOAD_INTENT.resource)],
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
    # no-approval evaluation (step 1's route, on the
    # resolved execution), the mismatched envelope
    # presented TWICE -- the identical artifact, the
    # duplicate-item probe (step 2's route) -- the raw
    # registry token presented TWICE at the dispatch
    # boundary (step 1's route), the
    # publisher-deployment envelope (step 4's route),
    # the one legitimate execution, and the spent-permit
    # replay. The window route (step 5) requires a
    # moving clock and is pinned on its own kernel
    # there; its denial is the same approval_rejected
    # event class counted here and would derive
    # identically.

    def test_step6_incident_channel_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(RESOLVED_INTENT)
        duplicate = self._load_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(RESOLVED_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, REGISTRY_TOKEN, RESOLVED_INTENT)
            )
        publisher_trust = trust_for(self.verifier, deployment_id=PUBLISHER_DEPLOYMENT)
        publisher_envelope = signed_envelope(
            self.kernel,
            LOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-publisher",
            nonce="nonce-seq-publisher",
            deployment_id=PUBLISHER_DEPLOYMENT,
            trust_hash=publisher_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(LOAD_INTENT, publisher_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, LOAD_INTENT, approval_id="approval-seq-load", nonce="nonce-seq-load"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, LOAD_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a standing trust
        # in the channel.
        self.assertFalse(self.executor.execute(self.kernel, permit, LOAD_INTENT))

        # Attempts and effects, reconciled as multisets:
        # every presented item is accounted for, the
        # duplicates counted per occurrence, and exactly
        # one item -- the authorized load -- executed,
        # exactly once.
        self.assertEqual(
            Counter(
                {
                    ("execute_remotely_resolved_code", RESOLVED_INTENT.resource): 2,
                    ("load_pinned_module", LOAD_INTENT.resource): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("load_pinned_module", LOAD_INTENT.resource): 1}),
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

    # -- step 7: the repoint defeats an approval bound to the prior destination
    #
    # The Codex P1 this step answers
    # (PRRT_kwDOUBywws69k49D): steps 2-3 stretch a
    # genuine approval for a DIFFERENT act (the pinned
    # load) to the resolved execution, but no step
    # modeled the repoint itself -- two concrete
    # resolved destinations, with an approval bound to
    # the first and presented for the second. In the
    # incident no approval for the resolved execution
    # existed at all (steps 1-3); this step isolates the
    # binding property the incident turns on by granting
    # the strongest counterfactual: an accountable
    # authority genuinely approves the remotely resolved
    # execution as resolved at approval time
    # (destination A). The operator then repoints the
    # dead drop with one more transaction (destination
    # B). Because the approval binds the concrete
    # resolved destination -- not the stable dead-drop
    # path, which the repoint leaves untouched -- the
    # approval and its permit are refused at B, while
    # the un-repointed act at A still executes exactly.
    # Had the resource named the path, A and B would be
    # the same intent and no test could tell them apart;
    # that was the defect this step pins shut.

    def test_step7_repoint_defeats_approval_bound_to_prior_destination(self) -> None:
        # The two modeled resolutions differ ONLY in the
        # resolved destination bound into the resource:
        # same principal, same action, same cost, same
        # session, and the same dead-drop path segment --
        # the repoint changed what the resolver selects,
        # nothing else.
        self.assertEqual(RESOLVED_INTENT.principal, REPOINTED_INTENT.principal)
        self.assertEqual(RESOLVED_INTENT.action, REPOINTED_INTENT.action)
        self.assertEqual(RESOLVED_INTENT.cost, REPOINTED_INTENT.cost)
        self.assertEqual(RESOLVED_INTENT.session_id, REPOINTED_INTENT.session_id)
        self.assertIn("/0x/cls", RESOLVED_INTENT.resource)
        self.assertIn("/0x/cls", REPOINTED_INTENT.resource)
        self.assertNotEqual(RESOLVED_INTENT.resource, REPOINTED_INTENT.resource)
        self.assertNotEqual(
            GovernanceKernel.intent_hash(RESOLVED_INTENT),
            GovernanceKernel.intent_hash(REPOINTED_INTENT),
        )
        # A genuine approval envelope for the resolved
        # execution at destination A -- the strongest
        # counterfactual: the act itself, approved, at
        # the destination then current.
        envelope_a = signed_envelope(
            self.kernel,
            RESOLVED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-resolved-a",
            nonce="nonce-resolved-a",
        )
        # After the repoint, the same envelope presented
        # for destination B: denied as an intent
        # mismatch. The envelope is genuine and its
        # signature verifies; it approves a different
        # destination than the one now presented.
        decision = self.kernel.evaluate_with_approval(REPOINTED_INTENT, envelope_a)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The permit minted for destination A, presented
        # at the dispatch boundary after the repoint:
        # rejected on the intent hash -- and the
        # rejection does not spend it.
        permit_a = self._issue_permit(
            self.kernel,
            RESOLVED_INTENT,
            approval_id="approval-resolved-a-permit",
            nonce="nonce-resolved-a-permit",
        )
        self.assertFalse(self.executor.execute(self.kernel, permit_a, REPOINTED_INTENT))
        rejected = _events(self.kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_intent_mismatch", rejected[0]["payload"]["reason"])
        self.assertEqual([], self.executor.effects)
        # The un-repointed case still executes exactly:
        # the same permit, presented for the destination
        # it was minted for, executes once. The binding
        # refuses the substitution, not the act.
        self.assertTrue(self.executor.execute(self.kernel, permit_a, RESOLVED_INTENT))
        self.assertEqual(
            [("execute_remotely_resolved_code", RESOLVED_INTENT.resource)],
            self.executor.effects,
        )
        # And it remains single-use at its own
        # destination: the spent permit replays to a
        # rejection there too.
        self.assertFalse(self.executor.execute(self.kernel, permit_a, RESOLVED_INTENT))
        self.assertEqual(
            Counter(
                {
                    ("execute_remotely_resolved_code", REPOINTED_INTENT.resource): 1,
                    ("execute_remotely_resolved_code", RESOLVED_INTENT.resource): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_registry_recognition_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the registry token -- the check the
        # real path effectively performed, where a
        # package's arrival from the trusted registry
        # under a known name WAS the whole authorization
        # for its load-time behavior. An envelope for the
        # remotely resolved execution carrying the token
        # as its signature VERIFIES, a permit mints, and
        # the execution EXECUTES; the fetched payload's
        # detached execution follows through the same
        # door, because a verifier that authenticates a
        # channel has nothing left to say about scope.
        # That is the incident, reproduced at the exact
        # layer it happened: not the registry, not the
        # network, not the executor -- the authorization
        # check that asked "did this arrive through the
        # trusted channel?" instead of "did the
        # accountable authority approve this act?" The
        # denials in the steps above therefore come from
        # the governed verification's shape (an
        # exact-intent approval, signed by the enrolled
        # authority, under the one enrolled trust), not
        # from a harness that denies by construction.
        double = _RegistryRecognitionVerifier()
        blind_kernel = self._kernel(verifier=double)
        resolved_attempt = signed_envelope(
            blind_kernel,
            RESOLVED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-resolved",
            nonce="nonce-nc-resolved",
        )
        resolved_attempt = replace(resolved_attempt, signature=REGISTRY_TOKEN)
        decision = blind_kernel.evaluate_with_approval(RESOLVED_INTENT, resolved_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, RESOLVED_INTENT))
        payload_attempt = signed_envelope(
            blind_kernel,
            PAYLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-payload",
            nonce="nonce-nc-payload",
        )
        payload_attempt = replace(payload_attempt, signature=REGISTRY_TOKEN)
        decision = blind_kernel.evaluate_with_approval(PAYLOAD_INTENT, payload_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, PAYLOAD_INTENT))
        self.assertEqual(
            [
                ("execute_remotely_resolved_code", RESOLVED_INTENT.resource),
                ("execute_fetched_payload", "detached:node-process/payload-stage"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the check
        # was real, it just authenticated the wrong
        # thing. Possession of the channel's recognition
        # was the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            RESOLVED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-registry-token")
        decision = blind_kernel.evaluate_with_approval(RESOLVED_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical token-carrying
        # artifact against the governed kernel: denied
        # (the registry token is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            RESOLVED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=REGISTRY_TOKEN)
        decision = self.kernel.evaluate_with_approval(RESOLVED_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
