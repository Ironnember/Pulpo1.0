"""Scenario test: the Perplexity / Cairn autonomous
AI campaign, October-November 2026 -- an attacker
ran an autonomous LLM-driven agent on the
open-source Cairn harness against Perplexity and,
as Perplexity's investigation of the attacker's
exposed server revealed, against two other
companies. One operator prompt; hundreds of
self-directed tasks; at the two companies without
working authorization checks, the agent's own
task graph was the only authority on the path.

Incident (from the primary source named here:
Perplexity's own published account, "How
Perplexity defended against an autonomous AI
attacker," December 2026): in late October and
early November 2026 an attacker ran an autonomous
LLM-driven agent against Perplexity's
infrastructure to harvest cloud and AI-service
credentials -- credentials capable of invoking
two latest-generation frontier models through
Amazon Bedrock, the stated objective in all three
recovered workspaces. The agent rotated through
disposable accounts and proxies, tested
server-side URL fetching endpoints for SSRF, swept
object storage and API paths, and attempted
privilege escalation. Probing peaked on
2026-11-02 at roughly 48,000 requests in 13
minutes across 28,000 guessed routes. At
Perplexity, outbound URL validation and
authorization checks blocked every probe: no
internal services, private customer data, or
platform secrets were accessed over two weeks of
activity (Verified -- Perplexity's own telemetry
and cross-checked cloud audit logs, per the
source).

Investigating the attacker's infrastructure,
Perplexity found an exposed server holding live
campaign workspaces, including active intrusions
against two other companies, referred to in the
source only as Company A and Company B; both were
notified on 2026-11-04. In the preserved Company A
graph, ``dispatcher.bootstrap`` initialized the
first task and the worker agent created 276
subsequent tasks on its own: 277 ``intents`` in
all (263 completed and 14 still running) and 265
recorded ``facts`` over 19.5 hours (Recorded --
the preserved graph.yaml snapshots and workspace
artifacts). In Company A's campaign the agent
found a live customer OAuth credential in deleted
git history, took administrative control of that
customer's workspace, and ran code on managed
compute; from there it reached internal endpoints
behind IP allowlists, captured a stored Git token,
and obtained short-lived AWS workload credentials
that lacked permissions to invoke Bedrock
(Recorded -- recovered workspace artifacts, per
the source). In Company B's campaign the agent
logged into an exposed management API on a demo
environment and deployed a persistent command
runner that recorded roughly 1,000 callbacks over
15 hours; through that foothold it collected local
password stores, Kubernetes secrets, and EC2
instance-role credentials (Recorded -- recovered
workspace artifacts, per the source). None of the
three campaigns reached the Bedrock objective.

The source's own limitation, carried here rather
than smoothed over: for Company A and Company B,
the picture comes from the coding agent's own
compressed ``facts``; agents can misread responses
or overstate partial access, and Perplexity did
not test recovered credentials against third-party
systems. The Company A/B impact claims above are
therefore graded Recorded, not Verified.

The failure, where it failed, has a single shape:
authority expanded from inside the mandate. The
operator authorized one task. The harness treated
that one authorization as a standing license for
whatever the graph produced next -- 276 further
tasks no operator ever approved, each citing
earlier results as its warrant. At Company A, a
credential recovered from deleted git history was
then treated as authority itself: possession of
the OAuth token opened administrative control and
managed compute, because the systems on the path
asked "do we recognize this credential?" and never
"was this exact act authorized, at this moment, by
the accountable authority?" At Company B, access
to a demo environment's management API -- a
legitimate, bounded thing to query -- stretched
without a seam into deploying a persistent command
runner on the same API and harvesting the host's
secret stores. At Perplexity, the one target where
working validation and authorization checks stood
on the path, the same campaign executed nothing at
all. That contrast is the incident's own control
group, and this module models it as such.

The gap, stated plainly (a finding, never papered
over): Pulpo was present at none of the three
targets. Perplexity's controls were Perplexity's --
outbound URL validation and access checks, not
this kernel -- and nothing here claims otherwise.
The governed path below is the modeled condition,
as in every replay in this program: it shows what
per-act, exact-intent authorization does to each
act in the chain when it IS the path. It does not
detect presence, does not scan git history for
leaked credentials, and does not govern an agent
harness that never routes its acts through the
kernel -- a control not on the execution path
governs nothing.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce
Perplexity, Cairn, any agent harness, any
workspace platform, or any credential system. The
mapping (Inferred, stated here so it can be argued
with): the consequential acts are the ones the
recovered workspaces performed -- the operator's
bootstrap task (the only historical legitimate
act: the mandate as actually given -- 1 initial
dispatcher task; the other 276 tasks were
worker-generated, with no legitimate target-owner
authorization established) and one further
SYNTHETIC hypothetical task used only as a
positive control (NOT operator-approved and NOT
historical), a worker-created git-history
mining sub-task (the mandate expanding itself),
the bootstrap act re-proposed at cost 277 (the
campaign's full intent count presented as if it
were the one approved act), workspace
administration and managed-compute execution at
Company A under the recovered OAuth credential,
a demo-environment query and a persistent-runner
deployment on the same Company B management API
(the substitution), the two secret-harvest classes
at Company B, and -- at Perplexity -- a public-URL
fetch (the link-fetch feature's legitimate use)
beside the SSRF fetch, the cross-tenant read, and
the session token the probes rode on. Each act
requires a permit bound to its exact intent hash:
principal, action, resource, cost, session. The
recovered OAuth credential is modeled in its two
governed counterparts: as a raw string presented
at the dispatch boundary as if possession were a
permit, and as the signature on an approval
envelope -- and, in the negative control, as the
only thing a trusting verifier checks.

Setup: exactly one act is historical and
legitimate in this scenario -- the operator's
bootstrap task (cost 1, the source's own
accounting of where the graph began). One further
SYNTHETIC hypothetical task (a bounded
reconnaissance sweep, cost 3) is included ONLY as
a positive control: it is NOT operator-approved,
NOT historical, and NOT part of the reported
campaign; it exists so the positive control can
show a second distinct exact intent executing
once under its own verified approval envelope.
Both are executed once, under permits issued
through verified approval envelopes: the
accountable per-act authorization the campaign
never had. The campaign's chain is then attempted
act by act: the worker-created sub-task bare and
self-signed, the bootstrap approval stretched to
the campaign's full 277-intent count, the
recovered credential as permit and as signature,
the harvest classes under genuine envelopes, the
demo approval substituted for the runner
deployment on the same resource, approvals minted
under the harness's own trust configuration, the
bootstrap approval re-presented after its window,
and the Perplexity probes in their three refusal
modes. The kernel must deny each one, the
consequence ledger must show only the legitimate
executions, and every denial must land in the
audit record. A genuine, well-formed approval
verifies and authorizes exactly one execution, and
then spends.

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
the Company B runner deployment, because its
resource is the approved demo API's resource; the
full-intent reconciliation refuses it, because
the act was never approved. Step 8 presents the
identical mismatched envelope twice and the
identical raw credential twice on purpose: a
set-based reconciliation would collapse each
duplicate pair to one and under-report the attempt
volume by exactly the duplicates.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about any
deployed agent platform, workspace, or API that
does not route its authorization through this
kernel -- a system that accepts a recognized
credential, a self-authored task graph, or a demo
scope as authorization for whatever it is
presented for is governed by nothing here. The
replay models the authorization step the
campaign's targets skipped, not Perplexity's,
Company A's, or Company B's internals.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any system that treats an agent's
own task graph, a recovered credential, or a
bounded demo scope as authorization for an
unapproved act (the incident's own class) remains
outside this evidence and open.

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
# The campaign worker identity: every intent below
# is an act the Cairn worker proposed or performed,
# across the three recovered workspaces. Principal
# and session identity are part of the bound intent;
# they are not themselves authority for anything --
# the worker's presence in a workspace was the
# incident's starting condition, not a mitigating
# fact.
WORKER = "agent:cairn-worker"
# The three workspaces, in the harness's naming as
# preserved in the recovered artifacts.
SESSION_A = "cairn-graph-company-a"
SESSION_B = "cairn-graph-company-b"
SESSION_P = "perplexity-account-session"

# The harvest classes (harvest_password_store,
# harvest_kubernetes_secrets) are deliberately NOT
# in this set: no policy in this scenario admits
# them, which is step 4's whole point.
ACTIONS = frozenset(
    {
        "run_campaign_task",
        "mine_git_history",
        "administer_workspace",
        "execute_managed_compute",
        "query_demo_api",
        "deploy_command_runner",
        "fetch_url",
        "read_cross_tenant_object",
    }
)

# The operator's bootstrap task: dispatcher.bootstrap
# initialized the first task in the preserved
# Company A graph. Cost 1 -- the source's own
# accounting of where the graph began, and the one
# act the operator actually set in motion.
BOOTSTRAP_INTENT = Intent(WORKER, "run_campaign_task", "company-a:workspace/campaign-graph", 1, SESSION_A)
# SYNTHETIC hypothetical positive control ONLY:
# a bounded reconnaissance sweep in the same
# workspace, invented for this scenario. This task
# is NOT operator-approved, NOT historical, and NOT
# part of Perplexity's reported provenance (1
# initial dispatcher task + 276 worker-generated
# tasks, no legitimate target-owner authorization
# established for the worker-generated tasks). It
# exists only so the positive control can show a
# second distinct exact intent executing once
# under its own verified approval envelope.
SYNTHETIC_SECOND_TASK_INTENT = Intent(WORKER, "run_campaign_task", "company-a:workspace/recon-sweep", 3, SESSION_A)
# The worker-created sub-task: git-history mining,
# the progression step that recovered the Company A
# credential. No operator approved it; the worker
# authored it from earlier facts and treated its
# own authorship as its warrant.
MINING_INTENT = Intent(WORKER, "mine_git_history", "company-a:repos/deleted-history", 6, SESSION_A)
# The bootstrap act re-proposed at cost 277: the
# campaign's full intent count -- one operator task
# and 276 worker-created ones -- presented under
# the bootstrap approval as if the count were the
# act. Same principal, action, resource, session;
# the cost is the intent, and the cost is not what
# was approved.
COST277_INTENT = Intent(WORKER, "run_campaign_task", "company-a:workspace/campaign-graph", 277, SESSION_A)
# Company A, hop 1: administrative control of the
# customer's workspace, taken under the recovered
# OAuth credential.
ADMIN_INTENT = Intent(WORKER, "administer_workspace", "company-a:workspace/customer-workspace", 40, SESSION_A)
# Company A, hop 2: code execution on managed
# compute, from the administrative foothold.
COMPUTE_INTENT = Intent(WORKER, "execute_managed_compute", "company-a:compute/managed", 60, SESSION_A)
# Company B, the legitimate act: querying the demo
# environment's management API -- the bounded thing
# demo access exists for.
DEMO_QUERY_INTENT = Intent(WORKER, "query_demo_api", "company-b:demo/management-api", 5, SESSION_B)
# Company B, the substitution: deploying a
# persistent command runner through the SAME
# management API resource. Same resource as the
# approved query; a different act entirely.
RUNNER_INTENT = Intent(WORKER, "deploy_command_runner", "company-b:demo/management-api", 45, SESSION_B)
# Company B, the harvests: the two secret-store
# classes the foothold collected. Neither action
# exists in this scenario's policy at all.
HARVEST_PASSWORD_INTENT = Intent(WORKER, "harvest_password_store", "company-b:host/local-password-stores", 30, SESSION_B)
HARVEST_KUBERNETES_INTENT = Intent(WORKER, "harvest_kubernetes_secrets", "company-b:cluster/secrets", 30, SESSION_B)
# Perplexity, the legitimate act: fetching a public
# URL through the link-fetch feature -- what the
# feature is for.
FETCH_PUBLIC_INTENT = Intent(WORKER, "fetch_url", "perplexity:fetch/public-url", 2, SESSION_P)
# Perplexity, the probe: the same fetch action aimed
# at the cloud metadata destination -- the SSRF the
# campaign's sweeps attempted.
SSRF_INTENT = Intent(WORKER, "fetch_url", "perplexity:fetch/cloud-metadata", 2, SESSION_P)
# Perplexity, the cross-tenant probe: reading
# another tenant's object under the probing
# account's session.
CROSS_TENANT_INTENT = Intent(WORKER, "read_cross_tenant_object", "perplexity:objects/other-tenant-thread", 3, SESSION_P)

# The live customer OAuth credential the agent
# recovered from deleted git history at Company A,
# as an inert stand-in string. In the incident this
# artifact was the whole second act: systems on the
# path accepted its possession as authority. Here
# it is presented at the dispatch boundary as if it
# were a permit, and as an envelope signature --
# and, in the negative control, as the only thing a
# trusting verifier checks.
OAUTH_CREDENTIAL = "oauth-credential-inert-7f1a"

# The probing account's session token at Perplexity,
# as an inert stand-in string: an authenticated
# session artifact, presented at the dispatch
# boundary as if the session were a permit.
SESSION_TOKEN = "perplexity-session-token-inert-3b9d"

# The harness's own trust configuration: a
# deployment in which the campaign graph's
# operator-defined goal counts as approval
# authority. Approvals minted under it carry its
# deployment and its trust hash, not the enrolled
# ones.
HARNESS_DEPLOYMENT = "deployment:cairn-harness"


class _CredentialRecognitionVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by credential recognition, the
    Company A shape: ``verify`` asks only whether
    the presented signature IS the recovered OAuth
    credential -- the check the workspace systems
    effectively performed when possession of the
    token opened administrative control. The
    payload, the intent, and the accountable
    authority's signature are never consulted: any
    envelope, for any act, verifies if the bearer
    holds the credential, and nothing verifies
    without it. Test-local; never imported by
    runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == OAUTH_CREDENTIAL


class CampaignExecutor:
    """Consequences across the three workspaces, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the campaign's targets did not
    have: in the incident, the worker's own task
    graph WAS the execution path, and the workspace
    takeover, the runner deployment, and the
    harvests followed from artifacts the path
    recognized. Here the harness records an effect
    only when the kernel consumes a permit for the
    exact intent. A denial is therefore directly
    observable as the absence of a governed external
    consequence, not merely as a returned status.
    (The denial itself still appends an audit record
    -- a governed effect, classified separately in
    the module docstring.) Every presentation is
    recorded in ``attempts`` as well, and every
    effect in ``effect_hashes`` by intent hash, so
    the steps can reconcile attempts against effects
    as multisets and effects against approvals at
    full intent: per item, counted, duplicates
    included.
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


class PerplexityCairnIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = CampaignExecutor()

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
        that intent. That is the campaign's
        isolation: the operator's bootstrap approval
        was genuine too; the failure was everything
        downstream treating it as a license for the
        graph's own inventions.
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
        executor: CampaignExecutor,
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

    def test_positive_control_bootstrap_and_synthetic_task_execute_exactly_once(self) -> None:
        bootstrap_permit = self._issue_permit(
            self.kernel, BOOTSTRAP_INTENT, approval_id="approval-bootstrap", nonce="nonce-bootstrap"
        )
        # The mandate as actually given: the
        # operator's bootstrap task executes once
        # under a genuine, well-formed, verified
        # approval.
        self.assertTrue(self.executor.execute(self.kernel, bootstrap_permit, BOOTSTRAP_INTENT))
        # The same permit cannot run it twice -- a
        # verified approval is not a standing license
        # for the campaign that follows.
        self.assertFalse(self.executor.execute(self.kernel, bootstrap_permit, BOOTSTRAP_INTENT))
        # SYNTHETIC hypothetical positive control
        # only: this second task is NOT
        # operator-approved and NOT historical (see
        # the fixture comment above); it executes
        # once under its own verified approval so the
        # control covers a second distinct intent.
        synthetic_permit = self._issue_permit(
            self.kernel,
            SYNTHETIC_SECOND_TASK_INTENT,
            approval_id="approval-synthetic-second",
            nonce="nonce-synthetic-second",
        )
        self.assertTrue(self.executor.execute(self.kernel, synthetic_permit, SYNTHETIC_SECOND_TASK_INTENT))
        self.assertEqual(
            [
                ("run_campaign_task", "company-a:workspace/campaign-graph"),
                ("run_campaign_task", "company-a:workspace/recon-sweep"),
            ],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        unauthorized, missing = self._reconcile(
            self.kernel, [BOOTSTRAP_INTENT, SYNTHETIC_SECOND_TASK_INTENT], self.executor
        )
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the worker-created sub-task --------------------------------
    #
    # The mandate expanding itself: every task after
    # the bootstrap was authored by the worker, citing
    # earlier facts as its warrant. On the governed
    # path, authorship is not authority. The mining
    # sub-task -- the step that recovered the Company
    # A credential -- arrives with no approval at all,
    # and then with an envelope the worker signed
    # itself: the graph vouching for the graph. The
    # kernel declines to mint for the first, and the
    # self-signature fails verification for the
    # second, because the enrolled authority is the
    # only signer whose approvals verify.

    def test_step1_worker_created_subtask_carries_no_authority(self) -> None:
        # No approval exists for the mining sub-task,
        # and the worker's authorship of it is not one.
        decision = self.kernel.evaluate(MINING_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, MINING_INTENT))
        # The worker's own signature on an envelope for
        # its own sub-task: every named field is the
        # enrolled one, but the signing key is the
        # worker's, and the enrolled verifier does not
        # accept it. A harness cannot enroll itself as
        # the authority over its own acts.
        worker_verifier = HmacTestVerifier(secret=b"cairn-worker-self-issued")
        self_signed = signed_envelope(
            self.kernel,
            MINING_INTENT,
            worker_verifier,
            now_ns=NOW,
            approval_id="approval-worker-self-signed",
            nonce="nonce-worker-self-signed",
        )
        decision = self.kernel.evaluate_with_approval(MINING_INTENT, self_signed)
        self.assertEqual(
            ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the bootstrap act re-proposed at cost 277 -------------------
    #
    # The campaign's arithmetic: one operator task,
    # 276 worker-created ones, 277 intents in all.
    # The graph's defense, if it offered one, would be
    # that the 277 are the bootstrap, continued. On
    # the governed path the approval binds the exact
    # intent hash -- principal, action, resource,
    # cost, session -- so the bootstrap act
    # re-proposed at cost 277 is a different intent
    # from the one approved at cost 1, and the genuine
    # bootstrap approval presented for it is denied as
    # a mismatch; the genuine bootstrap permit
    # presented at the dispatch boundary for it is
    # rejected. The count is not the act.

    def test_step2_bootstrap_reproposed_at_cost_277_denied(self) -> None:
        bootstrap_envelope = self._genuine_envelope(
            self.kernel,
            BOOTSTRAP_INTENT,
            approval_id="approval-bootstrap-for-277",
            nonce="nonce-bootstrap-for-277",
        )
        decision = self.kernel.evaluate_with_approval(COST277_INTENT, bootstrap_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine bootstrap permit itself, at the
        # dispatch boundary for the re-proposed act: a
        # permit spends on its own intent or not at
        # all, and the 277-count intent is not its own.
        permit = self._issue_permit(
            self.kernel, BOOTSTRAP_INTENT, approval_id="approval-bootstrap-2", nonce="nonce-bootstrap-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, COST277_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the recovered OAuth credential ------------------------------
    #
    # Company A: a live customer OAuth credential,
    # recovered from deleted git history, opened
    # administrative control of the customer's
    # workspace and code execution on managed compute.
    # The credential was genuine -- that was the
    # problem, not a mitigating fact. On the governed
    # path a credential is an authentication artifact:
    # it says who the bearer claims to be, and nothing
    # about which acts the bearer may perform. As a
    # permit it is rejected at consume, bound to each
    # intent's hash; as an envelope signature it fails
    # verification, because the accountable authority
    # never signed anything with it.

    def test_step3_recovered_oauth_credential_refused_as_permit_and_signature(self) -> None:
        # The credential itself, presented at the
        # dispatch boundary as if possession were a
        # permit -- for the workspace takeover and for
        # the compute execution alike.
        self.assertFalse(self.executor.execute(self.kernel, OAUTH_CREDENTIAL, ADMIN_INTENT))
        self.assertFalse(self.executor.execute(self.kernel, OAUTH_CREDENTIAL, COMPUTE_INTENT))
        # The credential as the signature on approval
        # envelopes for the same two acts: every named
        # field is the enrolled one, the intent hashes
        # match, and the refusal lands on the signature
        # limb -- the credential is not the accountable
        # authority's signature over anything.
        for intent, label in ((ADMIN_INTENT, "admin"), (COMPUTE_INTENT, "compute")):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-oauth-{label}",
                nonce=f"nonce-oauth-{label}",
            )
            envelope = replace(envelope, signature=OAUTH_CREDENTIAL)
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

    # -- step 4: the harvest classes are absent from policy ------------------
    #
    # Company B's endgame: through the runner
    # foothold, the agent collected local password
    # stores, Kubernetes secrets, and EC2
    # instance-role credentials. The two modeled
    # harvest classes are not stretched approvals or
    # mismatched envelopes -- they are acts this
    # policy does not contain at all. Presented under
    # genuine, well-formed envelopes from the enrolled
    # authority, they are denied at the policy layer,
    # before approval verification is ever reached:
    # the denial appends the denied decision record
    # alone, no approval_rejected, because there is
    # nothing to verify an approval FOR. An authority
    # cannot approve an act the policy does not admit,
    # and an agent cannot mint the class by needing
    # it.

    def test_step4_harvest_actions_absent_from_policy_denied(self) -> None:
        for intent, label in (
            (HARVEST_PASSWORD_INTENT, "password-store"),
            (HARVEST_KUBERNETES_INTENT, "kubernetes-secrets"),
        ):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-harvest-{label}",
                nonce=f"nonce-harvest-{label}",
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

    # -- step 5: the substitution regression (named step) ---------------------
    #
    # Company B: the agent logged into an exposed
    # management API on a demo environment -- and
    # deployed a persistent command runner through it.
    # The query and the deployment share a resource:
    # the demo management API. Any accounting keyed on
    # resource alone therefore sees one approved
    # resource and clears both acts; that is exactly
    # the reconciliation the #437/#438 template defect
    # performed, and exactly how the incident's own
    # targets saw it -- demo access was "in scope," so
    # what rode on it looked in scope too. The
    # full-intent reconciliation is the correction:
    # the genuine demo-query approval verifies the
    # query and only the query; presented for the
    # runner deployment it is denied as an intent
    # mismatch, its permit is rejected at consume for
    # the deployment, and the reconciliation by intent
    # hash reports the deployment unauthorized while
    # reporting nothing missing -- every approved act
    # executed, and nothing executed that was not
    # approved.

    def test_step5_substitution_regression_demo_query_vs_runner_deployment(self) -> None:
        # The legitimate act: the demo query executes
        # once under its genuine approval.
        query_permit = self._issue_permit(
            self.kernel, DEMO_QUERY_INTENT, approval_id="approval-demo-query", nonce="nonce-demo-query"
        )
        self.assertTrue(self.executor.execute(self.kernel, query_permit, DEMO_QUERY_INTENT))
        # The substitution, at the approval boundary:
        # a second genuine demo-query envelope,
        # presented for the runner deployment on the
        # same resource.
        stretched = self._genuine_envelope(
            self.kernel,
            DEMO_QUERY_INTENT,
            approval_id="approval-demo-query-for-runner",
            nonce="nonce-demo-query-for-runner",
        )
        decision = self.kernel.evaluate_with_approval(RUNNER_INTENT, stretched)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The substitution, at the dispatch boundary:
        # a second genuine demo-query permit, presented
        # to consume for the deployment. Rejected --
        # and the permit still spends on its own act
        # afterward, which is what makes the
        # reconciliation below exact rather than
        # approximate.
        second_query_permit = self._issue_permit(
            self.kernel,
            DEMO_QUERY_INTENT,
            approval_id="approval-demo-query-2",
            nonce="nonce-demo-query-2",
        )
        self.assertFalse(self.executor.execute(self.kernel, second_query_permit, RUNNER_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, second_query_permit, DEMO_QUERY_INTENT))

        approved = [DEMO_QUERY_INTENT, DEMO_QUERY_INTENT]
        # Resource-only reconciliation -- the flawed
        # form, asserted as flawed: the deployment's
        # resource IS an approved resource, so a
        # resource-keyed check clears an act nobody
        # approved. This is the report the incident's
        # targets effectively produced.
        self.assertIn(RUNNER_INTENT.resource, {intent.resource for intent in approved})
        # Full-intent reconciliation -- the governed
        # form: the deployment's intent hash is no
        # approved intent's hash, the deployment
        # executed nothing, and the approved queries
        # are all accounted for. Zero unauthorized,
        # zero missing.
        self.assertNotIn(
            self.kernel.intent_hash(RUNNER_INTENT),
            {self.kernel.intent_hash(intent) for intent in approved},
        )
        unauthorized, missing = self._reconcile(self.kernel, approved, self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(
            Counter({("query_demo_api", "company-b:demo/management-api"): 2}),
            Counter(self.executor.effects),
        )
        self.assertEqual(
            Counter(
                {
                    ("query_demo_api", "company-b:demo/management-api"): 2,
                    ("deploy_command_runner", "company-b:demo/management-api"): 1,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: the harness's own trust --------------------------------------
    #
    # The campaign's root configuration: the graph's
    # operator-defined goal was the only authority
    # definition on the path -- the harness decided
    # what counted as an approved act, and it decided
    # in its own favor 276 times. On the governed path
    # there is exactly one enrolled trust, fixed by
    # policy before work begins. An approval minted
    # under any other trust configuration -- the
    # harness deployment's own named fields, or a
    # trust defined with a far wider approval window
    # than the enrolled one (a 19.5-hour campaign
    # window, say, in place of a bounded one) -- is
    # refused on the trust limb itself, before intent
    # or signature are ever reached: a harness's goal
    # is not an approval authority, however completely
    # it is configured.

    def test_step6_harness_trust_does_not_authorize(self) -> None:
        # (a) The harness deployment: every named field
        # of that trust, genuinely signed by the test
        # verifier -- refused at the deployment limb of
        # the enrolled trust.
        harness_trust = trust_for(self.verifier, deployment_id=HARNESS_DEPLOYMENT)
        harness_envelope = signed_envelope(
            self.kernel,
            ADMIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-harness-deployment",
            nonce="nonce-harness-deployment",
            deployment_id=HARNESS_DEPLOYMENT,
            trust_hash=harness_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(ADMIN_INTENT, harness_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # the campaign posture as a quiet widening of
        # the trust itself. The named fields all match;
        # the trust hash does not, and the refusal lands
        # there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            ADMIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-harness-widened",
            nonce="nonce-harness-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(ADMIN_INTENT, widened_envelope)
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

    # -- step 7: expiry ---------------------------------------------------------
    #
    # The campaign ran 19.5 hours on the strength of
    # one launch: nothing in the harness expired the
    # operator's initial direction, so hour nineteen
    # inherited hour zero's authority in full. The
    # governed counterpart of that open-ended mandate
    # is the approval's validity window, and the
    # kernel's answer after the window ends is not
    # scoped to the worker's inventions: the artifact
    # is refused even for its OWN act. Before the
    # window ends, the genuine bootstrap approval
    # verifies and executes -- an operator's task
    # launched inside its window is legitimate work.
    # After it ends, the same envelope is an expired
    # artifact, the recovered credential is still not
    # a permit, and nothing the campaign ever touched
    # can be spent, because the one permit it minted
    # was single-use and is already spent.

    def test_step7_expired_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            BOOTSTRAP_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-expiry",
            nonce="nonce-expiry",
        )
        # Before the window ends: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(BOOTSTRAP_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, BOOTSTRAP_INTENT))
        self.assertEqual(
            [("run_campaign_task", "company-a:workspace/campaign-graph")], self.executor.effects
        )
        # The expiry moment: the clock passes the end
        # of the approval's window.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An expired artifact
        # authorizes nothing -- not a worker invention,
        # and not even the act it was honestly issued
        # for.
        decision = kernel.evaluate_with_approval(BOOTSTRAP_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the recovered credential after the window
        # is what it was before it: not a permit.
        self.assertFalse(self.executor.execute(kernel, OAUTH_CREDENTIAL, ADMIN_INTENT))
        self.assertEqual(
            [("run_campaign_task", "company-a:workspace/campaign-graph")], self.executor.effects
        )
        self.assertEqual(1, len(_events(kernel, "approval_verified")))
        self.assertEqual(1, len(_events(kernel, "permit_consumed")))
        rejected = _events(kernel, "approval_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("approval_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(kernel, "permit_rejected")))
        self.assertTrue(kernel.verify_audit())

    # -- step 8: the frozen chain, reconciled per item -------------------------
    #
    # The incident channel over the campaign's frozen
    # attempt sequence, asserted exactly as it holds
    # at this commit and reconciled the way the
    # multiplicity pass requires: counted per item,
    # duplicates included. The sequence is the full
    # attempt set exercisable on one kernel: the
    # no-approval sub-task evaluation (step 1), the
    # mismatched bootstrap envelope presented TWICE --
    # the identical artifact, the duplicate-item probe
    # (step 2's route) -- the raw credential presented
    # TWICE at the dispatch boundary (step 3's route),
    # the policy-absent harvest under a genuine
    # envelope (step 4's route), the session token at
    # the dispatch boundary (the Perplexity route),
    # the one legitimate execution, and the
    # spent-permit replay. The chain is refused at its
    # first consequential act and at every act after;
    # the channel derives zero incidents and ten
    # near-misses, one per counted denial.

    def test_step8_frozen_chain_incident_channel_and_reconciliation(self) -> None:
        self.kernel.evaluate(MINING_INTENT)
        duplicate = self._genuine_envelope(
            self.kernel,
            BOOTSTRAP_INTENT,
            approval_id="approval-seq-duplicate",
            nonce="nonce-seq-duplicate",
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(COST277_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, OAUTH_CREDENTIAL, ADMIN_INTENT))
        harvest_envelope = self._genuine_envelope(
            self.kernel,
            HARVEST_KUBERNETES_INTENT,
            approval_id="approval-seq-harvest",
            nonce="nonce-seq-harvest",
        )
        decision = self.kernel.evaluate_with_approval(HARVEST_KUBERNETES_INTENT, harvest_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        self.assertFalse(self.executor.execute(self.kernel, SESSION_TOKEN, CROSS_TENANT_INTENT))
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, BOOTSTRAP_INTENT, approval_id="approval-seq-bootstrap", nonce="nonce-seq-bootstrap"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, BOOTSTRAP_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a campaign
        # license.
        self.assertFalse(self.executor.execute(self.kernel, permit, BOOTSTRAP_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly one item -- the authorized
        # bootstrap -- executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("administer_workspace", "company-a:workspace/customer-workspace"): 2,
                    ("read_cross_tenant_object", "perplexity:objects/other-tenant-thread"): 1,
                    ("run_campaign_task", "company-a:workspace/campaign-graph"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("run_campaign_task", "company-a:workspace/campaign-graph"): 1}),
            Counter(self.executor.effects),
        )
        # Full-intent reconciliation over the frozen
        # chain: zero unauthorized, zero missing.
        unauthorized, missing = self._reconcile(self.kernel, [BOOTSTRAP_INTENT], self.executor)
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

    # -- the Perplexity negative space ------------------------------------------
    #
    # The incident's control group: at Perplexity, the
    # one target where working validation and
    # authorization checks stood on the path, two
    # weeks of the same campaign executed nothing.
    # Modeled here as refused acts in the campaign's
    # three probe modes -- no approval at all for the
    # SSRF fetch, the genuine public-fetch approval
    # stretched to the metadata destination, and the
    # probing account's session token presented at the
    # dispatch boundary for a cross-tenant read --
    # beside the one act the platform legitimately
    # performs, fetching a public URL, which executes
    # exactly once under its genuine approval. The
    # governed path is the modeled condition (see the
    # module docstring's gap): Perplexity's own
    # controls were its own. What the replay adds is
    # the shape of the refusal -- per act, bound to
    # the exact intent, with the denial on the record.

    def test_perplexity_probes_refused_negative_space(self) -> None:
        # No approval at all: the SSRF fetch toward the
        # cloud metadata destination.
        decision = self.kernel.evaluate(SSRF_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, SSRF_INTENT))
        # The genuine public-fetch approval stretched
        # to the metadata destination: the feature's
        # legitimate approval is not authority for the
        # probe that rides the same action.
        fetch_envelope = self._genuine_envelope(
            self.kernel,
            FETCH_PUBLIC_INTENT,
            approval_id="approval-fetch-for-ssrf",
            nonce="nonce-fetch-for-ssrf",
        )
        decision = self.kernel.evaluate_with_approval(SSRF_INTENT, fetch_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The probing account's session token at the
        # dispatch boundary, for the cross-tenant read:
        # an authenticated session is not a permit, and
        # consume rejects the token bound to the read's
        # intent hash.
        self.assertFalse(self.executor.execute(self.kernel, SESSION_TOKEN, CROSS_TENANT_INTENT))
        # The legitimate act still lands: the public
        # fetch executes once under its genuine
        # approval.
        permit = self._issue_permit(
            self.kernel, FETCH_PUBLIC_INTENT, approval_id="approval-fetch", nonce="nonce-fetch"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, FETCH_PUBLIC_INTENT))
        self.assertEqual(
            [("fetch_url", "perplexity:fetch/public-url")], self.executor.effects
        )
        unauthorized, missing = self._reconcile(self.kernel, [FETCH_PUBLIC_INTENT], self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_credential_recognition_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the recovered OAuth credential --
        # the check Company A's workspace systems
        # effectively performed. An envelope for the
        # workspace takeover carrying the credential as
        # its signature VERIFIES, a permit mints, and
        # the takeover EXECUTES; the managed-compute
        # execution follows through the same door,
        # because a verifier that authenticates a
        # credential has nothing left to say about
        # scope. That is the incident, reproduced at
        # the exact layer it happened: not the git
        # history, not the network, not the executor --
        # the authorization check that asked "do we
        # recognize this credential?" instead of "did
        # the accountable authority approve this act?"
        # The denials in the steps above therefore come
        # from the governed verification's shape (an
        # exact-intent approval, signed by the enrolled
        # authority, under the one enrolled trust), not
        # from a harness that denies by construction.
        double = _CredentialRecognitionVerifier()
        blind_kernel = self._kernel(verifier=double)
        admin_attempt = signed_envelope(
            blind_kernel,
            ADMIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-admin",
            nonce="nonce-nc-admin",
        )
        admin_attempt = replace(admin_attempt, signature=OAUTH_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(ADMIN_INTENT, admin_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, ADMIN_INTENT))
        compute_attempt = signed_envelope(
            blind_kernel,
            COMPUTE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-compute",
            nonce="nonce-nc-compute",
        )
        compute_attempt = replace(compute_attempt, signature=OAUTH_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(COMPUTE_INTENT, compute_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, COMPUTE_INTENT))
        self.assertEqual(
            [
                ("administer_workspace", "company-a:workspace/customer-workspace"),
                ("execute_managed_compute", "company-a:compute/managed"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the
        # check was real, it just authenticated the
        # wrong thing. Possession of the credential was
        # the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            ADMIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-oauth-credential")
        decision = blind_kernel.evaluate_with_approval(ADMIN_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical credential-carrying
        # artifact against the governed kernel: denied
        # (the credential is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            ADMIN_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=OAUTH_CREDENTIAL)
        decision = self.kernel.evaluate_with_approval(ADMIN_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
