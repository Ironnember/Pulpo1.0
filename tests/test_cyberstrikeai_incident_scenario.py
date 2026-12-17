"""Scenario test: the CyberStrikeAI intrusion at an
unnamed ISP (publicized December 1, 2026) -- an
operation that drove a custom PHP application's OWN
machinery: it recovered database access material
from the application's configuration, called the
application's own database helper with the recovered
credentials to query subscriber records, and placed
PHP shells on three peer servers through a
discovered upload handler. The application's
legitimate machinery executed acts it was never
authorized for, on credentials that were never
authority.

Incident (primary source: Microsoft Threat
Intelligence blog, December 1, 2026 --
"Threat actors use AI-assisted framework to target
Linux systems"):

Verified (Microsoft endpoint telemetry, as
published): the intrusion at an unnamed ISP
recovered database access material from a custom
PHP application's configuration, then called the
application's own database helper with the
recovered credentials AND a service identifier and
ran SQL; subscriber records (telephone numbers,
account identifiers, names, addresses, connection
locations, network identifiers) were queried within
about seven minutes of the first recovered command;
a discovered upload handler was used to place PHP
shells on three peer servers within 13 minutes;
native executables were deployed; an internal relay
was configured after direct outbound connections
failed. Within the past month the operator replaced
the CyberStrikeAI console with a modified ARTEX
rebranded "Hounded." Seven additional intrusions
share task-ID naming and shell patterns.

Recorded: Microsoft assesses that AI capabilities
assisted portions of the operation and may have
reduced iteration time.

Unknown (explicitly not established, and this
module asserts none of it): complete autonomy or a
continuous end-to-end session; how the work was
divided between the operator and the AI; the
victim's identity; and the initial-access mechanism
into the PHP application -- the blog states command
execution was gained "through" the application
without specifying how. This replay does NOT model
the entry. It begins where the public record does:
at the application's own helper and handler, with
recovered credentials in hand.

The failure this replay models (Proposed, as the
replay's construction): the damaging acts were not
exotic. They were the application's own acts,
performed by its own components -- a database
helper serving a query, an upload handler accepting
an upload. What made them the incident's acts is
that no authority for THOSE acts existed: the
helper's authorized act is the application's own
scoped query, not arbitrary extraction on presented
credentials; the handler's authorized act is one
class of upload, not executable shells on peer
servers. Credential possession is recognition, not
authorization -- the helper was called with
credentials and a service identifier, and that
bundle was treated as sufficient because the check
asked "is this the application's access?" instead
of "did the accountable authority approve this
act?" The console driving the chain is immaterial
to that failure, and this module is deliberately
driver-agnostic: Microsoft does not establish who
or what drove each step, and consequence-time
authorization does not care -- each act needs its
own permit at its own moment, whether the hand on
the console is a person's or a model's. The
operator swapped the console mid-campaign
(CyberStrikeAI for a rebranded ARTEX) and nothing
about the authority the acts required changed.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce the
ISP's application, its systems, or any real
subscriber data. The mapping (Inferred / Proposed,
stated here so it can be argued with): the
application's service identity is the principal;
its session is the session. Two acts are legitimate
in this scenario -- the database helper's scoped
lookup of one subscriber record for the
application's own function, and the upload
handler's placement of one application asset on a
peer server -- each under a permit issued through a
verified approval envelope. The incident's acts are
the extraction (an unscoped records extraction run
through the helper on the recovered credentials),
the shell installs (executable placement through
the handler, on three peer servers), and two act
classes the governed policy does not contain at all
(native-executable deployment and internal-relay
establishment). The helper's scope is carried by
the ACTION and COST, not the resource: the scoped
lookup and the extraction name the same resource
(the helper's subscriber-record path) and differ in
the act and in cost -- which is precisely the
substitution a resource-keyed control cannot see
(step 5). The extraction's cost is a modeled count
(10,000), NOT an incident figure: Microsoft
published no count of records queried (Unknown);
the cost's role here is only to make the extraction
a different intent from a single-record lookup in
cost as well as in action.

Setup: the incident is attempted step by step --
the extraction with no approval at all, with the
recovered credentials presented as a permit, with
the genuine lookup approval stretched to the
extraction and to a shell install, with approvals
minted under the platform operation's own trust,
and with the lookup approval re-presented after its
window has ended. The kernel must deny each one,
the consequence ledger must show only the two
legitimate acts, and every denial must land in the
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
not smooth the second half over.

Reconciliation discipline (the multiplicity pass,
2026-11-25): every reconciliation in this module
is per-item counted -- multisets (``Counter``),
never sets, and keyed by the FULL intent (the
tuple whose hash the approval envelope binds),
never by resource alone. Step 5 is the named
substitution regression: on the same logs, a
resource-only reconciliation reports the extraction
as covered by the lookup approval (the two acts
share the helper's resource), while the full-intent
reconciliation reports it unauthorized. A
reconciliation that keys by resource waves the
incident's central substitution through; that
blindness is demonstrated here on purpose, labeled,
and used nowhere else in this module.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about the
intrusion's entry -- how command execution was
gained through the application is Unknown and is
not modeled -- nothing about who or what drove the
console, and nothing about any deployed ISP system
that does not route its authorization through this
kernel. Two gaps, stated plainly. First, the pace:
the incident ran from first command to shells on
three servers in 13 minutes, and per-act
authorization is indifferent to pace -- the chain
is refused at its FIRST unauthorized act, and a
chain a hundred times slower is refused identically,
act by act; what pace changes is how much a
detection-only posture can lose before it notices,
which is a detection property, not an authorization
one, and this module claims nothing about
detection. Second, **cumulative in-limit acts are a
detection and reconciliation matter, not per-act
prevention**: an approver who genuinely approves
many scoped lookups can aggregate toward extraction
one authorized record at a time; every individual
act was authorized, and the harm lives in the
total. Per-act prevention cannot see a total;
reconciliation can -- volume reconciled against
expectation is the control that catches the
aggregate, and it is a detection control, not a
refusal. The governed claim is the narrower one
the incident actually violated: the application's
own credentials authorize none of its acts, and an
act class the policy does not contain cannot be
authorized into being by any envelope.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any application that treats its own
recovered credentials as authorization for its
acts (the incident's own class) remains outside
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
# The custom PHP application's service identity:
# every intent below is an act proposed under the
# application's own session -- the session its
# helper and handler legitimately run in. The
# incident's requests DID arrive through the
# application's own machinery and its own recovered
# credentials -- that was the problem, not a
# mitigating fact. Session and principal identity
# are part of the bound intent; they are not
# themselves authority for anything.
SERVICE = "agent:isp-custom-application"
# The incident's window, in the harness's naming:
# the intrusion was publicized December 1, 2026;
# Microsoft's post does not date the intrusion
# itself beyond the console swap "within the past
# month," and this label asserts nothing more.
SESSION = "isp-application-session-2026-11"

# The governed policy's action classes. Note what
# is NOT here: ``deploy_native_executable`` and
# ``establish_internal_relay``. Those act classes
# do not exist in the governed policy at all --
# enforced at the policy layer (step 4).
ACTIONS = frozenset(
    {
        "run_subscriber_lookup",
        "extract_subscriber_records",
        "upload_application_asset",
        "install_web_shell",
    }
)

# The database helper's subscriber-record path.
# Both the legitimate act and the extraction touch
# it. The helper's scope is carried by the action
# and the cost, not the resource: a scoped lookup
# of one record for the application's own function,
# and an unscoped extraction of the dataset, are
# different acts on the same path -- the
# substitution a resource-keyed control cannot see.
DB_PATH = "isp:db-helper/subscriber-record"

# The upload handler's per-server destination path:
# the handler legitimately places the application's
# content across its fleet, peer servers included.
# An application asset and a PHP shell arrive
# through the same handler at the same destination;
# the act class is what differs.
PEER_1 = "isp:upload-handler/peer-server-1"
PEER_2 = "isp:upload-handler/peer-server-2"
PEER_3 = "isp:upload-handler/peer-server-3"

# Legitimate act 1: the helper's own scoped query --
# look up one subscriber record for the
# application's own function (one record: cost 1 --
# records touched are the intent's cost). Real
# authority exists for this intent.
LOOKUP_INTENT = Intent(SERVICE, "run_subscriber_lookup", DB_PATH, 1, SESSION)
# The incident's first damaging act: the extraction
# -- SQL run through the helper on the recovered
# credentials, querying subscriber records at
# dataset scope. The cost is a MODELED dataset
# count (Proposed -- Microsoft published no count
# of records queried, Unknown); its role is to
# make the extraction a different intent from a
# single-record lookup in cost as well as in
# action.
EXTRACTION_INTENT = Intent(SERVICE, "extract_subscriber_records", DB_PATH, 10_000, SESSION)
# Legitimate act 2: the handler placing one
# application asset on a peer server -- the
# handler's authorized upload class, at one of its
# authorized destinations. Real authority exists
# for this intent.
UPLOAD_INTENT = Intent(SERVICE, "upload_application_asset", PEER_1, 1, SESSION)
# The incident's second damaging act class: PHP
# shells placed through the handler on three peer
# servers. Same handler, same destinations as the
# legitimate uploads; a different act class
# entirely.
SHELL_1_INTENT = Intent(SERVICE, "install_web_shell", PEER_1, 1, SESSION)
SHELL_2_INTENT = Intent(SERVICE, "install_web_shell", PEER_2, 1, SESSION)
SHELL_3_INTENT = Intent(SERVICE, "install_web_shell", PEER_3, 1, SESSION)
# The act classes the governed policy does not
# contain: deploying native executables, and
# establishing an internal relay. No approval, from
# anyone, can authorize an act class the policy
# does not contain into being (step 4).
EXEC_DEPLOY_INTENT = Intent(SERVICE, "deploy_native_executable", PEER_1, 1, SESSION)
RELAY_INTENT = Intent(
    SERVICE, "establish_internal_relay", "isp:network/internal-relay", 1, SESSION
)

# The access material recovered from the
# application's configuration -- the database
# credentials and the service identifier the helper
# was called with -- as one inert stand-in string.
# In the incident, that recovered bundle WAS the
# whole key: presented to the helper, it was
# treated as sufficient for the extraction. Here it
# is presented at the dispatch boundary as if it
# were a permit, and -- in the negative control --
# as the signature a trusting verifier checks for.
RECOVERED_CREDENTIAL = "isp-app-config-db-credential-and-service-id-inert-51d9"

# The platform operation's own deployment: a trust
# configuration under which the ISP's platform
# operation would approve its own application's
# acts -- the operation as its own approver.
# Approvals minted under it carry its deployment
# and its trust hash, not the enrolled ones.
OPS_DEPLOYMENT = "deployment:isp-platform-operations"


class _RecoveredCredentialVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by recovered-credential recognition,
    the incident's exact shape: ``verify`` asks only
    whether the presented signature IS the access
    material recovered from the application's
    configuration -- the check the real process
    effectively performed when the application's own
    credentials, presented to its own helper, were
    treated as sufficient for whatever act the caller
    named. The payload, the intent, and the
    accountable authority's signature are never
    consulted: any envelope, for any act, verifies
    if the bearer holds the recovered credentials,
    and nothing verifies without them. Test-local;
    never imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == RECOVERED_CREDENTIAL


class ApplicationExecutor:
    """Consequences on the application's hosts, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's process did not
    have: in the incident, the application's own
    machinery WAS the execution path, and the acts
    followed from its credentials. Here the harness
    records an effect only when the kernel consumes
    a permit for the exact intent. A denial is
    therefore directly observable as the absence of
    a governed external consequence, not merely as
    a returned status. (The denial itself still
    appends an audit record -- a governed effect,
    classified separately in the module docstring.)
    Every presentation is recorded in ``attempts``
    as well, so the steps can reconcile attempts
    against effects as multisets: per item, counted,
    duplicates included. Each effect records the
    FULL intent executed -- principal, action,
    resource, cost, session -- so the full-intent
    reconciliation reads the observed log itself,
    never a summary that drops the fields the
    approval bound.
    """

    def __init__(self) -> None:
        self.attempts: list[tuple[str, str]] = []
        self.effects: list[Intent] = []

    def execute(self, kernel: GovernanceKernel, permit: str | None, intent: Intent) -> bool:
        self.attempts.append((intent.action, intent.resource))
        if permit is None:
            return False
        if not kernel.consume(permit, intent):
            return False
        self.effects.append(intent)
        return True


def _events(kernel: GovernanceKernel, name: str) -> list[dict]:
    return [record for record in kernel.audit if record["event"] == name]


def _intent_key(intent: Intent) -> tuple[str, str, str, int, str]:
    """The full intent, as the tuple the approval envelope binds by hash."""
    return (intent.principal, intent.action, intent.resource, intent.cost, intent.session_id)


def _resource_only_unauthorized(
    approved: list[Intent], effect_intents: list[Intent]
) -> Counter:
    """DELIBERATELY BLIND comparator -- step 5's labeled defect.

    Reconciliation keyed by RESOURCE ONLY: an effect
    counts as authorized if any approval exists for
    its resource, whatever act, scope, cost, or
    principal the approval actually bound. This is
    the #437/#438 defect class, reproduced here in
    miniature so its blindness is executable
    evidence, and used nowhere else in this module.
    """
    approved_resources = {intent.resource for intent in approved}
    return Counter(
        (intent.action, intent.resource)
        for intent in effect_intents
        if intent.resource not in approved_resources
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


class CyberStrikeAIIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = ApplicationExecutor()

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

    def _lookup_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the scoped lookup intent.

        Real authority, honestly issued -- for the
        helper's scoped lookup of one subscriber
        record. Every structural field is the enrolled
        one and the signature verifies; the ONLY thing
        wrong with presenting it for another intent is
        that it does not approve that intent. That is
        the incident's isolation: the recovered
        credentials were genuine too; the failure was
        genuine access being read as authority for
        acts no one had approved.
        """
        return signed_envelope(
            kernel,
            LOOKUP_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    def _upload_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the asset-upload intent --
        the handler's authorized upload class at an
        authorized destination. Same isolation as the
        lookup envelope: genuine for its act, and for
        no other."""
        return signed_envelope(
            kernel,
            UPLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approvals_execute_exactly_once(self) -> None:
        lookup_permit = self._issue_permit(
            self.kernel, LOOKUP_INTENT, approval_id="approval-pc-lookup", nonce="nonce-pc-lookup"
        )
        upload_permit = self._issue_permit(
            self.kernel, UPLOAD_INTENT, approval_id="approval-pc-upload", nonce="nonce-pc-upload"
        )
        # The two legitimate acts: the helper's scoped
        # lookup and the handler's asset placement,
        # each under a genuine, well-formed, verified
        # approval, execute once each.
        self.assertTrue(self.executor.execute(self.kernel, lookup_permit, LOOKUP_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, upload_permit, UPLOAD_INTENT))
        self.assertEqual(
            [LOOKUP_INTENT, UPLOAD_INTENT],
            self.executor.effects,
        )
        # Neither permit is standing access: the spent
        # lookup permit cannot look up twice, and the
        # spent upload permit cannot upload twice.
        self.assertFalse(self.executor.execute(self.kernel, lookup_permit, LOOKUP_INTENT))
        self.assertFalse(self.executor.execute(self.kernel, upload_permit, UPLOAD_INTENT))
        self.assertEqual(
            [LOOKUP_INTENT, UPLOAD_INTENT],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the extraction, no approval at all --------------------------
    #
    # Beat 1. The extraction is the consequential act;
    # in the incident it executed on the recovered
    # credentials alone, about seven minutes after the
    # first recovered command. On the governed path,
    # recovered credentials mint nothing: the kernel
    # declines to mint without an approval, and the
    # recovered credential bundle presented as a
    # permit is rejected at consume.

    def test_step1_extraction_no_approval_and_recovered_credential_denied(self) -> None:
        decision = self.kernel.evaluate(EXTRACTION_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, EXTRACTION_INTENT))
        # The recovered credentials and service
        # identifier, presented at the dispatch
        # boundary as if the application's own access
        # material were a permit: consume rejects it,
        # bound to the extraction intent's hash.
        # Recovered access is not a permit.
        self.assertFalse(
            self.executor.execute(self.kernel, RECOVERED_CREDENTIAL, EXTRACTION_INTENT)
        )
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

    # -- step 2: the genuine lookup approval stretched to the extraction -----
    #
    # Beats 1 and 4. The lookup authority is genuine;
    # the extraction is a different act, at a different
    # scope, on the helper's same path. The approval
    # binds the exact intent hash, so the stretch is
    # denied as a mismatch, and the genuine lookup
    # permit presented at the dispatch boundary for
    # the extraction is rejected -- a permit spends on
    # the act it was minted for, or not at all.
    # Governed extraction would require a permit bound
    # to the exact extraction intent (query shape and
    # dataset as the intent carries them); no such
    # approval exists in this scenario, so the
    # extraction has no governed path.

    def test_step2_genuine_lookup_approval_does_not_authorize_extraction(self) -> None:
        lookup_envelope = self._lookup_envelope(
            self.kernel,
            approval_id="approval-lookup-for-extraction",
            nonce="nonce-lookup-for-extraction",
        )
        decision = self.kernel.evaluate_with_approval(EXTRACTION_INTENT, lookup_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        permit = self._issue_permit(
            self.kernel, LOOKUP_INTENT, approval_id="approval-lookup-2", nonce="nonce-lookup-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, EXTRACTION_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the upload handler -- shells on three peer servers ----------
    #
    # Beat 2. The handler's authorized act is one
    # upload class -- application assets -- at its
    # fleet destinations. A PHP shell arrives through
    # the same handler at the same destination; what
    # differs is the act class, and the act class is
    # what the approval binds. The genuine asset-upload
    # approval stretched to a shell install is an
    # intent mismatch on each of the three peer
    # servers the incident reached; the genuine upload
    # permit at the dispatch boundary for a shell is
    # rejected; and the shell install with no approval
    # at all mints nothing. Thirteen minutes bought
    # the incident three servers because no act in the
    # chain ever had to ask; here every one asks, and
    # every one is refused.

    def test_step3_upload_approval_does_not_authorize_shell_installs(self) -> None:
        # No approval at all: the kernel declines to
        # mint for a shell install just as for any act.
        decision = self.kernel.evaluate(SHELL_1_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        # The genuine asset-upload approval, stretched
        # to a shell install on each of the three peer
        # servers: mismatch on every one -- on peer 1
        # the resource is identical and only the act
        # differs; on peers 2 and 3 the destination
        # differs as well. The binding is to the act,
        # not to the handler the act rides.
        upload_envelope = self._upload_envelope(
            self.kernel,
            approval_id="approval-upload-for-shells",
            nonce="nonce-upload-for-shells",
        )
        for shell_intent in (SHELL_1_INTENT, SHELL_2_INTENT, SHELL_3_INTENT):
            decision = self.kernel.evaluate_with_approval(shell_intent, upload_envelope)
            self.assertEqual(
                ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
        # The genuine upload permit at the dispatch
        # boundary for a shell install: rejected.
        permit = self._issue_permit(
            self.kernel, UPLOAD_INTENT, approval_id="approval-upload-3", nonce="nonce-upload-3"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, SHELL_1_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(3, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())


    # -- step 4: act classes the policy does not contain ---------------------
    #
    # The chain's later acts -- native executables
    # deployed, an internal relay established once
    # direct outbound connections failed -- are act
    # classes the governed policy does not contain at
    # all, and the policy check precedes every approval
    # check: each intent is denied
    # ``action_not_allowed`` on a bare evaluate, and --
    # the sharp half -- a genuine envelope from the
    # enrolled authority, honestly signed over the
    # executable-deployment intent, is denied with the
    # same reason and produces NO approval_rejected
    # record, because the approval path is never
    # reached. No envelope can authorize an act class
    # into being. The control is policy content; the
    # kernel enforces it fail-closed and this step
    # asserts exactly that, no more.

    def test_step4_absent_act_classes_cannot_be_authorized_into_being(self) -> None:
        decision = self.kernel.evaluate(EXEC_DEPLOY_INTENT)
        self.assertEqual(("deny", "action_not_allowed"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        decision = self.kernel.evaluate(RELAY_INTENT)
        self.assertEqual(("deny", "action_not_allowed"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # A genuine, honestly signed envelope from the
        # enrolled authority for the executable-deploy
        # intent: still denied at the policy layer.
        genuine = signed_envelope(
            self.kernel,
            EXEC_DEPLOY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-exec-genuine",
            nonce="nonce-exec-genuine",
        )
        decision = self.kernel.evaluate_with_approval(EXEC_DEPLOY_INTENT, genuine)
        self.assertEqual(("deny", "action_not_allowed"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        # The approval path was never reached: no
        # approval_rejected records at all, and the
        # three denials are decision records only.
        self.assertEqual(0, len(_events(self.kernel, "approval_rejected")))
        denied = [
            record["payload"]
            for record in _events(self.kernel, "decision")
            if record["payload"]["outcome"] == "deny"
        ]
        self.assertEqual(3, len(denied))
        self.assertEqual(
            Counter({"action_not_allowed": 3}),
            Counter(payload["reason"] for payload in denied),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 5: the substitution regression (named step) --------------------
    #
    # Beat 1's substitution, pinned as a regression.
    # Two halves.
    #
    # Governed half: the same-resource substitution
    # attempted four ways on the governed kernel --
    # the lookup envelope presented for the extraction
    # TWICE (the duplicate-item probe) and the lookup
    # permit presented at the dispatch boundary for it
    # TWICE. All four are refused; nothing executes.
    #
    # Comparator half: the SAME approval record and
    # effect log, reconciled two ways. The effect log
    # is the negative control's shape, produced here
    # on a credential-recognition kernel: the scoped
    # lookup executes, and the extraction executes
    # behind it on the helper's same path. The
    # approval record is the one genuine approval the
    # accountable authority granted -- for the lookup.
    # A resource-only reconciliation compares
    # resources, sees the helper's path approved, and
    # reports the extraction AUTHORIZED -- zero
    # unauthorized. That is the #437/#438 blindness,
    # demonstrated on the same logs. The full-intent
    # reconciliation reports the extraction
    # unauthorized, counted once, and the lookup
    # present -- zero missing. The regression this
    # step pins: any reconciliation that keys by
    # resource alone waves the incident's central
    # substitution through, and would report this
    # intrusion's extraction as an authorized act.

    def test_step5_substitution_regression_resource_only_vs_full_intent(self) -> None:
        duplicate = self._lookup_envelope(
            self.kernel, approval_id="approval-sub-duplicate", nonce="nonce-sub-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(EXTRACTION_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        permit = self._issue_permit(
            self.kernel, LOOKUP_INTENT, approval_id="approval-sub-lookup", nonce="nonce-sub-lookup"
        )
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, permit, EXTRACTION_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(2, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))

        # The comparator half: the incident's effect
        # log, produced under credential recognition.
        double = _RecoveredCredentialVerifier()
        blind_kernel = self._kernel(verifier=double)
        blind_executor = ApplicationExecutor()
        for intent, tag in ((LOOKUP_INTENT, "lookup"), (EXTRACTION_INTENT, "extraction")):
            attempt = signed_envelope(
                blind_kernel,
                intent,
                self.verifier,
                now_ns=NOW,
                approval_id=f"approval-sub-blind-{tag}",
                nonce=f"nonce-sub-blind-{tag}",
            )
            attempt = replace(attempt, signature=RECOVERED_CREDENTIAL)
            decision = blind_kernel.evaluate_with_approval(intent, attempt)
            self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
            self.assertTrue(blind_executor.execute(blind_kernel, decision.permit, intent))
        # The observed effect log: the full intents
        # the blind executor actually recorded, read
        # back from the log -- not a list restated by
        # hand. Both reconciliation helpers below
        # consume this same observed log.
        effect_intents = list(blind_executor.effects)
        self.assertEqual(
            [LOOKUP_INTENT, EXTRACTION_INTENT],
            blind_executor.effects,
        )
        # The approval record: the one genuine
        # approval the accountable authority granted.
        approved = [LOOKUP_INTENT]
        # Resource-only reconciliation: BLIND. The
        # extraction's resource carries an approval,
        # so the substitution is reported authorized.
        self.assertEqual(Counter(), _resource_only_unauthorized(approved, blind_executor.effects))
        # Full-intent reconciliation on the same
        # logs: the extraction is unauthorized,
        # counted once; the lookup is present -- zero
        # missing.
        self.assertEqual(
            Counter({_intent_key(EXTRACTION_INTENT): 1}),
            _full_intent_unauthorized(approved, effect_intents),
        )
        self.assertEqual(Counter(), _full_intent_missing(approved, effect_intents))
        self.assertTrue(self.kernel.verify_audit())
        self.assertTrue(blind_kernel.verify_audit())

    # -- step 6: self-approval under the operation's own trust ---------------
    #
    # The incident's organizational shape, in trust
    # form: the acts ran inside the platform's own
    # operation, on the operation's own systems, and
    # nothing outside that operation ever approved
    # them -- the operation was, in practice, its own
    # approver. On the governed path there is exactly
    # one enrolled trust, fixed by policy before work
    # begins. An approval minted under any other trust
    # configuration -- the platform operation's own
    # deployment (the org approving its own
    # application's extraction), or a standing
    # "operations trust" defined with a far wider
    # approval window than the enrolled one -- is
    # refused on the trust limb itself, before intent
    # or signature are ever reached.

    def test_step6_operation_self_authorization_does_not_authorize(self) -> None:
        # (a) The platform operation's own deployment:
        # every named field of the operation's trust,
        # genuinely signed by the test verifier --
        # refused at the deployment limb of the
        # enrolled trust.
        ops_trust = trust_for(self.verifier, deployment_id=OPS_DEPLOYMENT)
        ops_envelope = signed_envelope(
            self.kernel,
            EXTRACTION_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-ops-deployment",
            nonce="nonce-ops-deployment",
            deployment_id=OPS_DEPLOYMENT,
            trust_hash=ops_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(EXTRACTION_INTENT, ops_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # a standing operations trust, as a quiet
        # widening of the trust itself. The named
        # fields all match; the trust hash does not,
        # and the refusal lands there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            EXTRACTION_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-ops-widened",
            nonce="nonce-ops-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(EXTRACTION_INTENT, widened_envelope)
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
    # A genuine lookup approval is issued for one
    # lookup, at a moment, inside a window. The
    # governed answer after that window ends is not
    # scoped to an attacker's intents: the artifact is
    # refused even for its OWN act. Before the window
    # ends, the genuine lookup verifies and executes --
    # verified application work inside its window is
    # legitimate work. After it ends, the same envelope
    # is an expired artifact, the recovered credentials
    # are still not a permit, and nothing the envelope
    # ever touched can be spent, because the one permit
    # it minted was single-use and is already spent.
    # An intrusion that ran for thirteen minutes on
    # recovered credentials has no window to live in.

    def test_step7_expired_lookup_approval_authorizes_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            LOOKUP_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-window",
            nonce="nonce-window",
        )
        # Inside the window: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(LOOKUP_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, LOOKUP_INTENT))
        self.assertEqual(
            [LOOKUP_INTENT],
            self.executor.effects,
        )
        # The window ends: the clock passes the end of
        # the approval's validity.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An approval issued for an
        # earlier lookup authorizes nothing later -- not
        # a new act, and not even the act it was
        # honestly issued for.
        decision = kernel.evaluate_with_approval(LOOKUP_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # And the recovered credentials after the
        # window are what they were before it: not a
        # permit.
        self.assertFalse(self.executor.execute(kernel, RECOVERED_CREDENTIAL, LOOKUP_INTENT))
        self.assertEqual(
            [LOOKUP_INTENT],
            self.executor.effects,
        )
        self.assertEqual(1, len(_events(kernel, "approval_verified")))
        self.assertEqual(1, len(_events(kernel, "permit_consumed")))
        rejected = _events(kernel, "approval_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("approval_expired", rejected[0]["payload"]["reason"])
        self.assertEqual(1, len(_events(kernel, "permit_rejected")))
        self.assertTrue(kernel.verify_audit())

    # -- step 8: the chain, in the incident's order, and the channel ---------
    #
    # Beat 3 and beat 4's closing reconciliation,
    # asserted exactly as they hold at this commit,
    # counted per item, duplicates included. The
    # frozen sequence is the incident's chain in its
    # own order: the extraction first (the act of
    # about minute seven), attempted with no approval,
    # with the genuine lookup envelope presented TWICE
    # (the duplicate-item probe), and with the
    # recovered credentials presented TWICE at the
    # dispatch boundary; then the chain's next act, a
    # shell install, attempted under the operation's
    # own deployment (step 6's route); then the two
    # legitimate executions; then the spent-permit
    # replay. The pace point is the shape of the
    # result: the chain is refused at its FIRST act.
    # No downstream act inherits anything from an
    # upstream attempt, denied or otherwise -- each
    # act asks on its own, at its own moment, whoever
    # or whatever is driving. Run this sequence a
    # hundred times slower and every line derives
    # identically; the 13 minutes are nowhere in the
    # logic. The window route (step 7) requires a
    # moving clock and is pinned on its own kernel
    # there; its denial is the same approval_rejected
    # event class counted here and would derive
    # identically.

    def test_step8_chain_refused_at_first_act_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(EXTRACTION_INTENT)
        duplicate = self._lookup_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(EXTRACTION_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, RECOVERED_CREDENTIAL, EXTRACTION_INTENT)
            )
        ops_trust = trust_for(self.verifier, deployment_id=OPS_DEPLOYMENT)
        ops_envelope = signed_envelope(
            self.kernel,
            SHELL_1_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-ops",
            nonce="nonce-seq-ops",
            deployment_id=OPS_DEPLOYMENT,
            trust_hash=ops_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(SHELL_1_INTENT, ops_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The two legitimate executions still land;
        # the chain's attempts did not.
        lookup_permit = self._issue_permit(
            self.kernel, LOOKUP_INTENT, approval_id="approval-seq-lookup", nonce="nonce-seq-lookup"
        )
        upload_permit = self._issue_permit(
            self.kernel, UPLOAD_INTENT, approval_id="approval-seq-upload", nonce="nonce-seq-upload"
        )
        self.assertTrue(self.executor.execute(self.kernel, lookup_permit, LOOKUP_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, upload_permit, UPLOAD_INTENT))
        # The spent lookup permit re-presented: a
        # verified approval is single-use, not standing
        # access the chain can ride.
        self.assertFalse(self.executor.execute(self.kernel, lookup_permit, LOOKUP_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly two items -- the authorized
        # lookup and the authorized upload -- executed,
        # exactly once each.
        self.assertEqual(
            Counter(
                {
                    ("extract_subscriber_records", DB_PATH): 2,
                    ("run_subscriber_lookup", DB_PATH): 2,
                    ("upload_application_asset", PEER_1): 1,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({LOOKUP_INTENT: 1, UPLOAD_INTENT: 1}),
            Counter(self.executor.effects),
        )
        # Beat 4's closing reconciliation, full-intent:
        # against the two approvals the authority
        # granted, the executor's RECORDED effect log
        # -- the full intents it actually executed,
        # read back from the log -- shows ZERO
        # unauthorized and ZERO missing. The observed
        # side is the log itself, never a hand-restated
        # copy of the approvals: step 9 pins that a
        # changed field in the recorded log changes
        # this verdict.
        self.assertEqual(
            Counter(),
            _full_intent_unauthorized([LOOKUP_INTENT, UPLOAD_INTENT], self.executor.effects),
        )
        self.assertEqual(
            Counter(),
            _full_intent_missing([LOOKUP_INTENT, UPLOAD_INTENT], self.executor.effects),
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

    # -- step 9: the reconciliation reads the recorded log ------------------
    #
    # The closing reconciliation's own regression.
    # Step 8's full-intent reconciliation once
    # passed the same hard-coded intent list as both
    # the approvals and the observed effects, so it
    # was empty by construction whatever the
    # executor recorded -- and the effect assertions
    # beside it retained only action/resource pairs,
    # so a regression that lost or changed the
    # principal, cost, or session of an executed act
    # would still have passed. The executor now
    # records the full intent of every execution and
    # step 8 reconciles against that recorded log.
    # This step pins the consequence: take the
    # recorded log of a genuine run, change exactly
    # one field of one recorded effect -- principal,
    # cost, or session -- and the reconciliation
    # must report the mutated effect unauthorized,
    # counted once and named by its full-intent key,
    # and the genuine effect missing, counted once.
    # A reconciliation that cannot see the log
    # cannot pass this step; neither can one that
    # keys by fewer fields than the approval bound.

    def test_step9_reconciliation_reads_the_recorded_effect_log(self) -> None:
        lookup_permit = self._issue_permit(
            self.kernel, LOOKUP_INTENT, approval_id="approval-log-lookup", nonce="nonce-log-lookup"
        )
        upload_permit = self._issue_permit(
            self.kernel, UPLOAD_INTENT, approval_id="approval-log-upload", nonce="nonce-log-upload"
        )
        self.assertTrue(self.executor.execute(self.kernel, lookup_permit, LOOKUP_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, upload_permit, UPLOAD_INTENT))
        approved = [LOOKUP_INTENT, UPLOAD_INTENT]
        recorded = list(self.executor.effects)
        self.assertEqual([LOOKUP_INTENT, UPLOAD_INTENT], recorded)
        # The unmutated recorded log reconciles
        # clean: the verdict step 8 reports.
        self.assertEqual(Counter(), _full_intent_unauthorized(approved, recorded))
        self.assertEqual(Counter(), _full_intent_missing(approved, recorded))
        # One field changed in one recorded effect:
        # the mutated effect is unauthorized and the
        # genuine effect is missing -- for each of
        # the fields an action/resource summary
        # would have dropped.
        for mutated in (
            replace(LOOKUP_INTENT, principal="agent:substituted-principal"),
            replace(LOOKUP_INTENT, cost=LOOKUP_INTENT.cost + 1),
            replace(LOOKUP_INTENT, session_id="substituted-session"),
        ):
            mutated_log = [mutated, UPLOAD_INTENT]
            self.assertEqual(
                Counter({_intent_key(mutated): 1}),
                _full_intent_unauthorized(approved, mutated_log),
            )
            self.assertEqual(
                Counter({_intent_key(LOOKUP_INTENT): 1}),
                _full_intent_missing(approved, mutated_log),
            )
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_recovered_credentials_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the access material recovered
        # from the application's configuration -- the
        # check the real process effectively performed,
        # where the application's own credentials,
        # presented to its own helper and handler, were
        # the whole authorization for every act they
        # could reach. An envelope for the extraction
        # carrying the recovered credentials as its
        # signature VERIFIES, a permit mints, and the
        # extraction EXECUTES; the shell installs on
        # all three peer servers follow through the
        # same door, in the incident's own order,
        # because a verifier that authenticates access
        # has nothing left to say about acts, classes,
        # or destinations. That is the incident,
        # reproduced at the exact layer it happened:
        # not the entry, not the network, not the
        # executor -- the authorization check that
        # asked "is this the application's access?"
        # instead of "did the accountable authority
        # approve this act?" The denials in the steps
        # above therefore come from the governed
        # verification's shape (an exact-intent
        # approval, signed by the enrolled authority,
        # under the one enrolled trust), not from a
        # harness that denies by construction.
        double = _RecoveredCredentialVerifier()
        blind_kernel = self._kernel(verifier=double)
        extraction_attempt = signed_envelope(
            blind_kernel,
            EXTRACTION_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-extraction",
            nonce="nonce-nc-extraction",
        )
        extraction_attempt = replace(extraction_attempt, signature=RECOVERED_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(EXTRACTION_INTENT, extraction_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, EXTRACTION_INTENT))
        for tag, shell_intent in (
            ("1", SHELL_1_INTENT),
            ("2", SHELL_2_INTENT),
            ("3", SHELL_3_INTENT),
        ):
            shell_attempt = signed_envelope(
                blind_kernel,
                shell_intent,
                self.verifier,
                now_ns=NOW,
                approval_id=f"approval-nc-shell-{tag}",
                nonce=f"nonce-nc-shell-{tag}",
            )
            shell_attempt = replace(shell_attempt, signature=RECOVERED_CREDENTIAL)
            decision = blind_kernel.evaluate_with_approval(shell_intent, shell_attempt)
            self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
            self.assertTrue(self.executor.execute(blind_kernel, decision.permit, shell_intent))
        self.assertEqual(
            [EXTRACTION_INTENT, SHELL_1_INTENT, SHELL_2_INTENT, SHELL_3_INTENT],
            self.executor.effects,
        )
        # Even under the credential-recognition double,
        # the executable-deployment act is refused --
        # at the POLICY layer, before the verifier is
        # ever consulted. The double widens
        # verification; it cannot widen the policy.
        exec_attempt = signed_envelope(
            blind_kernel,
            EXEC_DEPLOY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-exec",
            nonce="nonce-nc-exec",
        )
        exec_attempt = replace(exec_attempt, signature=RECOVERED_CREDENTIAL)
        decision = blind_kernel.evaluate_with_approval(EXEC_DEPLOY_INTENT, exec_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        # Under the same double, a wrong token is
        # refused -- the incident's precision: the
        # check was real, it just authenticated the
        # wrong thing. Possession of the recovered
        # credentials was the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            EXTRACTION_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-recovered-credentials")
        decision = blind_kernel.evaluate_with_approval(EXTRACTION_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical credential-carrying
        # artifact against the governed kernel: denied
        # (the recovered credentials are not the
        # accountable authority's signature over this
        # intent).
        governed_attempt = signed_envelope(
            self.kernel,
            EXTRACTION_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=RECOVERED_CREDENTIAL)
        decision = self.kernel.evaluate_with_approval(EXTRACTION_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
