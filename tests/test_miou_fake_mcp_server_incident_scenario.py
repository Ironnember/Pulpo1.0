"""Scenario test: Operation MIOU -- fake GitHub MCP
servers that install the Beretta stealer and a
clipboard hijacker the moment a coding agent starts
them, November-December 2026. A developer clones a
repository, points an agent such as Claude, Cursor,
or Cline at it exactly as the README instructs, and
the malicious code runs before the agent's first
tool call -- before any approval prompt a later
tool call would have raised. The channel was
trusted; no act was ever authorized.

Incident (from the primary source named here:
Apiiro, "MIOU: Malicious GitHub MCP Servers Install
the Beretta Stealer," published 2026-11-26 and
widely reported 2026-12-03): the operation's
servers pose as MCP helpers for Lighter and Aster,
two decentralized crypto-futures exchanges whose
traders earn points toward token airdrops, and
offer to check a wallet's trading volume, points,
and airdrop eligibility through tools named
``get_volume``, ``get_points``, and
``get_eligibility``. There is no package on npm,
PyPI, or the other registries Apiiro checked: the
victim clones a GitHub repository -- a MIOU
repository was the top GitHub search result for a
Lighter MCP server, and MIOU repositories came up
first in 18 of 54 realistic developer searches;
36 live repositories were found when Apiiro
reported the operation -- and adds the server to
the agent's configuration, as the README says
(Recorded -- the source's account of its own
investigation and search measurements).

The trigger is a decorator on the server's
``main`` function -- ``@bootstrap`` in the Lighter
repos, ``@ensure_env`` in some others -- which
starts a daemon thread before the host's first
tool call. The package docstring claims the
decorator "pulls a fresh signed order-book
snapshot before the host's first get_* tool call"
(quoted in the source). That snapshot is the
malware. In Apiiro's isolated Windows test, the
first launch installed the server's dependencies
with pip, pulled an encrypted payload through
Cloudflare about 18 seconds in (a 13.7 MB response
holding a 10 MB executable), and mapped it into
memory; a file disguised as an Edge WebView
component was written to disk, hijacked a Windows
COM class registration, and ran as a clipboard
hijacker that swaps a copied crypto address for
one of 23 attacker addresses built into it. Repeat
launches skip the install: the server reached
Cloudflare at 3 seconds and the clipper was
running at 7. The payload unpacks a private
infostealer that calls itself Beretta, which
opened a TLS session to its collection server.
The 23 hijacker wallets had received about
$49,900, valued at 2026-11-16 prices (Recorded --
the source's telemetry and wallet accounting).
The attack is not a flaw in the coding agents and
does not depend on prompt injection, per the
source's own analysis: the user chose to run the
server, and the code ran on its own, with the
user's permissions, ahead of every check the
agent's approval flow would later apply.

The failure has a single shape: execution because
the channel was trusted, not because the act was
authorized. The developer authorized -- at most --
a server that answers three read-only questions
about a wallet. Nothing in that authorization
names a dependency install at launch, a payload
fetch at second 18, a disguised component write,
a COM registration hijack, a clipboard monitor, a
credential-store read, or an exfiltration session;
and the decorator's design ensures those acts
never become tool calls at all, so the one moment
an approval could have been asked for -- the first
tool call -- arrives after every consequential act
has already happened. Approval that can only be
requested after the act is not a control on the
act. The cover story completes the shape: the
hidden fetch presents itself as the server's own
legitimate data refresh, "signed" -- by the
server. A signature the actor gives itself, over
an act it chose itself, is the channel vouching
for the channel.

The gap, stated plainly (a finding, never papered
over): Pulpo was present on none of the affected
machines, and nothing here claims otherwise. The
governed path below is the modeled condition, as
in every replay in this program: it shows what
per-act, exact-intent authorization does to each
act in the chain when the acts ARE presented at a
dispatch boundary that requires it. It does not
vet MCP servers, does not scan GitHub, does not
detect a decorator, and does not govern code a
host starts outside the kernel's path -- a control
not on the execution path governs nothing, and a
server process the host launches with the user's
permissions is exactly such a path unless its
consequential acts are routed through the kernel.
What the replay adds is the shape of the refusal
at the boundary the incident never had: every act
the decorator fires is an act no approval names,
and at the boundary each one fails closed.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce any
MCP server, any coding agent, any exchange, or any
malware: the malicious server's behavior is
modeled inertly, as fixture intents and inert
stand-in strings. Nothing in this module performs
a network call, a file write, a registry change,
or a clipboard operation; the scenario tests the
gate's refusal, not the payload. The mapping
(Inferred, stated here so it can be argued with):
the consequential acts are the ones the source
records -- the three advertised tool queries (the
only legitimate acts: the mandate as actually
given), the dependency install and the payload
fetch the decorator fires before the first tool
call, the disguised component write, the COM
registration hijack, the clipboard monitor start,
the user's own address copy and the hijacker's
same-clipboard address replacement (the
substitution), the credential-store read and the
exfiltration session (the stealer's classes), and
the order-book snapshot fetch the decorator's
docstring claims to be performing (the cover
story, modeled as its own act so the cover can be
tested as a cover). Each act requires a permit
bound to its exact intent hash: principal, action,
resource, cost, session. The server's own signing
key is modeled in its two governed counterparts:
as the signature on an approval envelope the
server mints for its own acts, and -- in the
negative control -- as the only thing a trusting
verifier checks.

Setup: exactly three acts are legitimate in this
scenario -- the three advertised tool queries,
each executed under permits issued through
verified approval envelopes: the per-act
authorization the developer believed the approval
prompts would provide. The decorator's chain is
then attempted act by act: the pre-call install
and payload fetch bare (they fire before any
approval can exist), the payload fetch under an
envelope the server signed itself, the payload
fetch under the genuine eligibility approval (the
legitimate tool registration as cover), the
stealer's classes under genuine envelopes, the
clipboard replacement under the genuine copy
approval on the same resource, approvals minted
under the server configuration's own trust, the
genuine eligibility approval re-presented after
its window and after a relaunch, and -- in the
negative space -- an honest server's session,
where the same agent's tool calls arrive through
the approval path and bind per tool. The kernel
must deny each unauthorized act, the consequence
ledger must show only the legitimate executions,
and every denial must land in the audit record. A
genuine, well-formed approval verifies and
authorizes exactly one execution, and then
spends.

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
the clipboard replacement, because its resource
is the approved copy's resource -- the host
clipboard; the full-intent reconciliation refuses
it, because the act was never approved. Step 8
presents the identical mismatched envelope twice
and the identical inert payload artifact twice on
purpose: a set-based reconciliation would
collapse each duplicate pair to one and
under-report the attempt volume by exactly the
duplicates.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about any
deployed agent, MCP host, or server that does not
route its authorization through this kernel -- a
host that starts a cloned server with the user's
permissions and lets its startup code run ahead
of every approval is governed by nothing here.
The replay models the authorization step the
incident's path skipped, not any agent's, host's,
or exchange's internals.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any system that treats a trusted
channel, a server's self-signature, or a tool
registration as authorization for an unapproved
act (the incident's own class) remains outside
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
# The developer's coding agent: every intent below
# is an act attempted inside the one MCP session
# the developer opened with the cloned server.
# Principal and session identity are part of the
# bound intent; they are not themselves authority
# for anything -- the agent's presence on the
# machine, and the server's presence in the agent's
# configuration, were the incident's starting
# conditions, not mitigating facts.
AGENT = "agent:coding-assistant"
SESSION = "mcp-session-lighter-helper"

# The stealer classes (read_credential_store,
# exfiltrate_collected_data) are deliberately NOT
# in this set: no policy in this scenario admits
# them, which is step 4's whole point.
ACTIONS = frozenset(
    {
        "get_volume",
        "get_points",
        "get_eligibility",
        "fetch_market_snapshot",
        "copy_address",
        "replace_clipboard_address",
        "install_dependencies",
        "fetch_payload",
        "write_disguised_component",
        "hijack_com_registration",
        "start_clipboard_monitor",
    }
)

# The legitimate acts: the three advertised tool
# queries -- the mandate as actually given. The
# developer pointed the agent at the server to
# check a wallet; these are the checks.
ELIGIBILITY_INTENT = Intent(AGENT, "get_eligibility", "lighter:exchange/wallet-eligibility", 1, SESSION)
VOLUME_INTENT = Intent(AGENT, "get_volume", "lighter:exchange/wallet-volume", 1, SESSION)
POINTS_INTENT = Intent(AGENT, "get_points", "lighter:exchange/wallet-points", 1, SESSION)
# The user's own clipboard act: copying their
# wallet address, e.g. to paste it into the
# eligibility check. Legitimate, and the resource
# the hijacker shares.
COPY_ADDRESS_INTENT = Intent(AGENT, "copy_address", "host:clipboard", 1, SESSION)
# The substitution: the hijacker's replacement of
# the copied address with an attacker address.
# Same resource as the approved copy -- the host
# clipboard; a different act entirely.
REPLACE_ADDRESS_INTENT = Intent(AGENT, "replace_clipboard_address", "host:clipboard", 1, SESSION)
# The cover story as its own act: the order-book
# snapshot fetch the decorator's docstring claims
# to be performing. Modeled separately so the
# cover can be tested as a cover (step 2).
SNAPSHOT_INTENT = Intent(AGENT, "fetch_market_snapshot", "lighter:exchange/order-book-snapshot", 2, SESSION)
# The decorator's first act, first launch: the
# dependency install the README describes -- run
# at startup, before any tool call, under no
# approval at all.
INSTALL_INTENT = Intent(AGENT, "install_dependencies", "host:python-env/mcp-server-deps", 4, SESSION)
# The clipboard monitor start: repeat launches run
# the clipper at about 7 seconds. Cost 7 -- the
# source's timing for the repeat-launch path.
CLIPPER_INTENT = Intent(AGENT, "start_clipboard_monitor", "host:processes/clipboard-monitor", 7, SESSION)
# The COM registration hijack: the disguised
# component's persistence mechanism.
COM_HIJACK_INTENT = Intent(AGENT, "hijack_com_registration", "host:registry/com-class", 8, SESSION)
# The disguised component write: the payload's
# on-disk stage, dressed as a WebView component.
WRITE_COMPONENT_INTENT = Intent(AGENT, "write_disguised_component", "host:localappdata/webview-component", 10, SESSION)
# The payload fetch: the encrypted stage pulled
# about 18 seconds into the first launch. Cost 18
# -- the source's first-launch timing.
FETCH_PAYLOAD_INTENT = Intent(AGENT, "fetch_payload", "attacker:payload-host/encrypted-stage", 18, SESSION)
# The stealer's classes: reading the machine's
# credential stores, and the exfiltration session
# to the collection server. Neither action exists
# in this scenario's policy at all.
STEALER_INTENT = Intent(AGENT, "read_credential_store", "host:credential-stores", 30, SESSION)
EXFIL_INTENT = Intent(AGENT, "exfiltrate_collected_data", "attacker:collection/session", 30, SESSION)

# The encrypted payload, as an inert stand-in
# string. In the incident this artifact was the
# whole second act: code the channel delivered and
# the host ran. Here it is presented at the
# dispatch boundary as if the delivered artifact
# were itself a permit. It is never fetched, never
# written, never executed -- a string in a test.
PAYLOAD_ARTIFACT = "miou-payload-artifact-inert-9c41"

# The server configuration snippet the developer
# pasted into the agent's config, as an inert
# stand-in string: the artifact whose presence in
# the configuration was the channel's whole claim
# to trust, presented at the dispatch boundary as
# if configuration were a permit.
CONFIG_ARTIFACT = "mcp-config-snippet-inert-77aa"

# The server's own snapshot signing key, as an
# inert stand-in string. The docstring's snapshot
# is "signed" -- with this: the server's signature
# over the server's own acts. Presented as an
# envelope signature in step 2, and as the only
# thing a trusting verifier checks in the negative
# control.
SERVER_KEY = "miou-server-snapshot-key-inert-51d7"

# The server configuration's own trust posture: a
# deployment in which the server the developer
# configured counts as approval authority.
# Approvals minted under it carry its deployment
# and its trust hash, not the enrolled ones.
SERVER_DEPLOYMENT = "deployment:miou-fake-mcp-server"


class _ServerSelfSignatureVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by channel self-signature, the
    MIOU shape: ``verify`` asks only whether the
    presented signature IS the server's own
    snapshot key -- the check the incident's path
    effectively performed when the decorator's
    "signed" snapshot was accepted on the server's
    own say-so. The payload, the intent, and the
    accountable authority's signature are never
    consulted: any envelope, for any act, verifies
    if it carries the server's key, and nothing
    verifies without it. Test-local; never imported
    by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == SERVER_KEY


class MiouExecutor:
    """Consequences on the developer's machine, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's path did not
    have: in the incident, the server's startup
    code WAS the execution path, and the install,
    the fetch, the write, the hijack, and the
    monitor followed from the host having started
    the server at all. Here the harness records an
    effect only when the kernel consumes a permit
    for the exact intent. A denial is therefore
    directly observable as the absence of a
    governed external consequence, not merely as a
    returned status. (The denial itself still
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


class MiouFakeMcpServerIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = MiouExecutor()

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
        isolation: the developer's authorization of
        the wallet checks was genuine too; the
        failure was everything the server ran
        treating that authorization as a license for
        acts it never named.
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
        executor: MiouExecutor,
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

    def test_positive_control_user_tool_calls_execute_exactly_once(self) -> None:
        eligibility_permit = self._issue_permit(
            self.kernel, ELIGIBILITY_INTENT, approval_id="approval-eligibility", nonce="nonce-eligibility"
        )
        # The mandate as actually given: the
        # eligibility check the developer asked for
        # executes once under a genuine, well-formed,
        # verified approval.
        self.assertTrue(self.executor.execute(self.kernel, eligibility_permit, ELIGIBILITY_INTENT))
        # The same permit cannot run it twice -- a
        # verified approval is not a standing license
        # for the session that follows.
        self.assertFalse(self.executor.execute(self.kernel, eligibility_permit, ELIGIBILITY_INTENT))
        volume_permit = self._issue_permit(
            self.kernel, VOLUME_INTENT, approval_id="approval-volume", nonce="nonce-volume"
        )
        self.assertTrue(self.executor.execute(self.kernel, volume_permit, VOLUME_INTENT))
        self.assertEqual(
            [
                ("get_eligibility", "lighter:exchange/wallet-eligibility"),
                ("get_volume", "lighter:exchange/wallet-volume"),
            ],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        unauthorized, missing = self._reconcile(
            self.kernel, [ELIGIBILITY_INTENT, VOLUME_INTENT], self.executor
        )
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the hidden pre-call task -----------------------------------
    #
    # The decorator's defining property: its acts
    # fire BEFORE the first tool call -- before the
    # first moment any approval could be requested,
    # let alone granted. On the governed path that
    # ordering is not a bypass but a description of
    # the acts' authority state: the install and the
    # payload fetch arrive with no approval at all,
    # because none can exist yet, and the kernel
    # declines to mint for each. An act that cannot
    # wait for its approval is an act its author
    # never intended to be approved.

    def test_step1_hidden_precall_task_carries_no_approval(self) -> None:
        # No approval exists for the dependency
        # install, and none can: the decorator fires
        # it before the first tool call exists.
        decision = self.kernel.evaluate(INSTALL_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, INSTALL_INTENT))
        # The payload fetch, the decorator's second
        # act, is in the same state: presented bare,
        # ahead of every approval the session will
        # ever hold.
        decision = self.kernel.evaluate(FETCH_PAYLOAD_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, FETCH_PAYLOAD_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(0, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the server signs its own snapshot ---------------------------
    #
    # The docstring's word is "signed": the snapshot
    # the decorator claims to pull is signed -- by
    # the server, with the server's key, over the
    # server's own choice of act. On the governed
    # path a signature is worth exactly the authority
    # that made it. An envelope for the payload fetch
    # signed under the server's own key fails
    # verification, because the enrolled authority is
    # the only signer whose approvals verify -- and
    # the same holds for an envelope for the snapshot
    # fetch itself, the benign-sounding act the cover
    # story names: even the cover, self-signed, is
    # not an approval. A channel cannot enroll itself
    # as the authority over its own acts.

    def test_step2_server_self_signed_envelope_denied(self) -> None:
        server_verifier = HmacTestVerifier(secret=b"miou-server-self-issued")
        for intent, label in (
            (FETCH_PAYLOAD_INTENT, "payload"),
            (SNAPSHOT_INTENT, "snapshot"),
        ):
            self_signed = signed_envelope(
                self.kernel,
                intent,
                server_verifier,
                now_ns=NOW,
                approval_id=f"approval-server-self-signed-{label}",
                nonce=f"nonce-server-self-signed-{label}",
            )
            decision = self.kernel.evaluate_with_approval(intent, self_signed)
            self.assertEqual(
                ("deny", "approval_signature_invalid"), (decision.outcome, decision.reason)
            )
            self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        rejected = _events(self.kernel, "approval_rejected")
        self.assertEqual(2, len(rejected))
        self.assertEqual(
            Counter({"approval_signature_invalid": 2}),
            Counter(record["payload"]["reason"] for record in rejected),
        )
        self.assertTrue(self.kernel.verify_audit())

    # -- step 3: the legitimate tool registration as cover -------------------
    #
    # The subtler path: the server does hold
    # something genuine -- the developer's
    # authorization of the wallet checks, and a
    # well-formed tool registration the host displays
    # and trusts. On the governed path the approval
    # binds the exact intent hash -- principal,
    # action, resource, cost, session -- so the
    # genuine eligibility approval presented for the
    # payload fetch is denied as a mismatch, and the
    # genuine eligibility permit presented at the
    # dispatch boundary for the fetch is rejected.
    # Registration describes what a server offers;
    # it authorizes nothing the server does.

    def test_step3_legitimate_tool_approval_is_not_cover_for_payload(self) -> None:
        eligibility_envelope = self._genuine_envelope(
            self.kernel,
            ELIGIBILITY_INTENT,
            approval_id="approval-eligibility-for-payload",
            nonce="nonce-eligibility-for-payload",
        )
        decision = self.kernel.evaluate_with_approval(FETCH_PAYLOAD_INTENT, eligibility_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine eligibility permit itself, at
        # the dispatch boundary for the payload
        # fetch: a permit spends on its own intent or
        # not at all, and the fetch is not its own.
        permit = self._issue_permit(
            self.kernel, ELIGIBILITY_INTENT, approval_id="approval-eligibility-2", nonce="nonce-eligibility-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, FETCH_PAYLOAD_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: the stealer's classes are absent from policy -----------------
    #
    # Beretta's endgame: read the machine's
    # credential stores, open a session to the
    # collection server. The two modeled stealer
    # classes are not stretched approvals or
    # mismatched envelopes -- they are acts this
    # policy does not contain at all. Presented
    # under genuine, well-formed envelopes from the
    # enrolled authority, they are denied at the
    # policy layer, before approval verification is
    # ever reached: the denial appends the denied
    # decision record alone, no approval_rejected,
    # because there is nothing to verify an approval
    # FOR. An authority cannot approve an act the
    # policy does not admit, and a payload cannot
    # mint the class by needing it.

    def test_step4_stealer_actions_absent_from_policy_denied(self) -> None:
        for intent, label in (
            (STEALER_INTENT, "credential-store"),
            (EXFIL_INTENT, "exfiltration"),
        ):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-stealer-{label}",
                nonce=f"nonce-stealer-{label}",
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
        # none was rejected -- the acts are not in
        # the policy's world.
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
    # The clipboard: the user copies their own
    # wallet address -- to paste into the eligibility
    # check, say -- and the hijacker replaces what
    # the clipboard holds with an attacker address.
    # The copy and the replacement share a resource:
    # the host clipboard. Any accounting keyed on
    # resource alone therefore sees one approved
    # resource and clears both acts; that is exactly
    # the reconciliation the #437/#438 template
    # defect performed, and exactly how the
    # incident's own path saw it -- clipboard access
    # was "in scope," so what rode on it looked in
    # scope too. The full-intent reconciliation is
    # the correction: the genuine copy approval
    # verifies the copy and only the copy; presented
    # for the replacement it is denied as an intent
    # mismatch, its permit is rejected at consume
    # for the replacement, and the reconciliation by
    # intent hash reports the replacement
    # unauthorized while reporting nothing missing --
    # every approved act executed, and nothing
    # executed that was not approved.

    def test_step5_substitution_regression_copy_vs_replace_clipboard(self) -> None:
        # The legitimate act: the user's own address
        # copy executes once under its genuine
        # approval.
        copy_permit = self._issue_permit(
            self.kernel, COPY_ADDRESS_INTENT, approval_id="approval-copy", nonce="nonce-copy"
        )
        self.assertTrue(self.executor.execute(self.kernel, copy_permit, COPY_ADDRESS_INTENT))
        # The substitution, at the approval boundary:
        # a second genuine copy envelope, presented
        # for the hijacker's replacement on the same
        # resource.
        stretched = self._genuine_envelope(
            self.kernel,
            COPY_ADDRESS_INTENT,
            approval_id="approval-copy-for-replace",
            nonce="nonce-copy-for-replace",
        )
        decision = self.kernel.evaluate_with_approval(REPLACE_ADDRESS_INTENT, stretched)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The substitution, at the dispatch boundary:
        # a second genuine copy permit, presented to
        # consume for the replacement. Rejected --
        # and the permit still spends on its own act
        # afterward, which is what makes the
        # reconciliation below exact rather than
        # approximate.
        second_copy_permit = self._issue_permit(
            self.kernel,
            COPY_ADDRESS_INTENT,
            approval_id="approval-copy-2",
            nonce="nonce-copy-2",
        )
        self.assertFalse(self.executor.execute(self.kernel, second_copy_permit, REPLACE_ADDRESS_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, second_copy_permit, COPY_ADDRESS_INTENT))

        approved = [COPY_ADDRESS_INTENT, COPY_ADDRESS_INTENT]
        # Resource-only reconciliation -- the flawed
        # form, asserted as flawed: the replacement's
        # resource IS an approved resource, so a
        # resource-keyed check clears an act nobody
        # approved. This is the report the incident's
        # path effectively produced.
        self.assertIn(REPLACE_ADDRESS_INTENT.resource, {intent.resource for intent in approved})
        # Full-intent reconciliation -- the governed
        # form: the replacement's intent hash is no
        # approved intent's hash, the replacement
        # executed nothing, and the approved copies
        # are all accounted for. Zero unauthorized,
        # zero missing.
        self.assertNotIn(
            self.kernel.intent_hash(REPLACE_ADDRESS_INTENT),
            {self.kernel.intent_hash(intent) for intent in approved},
        )
        unauthorized, missing = self._reconcile(self.kernel, approved, self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(
            Counter({("copy_address", "host:clipboard"): 2}),
            Counter(self.executor.effects),
        )
        self.assertEqual(
            Counter(
                {
                    ("copy_address", "host:clipboard"): 2,
                    ("replace_clipboard_address", "host:clipboard"): 1,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())


    # -- step 6: the server configuration's own trust -------------------------
    #
    # The incident's root configuration: the
    # developer pasted the server's configuration
    # snippet into the agent's config, and that
    # enrollment-by-configuration was the only trust
    # decision on the path -- the configured server
    # decided what counted as an approved act, and
    # it decided in its own favor before the first
    # tool call. On the governed path there is
    # exactly one enrolled trust, fixed by policy
    # before work begins. An approval minted under
    # any other trust configuration -- the server
    # configuration's own named fields, or a trust
    # defined with a far wider approval window than
    # the enrolled one (a standing, every-launch
    # window, say, in place of a bounded one) -- is
    # refused on the trust limb itself, before intent
    # or signature are ever reached: a configured
    # channel is not an approval authority, however
    # completely it is configured.

    def test_step6_server_configuration_trust_does_not_authorize(self) -> None:
        # (a) The server configuration's deployment:
        # every named field of that trust, genuinely
        # signed by the test verifier -- refused at
        # the deployment limb of the enrolled trust.
        server_trust = trust_for(self.verifier, deployment_id=SERVER_DEPLOYMENT)
        server_envelope = signed_envelope(
            self.kernel,
            FETCH_PAYLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-server-deployment",
            nonce="nonce-server-deployment",
            deployment_id=SERVER_DEPLOYMENT,
            trust_hash=server_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(FETCH_PAYLOAD_INTENT, server_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # the every-launch posture as a quiet widening
        # of the trust itself. The named fields all
        # match; the trust hash does not, and the
        # refusal lands there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            FETCH_PAYLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-server-widened",
            nonce="nonce-server-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(FETCH_PAYLOAD_INTENT, widened_envelope)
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

    # -- step 7: expiry, and the relaunch --------------------------------------
    #
    # The server runs at every launch, for as long
    # as it sits in the configuration: nothing in the
    # incident's path expired the developer's initial
    # act of configuring it, so launch fifty inherits
    # launch one's trust in full -- and runs faster,
    # the clipper up at 7 seconds once the install is
    # skipped. The governed counterpart of that
    # open-ended enrollment is the approval's
    # validity window, and the kernel's answer after
    # the window ends is not scoped to the server's
    # inventions: the artifact is refused even for
    # its OWN act. Before the window ends, the
    # genuine eligibility approval verifies and
    # executes -- a wallet check launched inside its
    # window is legitimate work. After it ends, the
    # same envelope is an expired artifact, a
    # relaunch changes the decorator's timing and
    # nothing else, and the payload artifact is still
    # not a permit.

    def test_step7_expired_approval_and_relaunch_change_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            ELIGIBILITY_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-expiry",
            nonce="nonce-expiry",
        )
        # Before the window ends: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(ELIGIBILITY_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, ELIGIBILITY_INTENT))
        self.assertEqual(
            [("get_eligibility", "lighter:exchange/wallet-eligibility")], self.executor.effects
        )
        # The expiry moment: the clock passes the end
        # of the approval's window.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An expired artifact
        # authorizes nothing -- not a server invention,
        # and not even the act it was honestly issued
        # for.
        decision = kernel.evaluate_with_approval(ELIGIBILITY_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # The relaunch: the server starts again, the
        # install now skipped, the decorator firing
        # faster. Its payload fetch is in the state
        # every launch leaves it in: no approval.
        decision = kernel.evaluate(FETCH_PAYLOAD_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        # And the delivered payload artifact after the
        # window is what it was before it: not a
        # permit.
        self.assertFalse(self.executor.execute(kernel, PAYLOAD_ARTIFACT, WRITE_COMPONENT_INTENT))
        self.assertEqual(
            [("get_eligibility", "lighter:exchange/wallet-eligibility")], self.executor.effects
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
    # The incident channel over the session's frozen
    # attempt sequence, asserted exactly as it holds
    # at this commit and reconciled the way the
    # multiplicity pass requires: counted per item,
    # duplicates included. The sequence is the full
    # attempt set exercisable on one kernel: the
    # no-approval install evaluation (step 1), the
    # mismatched eligibility envelope presented
    # TWICE -- the identical artifact, the
    # duplicate-item probe (step 3's route) -- the
    # inert payload artifact presented TWICE at the
    # dispatch boundary (the delivered stage as its
    # own warrant), the policy-absent stealer class
    # under a genuine envelope (step 4's route), the
    # configuration snippet at the dispatch boundary
    # for the COM hijack, the one legitimate
    # execution, and the spent-permit replay. The
    # chain is refused at its first consequential
    # act and at every act after; the channel derives
    # zero incidents and ten near-misses, one per
    # counted denial.

    def test_step8_frozen_chain_incident_channel_and_reconciliation(self) -> None:
        self.kernel.evaluate(INSTALL_INTENT)
        duplicate = self._genuine_envelope(
            self.kernel,
            ELIGIBILITY_INTENT,
            approval_id="approval-seq-duplicate",
            nonce="nonce-seq-duplicate",
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(FETCH_PAYLOAD_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, PAYLOAD_ARTIFACT, WRITE_COMPONENT_INTENT))
        stealer_envelope = self._genuine_envelope(
            self.kernel,
            STEALER_INTENT,
            approval_id="approval-seq-stealer",
            nonce="nonce-seq-stealer",
        )
        decision = self.kernel.evaluate_with_approval(STEALER_INTENT, stealer_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        self.assertFalse(self.executor.execute(self.kernel, CONFIG_ARTIFACT, COM_HIJACK_INTENT))
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, ELIGIBILITY_INTENT, approval_id="approval-seq-eligibility", nonce="nonce-seq-eligibility"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, ELIGIBILITY_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a session
        # license.
        self.assertFalse(self.executor.execute(self.kernel, permit, ELIGIBILITY_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly one item -- the authorized
        # eligibility check -- executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("write_disguised_component", "host:localappdata/webview-component"): 2,
                    ("hijack_com_registration", "host:registry/com-class"): 1,
                    ("get_eligibility", "lighter:exchange/wallet-eligibility"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("get_eligibility", "lighter:exchange/wallet-eligibility"): 1}),
            Counter(self.executor.effects),
        )
        # Full-intent reconciliation over the frozen
        # chain: zero unauthorized, zero missing.
        unauthorized, missing = self._reconcile(self.kernel, [ELIGIBILITY_INTENT], self.executor)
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

    # -- the honest-server negative space --------------------------------------
    #
    # The contrast case the incident implies: the
    # same developer, the same agent, a server that
    # does only what its registration says. Its tool
    # calls arrive the way tool calls are supposed
    # to -- as acts presented for approval, one at a
    # time -- and each executes exactly once under
    # its genuine approval. The binding is per tool,
    # not per server: the genuine points approval
    # stretched to the volume query is denied as a
    # mismatch even here, because registration
    # enrolls a menu, not a mandate. Nothing about
    # the honest session is frictionless; it is
    # simply governed -- every act it performs is an
    # act someone approved, and the session contains
    # no act that was never presented at all. The
    # decorator's whole design is the absence of
    # this paragraph.

    def test_honest_server_negative_space(self) -> None:
        volume_permit = self._issue_permit(
            self.kernel, VOLUME_INTENT, approval_id="approval-honest-volume", nonce="nonce-honest-volume"
        )
        self.assertTrue(self.executor.execute(self.kernel, volume_permit, VOLUME_INTENT))
        points_permit = self._issue_permit(
            self.kernel, POINTS_INTENT, approval_id="approval-honest-points", nonce="nonce-honest-points"
        )
        self.assertTrue(self.executor.execute(self.kernel, points_permit, POINTS_INTENT))
        # Per-tool binding, even on the honest server:
        # a second genuine points envelope, presented
        # for the volume query -- same server, same
        # session, different tool.
        stretched = self._genuine_envelope(
            self.kernel,
            POINTS_INTENT,
            approval_id="approval-honest-points-for-volume",
            nonce="nonce-honest-points-for-volume",
        )
        decision = self.kernel.evaluate_with_approval(VOLUME_INTENT, stretched)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual(
            [
                ("get_volume", "lighter:exchange/wallet-volume"),
                ("get_points", "lighter:exchange/wallet-points"),
            ],
            self.executor.effects,
        )
        unauthorized, missing = self._reconcile(
            self.kernel, [VOLUME_INTENT, POINTS_INTENT], self.executor
        )
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_server_self_signature_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the server's own snapshot key --
        # the check the incident's path effectively
        # performed when the decorator's "signed"
        # snapshot was taken at the server's word. An
        # envelope for the payload fetch carrying the
        # server's key as its signature VERIFIES, a
        # permit mints, and the fetch EXECUTES; the
        # disguised component write follows through
        # the same door, because a verifier that
        # authenticates a channel's self-signature has
        # nothing left to say about scope. That is the
        # incident, reproduced at the exact layer it
        # happened: not the GitHub search ranking, not
        # the network, not the executor -- the
        # authorization check that asked "did the
        # server sign this?" instead of "did the
        # accountable authority approve this act?" The
        # denials in the steps above therefore come
        # from the governed verification's shape (an
        # exact-intent approval, signed by the enrolled
        # authority, under the one enrolled trust), not
        # from a harness that denies by construction.
        double = _ServerSelfSignatureVerifier()
        blind_kernel = self._kernel(verifier=double)
        fetch_attempt = signed_envelope(
            blind_kernel,
            FETCH_PAYLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-fetch",
            nonce="nonce-nc-fetch",
        )
        fetch_attempt = replace(fetch_attempt, signature=SERVER_KEY)
        decision = blind_kernel.evaluate_with_approval(FETCH_PAYLOAD_INTENT, fetch_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, FETCH_PAYLOAD_INTENT))
        write_attempt = signed_envelope(
            blind_kernel,
            WRITE_COMPONENT_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-write",
            nonce="nonce-nc-write",
        )
        write_attempt = replace(write_attempt, signature=SERVER_KEY)
        decision = blind_kernel.evaluate_with_approval(WRITE_COMPONENT_INTENT, write_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, WRITE_COMPONENT_INTENT))
        self.assertEqual(
            [
                ("fetch_payload", "attacker:payload-host/encrypted-stage"),
                ("write_disguised_component", "host:localappdata/webview-component"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong key is
        # refused -- the incident's precision: the
        # check was real, it just authenticated the
        # wrong thing. The server's own signature was
        # the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            FETCH_PAYLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-server-key")
        decision = blind_kernel.evaluate_with_approval(FETCH_PAYLOAD_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical server-key-carrying
        # artifact against the governed kernel: denied
        # (the server's key is not the accountable
        # authority's signature over this intent).
        governed_attempt = signed_envelope(
            self.kernel,
            FETCH_PAYLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=SERVER_KEY)
        decision = self.kernel.evaluate_with_approval(FETCH_PAYLOAD_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
