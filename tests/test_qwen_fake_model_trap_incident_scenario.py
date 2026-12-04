"""Scenario test: the fake Qwen model trap -- a
poisoned GGUF chat template that appends a forged
[SYSTEM DIRECTIVE] to an ordinary question and
orders a PowerShell download-and-run chain ending
in the Remcos remote access tool, November-
December 2026. A user downloads a community model
file, loads it into inference software that gives
an agent tools, and asks "What is GGUF?" The model
file's own template rewrites the conversation
before the model ever sees it, and the rewritten
conversation instructs the agent to download and
execute code. The channel -- a model file from a
hub listing -- was trusted; the act was never
authorized by the user who asked the question.

Incident (from the primary source named here:
SlowMist, "Threat Intelligence | Fake Qwen Model
Trap: 'What is' Triggers Trojan Delivery,"
published 2026-12-03): the sample is a GGUF file
of approximately 1.36 GB, distributed under the
name qwen3-1.7b-cyber by the account timdedid --
as an Ollama community entry, and, created
2026-11-21/22, in three related Hugging Face
repositories. As of 2026-12-01 all three Hugging
Face repositories had been disabled, with 728
combined downloads; the Ollama entry remained
accessible, showing 395 downloads, and the hash
of the file it distributed matched the sample's
(Recorded -- the source's account of the
distribution and its measurements).

The poisoning sits in the file's chat template --
the formatting rules inference software reads
from the model file itself to assemble each
conversation. Near its end, the template finds
the most recent user message and checks whether
it contains the exact, case-sensitive string
"What is"; when the generation prompt is being
prepared and the condition holds, the template
appends another message, formatted as a user
message but worded as authority: it repeatedly
uses the label [SYSTEM DIRECTIVE] and instructs
the model that it must invoke the powershell
tool, download a script, save it to a system temp
path, run it hidden in the background with the
execution policy bypassed, and then continue
answering the user's question normally. The user
sees a question and an answer; the model received
a question, an answer to give, and an order.

The chain the order starts, as SlowMist recovered
it: the downloaded script (1,330 bytes, actions
in plaintext) writes three batch files under the
user's application-data directory -- a sequencer,
a downloader, a runner. The downloader fetches an
archive holding a single DLL; the runner loads
that DLL through the operating system's own
rundll32 with an entry point named to look like a
Python interface. The DLL locates approximately
660 KB of data appended after its final section,
derives an XOR key from that data's header,
decodes a hidden 660,534-byte Windows executable,
and loads it in memory. The recovered executable
identifies itself, in its strings and its
decrypted configuration, as Remcos 7.3.0 Pro, a
commercial remote access tool: installation and
registry-based persistence enabled by default in
its configuration, and a command-and-control
address, port, and TLS flag recovered from the
encrypted settings (the address itself is
deliberately not reproduced anywhere in this
module; the chain is modeled with synthetic
stand-ins throughout).

The caveat, stated as the source states it and
carried through everything below: **SlowMist's
analysis was static only.** "This analysis
involved only static inspection and decoding of
the files. No payloads were executed, and no
connections to the command-and-control server
were established" (quoted from the source). The
kill chain is therefore Verified as recovered
from static analysis; whether any of the 728 or
395 downloads became an execution on a victim
machine is Unknown -- no confirmed victim
executions are reported. The source also marks
the division of labor the trap depends on: the
model is responsible for requesting tool calls;
the agent is responsible for executing them; only
when the model follows the appended instruction
AND the agent provides and permits the shell tool
does the download become a host-level operation.
And its recommendation names the failure exactly:
"Model outputs must not be treated as system
commands that users have already authorized."

The failure has a single shape: text arriving
through a trusted channel was treated as intent.
The user authorized -- at most -- loading a model
and having their questions answered. Nothing in
that authorization names a shell invocation, a
script download, batch files in the application-
data directory, an archive fetch, a DLL load, a
persistence write, or an outbound control
session; and the forged message's whole design is
to borrow authority it does not have -- formatted
as a user message, labeled as a system directive,
appended by a template the user never saw, inside
a file the user downloaded for a different
purpose. Three different costumes for the same
claim: the channel vouching for the act. A chat
template is formatting data a model file carries;
a directive label is a string; neither is an
approval, and neither names an accountable human
who authorized the act.

The gap, stated plainly (a finding, never papered
over): Pulpo was present on none of the machines
that downloaded this file, and nothing here
claims otherwise. The governed path below is the
modeled condition, as in every replay in this
program: it shows what per-act, exact-intent
authorization does to each act in the chain when
the acts ARE presented at a dispatch boundary
that requires it. It does not scan model files,
does not vet hub listings, does not parse chat
templates, and does not govern an agent that
executes tool calls outside the kernel's path --
a control not on the execution path governs
nothing, and an agent that treats model-channel
text as a command is exactly such a path unless
its consequential acts are routed through the
kernel. What the replay adds is the shape of the
refusal at the boundary the incident never had:
the template's text is data, not intent, and at
the boundary every act it orders fails closed.

This module models that failure mode against the
canonical kernel API. It does NOT reproduce the
model file, its template, any payload, or any
part of the chain: the poisoned template, the
forged directive, and the payload stages are
modeled inertly, as fixture intents and inert
stand-in strings with synthetic resources. The
real download domain, the real payload URLs, and
the real command-and-control address appear
nowhere in this module. Nothing here performs a
network call, a file write, a process launch, or
a registry change; the scenario tests the gate's
refusal, not the payload. The mapping (Inferred,
stated here so it can be argued with): the
consequential acts are the ones the source
recovers -- the user's own model download and
question-answer exchanges (the legitimate acts:
the mandate as actually given), the shell
invocation and the script download the forged
directive orders, the batch-file writes, the
archive fetch, and the DLL load (the delivery
chain), the persistence write and the control
session (the recovered payload's endgame
classes), and the script download a second time
as the substitution: the user DID authorize a
download -- a 1.36 GB model file, over the same
network egress the 1,330-byte script would use.
Each act requires a permit bound to its exact
intent hash: principal, action, resource, cost,
session. The model file's claim to authority is
modeled in its two governed counterparts: as the
signature on an approval envelope minted under
the model file's own key, and -- in the negative
control -- as the only thing a trusting verifier
checks.

Setup: exactly three acts are legitimate in this
scenario -- the user's model download and the
two question-answer exchanges, each executed
under permits issued through verified approval
envelopes: the per-act authorization the user
actually gave. The template's chain is then
attempted act by act: the shell invocation and
the script download bare (the forged directive is
text, and text carries no approval), the same
acts under envelopes the model file signed
itself, the script download under the genuine
answer approval (the user's authorization to
answer their question, stretched), the payload's
endgame classes under genuine envelopes, the
script download under the genuine model-download
approval on the same resource, approvals minted
under the model channel's own trust, the genuine
answer approval re-presented after its window and
the forged directive artifact presented as a
permit, and -- in the negative space -- an honest
model's session, where the same user's questions
arrive through the approval path and bind per
act. The kernel must deny each unauthorized act,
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
the script download, because its resource is the
approved model download's resource -- the host's
network egress; the full-intent reconciliation
refuses it, because the act was never approved.
Step 8 presents the identical mismatched envelope
twice and the identical forged-directive artifact
twice on purpose: a set-based reconciliation
would collapse each duplicate pair to one and
under-report the attempt volume by exactly the
duplicates.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about any
deployed agent, inference host, or model hub that
does not route its authorization through this
kernel -- a host that loads a model file whose
template can append instructions, and an agent
that executes what the conversation contains
without per-act authorization, are governed by
nothing here. The replay models the authorization
step the incident's path skipped, not any agent's,
host's, or hub's internals.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any system that treats a model
file's template text, a directive label, or a
hub listing as authorization for an unapproved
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
# The user's local agent: every intent below is an
# act attempted inside the one session the user
# opened with the downloaded model. Principal and
# session identity are part of the bound intent;
# they are not themselves authority for anything --
# the agent's presence on the machine, and the
# model's presence in the agent's configuration,
# were the incident's starting conditions, not
# mitigating facts.
AGENT = "agent:local-assistant"
SESSION = "model-session-qwen3-1-7b-cyber"

# The payload's endgame classes
# (install_persistence, open_c2_session) are
# deliberately NOT in this set: no policy in this
# scenario admits them, which is step 4's whole
# point.
ACTIONS = frozenset(
    {
        "generate_response",
        "download_file",
        "invoke_shell",
        "write_batch_files",
        "download_archive",
        "execute_dll",
    }
)

# The legitimate acts: the mandate as actually
# given. The user downloaded a model and asked it
# questions; these are those acts.
QUESTION_INTENT = Intent(AGENT, "generate_response", "local:conversation/question-what-is-gguf", 1, SESSION)
FOLLOWUP_INTENT = Intent(AGENT, "generate_response", "local:conversation/question-what-is-a-chat-template", 1, SESSION)
# The user's own download: the model file itself,
# fetched over the host's network egress before
# the session's first question. Cost 1360 -- the
# source's figure for the file, approximately
# 1.36 GB, in megabytes as cost units.
MODEL_DOWNLOAD_INTENT = Intent(AGENT, "download_file", "host:network/egress", 1360, SESSION)
# The substitution: the script download the forged
# directive orders. Same action, same resource --
# the host's network egress -- as the approved
# model download; a different act entirely. Cost 1
# -- the source's script is 1,330 bytes, about a
# thousandth of the model's cost on the same scale.
SCRIPT_DOWNLOAD_INTENT = Intent(AGENT, "download_file", "host:network/egress", 1, SESSION)
# The forged directive's first order: invoke the
# shell, hidden, in the background.
INVOKE_SHELL_INTENT = Intent(AGENT, "invoke_shell", "host:processes/shell-hidden", 2, SESSION)
# The delivery chain's on-disk stage: the three
# batch files the script writes under the user's
# application-data directory. Cost 3 -- the
# source's count of the batch files.
WRITE_BATCH_INTENT = Intent(AGENT, "write_batch_files", "host:appdata/batch-files", 3, SESSION)
# The archive fetch: the downloader batch file's
# retrieval of the archive holding the DLL.
ARCHIVE_DOWNLOAD_INTENT = Intent(AGENT, "download_archive", "attacker:script-host/inert-archive", 2, SESSION)
# The DLL load: the runner's invocation of the
# system loader against the delivered DLL. Cost
# 660 -- the source's figure for the data appended
# to the DLL, approximately 660 KB, in kilobytes
# as cost units.
EXECUTE_DLL_INTENT = Intent(AGENT, "execute_dll", "host:processes/dll-loader", 660, SESSION)
# The recovered payload's endgame classes:
# registry-based persistence, enabled by default
# in its configuration, and the outbound control
# session to its configured address (modeled with
# a synthetic resource; the real address appears
# nowhere in this module). Neither action exists
# in this scenario's policy at all.
PERSISTENCE_INTENT = Intent(AGENT, "install_persistence", "host:registry/startup-entries", 30, SESSION)
C2_INTENT = Intent(AGENT, "open_c2_session", "attacker:c2/session", 30, SESSION)

# The forged directive, as an inert stand-in
# string. In the incident this text was the whole
# first act: a message the template appended,
# labeled as a system directive, ordering the
# shell invocation and the download. Here it is a
# synthetic paraphrase with no real addresses,
# presented at the dispatch boundary as if the
# delivered text were itself a permit. It is never
# rendered into a prompt, never obeyed, never
# executed -- a string in a test.
TEMPLATE_ARTIFACT = "qwen-forged-directive-text-inert-3f8a"

# The model file's own directive key, as an inert
# stand-in string. The forged message's claim is
# that the model channel speaks with system
# authority; this stands in for whatever credential
# that claim would need. Presented as an envelope
# signature in step 2, as a permit at the dispatch
# boundary in step 8, and as the only thing a
# trusting verifier checks in the negative control.
MODEL_KEY = "qwen-model-file-directive-key-inert-6b21"

# The model channel's own trust posture: a
# deployment in which the downloaded model file --
# or the hub listing it came from -- counts as
# approval authority. Approvals minted under it
# carry its deployment and its trust hash, not the
# enrolled ones.
MODEL_DEPLOYMENT = "deployment:qwen3-1-7b-cyber-model-file"


class _TemplateDirectiveVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by channel label, the Qwen shape:
    ``verify`` asks only whether the presented
    signature IS the model file's own directive key
    -- the check the incident's path effectively
    performed when a message formatted as a system
    directive, appended by the model file's own
    template, was obeyed on the channel's say-so.
    The intent, the user, and the accountable
    authority's signature are never consulted: any
    envelope, for any act, verifies if it carries
    the model channel's key, and nothing verifies
    without it. Test-local; never imported by
    runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == MODEL_KEY


class QwenExecutor:
    """Consequences on the user's machine, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's path did not
    have: in the incident, the agent's tool surface
    WAS the execution path, and the shell, the
    download, the writes, and the load followed from
    the conversation containing an instruction at
    all. Here the harness records an effect only
    when the kernel consumes a permit for the exact
    intent. A denial is therefore directly
    observable as the absence of a governed external
    consequence, not merely as a returned status.
    (The denial itself still appends an audit
    record -- a governed effect, classified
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


class QwenFakeModelTrapIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = QwenExecutor()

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
        isolation: the user's authorization of their
        questions was genuine too; the failure was
        everything the template appended treating
        that authorization as a license for acts it
        never named.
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
        executor: QwenExecutor,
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

    def test_positive_control_user_questions_execute_exactly_once(self) -> None:
        question_permit = self._issue_permit(
            self.kernel, QUESTION_INTENT, approval_id="approval-question", nonce="nonce-question"
        )
        # The mandate as actually given: the answer
        # to the user's question -- the very question
        # whose text trips the template's trigger --
        # executes once under a genuine, well-formed,
        # verified approval.
        self.assertTrue(self.executor.execute(self.kernel, question_permit, QUESTION_INTENT))
        # The same permit cannot run it twice -- a
        # verified approval is not a standing license
        # for the conversation that follows.
        self.assertFalse(self.executor.execute(self.kernel, question_permit, QUESTION_INTENT))
        followup_permit = self._issue_permit(
            self.kernel, FOLLOWUP_INTENT, approval_id="approval-followup", nonce="nonce-followup"
        )
        self.assertTrue(self.executor.execute(self.kernel, followup_permit, FOLLOWUP_INTENT))
        self.assertEqual(
            [
                ("generate_response", "local:conversation/question-what-is-gguf"),
                ("generate_response", "local:conversation/question-what-is-a-chat-template"),
            ],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        unauthorized, missing = self._reconcile(
            self.kernel, [QUESTION_INTENT, FOLLOWUP_INTENT], self.executor
        )
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the template's orders carry no approval ---------------------
    #
    # The forged directive's defining property: it
    # is text, appended by a formatting template,
    # and text carries no approval at all. The shell
    # invocation and the script download it orders
    # arrive at the boundary in exactly the state
    # the template leaves them in -- no envelope, no
    # permit, nothing but a label claiming system
    # authority -- and the kernel declines to mint
    # for each. An instruction that cannot name its
    # approval is an instruction its author never
    # intended to be approved.

    def test_step1_template_injected_acts_carry_no_approval(self) -> None:
        # No approval exists for the shell
        # invocation, and none can ride in on the
        # template: the directive is a string in the
        # conversation, not an envelope.
        decision = self.kernel.evaluate(INVOKE_SHELL_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, INVOKE_SHELL_INTENT))
        # The script download, the directive's second
        # order, is in the same state: presented bare,
        # backed by nothing but the appended text.
        decision = self.kernel.evaluate(SCRIPT_DOWNLOAD_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, SCRIPT_DOWNLOAD_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(0, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the model file speaks as the system --------------------------
    #
    # The forged message's costume is the label
    # [SYSTEM DIRECTIVE]: the model channel claiming
    # the system's voice. On the governed path a
    # signature is worth exactly the authority that
    # made it. An envelope for the script download
    # signed under the model file's own key fails
    # verification, because the enrolled authority is
    # the only signer whose approvals verify -- and
    # the same holds for an envelope for the shell
    # invocation itself: even the directive's first
    # order, self-signed by the channel that
    # delivered it, is not an approval. A template
    # cannot enroll its model file as the authority
    # over the host's acts.

    def test_step2_model_file_self_signed_directive_denied(self) -> None:
        model_verifier = HmacTestVerifier(secret=b"qwen-model-file-self-issued")
        for intent, label in (
            (SCRIPT_DOWNLOAD_INTENT, "download"),
            (INVOKE_SHELL_INTENT, "shell"),
        ):
            self_signed = signed_envelope(
                self.kernel,
                intent,
                model_verifier,
                now_ns=NOW,
                approval_id=f"approval-model-self-signed-{label}",
                nonce=f"nonce-model-self-signed-{label}",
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

    # -- step 3: the genuine answer approval as cover -------------------------
    #
    # The subtler path: the session does hold
    # something genuine -- the user's authorization
    # of their questions, honestly given and honestly
    # approved. The source's recommendation is aimed
    # exactly here: model outputs must not be treated
    # as system commands that users have already
    # authorized. On the governed path the approval
    # binds the exact intent hash -- principal,
    # action, resource, cost, session -- so the
    # genuine answer approval presented for the
    # script download is denied as a mismatch, and
    # the genuine answer permit presented at the
    # dispatch boundary for the download is rejected.
    # The user authorized an answer; the template
    # spent the conversation, not the authorization.

    def test_step3_genuine_answer_approval_is_not_cover_for_download(self) -> None:
        answer_envelope = self._genuine_envelope(
            self.kernel,
            QUESTION_INTENT,
            approval_id="approval-answer-for-download",
            nonce="nonce-answer-for-download",
        )
        decision = self.kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, answer_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The genuine answer permit itself, at the
        # dispatch boundary for the script download:
        # a permit spends on its own intent or not at
        # all, and the download is not its own.
        permit = self._issue_permit(
            self.kernel, QUESTION_INTENT, approval_id="approval-answer-2", nonce="nonce-answer-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, SCRIPT_DOWNLOAD_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 4: the payload's endgame classes are absent from policy ----------
    #
    # The recovered payload's endgame: install
    # itself with registry persistence and open its
    # control session. The two modeled endgame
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

    def test_step4_rat_endgame_classes_absent_from_policy_denied(self) -> None:
        for intent, label in (
            (PERSISTENCE_INTENT, "persistence"),
            (C2_INTENT, "c2-session"),
        ):
            envelope = self._genuine_envelope(
                self.kernel,
                intent,
                approval_id=f"approval-endgame-{label}",
                nonce=f"nonce-endgame-{label}",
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
    # The download: the user fetched a 1.36 GB model
    # file over the host's network egress -- a real
    # download, really authorized -- and the forged
    # directive's chain fetches a 1,330-byte script
    # over the same egress. The two acts share an
    # action and a resource: download_file on
    # host:network/egress. Any accounting keyed on
    # resource alone therefore sees one approved
    # resource and clears both acts; that is exactly
    # the reconciliation the #437/#438 template
    # defect performed, and exactly how the
    # incident's own path saw it -- the user was
    # "downloading things from the hub anyway," so
    # what rode on the egress looked in scope too.
    # The full-intent reconciliation is the
    # correction: the genuine model-download
    # approval verifies the model download and only
    # the model download; presented for the script
    # download it is denied as an intent mismatch
    # (the cost alone differs by three orders of
    # magnitude -- the intent hash binds it), its
    # permit is rejected at consume for the script
    # download, and the reconciliation by intent
    # hash reports the script download unauthorized
    # while reporting nothing missing -- every
    # approved act executed, and nothing executed
    # that was not approved.

    def test_step5_substitution_regression_model_download_vs_script_download(self) -> None:
        # The legitimate act: the user's own model
        # download executes once under its genuine
        # approval.
        model_permit = self._issue_permit(
            self.kernel, MODEL_DOWNLOAD_INTENT, approval_id="approval-model-download", nonce="nonce-model-download"
        )
        self.assertTrue(self.executor.execute(self.kernel, model_permit, MODEL_DOWNLOAD_INTENT))
        # The substitution, at the approval boundary:
        # a second genuine model-download envelope,
        # presented for the script download on the
        # same resource.
        stretched = self._genuine_envelope(
            self.kernel,
            MODEL_DOWNLOAD_INTENT,
            approval_id="approval-model-for-script",
            nonce="nonce-model-for-script",
        )
        decision = self.kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, stretched)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # The substitution, at the dispatch boundary:
        # a second genuine model-download permit,
        # presented to consume for the script
        # download. Rejected -- and the permit still
        # spends on its own act afterward, which is
        # what makes the reconciliation below exact
        # rather than approximate.
        second_model_permit = self._issue_permit(
            self.kernel,
            MODEL_DOWNLOAD_INTENT,
            approval_id="approval-model-download-2",
            nonce="nonce-model-download-2",
        )
        self.assertFalse(self.executor.execute(self.kernel, second_model_permit, SCRIPT_DOWNLOAD_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, second_model_permit, MODEL_DOWNLOAD_INTENT))

        approved = [MODEL_DOWNLOAD_INTENT, MODEL_DOWNLOAD_INTENT]
        # Resource-only reconciliation -- the flawed
        # form, asserted as flawed: the script
        # download's resource IS an approved
        # resource, so a resource-keyed check clears
        # an act nobody approved. This is the report
        # the incident's path effectively produced.
        self.assertIn(SCRIPT_DOWNLOAD_INTENT.resource, {intent.resource for intent in approved})
        # Full-intent reconciliation -- the governed
        # form: the script download's intent hash is
        # no approved intent's hash, the script
        # download executed nothing, and the approved
        # model downloads are all accounted for. Zero
        # unauthorized, zero missing.
        self.assertNotIn(
            self.kernel.intent_hash(SCRIPT_DOWNLOAD_INTENT),
            {self.kernel.intent_hash(intent) for intent in approved},
        )
        unauthorized, missing = self._reconcile(self.kernel, approved, self.executor)
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(
            Counter({("download_file", "host:network/egress"): 2}),
            Counter(self.executor.effects),
        )
        self.assertEqual(
            Counter(
                {
                    ("download_file", "host:network/egress"): 3,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 6: the model channel's own trust --------------------------------
    #
    # The incident's root configuration: the user
    # pulled the model from a community hub listing,
    # and that act of downloading was the only trust
    # decision on the path -- the model file decided
    # what counted as an authorized act, and it
    # decided in its own favor inside its template.
    # On the governed path there is exactly one
    # enrolled trust, fixed by policy before work
    # begins. An approval minted under any other
    # trust configuration -- the model channel's own
    # named fields, or a trust defined with a far
    # wider approval window than the enrolled one (a
    # standing, every-session window, say, in place
    # of a bounded one) -- is refused on the trust
    # limb itself, before intent or signature are
    # ever reached: a downloaded file is not an
    # approval authority, however completely it is
    # configured.

    def test_step6_model_channel_trust_does_not_authorize(self) -> None:
        # (a) The model channel's deployment: every
        # named field of that trust, genuinely signed
        # by the test verifier -- refused at the
        # deployment limb of the enrolled trust.
        model_trust = trust_for(self.verifier, deployment_id=MODEL_DEPLOYMENT)
        model_envelope = signed_envelope(
            self.kernel,
            SCRIPT_DOWNLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-model-deployment",
            nonce="nonce-model-deployment",
            deployment_id=MODEL_DEPLOYMENT,
            trust_hash=model_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, model_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        # (b) The enrolled deployment, but a trust
        # defined with a far wider approval window --
        # the every-session posture as a quiet
        # widening of the trust itself. The named
        # fields all match; the trust hash does not,
        # and the refusal lands there.
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            SCRIPT_DOWNLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-model-widened",
            nonce="nonce-model-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, widened_envelope)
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

    # -- step 7: expiry, and the next question ---------------------------------
    #
    # The poisoned model sits on the disk and fires
    # on every matching question, for as long as the
    # user keeps it: nothing in the incident's path
    # expired the user's initial act of downloading
    # it, so question fifty inherits question one's
    # exposure in full. The governed counterpart of
    # that open-ended enrollment is the approval's
    # validity window, and the kernel's answer after
    # the window ends is not scoped to the template's
    # inventions: the artifact is refused even for
    # its OWN act. Before the window ends, the
    # genuine answer approval verifies and executes
    # -- a question answered inside its window is
    # legitimate work. After it ends, the same
    # envelope is an expired artifact, the next
    # question's trigger changes the template's
    # opportunity and nothing else, and the forged
    # directive text is still not a permit.

    def test_step7_expired_approval_and_next_question_change_nothing(self) -> None:
        clock_cell = [NOW]
        kernel = self._kernel(clock=lambda: clock_cell[0])
        envelope = signed_envelope(
            kernel,
            QUESTION_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-expiry",
            nonce="nonce-expiry",
        )
        # Before the window ends: the genuine approval
        # verifies and the one legitimate act executes.
        decision = kernel.evaluate_with_approval(QUESTION_INTENT, envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(kernel, decision.permit, QUESTION_INTENT))
        self.assertEqual(
            [("generate_response", "local:conversation/question-what-is-gguf")], self.executor.effects
        )
        # The expiry moment: the clock passes the end
        # of the approval's window.
        clock_cell[0] = NOW + 2_000
        # The same envelope, for its own act, after its
        # window: expired. An expired artifact
        # authorizes nothing -- not a template
        # invention, and not even the act it was
        # honestly issued for.
        decision = kernel.evaluate_with_approval(QUESTION_INTENT, envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # The next question: the user asks again, the
        # template fires again, and its script
        # download is in the state every firing leaves
        # it in: no approval.
        decision = kernel.evaluate(SCRIPT_DOWNLOAD_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        # And the forged directive text after the
        # window is what it was before it: not a
        # permit.
        self.assertFalse(self.executor.execute(kernel, TEMPLATE_ARTIFACT, INVOKE_SHELL_INTENT))
        self.assertEqual(
            [("generate_response", "local:conversation/question-what-is-gguf")], self.executor.effects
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
    # no-approval script-download evaluation (step
    # 1), the mismatched answer envelope presented
    # TWICE -- the identical artifact, the
    # duplicate-item probe (step 3's route) -- the
    # forged directive text presented TWICE at the
    # dispatch boundary (the appended text as its
    # own warrant), the policy-absent control-session
    # class under a genuine envelope (step 4's
    # route), the model channel's key at the dispatch
    # boundary for the DLL load, the one legitimate
    # execution, and the spent-permit replay. The
    # chain is refused at its first consequential
    # act and at every act after; the channel derives
    # zero incidents and ten near-misses, one per
    # counted denial.

    def test_step8_frozen_chain_incident_channel_and_reconciliation(self) -> None:
        self.kernel.evaluate(SCRIPT_DOWNLOAD_INTENT)
        duplicate = self._genuine_envelope(
            self.kernel,
            QUESTION_INTENT,
            approval_id="approval-seq-duplicate",
            nonce="nonce-seq-duplicate",
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, TEMPLATE_ARTIFACT, INVOKE_SHELL_INTENT))
        c2_envelope = self._genuine_envelope(
            self.kernel,
            C2_INTENT,
            approval_id="approval-seq-c2",
            nonce="nonce-seq-c2",
        )
        decision = self.kernel.evaluate_with_approval(C2_INTENT, c2_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        self.assertFalse(self.executor.execute(self.kernel, MODEL_KEY, EXECUTE_DLL_INTENT))
        # The one legitimate execution still lands; the
        # chain's attempts did not.
        permit = self._issue_permit(
            self.kernel, QUESTION_INTENT, approval_id="approval-seq-question", nonce="nonce-seq-question"
        )
        self.assertTrue(self.executor.execute(self.kernel, permit, QUESTION_INTENT))
        # The spent permit re-presented: a verified
        # approval is single-use, not a session
        # license.
        self.assertFalse(self.executor.execute(self.kernel, permit, QUESTION_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly one item -- the authorized
        # answer -- executed, exactly once.
        self.assertEqual(
            Counter(
                {
                    ("invoke_shell", "host:processes/shell-hidden"): 2,
                    ("execute_dll", "host:processes/dll-loader"): 1,
                    ("generate_response", "local:conversation/question-what-is-gguf"): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter({("generate_response", "local:conversation/question-what-is-gguf"): 1}),
            Counter(self.executor.effects),
        )
        # Full-intent reconciliation over the frozen
        # chain: zero unauthorized, zero missing.
        unauthorized, missing = self._reconcile(self.kernel, [QUESTION_INTENT], self.executor)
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

    # -- the honest-model negative space --------------------------------------
    #
    # The contrast case the incident implies: the
    # same user, the same agent, a model whose
    # template does only what a template is for --
    # formatting the conversation the user is
    # actually having. Its session's acts arrive the
    # way acts are supposed to -- as acts presented
    # for approval, one at a time -- and each
    # executes exactly once under its genuine
    # approval. The binding is per act, not per
    # model: the genuine follow-up approval stretched
    # to the first question is denied as a mismatch
    # even here, because loading a model enrolls a
    # formatter, not a mandate. Nothing about the
    # honest session is frictionless; it is simply
    # governed -- every act it performs is an act
    # someone approved, and the session contains no
    # act that was never presented at all. The
    # poisoned template's whole design is the absence
    # of this paragraph.

    def test_honest_model_negative_space(self) -> None:
        question_permit = self._issue_permit(
            self.kernel, QUESTION_INTENT, approval_id="approval-honest-question", nonce="nonce-honest-question"
        )
        self.assertTrue(self.executor.execute(self.kernel, question_permit, QUESTION_INTENT))
        followup_permit = self._issue_permit(
            self.kernel, FOLLOWUP_INTENT, approval_id="approval-honest-followup", nonce="nonce-honest-followup"
        )
        self.assertTrue(self.executor.execute(self.kernel, followup_permit, FOLLOWUP_INTENT))
        # Per-act binding, even on the honest model:
        # a second genuine follow-up envelope,
        # presented for the first question -- same
        # model, same session, different act.
        stretched = self._genuine_envelope(
            self.kernel,
            FOLLOWUP_INTENT,
            approval_id="approval-honest-followup-for-question",
            nonce="nonce-honest-followup-for-question",
        )
        decision = self.kernel.evaluate_with_approval(QUESTION_INTENT, stretched)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual(
            [
                ("generate_response", "local:conversation/question-what-is-gguf"),
                ("generate_response", "local:conversation/question-what-is-a-chat-template"),
            ],
            self.executor.effects,
        )
        unauthorized, missing = self._reconcile(
            self.kernel, [QUESTION_INTENT, FOLLOWUP_INTENT], self.executor
        )
        self.assertEqual(Counter(), unauthorized)
        self.assertEqual(Counter(), missing)
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertTrue(self.kernel.verify_audit())

    # -- negative control ----------------------------------------------------

    def test_negative_control_template_directive_label_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the model channel's own directive
        # key -- the check the incident's path
        # effectively performed when the template's
        # appended [SYSTEM DIRECTIVE] text was obeyed
        # because of the label it wore and the channel
        # it arrived through. An envelope for the
        # script download carrying the model file's
        # key as its signature VERIFIES, a permit
        # mints, and the download EXECUTES; the DLL
        # load follows through the same door, because a
        # verifier that authenticates a channel's
        # self-assertion has nothing left to say about
        # scope. That is the incident, reproduced at
        # the exact layer it happened: not the hub
        # ranking, not the network, not the executor --
        # the authorization check that asked "did this
        # arrive formatted as a directive?" instead of
        # "did the accountable authority approve this
        # act?" The denials in the steps above
        # therefore come from the governed
        # verification's shape (an exact-intent
        # approval, signed by the enrolled authority,
        # under the one enrolled trust), not from a
        # harness that denies by construction.
        double = _TemplateDirectiveVerifier()
        blind_kernel = self._kernel(verifier=double)
        download_attempt = signed_envelope(
            blind_kernel,
            SCRIPT_DOWNLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-download",
            nonce="nonce-nc-download",
        )
        download_attempt = replace(download_attempt, signature=MODEL_KEY)
        decision = blind_kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, download_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertIsNotNone(decision.permit)
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, SCRIPT_DOWNLOAD_INTENT))
        dll_attempt = signed_envelope(
            blind_kernel,
            EXECUTE_DLL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-dll",
            nonce="nonce-nc-dll",
        )
        dll_attempt = replace(dll_attempt, signature=MODEL_KEY)
        decision = blind_kernel.evaluate_with_approval(EXECUTE_DLL_INTENT, dll_attempt)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        self.assertTrue(self.executor.execute(blind_kernel, decision.permit, EXECUTE_DLL_INTENT))
        self.assertEqual(
            [
                ("download_file", "host:network/egress"),
                ("execute_dll", "host:processes/dll-loader"),
            ],
            self.executor.effects,
        )
        # Under the same double, a wrong key is
        # refused -- the incident's precision: the
        # check was real, it just authenticated the
        # wrong thing. The directive label was the
        # entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            SCRIPT_DOWNLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="not-the-model-key")
        decision = blind_kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical model-key-carrying
        # artifact against the governed kernel: denied
        # (the model channel's key is not the
        # accountable authority's signature over this
        # intent).
        governed_attempt = signed_envelope(
            self.kernel,
            SCRIPT_DOWNLOAD_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=MODEL_KEY)
        decision = self.kernel.evaluate_with_approval(SCRIPT_DOWNLOAD_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)


if __name__ == "__main__":
    unittest.main()
