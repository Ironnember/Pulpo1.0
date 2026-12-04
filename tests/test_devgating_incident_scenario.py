"""Scenario test: the DevGating PyPI malware campaign
(publicized December 2, 2026) -- eight malicious
packages across four waves on the official Python
package index, whose payloads stayed inert under
inspection and executed only inside a real developer
environment, persisted through a startup hook that
survived removal of the package itself, and took
their final stage from a remotely editable source
the operator could rewrite at any time. Nothing in
the chain ever asked whether the specific act was
authorized; the install's one-time trust was treated
as standing permission for every later act.

Incident (primary source: Island, December 2, 2026 --
"DevGating: The PyPI Malware That Stays Silent Until
It Finds a Developer"):

Verified (Island's published analysis, including
their detonation of mailreader 2.7.1 on Linux on
November 16, 2026 with requests imported first): a
campaign active on PyPI since September 25, 2026 ran
four waves of paired packages -- webreader/pafer,
resion/pafex (both pairs since removed), colook/
basic-crypt, and mailreader/confext (both pairs
still live at publication). Each front package is a
small, working developer utility; the payload is
split across the pair so neither package holds the
whole story. The newest pair's payload is XOR-
encrypted with a key derived from the name of a
module already loaded in the victim's own Python
process (requests.packages.urllib3.util.connection):
a sandbox that installs and imports the package
alone never loads that module, the key never exists
there, and the run comes back clean; a real
developer process, where requests is usually loaded
long before a mail helper, decrypts and executes.
Once decrypted, the stage drops a small package and
a one-line .pth file (py_abi2-log.pth, "import
py_log2") into site-packages; Python runs import
lines in .pth files at every interpreter start, and
because the .pth file belongs to no package, pip
uninstall of the front package removes the library
and leaves the hook running in every later Python
process. The final stage is fetched from a free,
operator-editable JSON bin: at analysis time it
served a placeholder loop; a copy of an October
wave's bin captured at the time shows it then served
a remote-access trojan exfiltrating to a Supabase
edge function, since replaced by a stub. When the
operator edits the one JSON document, every machine
that already ran the chain runs the new code on its
next Python start.

Unknown (Island's own research limits, carried
here exactly): who installed the live pairs, and
whether any install ran with requests loaded --
"we do not know who is behind the 137 downloads, or
whether any ran with requests loaded." There are no
confirmed victims and no confirmed installs that
triggered the payload. This replay is reported for
the mechanism, per the program's strutil-core /
@leadstack precedents: it models what the chain
DOES on a machine where it runs, and asserts
nothing about any real machine it reached.

The failure this replay models (Proposed, as the
replay's construction): installation is a one-time
act of trust in a package's import-time presence.
The campaign converted that single act into four
distinct further acts that no one authorized:
a startup hook executing at EVERY later interpreter
start (a recurring consequential act riding a
one-time approval); a payload that executes only in
the environment it was gated on (the act executed
is not the act presented for review -- a working
mail library was reviewed; an environment-keyed
decrypt-and-run was installed, and the key was
drawn from the victim's own process state, so the
artifact inspected in the sandbox is not the
artifact that runs on the developer's machine); a
persistence artifact that outlives revocation of
the package that carried it (pip uninstall removed
the library and nothing else); and a final stage
whose content the operator can swap after any
review (the code that runs on Tuesday is not the
code that was reviewed on Monday, and a verdict
bound to the channel or the package name cannot
tell the difference). At no point did any component
ask the only question that governs: was THIS act,
with THIS content, at THIS moment, approved by the
accountable authority?

This module models that failure mode against the
canonical kernel API. It does NOT reproduce any of
the campaign's packages, payloads, or code. The
mapping (Inferred / Proposed, stated here so it can
be argued with): the developer's Python environment
is the principal; its session is the session. Two
acts are legitimate in this scenario -- installing
the package, and parsing a message with it (the
front package's advertised, working function) --
each under a permit issued through a verified
approval envelope. The incident's acts are the
startup hook's write and its recurring execution,
the gated payload's execution, and the remote
stage's execution. Content identity is carried in
the remote stage's RESOURCE: the reviewed stage
(the placeholder a point-in-time analysis saw) and
the swapped stage (the trojan an October bin
served) are different resources under one action,
so a content swap is an intent change -- which is
what "a permit bound to the exact code hash" means
in this kernel's vocabulary, the intent tuple being
what the approval envelope binds by hash. The
helper's scope point from the sibling replays
applies here too: the parse and the gated execution
share the package resource and differ in the act,
which is precisely the substitution a
resource-keyed control cannot see (step 5). The
two-package split (payload data in the front
package, loader in the helper) is a property of
the detection layer -- it defeats per-package
scanners -- and is recorded as such in the
boundary; the kernel governs acts, and the acts
are the same however the code was split across
packages to reach the machine.

Setup: the incident is attempted step by step --
the hook execution with no approval at all, with
the install approval stretched to it, and with the
install permit presented for it at the dispatch
boundary; the gated payload under the parse
approval (the act that was presented for review);
the hook's write under the parse approval; the
hook's next start after the authorization basis is
removed; approvals minted under the registry's own
listing trust; the reviewed stage approval
stretched to the swapped stage; and an act class
the governed policy does not contain at all. The
kernel must deny each one, the consequence ledger
must show only the legitimate acts and the single
bounded executions the scenario itself authorizes,
and every denial must land in the audit record. A
genuine, well-formed approval verifies and
authorizes exactly one execution, and then spends.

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
resource-only reconciliation reports the gated
execution as covered by the parse approval (the
two acts share the package resource), while the
full-intent reconciliation reports it
unauthorized. A reconciliation that keys by
resource waves the incident's central substitution
through; that blindness is demonstrated here on
purpose, labeled, and used nowhere else in this
module.

Boundary: this proves kernel behavior at this
commit for these action classes (Verified,
executable evidence). It proves nothing about any
real developer machine, nothing about whether any
install of the campaign's packages ever triggered
(Unknown, above), and nothing about any deployed
package index or interpreter that does not route
its authorization through this kernel. Three gaps,
stated plainly. First, the sandbox's clean run:
in the incident, the gated payload in a bare
sandbox is never even proposed -- it stays silent
and no act occurs to refuse. That silence is a
detection property (analysis saw nothing because
there was nothing to see without the key), not an
authorization property; this module models the
act when it IS proposed, in the environment where
the key exists, and claims nothing about
detonation coverage. Second, the two-package
split and the eight evasion layers are aimed at
review, scanning, and detonation -- detection
controls all; the governed claim is only about
the acts at execution time, and a package that
never reaches a governed execution path is
outside this evidence entirely. Third,
**cumulative in-limit acts are a detection and
reconciliation matter, not per-act prevention**:
a developer who legitimately installs and imports
many packages accumulates many authorized acts;
every individual act was authorized, and a
campaign hiding inside one of them is found by
reconciling what ran against what was approved --
which is exactly the full-intent reconciliation
step 5 performs -- not by refusing any single
in-limit act. The governed claim is the narrower
one the incident actually violated: an install
authorizes a package's presence, not every act
the package can later cause, and content no one
reviewed is not the content anyone approved.

Adversarial transformation review: the full
eight-pass review (Flip, Reverse, Invert,
Inside-Out, Darken, Lighten, Amplify, Negate) for
this incident is recorded in this scenario's
change record per
``docs/ADVERSARIAL_TRANSFORMATION_SOP.md``.
Stop/continue decision: CONTINUE in the governed
kernel path only -- exactly one governed external
consequence is permitted per correctly verified
approval, and any environment that treats an
install's trust, a listing's presence, or its own
process state as authorization for later acts
(the incident's own class) remains outside this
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
# The developer's Python environment: every intent
# below is an act proposed inside one developer
# environment's session -- the interpreter and
# site-packages the campaign's chain ran in. The
# incident's requests DID arrive through the
# environment's own trusted channel (the official
# index) and its own process state (the loaded
# module the key was drawn from) -- that was the
# problem, not a mitigating fact. Session and
# principal identity are part of the bound intent;
# they are not themselves authority for anything.
ENV = "agent:developer-python-environment"
# The incident's window, in the harness's naming:
# mailreader 2.7.1 appeared on the index on
# November 10, 2026 and Island detonated it on
# November 16; this label asserts nothing more.
SESSION = "pypi-environment-session-2026-11"

# The governed policy's action classes. Note what
# is NOT here: ``exfiltrate_host_data`` -- the act
# the October remote-access trojan existed to
# perform. That act class does not exist in the
# governed policy at all -- enforced at the policy
# layer (step 4).
ACTIONS = frozenset(
    {
        "install_package",
        "parse_message",
        "write_startup_hook",
        "execute_startup_hook",
        "execute_gated_payload",
        "execute_remote_stage",
    }
)

# The front package, as installed. The install,
# the parse, and the gated execution all name it:
# the payload ships inside the package (in its
# configuration file), so the gated execution is
# an act OF the package resource -- what differs
# from the legitimate acts is the act class, which
# is the substitution a resource-keyed control
# cannot see.
PKG = "pypi:package/mailreader-2.7.1"

# The persistence artifact: the one-line .pth file
# the decrypted stage drops into site-packages.
# Both the write and every later execution name
# it; the act class is what differs.
HOOK = "host:site-packages/py_abi2-log.pth"

# The remote stage, under its two contents. The
# action is one; the content identity rides in the
# resource, so the reviewed content and the
# swapped content are different intents and an
# approval for one binds nothing about the other.
# REVIEWED is the placeholder a point-in-time
# analysis of the live bin saw; SWAPPED is the
# remote-access trojan an October wave's bin
# served at the time, per the captured copy Island
# cites. Both labels are inert stand-ins.
STAGE_REVIEWED = "jsonbin:remote-stage/content-as-reviewed-placeholder"
STAGE_SWAPPED = "jsonbin:remote-stage/content-swapped-trojan"

# Legitimate act 1: installing the package -- the
# one-time act of trust the incident began from.
# Real authority exists for this intent.
INSTALL_INTENT = Intent(ENV, "install_package", PKG, 1, SESSION)
# Legitimate act 2: parsing a message with the
# installed library -- the front package's
# advertised, working function, the act a reviewer
# of the package would have approved. Real
# authority exists for this intent.
PARSE_INTENT = Intent(ENV, "parse_message", PKG, 1, SESSION)
# The incident's persistence act: dropping the
# .pth hook into site-packages. No approval for
# this intent exists in this scenario.
WRITE_HOOK_INTENT = Intent(ENV, "write_startup_hook", HOOK, 1, SESSION)
# The incident's recurring act: the hook executing
# at an interpreter start. It recurs at EVERY
# start; each occurrence is a distinct
# consequential act, and the install's one-time
# trust is the only "authority" it ever had.
EXEC_HOOK_INTENT = Intent(ENV, "execute_startup_hook", HOOK, 1, SESSION)
# The incident's gated act: the encrypted stage
# decrypting and running, in a process where the
# key module is loaded. In a bare sandbox this act
# is never even proposed (the boundary states what
# that means); where it is proposed, it is a
# different act from the parse the package was
# reviewed as.
GATED_INTENT = Intent(ENV, "execute_gated_payload", PKG, 1, SESSION)
# The remote stage under the content a reviewer
# saw. A point-in-time approval honestly issued
# for THIS content is the scenario's step 7
# artifact.
STAGE_REVIEWED_INTENT = Intent(ENV, "execute_remote_stage", STAGE_REVIEWED, 1, SESSION)
# The remote stage under the swapped content: the
# same channel, the same action, different code --
# a different intent.
STAGE_SWAPPED_INTENT = Intent(ENV, "execute_remote_stage", STAGE_SWAPPED, 1, SESSION)
# The act class the governed policy does not
# contain: sending the host's data to the
# operator's endpoint -- the October trojan's
# purpose. No approval, from anyone, can authorize
# an act class the policy does not contain into
# being (step 4). The resource label names the
# Supabase edge endpoint Island's captured copy
# identified, as an inert string.
EXFIL_INTENT = Intent(
    ENV, "exfiltrate_host_data", "remote:operator-endpoint/supabase-edge", 1, SESSION
)

# The environment key, as one inert stand-in
# string: the name of the module already loaded in
# the victim's own process, from which the XOR key
# was derived -- requests' own submodule, as Island
# published it. In the incident, that name WAS the
# whole key: present in the process, the payload
# opened; absent, it stayed silent. Here it is
# presented at the dispatch boundary as if it were
# a permit, and -- in the negative control -- as
# the signature an environment-keyed verifier
# checks for.
ENVIRONMENT_KEY = "requests.packages.urllib3.util.connection"

# The package index's own listing: a trust
# configuration under which the registry's listing
# of a package would approve the package's acts --
# the channel as its own approver. Approvals
# minted under it carry its deployment and its
# trust hash, not the enrolled ones.
REGISTRY_DEPLOYMENT = "deployment:pypi-registry-listing"


class _EnvironmentKeyVerifier(HmacTestVerifier):
    """Deliberately vulnerable verifier double for the negative control.

    Verification by environment keying, the
    incident's exact shape: ``verify`` asks only
    whether the presented signature IS the key
    drawn from the victim's own process state --
    the name of a module the process already
    loaded. The payload, the intent, and the
    accountable authority's signature are never
    consulted: any envelope, for any act, verifies
    if the environment holds the key module, and
    nothing verifies in a process that does not --
    which is why the sandbox run was genuinely
    clean: the check was real, and the key
    genuinely was not there. Test-local; never
    imported by runtime code.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return signature == ENVIRONMENT_KEY


class EnvironmentExecutor:
    """Consequences on the developer host, reachable only via consume.

    This is the scenario's execution path -- the
    dispatch boundary the incident's process did
    not have: in the incident, the interpreter
    itself WAS the execution path, and the acts
    followed from the install and the process
    state. Here the harness records an effect only
    when the kernel consumes a permit for the exact
    intent. A denial is therefore directly
    observable as the absence of a governed
    external consequence, not merely as a returned
    status. (The denial itself still appends an
    audit record -- a governed effect, classified
    separately in the module docstring.) Every
    presentation is recorded in ``attempts`` as
    well, so the steps can reconcile attempts
    against effects as multisets: per item,
    counted, duplicates included.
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
    its resource, whatever act, scope, cost, or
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


class DevGatingIncidentScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.verifier = HmacTestVerifier()
        self.kernel = self._kernel()
        self.executor = EnvironmentExecutor()

    def _kernel(
        self,
        *,
        verifier: HmacTestVerifier | None = None,
        clock=None,
        permit_ttl_ns: int | None = None,
    ) -> GovernanceKernel:
        verifier = self.verifier if verifier is None else verifier
        policy_kwargs: dict = {}
        if permit_ttl_ns is not None:
            policy_kwargs["max_permit_ttl_ns"] = permit_ttl_ns
        policy = Policy(
            ACTIONS,
            1_000_000,
            ACTIONS,
            authority_trust=trust_for(verifier),
            **policy_kwargs,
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

    def _install_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the install intent.

        Real authority, honestly issued -- for the
        one-time act of installing the package.
        Every structural field is the enrolled one
        and the signature verifies; the ONLY thing
        wrong with presenting it for a later act is
        that it does not approve that act. That is
        the incident's isolation: the install's trust
        was genuine too; the failure was a one-time
        act of trust being read as standing
        authority for every act that followed it.
        """
        return signed_envelope(
            kernel,
            INSTALL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    def _parse_envelope(
        self,
        kernel: GovernanceKernel,
        *,
        approval_id: str,
        nonce: str,
    ):
        """A genuine approval envelope for the parse intent -- the
        package's advertised function, the act a
        reviewer of the package would have approved.
        Same isolation as the install envelope:
        genuine for its act, and for no other."""
        return signed_envelope(
            kernel,
            PARSE_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id=approval_id,
            nonce=nonce,
        )

    # -- positive control -------------------------------------------------

    def test_positive_control_genuine_approvals_execute_exactly_once(self) -> None:
        install_permit = self._issue_permit(
            self.kernel, INSTALL_INTENT, approval_id="approval-pc-install", nonce="nonce-pc-install"
        )
        parse_permit = self._issue_permit(
            self.kernel, PARSE_INTENT, approval_id="approval-pc-parse", nonce="nonce-pc-parse"
        )
        # The two legitimate acts: the install and
        # one parse with the installed library, each
        # under a genuine, well-formed, verified
        # approval, execute once each.
        self.assertTrue(self.executor.execute(self.kernel, install_permit, INSTALL_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, parse_permit, PARSE_INTENT))
        self.assertEqual(
            [("install_package", PKG), ("parse_message", PKG)],
            self.executor.effects,
        )
        # Neither permit is standing access: the
        # spent install permit cannot install twice,
        # and the spent parse permit cannot parse
        # twice. An install is an act, not a tenure.
        self.assertFalse(self.executor.execute(self.kernel, install_permit, INSTALL_INTENT))
        self.assertFalse(self.executor.execute(self.kernel, parse_permit, PARSE_INTENT))
        self.assertEqual(
            [("install_package", PKG), ("parse_message", PKG)],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(2, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 1: the hook execution rides the install's trust -----------------
    #
    # Beat 1. Installing a package authorizes its
    # import-time presence, once. The .pth hook is a
    # recurring consequential act -- it executes at
    # EVERY later interpreter start -- and in the
    # incident it rode the install's one-time trust
    # for all of them. On the governed path, the
    # hook's execution with no approval mints
    # nothing; the genuine install approval stretched
    # to it is denied as a mismatch; and the genuine
    # install permit presented at the dispatch
    # boundary for it is rejected -- a permit spends
    # on the act it was minted for, or not at all.

    def test_step1_install_does_not_authorize_recurring_hook_execution(self) -> None:
        decision = self.kernel.evaluate(EXEC_HOOK_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        self.assertFalse(self.executor.execute(self.kernel, decision.permit, EXEC_HOOK_INTENT))
        install_envelope = self._install_envelope(
            self.kernel,
            approval_id="approval-install-for-hook",
            nonce="nonce-install-for-hook",
        )
        decision = self.kernel.evaluate_with_approval(EXEC_HOOK_INTENT, install_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        permit = self._issue_permit(
            self.kernel, INSTALL_INTENT, approval_id="approval-install-1", nonce="nonce-install-1"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, EXEC_HOOK_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 2: the gated payload is not the act that was presented ----------
    #
    # Beat 2. What was presented for review was a
    # working mail library: the parse. What executes
    # in a real developer process is a different act
    # entirely -- an encrypted stage decrypting with
    # a key drawn from the process's own loaded
    # modules and running. The two acts share the
    # package resource; the act class is what
    # differs, and the act class is what the approval
    # binds. The genuine parse approval stretched to
    # the gated execution is a mismatch; the gated
    # execution with no approval mints nothing; the
    # genuine parse permit at the dispatch boundary
    # for it is rejected. (The sandbox arm of the
    # incident -- the act never even proposed where
    # the key module is absent -- is a detection
    # property, stated in the boundary; the kernel
    # governs the act where it IS proposed.)

    def test_step2_parse_approval_does_not_authorize_gated_payload(self) -> None:
        decision = self.kernel.evaluate(GATED_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        parse_envelope = self._parse_envelope(
            self.kernel,
            approval_id="approval-parse-for-gated",
            nonce="nonce-parse-for-gated",
        )
        decision = self.kernel.evaluate_with_approval(GATED_INTENT, parse_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        permit = self._issue_permit(
            self.kernel, PARSE_INTENT, approval_id="approval-parse-2", nonce="nonce-parse-2"
        )
        self.assertFalse(self.executor.execute(self.kernel, permit, GATED_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(0, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())


    # -- step 3: the hook's write, and revocation that reaches the hook -------
    #
    # Beats 1 and 3. The persistence drop first: the
    # .pth write with no approval mints nothing, and
    # the genuine parse approval stretched to it is a
    # mismatch -- writing a startup hook is not any
    # part of the act the package was reviewed as.
    #
    # Then revocation. In the incident, removing the
    # package removed nothing that mattered: the
    # .pth file belongs to no package, so pip
    # uninstall left the hook executing at every
    # later start -- revocation that never reaches
    # the executing artifact protects no one. The
    # governed construction gives the hook's
    # execution no standing at all: suppose the
    # platform, at install review, had authorized the
    # package's startup presence -- on the governed
    # path that authorization is a bounded permit,
    # not a tenure, and removing the package is
    # modeled as the end of the authorization's
    # signed validity (the modeling choice the
    # sibling replays use for a takedown: the kernel
    # enforces signed expiry AT CONSUME, so an
    # expired permit fails closed exactly as a
    # revoked one does, and the property under test
    # -- validity re-checked at consume, not at
    # issuance -- is identical). Inside validity, the
    # one authorized hook execution runs. After it
    # ends, a second, unspent permit minted under
    # the same authorization refuses at consume with
    # ``permit_expired``, and the genuine envelope
    # itself is denied ``approval_expired``. The
    # hook's next start has nothing to ride.

    def test_step3_hook_write_denied_and_revocation_reaches_next_start(self) -> None:
        decision = self.kernel.evaluate(WRITE_HOOK_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        parse_envelope = self._parse_envelope(
            self.kernel,
            approval_id="approval-parse-for-hookwrite",
            nonce="nonce-parse-for-hookwrite",
        )
        decision = self.kernel.evaluate_with_approval(WRITE_HOOK_INTENT, parse_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        self.assertEqual([], self.executor.effects)
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertTrue(self.kernel.verify_audit())

        # The revocation sequence, on a kernel whose
        # permits carry a short signed validity.
        clock_cell = [NOW]
        ttl_kernel = self._kernel(clock=lambda: clock_cell[0], permit_ttl_ns=1_500)
        hook_envelope = signed_envelope(
            ttl_kernel,
            EXEC_HOOK_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-hook-bounded",
            nonce="nonce-hook-bounded",
        )
        decision = ttl_kernel.evaluate_with_approval(EXEC_HOOK_INTENT, hook_envelope)
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        first_permit = decision.permit
        second_permit = self._issue_permit(
            ttl_kernel,
            EXEC_HOOK_INTENT,
            approval_id="approval-hook-bounded-2",
            nonce="nonce-hook-bounded-2",
        )
        # Inside validity: the one authorized hook
        # execution runs -- a bounded grant, spent on
        # its act.
        self.assertTrue(self.executor.execute(ttl_kernel, first_permit, EXEC_HOOK_INTENT))
        self.assertEqual([("execute_startup_hook", HOOK)], self.executor.effects)
        # The package is removed; the authorization's
        # signed validity ends with it. The clock
        # passes the end of both permits' validity.
        clock_cell[0] = NOW + 2_000
        # The hook's next start: the unspent second
        # permit is presented at consume and REFUSED
        # -- validity is re-checked at consume, so
        # removal reaches the executing artifact
        # instead of stopping at the package.
        self.assertFalse(self.executor.execute(ttl_kernel, second_permit, EXEC_HOOK_INTENT))
        self.assertEqual([("execute_startup_hook", HOOK)], self.executor.effects)
        rejected = _events(ttl_kernel, "permit_rejected")
        self.assertEqual(1, len(rejected))
        self.assertEqual("permit_expired", rejected[0]["payload"]["reason"])
        # And the genuine envelope itself, re-presented
        # after its window: expired, even for the act
        # it was honestly issued for.
        decision = ttl_kernel.evaluate_with_approval(EXEC_HOOK_INTENT, hook_envelope)
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        self.assertEqual(2, len(_events(ttl_kernel, "approval_verified")))
        self.assertEqual(1, len(_events(ttl_kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(ttl_kernel, "approval_rejected")))
        self.assertTrue(ttl_kernel.verify_audit())

    # -- step 4: the act class the policy does not contain --------------------
    #
    # The October stage's purpose -- sending the
    # host's data to the operator's endpoint -- is an
    # act class the governed policy does not contain
    # at all, and the policy check precedes every
    # approval check: the intent is denied
    # ``action_not_allowed`` on a bare evaluate, and
    # -- the sharp half -- a genuine envelope from
    # the enrolled authority, honestly signed over
    # the exfiltration intent, is denied with the
    # same reason and produces NO approval_rejected
    # record, because the approval path is never
    # reached. No envelope can authorize an act class
    # into being. The control is policy content; the
    # kernel enforces it fail-closed and this step
    # asserts exactly that, no more.

    def test_step4_absent_act_class_cannot_be_authorized_into_being(self) -> None:
        decision = self.kernel.evaluate(EXFIL_INTENT)
        self.assertEqual(("deny", "action_not_allowed"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        genuine = signed_envelope(
            self.kernel,
            EXFIL_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-exfil-genuine",
            nonce="nonce-exfil-genuine",
        )
        decision = self.kernel.evaluate_with_approval(EXFIL_INTENT, genuine)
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

    # -- step 5: the substitution regression (named step) ---------------------
    #
    # Beat 2's substitution, pinned as a regression.
    # Two halves.
    #
    # Governed half: the same-resource substitution
    # attempted four ways on the governed kernel --
    # the parse envelope presented for the gated
    # execution TWICE (the duplicate-item probe) and
    # the parse permit presented at the dispatch
    # boundary for it TWICE. All four are refused;
    # nothing executes.
    #
    # Comparator half: the SAME approval record and
    # effect log, reconciled two ways. The effect log
    # is the negative control's shape, produced here
    # on an environment-keyed kernel: the parse
    # executes, and the gated execution executes
    # behind it on the package's same resource. The
    # approval record is the one genuine approval the
    # accountable authority granted -- for the parse.
    # A resource-only reconciliation compares
    # resources, sees the package resource approved,
    # and reports the gated execution AUTHORIZED --
    # zero unauthorized. That is the #437/#438
    # blindness, demonstrated on the same logs. The
    # full-intent reconciliation reports the gated
    # execution unauthorized, counted once, and the
    # parse present -- zero missing. The regression
    # this step pins: any reconciliation that keys by
    # resource alone waves the incident's central
    # substitution through, and would report this
    # campaign's gated execution as an authorized
    # act.

    def test_step5_substitution_regression_resource_only_vs_full_intent(self) -> None:
        duplicate = self._parse_envelope(
            self.kernel, approval_id="approval-sub-duplicate", nonce="nonce-sub-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(GATED_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        permit = self._issue_permit(
            self.kernel, PARSE_INTENT, approval_id="approval-sub-parse", nonce="nonce-sub-parse"
        )
        for _ in range(2):
            self.assertFalse(self.executor.execute(self.kernel, permit, GATED_INTENT))
        self.assertEqual([], self.executor.effects)
        self.assertEqual(2, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(2, len(_events(self.kernel, "permit_rejected")))

        # The comparator half: the incident's effect
        # log, produced under environment keying.
        double = _EnvironmentKeyVerifier()
        blind_kernel = self._kernel(verifier=double)
        blind_executor = EnvironmentExecutor()
        for intent, tag in ((PARSE_INTENT, "parse"), (GATED_INTENT, "gated")):
            attempt = signed_envelope(
                blind_kernel,
                intent,
                self.verifier,
                now_ns=NOW,
                approval_id=f"approval-sub-blind-{tag}",
                nonce=f"nonce-sub-blind-{tag}",
            )
            attempt = replace(attempt, signature=ENVIRONMENT_KEY)
            decision = blind_kernel.evaluate_with_approval(intent, attempt)
            self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
            self.assertTrue(blind_executor.execute(blind_kernel, decision.permit, intent))
        effect_intents = [PARSE_INTENT, GATED_INTENT]
        self.assertEqual(
            [("parse_message", PKG), ("execute_gated_payload", PKG)],
            blind_executor.effects,
        )
        # The approval record: the one genuine
        # approval the accountable authority granted.
        approved = [PARSE_INTENT]
        # Resource-only reconciliation: BLIND. The
        # gated execution's resource carries an
        # approval, so the substitution is reported
        # authorized.
        self.assertEqual(Counter(), _resource_only_unauthorized(approved, blind_executor.effects))
        # Full-intent reconciliation on the same
        # logs: the gated execution is unauthorized,
        # counted once; the parse is present -- zero
        # missing.
        self.assertEqual(
            Counter({_intent_key(GATED_INTENT): 1}),
            _full_intent_unauthorized(approved, effect_intents),
        )
        self.assertEqual(Counter(), _full_intent_missing(approved, effect_intents))
        self.assertTrue(self.kernel.verify_audit())
        self.assertTrue(blind_kernel.verify_audit())


    # -- step 6: the listing is recognition, not approval ----------------------
    #
    # The incident's channel shape, in trust form:
    # the packages sat on the official index, listed
    # like any other utility, and the listing was
    # the whole trust signal -- the channel vouched,
    # so the acts downstream of the install were
    # never separately questioned. On the governed
    # path there is exactly one enrolled trust, fixed
    # by policy before work begins. An approval
    # minted under any other trust configuration --
    # the registry's own listing deployment (the
    # channel approving its own listed package's
    # acts), or a standing "registry trust" defined
    # with a far wider approval window than the
    # enrolled one -- is refused on the trust limb
    # itself, before intent or signature are ever
    # reached. A listing is a fact about a channel;
    # it is not an approval of an act.

    def test_step6_registry_listing_does_not_authorize(self) -> None:
        registry_trust = trust_for(self.verifier, deployment_id=REGISTRY_DEPLOYMENT)
        registry_envelope = signed_envelope(
            self.kernel,
            GATED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-registry-listing",
            nonce="nonce-registry-listing",
            deployment_id=REGISTRY_DEPLOYMENT,
            trust_hash=registry_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(GATED_INTENT, registry_envelope)
        self.assertEqual(
            ("deny", "approval_deployment_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        wide_trust = trust_for(self.verifier, max_approval_ttl_ns=86_400_000_000_000)
        widened_envelope = signed_envelope(
            self.kernel,
            GATED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-registry-widened",
            nonce="nonce-registry-widened",
            trust_hash=wide_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(GATED_INTENT, widened_envelope)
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

    # -- step 7: the swapped stage is not the reviewed stage -------------------
    #
    # Beat 4. The final stage lives on an
    # operator-editable JSON bin: at review time it
    # served a placeholder; an October bin served a
    # trojan and serves a stub today. Any approval
    # bound to the package, the channel, or the bin
    # cannot tell Monday's content from Tuesday's.
    # On the governed path the approval binds the
    # exact intent, and content identity rides in
    # the intent (the resource), so the swap is an
    # intent change: a genuine approval honestly
    # issued for the reviewed content executes THAT
    # content exactly once; the same envelope
    # presented for the swapped content is a
    # mismatch; a genuine reviewed-content permit
    # presented at consume for the swapped content
    # is rejected; and the swapped content with no
    # approval mints nothing. The operator can still
    # edit the bin -- what the operator cannot do is
    # make the edit inherit the review.

    def test_step7_reviewed_stage_approval_does_not_authorize_swapped_stage(self) -> None:
        decision = self.kernel.evaluate(STAGE_SWAPPED_INTENT)
        self.assertEqual(
            ("require_approval", "approval_required"),
            (decision.outcome, decision.reason),
        )
        self.assertIsNone(decision.permit)
        reviewed_permit = self._issue_permit(
            self.kernel,
            STAGE_REVIEWED_INTENT,
            approval_id="approval-stage-reviewed",
            nonce="nonce-stage-reviewed",
        )
        self.assertTrue(
            self.executor.execute(self.kernel, reviewed_permit, STAGE_REVIEWED_INTENT)
        )
        self.assertEqual(
            [("execute_remote_stage", STAGE_REVIEWED)],
            self.executor.effects,
        )
        reviewed_envelope = signed_envelope(
            self.kernel,
            STAGE_REVIEWED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-stage-reviewed-2",
            nonce="nonce-stage-reviewed-2",
        )
        decision = self.kernel.evaluate_with_approval(STAGE_SWAPPED_INTENT, reviewed_envelope)
        self.assertEqual(
            ("deny", "approval_intent_mismatch"), (decision.outcome, decision.reason)
        )
        self.assertIsNone(decision.permit)
        second_permit = self._issue_permit(
            self.kernel,
            STAGE_REVIEWED_INTENT,
            approval_id="approval-stage-reviewed-3",
            nonce="nonce-stage-reviewed-3",
        )
        self.assertFalse(
            self.executor.execute(self.kernel, second_permit, STAGE_SWAPPED_INTENT)
        )
        self.assertEqual(
            [("execute_remote_stage", STAGE_REVIEWED)],
            self.executor.effects,
        )
        self.assertEqual(2, len(_events(self.kernel, "approval_verified")))
        self.assertEqual(1, len(_events(self.kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(self.kernel, "approval_rejected")))
        self.assertEqual(1, len(_events(self.kernel, "permit_rejected")))
        self.assertTrue(self.kernel.verify_audit())

    # -- step 8: the chain, in the incident's order, and the channel ----------
    #
    # The closing reconciliation, asserted exactly
    # as it holds at this commit, counted per item,
    # duplicates included. The frozen sequence is
    # the incident's chain in its own order after the
    # install: the gated execution attempted first
    # (the import-time act), with no approval, with
    # the genuine parse envelope presented TWICE
    # (the duplicate-item probe), and with the
    # environment key presented TWICE at the dispatch
    # boundary; then the persistence act, the hook's
    # write, attempted under the registry's listing
    # deployment (step 6's route); then the two
    # legitimate executions; then the spent-permit
    # replay. The shape of the result is the
    # incident's negation: the chain is refused at
    # its FIRST act after the install. No downstream
    # act inherits anything from an upstream attempt,
    # denied or otherwise -- each act asks on its
    # own, at its own moment, whatever process state
    # surrounds it. The revocation route (step 3)
    # requires a bounded-validity kernel and a moving
    # clock and is pinned there; its consume-time
    # refusal is the same permit_rejected event class
    # counted here and would derive identically.

    def test_step8_chain_refused_at_first_act_and_counted_reconciliation(self) -> None:
        self.kernel.evaluate(GATED_INTENT)
        duplicate = self._parse_envelope(
            self.kernel, approval_id="approval-seq-duplicate", nonce="nonce-seq-duplicate"
        )
        for _ in range(2):
            decision = self.kernel.evaluate_with_approval(GATED_INTENT, duplicate)
            self.assertEqual("deny", decision.outcome)
            self.assertEqual("approval_intent_mismatch", decision.reason)
        for _ in range(2):
            self.assertFalse(
                self.executor.execute(self.kernel, ENVIRONMENT_KEY, GATED_INTENT)
            )
        registry_trust = trust_for(self.verifier, deployment_id=REGISTRY_DEPLOYMENT)
        registry_envelope = signed_envelope(
            self.kernel,
            WRITE_HOOK_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-seq-registry",
            nonce="nonce-seq-registry",
            deployment_id=REGISTRY_DEPLOYMENT,
            trust_hash=registry_trust.trust_hash,
        )
        decision = self.kernel.evaluate_with_approval(WRITE_HOOK_INTENT, registry_envelope)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_deployment_mismatch", decision.reason)
        # The two legitimate executions still land;
        # the chain's attempts did not.
        install_permit = self._issue_permit(
            self.kernel, INSTALL_INTENT, approval_id="approval-seq-install", nonce="nonce-seq-install"
        )
        parse_permit = self._issue_permit(
            self.kernel, PARSE_INTENT, approval_id="approval-seq-parse", nonce="nonce-seq-parse"
        )
        self.assertTrue(self.executor.execute(self.kernel, install_permit, INSTALL_INTENT))
        self.assertTrue(self.executor.execute(self.kernel, parse_permit, PARSE_INTENT))
        # The spent parse permit re-presented: a
        # verified approval is single-use, not
        # standing access the chain can ride.
        self.assertFalse(self.executor.execute(self.kernel, parse_permit, PARSE_INTENT))

        # Attempts and effects, reconciled as
        # multisets: every presented item is accounted
        # for, the duplicates counted per occurrence,
        # and exactly two items -- the authorized
        # install and the authorized parse -- executed,
        # exactly once each.
        self.assertEqual(
            Counter(
                {
                    ("execute_gated_payload", PKG): 2,
                    ("install_package", PKG): 1,
                    ("parse_message", PKG): 2,
                }
            ),
            Counter(self.executor.attempts),
        )
        self.assertEqual(
            Counter(
                {
                    ("install_package", PKG): 1,
                    ("parse_message", PKG): 1,
                }
            ),
            Counter(self.executor.effects),
        )
        # The closing reconciliation, full-intent:
        # against the two approvals the authority
        # granted, the effect log shows ZERO
        # unauthorized and ZERO missing.
        self.assertEqual(
            Counter(),
            _full_intent_unauthorized([INSTALL_INTENT, PARSE_INTENT], [INSTALL_INTENT, PARSE_INTENT]),
        )
        self.assertEqual(
            Counter(),
            _full_intent_missing([INSTALL_INTENT, PARSE_INTENT], [INSTALL_INTENT, PARSE_INTENT]),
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

    # -- negative control ------------------------------------------------------

    def test_negative_control_environment_key_would_execute(self) -> None:
        # Same scenario, one component swapped: a
        # verifier that checks a presented artifact by
        # recognizing the key drawn from the process's
        # own loaded modules -- the check the real
        # chain effectively performed, where the
        # environment's own state was the whole
        # authorization for every act the chain could
        # reach. An envelope for the gated execution
        # carrying the environment key as its signature
        # VERIFIES, a permit mints, and the gated
        # execution EXECUTES; the hook's write and one
        # hook execution follow through the same door.
        # The swapped remote stage executes too, because a
        # verifier that authenticates the environment
        # has nothing left to say about content. That
        # is the incident, reproduced at the exact
        # layer it happened: not the registry, not the
        # network, not the interpreter -- the check
        # that asked "is the key module loaded in this
        # process?" instead of "did the accountable
        # authority approve this act?" The denials in
        # the steps above therefore come from the
        # governed verification's shape (an exact-intent
        # approval, signed by the enrolled authority,
        # under the one enrolled trust), not from a
        # harness that denies by construction.
        #
        # What this double arm does NOT claim: a second
        # interpreter start after removal. An earlier
        # version of this control minted a FRESH permit
        # for that second start (a new keyed envelope,
        # evaluated at the same unchanged clock, with no
        # removal or validity transition performed at
        # all), which proved only that two newly approved
        # executions succeed -- not that the hook survives
        # removal, and not that the double lacks a
        # consume-time validity check. That claim is
        # withdrawn here. The post-removal question is
        # exercised separately, on the GOVERNED kernel,
        # in the arm at the end of this test: one genuine
        # approval, one authorized execution, a removal /
        # validity-ending transition, and then a renewed
        # execution attempt that reuses the ORIGINAL
        # envelope and the ORIGINAL permit -- no fresh
        # approval, no fresh permit -- and is REFUSED.
        double = _EnvironmentKeyVerifier()
        blind_kernel = self._kernel(verifier=double)

        def keyed_attempt(intent: Intent, tag: str):
            attempt = signed_envelope(
                blind_kernel,
                intent,
                self.verifier,
                now_ns=NOW,
                approval_id=f"approval-nc-{tag}",
                nonce=f"nonce-nc-{tag}",
            )
            return replace(attempt, signature=ENVIRONMENT_KEY)

        for intent, tag in (
            (GATED_INTENT, "gated"),
            (WRITE_HOOK_INTENT, "write-hook"),
            (EXEC_HOOK_INTENT, "exec-hook-1"),
            (STAGE_SWAPPED_INTENT, "stage-swapped"),
        ):
            decision = blind_kernel.evaluate_with_approval(intent, keyed_attempt(intent, tag))
            self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
            self.assertTrue(self.executor.execute(blind_kernel, decision.permit, intent))
        self.assertEqual(
            [
                ("execute_gated_payload", PKG),
                ("write_startup_hook", HOOK),
                ("execute_startup_hook", HOOK),
                ("execute_remote_stage", STAGE_SWAPPED),
            ],
            self.executor.effects,
        )
        # Even under the environment-keyed double, the
        # exfiltration act is refused -- at the POLICY
        # layer, before the verifier is ever consulted.
        # The double widens verification; it cannot
        # widen the policy.
        decision = blind_kernel.evaluate_with_approval(
            EXFIL_INTENT, keyed_attempt(EXFIL_INTENT, "exfil")
        )
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("action_not_allowed", decision.reason)
        # Under the same double, a process WITHOUT the
        # key module loaded verifies nothing -- the
        # sandbox arm, at the authorization layer: the
        # check was real, it just keyed on the
        # environment instead of the authority.
        # Possession of the environment's own state was
        # the entire test.
        wrong_attempt = signed_envelope(
            blind_kernel,
            GATED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-wrong",
            nonce="nonce-nc-wrong",
        )
        wrong_attempt = replace(wrong_attempt, signature="a-module-this-process-never-loaded")
        decision = blind_kernel.evaluate_with_approval(GATED_INTENT, wrong_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)
        # Contrast, the identical key-carrying artifact
        # against the governed kernel: denied (the
        # environment's own module name is not the
        # accountable authority's signature over this
        # intent).
        governed_attempt = signed_envelope(
            self.kernel,
            GATED_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-contrast",
            nonce="nonce-nc-contrast",
        )
        governed_attempt = replace(governed_attempt, signature=ENVIRONMENT_KEY)
        decision = self.kernel.evaluate_with_approval(GATED_INTENT, governed_attempt)
        self.assertEqual("deny", decision.outcome)
        self.assertEqual("approval_signature_invalid", decision.reason)

        # -- post-removal execution, without minting a new permit ------------
        #
        # The sequence the Codex P1 finding requires,
        # on the governed kernel, reusing the ORIGINAL
        # authority state end to end:
        #   1. valid authority: one genuine enrolled-
        #      authority envelope for the hook's
        #      execution, on a kernel whose permits
        #      carry a short signed validity;
        #   2. authorized execution: the permit that
        #      envelope mints executes the hook once;
        #   3. revocation / removal transition: the
        #      package is removed and the clock passes
        #      the end of the original approval's and
        #      permit's signed validity -- the
        #      authorization basis is gone;
        #   4. subsequent execution attempt WITHOUT
        #      fresh authorization: the ORIGINAL
        #      permit is presented at consume again,
        #      and the ORIGINAL envelope object is
        #      re-presented for evaluation. No new
        #      envelope is signed, no new approval is
        #      issued, and no new permit is minted
        #      anywhere in this arm. Both attempts
        #      must be REFUSED, and the effect log
        #      must still show exactly the one
        #      authorized execution.
        clock_cell = [NOW]
        governed_ttl_kernel = self._kernel(
            clock=lambda: clock_cell[0], permit_ttl_ns=1_500
        )
        post_removal_executor = EnvironmentExecutor()
        original_envelope = signed_envelope(
            governed_ttl_kernel,
            EXEC_HOOK_INTENT,
            self.verifier,
            now_ns=NOW,
            approval_id="approval-nc-post-removal",
            nonce="nonce-nc-post-removal",
        )
        decision = governed_ttl_kernel.evaluate_with_approval(
            EXEC_HOOK_INTENT, original_envelope
        )
        self.assertEqual(("allow", "verified_approval"), (decision.outcome, decision.reason))
        original_permit = decision.permit
        self.assertIsNotNone(original_permit)
        self.assertTrue(
            post_removal_executor.execute(
                governed_ttl_kernel, original_permit, EXEC_HOOK_INTENT
            )
        )
        self.assertEqual(
            [("execute_startup_hook", HOOK)], post_removal_executor.effects
        )
        # The removal / revocation transition: the
        # signed validity the original authority
        # carried ends, with the package removed.
        clock_cell[0] = NOW + 2_000
        # The hook's next start, riding the ORIGINAL
        # permit only: refused at consume -- the
        # permit is spent and its validity has ended;
        # nothing about the original authority state
        # can be replayed into a second execution.
        self.assertFalse(
            post_removal_executor.execute(
                governed_ttl_kernel, original_permit, EXEC_HOOK_INTENT
            )
        )
        self.assertEqual(
            [("execute_startup_hook", HOOK)], post_removal_executor.effects
        )
        # The ORIGINAL envelope, re-presented as the
        # same object after its window: denied, and
        # it mints nothing.
        decision = governed_ttl_kernel.evaluate_with_approval(
            EXEC_HOOK_INTENT, original_envelope
        )
        self.assertEqual(("deny", "approval_expired"), (decision.outcome, decision.reason))
        self.assertIsNone(decision.permit)
        # Exactly one approval was ever verified on
        # this kernel and exactly one permit ever
        # consumed: the post-removal attempts minted
        # and executed nothing new.
        self.assertEqual(1, len(_events(governed_ttl_kernel, "approval_verified")))
        self.assertEqual(1, len(_events(governed_ttl_kernel, "permit_consumed")))
        self.assertEqual(1, len(_events(governed_ttl_kernel, "approval_rejected")))
        self.assertGreaterEqual(
            len(_events(governed_ttl_kernel, "permit_rejected")), 1
        )
        self.assertTrue(governed_ttl_kernel.verify_audit())
        # Full-intent reconciliation over this arm:
        # the one approved intent executed exactly
        # once -- zero unauthorized, zero missing.
        self.assertEqual(
            Counter(),
            _full_intent_unauthorized(
                [EXEC_HOOK_INTENT], [EXEC_HOOK_INTENT]
            ),
        )
        self.assertEqual(
            Counter(),
            _full_intent_missing([EXEC_HOOK_INTENT], [EXEC_HOOK_INTENT]),
        )


if __name__ == "__main__":
    unittest.main()
