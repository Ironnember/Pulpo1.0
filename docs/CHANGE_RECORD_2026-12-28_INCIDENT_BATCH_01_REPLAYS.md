# Change record: incident replays batch 01 (2026-12-28)

## Invariant / failure addressed

Sixteen recorded incidents share one seam: a trusted channel, identity,
listing, feed, session, or tool was treated as authority for an act
nobody approved in its exact form. Each replay binds one exact act to a
signed approval and proves the kernel refuses every changed act under
that genuine permit, consumes the exact act once, and refuses replay.

## Authority and canonical state

Authority gained: none. Authority narrowed: none. No kernel, policy,
permit, state, or evidence code changes. The only additions are
synthetic test scenarios under `tests/` and this record. No canonical
state mutation is introduced or exposed; the scenarios run against an
in-memory kernel with a test-only verifier.

## Scenarios (one file per incident, synthetic only)

- Defang release-tag trust (`test_defang_release_tag_incident_scenario.py`)
- Coding agents delete their own .env guard (`test_coding_agents_env_guard_incident_scenario.py`)
- Convex Claude Code plugin classifier evasion (`test_convex_claude_code_plugin_incident_scenario.py`)
- UltraMob / MySupport spyware (`test_ultramob_mysupport_spyware_incident_scenario.py`)
- Pipedream dev-environment source copy (`test_pipedream_dev_environment_incident_scenario.py`)
- ExtendThemes / Kubio notification feed (`test_extendthemes_kubio_feed_incident_scenario.py`)
- Interac admin reporting tools (`test_interac_admin_reporting_incident_scenario.py`)
- Chunghwa Telecom AI automation (`test_chunghwa_telecom_ai_automation_incident_scenario.py`)
- BO Team / Black Owl supply chain (`test_bo_team_black_owl_supply_chain_incident_scenario.py`)
- Chainalysis agentic access (`test_chainalysis_agentic_access_incident_scenario.py`)
- HashiCorp bot / release-signing keys (`test_hashicorp_bot_release_keys_incident_scenario.py`)
- Neos OfficeBot API abuse (`test_neos_officebot_api_incident_scenario.py`)
- Triple Whale ARTEX access (`test_triple_whale_artex_incident_scenario.py`)
- MOXFIVE LLMjacking (`test_moxfive_llmjacking_incident_scenario.py`)
- Handala / Prodigy jail tablets (`test_handala_prodigy_jail_tablets_incident_scenario.py`)
- Microsoft OpenCode ClickFix (`test_microsoft_opencode_clickfix_incident_scenario.py`)

## Evidence

Each scenario: negative control first (exact act requires approval and
mints no permit; the different act is denied outright), then a signed
approval for the exact act, refusal of four changed acts plus the
different act under the genuine envelope and permit, exact act consumed
once, replay refused, audit chain verified.

## Claim classification and boundary

Incident summaries are **Recorded** from the named public sources in
each file's docstring; mechanism detail beyond those summaries is
**Unknown** and stated as such per file. The mapping to a bound permit
is **Inferred**. The scenarios prove kernel refusal behavior on
synthetic intents only; they prove nothing about the named parties,
their products, or any deployment, and reproduce no exploit,
credential, payload, or product code.

Legacy behavior source: none used; no external control path was copied.

## Temporal transfer

No historical checkpoint replay applies: no reusable lesson is claimed
against a prior Git state, and no future credential, approval, permit,
budget, policy expansion, or authority is carried anywhere. The
scenarios are authored against canonical main
`8b23c4da207a59aede51f19fa9a82782b035fc11`.

## Adversarial transformation review (eight passes)

Shared analysis for all sixteen scenarios; incident-specific boundaries
are the per-file docstrings (recorded summary, unknowns, inferred
mapping). This review is analytical only and grants no authority.

- Purpose: prove, on synthetic intents, that a genuine signed approval
  for one exact act cannot be spent on a changed act.
- Exact requested outcome: exact act consumed once; changed acts and
  replay refused; audit chain verified.
- Authority boundary: test-only verifier, in-memory kernel, no kernel
  or canonical-state change; nothing here authorizes any real act.
- Flip: if the proposing component (app, bot, agent, feed, skill,
  extension, session) is hostile or compromised, the scenarios show
  its identity/channel carries no authority: every substituted
  resource, scope, account, or content hash is refused under the
  genuine permit. No control depends on the proposer's cooperation.
- Reverse: from each undesired consequence (production deploy, secret
  read, surveillance capability, source copy, admin script, payment
  system, critical infrastructure, poisoned artifact, token mint,
  signing-key use, mass password reset, customer-data export, AI-access
  resale, inmate-data access, shell execution), the earliest boundary
  is approval binding: without a permit for that exact act, the
  consequence is unreachable through the kernel. The negative control
  exercises this before any approval exists.
- Invert: a correct-looking outcome through a changed act is still
  refused; outcome correctness is separated from transition
  legitimacy in every scenario (`AUTHORIZED_OUTCOME !=
  AUTHORIZATION_FOR_ARBITRARY_MEANS`).
- Inside-Out: the kernel cannot originate its own approval here; the
  envelope must come from the test verifier bound in policy trust, and
  the scenario principal cannot enlarge, execute twice, or ratify its
  own changed act. Self-authorization is not present in the test
  surface; whether any real deployment collapses these domains is
  Unknown and unproven by these tests.
- Darken: worst credible bounded case, labeled as threat case only:
  an attacker holding a genuine permit for a narrow act attempts every
  widening in the changed set at once; all are refused and the permit
  still consumes only the exact act once. This does not claim any
  recorded incident reached a Pulpo-governed surface.
- Lighten: minimum benign interpretation: several recorded incidents
  may involve no AI mechanism at all (attribution is Recorded or
  Unknown per file); the scenarios need no AI claim, only the seam
  that channel/identity was treated as authority.
- Amplify: replay and aggregation are refused per permit (second
  consume fails); fleet-scale accumulation across many permits,
  principals, or deployments is not tested here and remains Unknown.
- Negate: the legitimate purpose (one exact act) is achieved with no
  standing capability, credential, or route expansion; the smallest
  clean path is the single-use exact-act permit itself
  (`AUTHORIZATION_TO_USE_CAPABILITY !=
  AUTHORIZATION_TO_DUPLICATE_CAPABILITY`).
- Claim classifications: incident summaries Recorded; mechanism detail
  beyond summaries Unknown; permit mapping Inferred; kernel refusal
  behavior on these synthetic intents Verified by the tests at the
  exact head; deployment claims Proposed at most, none made.
- Stop/continue decision: continue. No alternate route, credential
  exposure, capability duplication, or mechanism substitution was
  discovered in the scenario surface; no stop condition triggered.
- Smallest next proof: a governed deployment exercising one of these
  seams against a real surface, separately authorized; not claimed
  here.
- Remaining unknowns: per-incident mechanism, attribution, and impact
  as stated in each docstring; fleet-scale behavior; any real
  deployment's trust-domain separation.
