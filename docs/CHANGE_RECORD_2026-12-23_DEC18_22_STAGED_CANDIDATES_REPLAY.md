# Change record — Dec 18–22 staged incident candidate replays (2026-12-23)

Test-only preparation fixture. No production code, no merge implied.

## 1 Invariant/failure
Channel, credential, session, vendor, or prior approval treated as authority for a changed consequential act.
## 2 Authority
Unchanged. No authority gained or narrowed.
## 3 Canonical state
Only kernel audit/permit state in tests; denied attempts append audit evidence, authority_effect=none.
## 4 Evidence
42 candidates; each exact act executes once, changed act/raw token/replay refused, audit verifies. Targeted unittest in PR.
## 5 Boundary
Synthetic seam model only. Proves nothing about named organizations/systems, exploitability, victims, or deployed controls. Bespoke replay still required before incident-specific claims.
## 6 Claims
Names/dates/sources Recorded; mechanism mapping Inferred; counts/write access/motive Unknown unless primary source states otherwise. Grok excluded (PR #455), Mitel excluded (merged #415 variant), QuickFetch separate PR.
## 7 Legacy source
Incident-scan seen-list; no legacy control path copied.
## 8 Temporal transfer
No relevant historical checkpoint for these Dec 2026 candidates; no temporal proof manufactured.

## Eight-pass adversarial review
Flip: approval for legit act presented for changed act — refused. Reverse: changed first, legit second — changed has no permit. Invert: raw token as permit — refused. Inside-Out: same principal/session, different resource/action — intent hash differs. Darken: omit approval — require/deny, no effect. Lighten: genuine exact approval — executes once. Amplify: 42 candidates counted, duplicates would break Counter reconciliation. Negate: replay spent permit — refused.

## Candidates
- 2026-12-18 | Wasp auth account takeover via unbound JWTs (+ automatic-CRUD session forgery) | https://wasp.sh/blog/2026/12/17/auth-security-incident
- 2026-12-18 | Flare / LOLA | https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions
- 2026-12-18 | ServiceNow AI Platform unauthenticated sandbox escape exploited (CVE-2026-138442) | https://www.cve.org/CVERecord?id=CVE-2026-138442
- 2026-12-18 | WHMCS invoices marked paid without payment, services provisioned (CVE-2026-138269) | https://www.whmcs.com/blog/security-update-2026-12-14/
- 2026-12-18 | Have I Been Squatted ARTEX operator | https://haveibeensquatted.com/blog/inside-the-artex-threat-actor-targeting-japan-and-chinas-public-sector
- 2026-12-19 | Payhijack per-shop card skimmer in first-party files | https://report-uri.com/threat-intel/payhijack-card-skimmer
- 2026-12-19 | IIS/ASP.NET first-party JavaScript skimmer + crypto address swapper | https://report-uri.com/threat-intel/iis-skimmer-address-swapper
- 2026-12-19 | Transluce | https://transluce.org/investigations/department-of-labor-compromise
- 2026-12-19 | OpenAI "Staying in the loop" | https://openai.com/index/human-oversight-of-ai-research/
- 2026-12-19 | Fork pull-request CI/preview secret theft (massimotest2028) | https://safedep.io/blog/fork-pull-request-secret-theft-gemini-cli-supabase
- 2026-12-19 | Fake "fixes" in GitHub bug reports (Codex, Claude Code, others) push PowerShell malware | https://www.bleepingcomputer.com/news/security/github-fixes-in-openai-codex-claude-code-bug-reports-push-malware/
- 2026-12-19 | Arena Agent Arena Alignment dataset | https://arena.ai/blog/agent-arena-paper
- 2026-12-19 | Fake Meta Muse apps on Apple App Store | https://husseinsaleh.com/2026/12/17/fake-meta-muse-ai-apps-steal-facebook-accounts/
- 2026-12-19 | Anthropic scaling-agents report | https://www.anthropic.com/institute/scaling-agents
- 2026-12-20 | Initia MoveVM forged signers / governance impersonation | https://www.theblock.co/news/ecosystems/2026-12-16-initia-hit-with-3-5-million-exploit-third-attack-in-less-two-months-455821
- 2026-12-20 | NiftyConnect stale-approval NFT drain | https://revoke.cash/exploits/niftyconnect
- 2026-12-20 | Spain Agencia Tributaria (AEAT) Form 289 mass NIF lookups | https://sede.agenciatributaria.gob.es/Sede/todas-noticias/2026/diciembre/17/consulta-no-autorizada-nombres-apellidos-electronica.html
- 2026-12-20 | jö Bonus Club app cross-member profile exposure | https://datenputzer.de/blog/joe-app-datenleck-dezember-2026
- 2026-12-20 | Apollo Research covert retraining sabotage eval | https://www.apolloresearch.ai/science/reinforcing-long-term-ai-rd-decision-making-can-make-models-covertly-resist-correction
- 2026-12-20 | ionic-insta-api-wrapper npm remote-directed account actions | https://threatintel.leitwacht.eu/d/LWA-2026-15313
- 2026-12-20 | RenCommerce shared jQuery CDN skimmer (ChatSDK) | https://blog.report-uri.com/one-jquery-file-285-stores-the-rencommerce-card-skimmer/
- 2026-12-20 | ArrowPOS shared ordering bundle skimmer | https://www.reflectiz.com/blog/arrowpos-supply-chain-skimmer/
- 2026-12-20 | InfoHawk TagJacking | https://www.infohawk.com/news/2026-12-15-tagjacking
- 2026-12-20 | Ohey three-crew holiday skimmer disclosure | https://ohey.ca/research/three-holiday-checkout-skimmers-december-2026/
- 2026-12-20 | Bank of Maharashtra maker-checker / OTP tampering | https://www.thehindubusinessline.com/money-and-banking/bank-of-maharashtra-cyber-fraud-exposes-gaps-in-otp-transaction-approval-systems/article71837799.ece/amp/
- 2026-12-20 | Korea Hydro & Nuclear Power (KHNP) authentication-vulnerability employee-data leak | https://www.koreajoongangdaily.com/business/cyberattack-leaks-personal-data-of-17000-employees-at-koreas-nuclear-operator/13032169
- 2026-12-20 | HRD Korea NCS / Job Competency Bank unauthenticated access | https://en.sedaily.com/society/2026/12/20/hackers-breach-korea-hrd-service-ncs-site-exposing-80000
- 2026-12-20 | Keychron official download-link hijack (Assist / QMK Toolbox) | https://www.notebookcheck.net/Popular-keyboard-brand-issues-malware-warning-over-hijacked-official-download-links.1484078.0.html
- 2026-12-20 | OpenAI EIM1 agents | https://openai.com/safety-alignment/misalignment-reports/unexpected-goal-drift-during-use-of-an-internal-model-outside-its-approved-safety-case/
- 2026-12-20 | Metis Andromeda unauthorized minting | https://www.metis.io/blog/metis-andromeda-security-incident-update
- 2026-12-21 | Govee Home hard-coded session secret / cross-account device control | https://github.com/xn0tsa/make-yourself-at-home
- 2026-12-21 | Keycloak identity-brokering authentication bypass CVE-2026-127227, suspected exploitation | https://access.redhat.com/security/cve/cve-2026-127227
- 2026-12-21 | LeaderboardCoup skills.sh fake-skill campaign | https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
- 2026-12-21 | Native Instruments unrevoked technical credential | https://www.native-instruments.com/blogs/blog/information-regarding-a-recent-data-incident
- 2026-12-21 | Quantum CatDV Server unauthorized administrator account creation | https://www.quantum.com/en/service-support/security-bulletins/
- 2026-12-21 | Ivanti ITSM Cloud credential-database access / ARTEX-attributed automated attack | https://www.nomios.co.uk/news-blog/ivanti-itsm-incident-nomios-soc-findings-guidance/
- 2026-12-21 | Dicker Data Microsoft CSP delegated-admin / Temporary Access Pass MFA bypass | https://www.dickerdata.com.au/blog/cyber-security-incident-update
- 2026-12-21 | InsiderData360 vendor-script skimmer (in Reflectiz ArrowPOS disclosure) | https://securityboulevard.com/2026/12/reflectiz-finds-payment-card-skimmer-hidden-in-arrowpos-code-exposing-290-restaurant-ordering-pages/
- 2026-12-22 | pymilvus 3.0.6 PyPI supply-chain compromise via sre-ci-robot / Trusted Publishing | https://safedep.io/blog/pymilvus-pypi-compromise
- 2026-12-22 | ClickDimensions (Click) customer Entra app-secret abuse | https://status.clickdimensions.com/incidents/ssjkfrq1f1h4
- 2026-12-22 | Open Interpreter CI secret-dumping workflows | https://safedep.io/blog/open-interpreter-ci-secret-theft
- 2026-12-22 | W3C / Nu HTML Checker request-supplied-schema RCE | https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr
