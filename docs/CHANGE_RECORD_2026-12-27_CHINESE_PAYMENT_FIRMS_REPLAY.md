# Change record — Chinese payment firms ERP replay (2026-12-27)

Test-only synthetic, no production code, no ERP/banking-interface/payment/credential/exploit code.

1. Failure: Chinese third-party payment firms (Caixin publicized Dec 26 2026 citing industry sources; Reuters and Security Affairs convergent Dec 27) — weaknesses in ERP and office-automation systems at more than 50 firms, modified system code, and manipulated bank-enterprise direct-connection interfaces issuing fraudulent fund-transfer instructions to banks; latest wave evening of Dec 24, one firm reportedly losing several million yuan. Several firms reportedly used Kingdee or Yonyou ERP; Kingdee reportedly advised secondary approval, beneficiary whitelists, transaction limits, and considering suspension of direct-connection services.
2. Authority unchanged; no authority gained or narrowed.
3. Test audit/permit only; denied attempts append audit records with authority_effect=none, no canonical state mutation exposed.
4. Evidence: permit binds payment firm + source account + bank-enterprise direct-connection channel + whitelisted beneficiary + exact amount + currency + secondary-approval requirement; before any approval the exact transfer requires approval and mints no permit and modifying system code is denied outright with no permit; exact act consumes once; beneficiary swap, amount increase, source-account swap, firm swap, removal of secondary approval, and code-modification act refused under the genuine permit without consuming it; replay refused; audit chain verifies.
5. Boundary: proves kernel behavior at this commit for this synthetic act only; proves nothing about Caixin's sources, Kingdee, Yonyou, any payment firm, or any deployment.
6. Claims: incident shape Recorded via Caixin Dec 26 through convergent Reuters/Security Affairs Dec 27, not Verified by a vendor or regulator postmortem; whether Kingdee or Yonyou products themselves were flawed, the full institution list, total loss, and how artificial intelligence was actually used remain Unknown; mapping to permit binding Inferred.
7. Legacy scan only; no legacy control path copied.
8. No historical checkpoint manufactured; no temporal-transfer claim.

Eight-pass: Flip beneficiary swapped to attacker refused; Reverse code-modification act before approval gets no permit; Invert a trusted bank-enterprise channel is not a permit for any transfer; Inside-Out secondary approval removed refused; Darken no approval, no consequence; Lighten exact whitelisted transfer consumes once; Amplify swaps counted in loop, each refused; Negate replay refused.
