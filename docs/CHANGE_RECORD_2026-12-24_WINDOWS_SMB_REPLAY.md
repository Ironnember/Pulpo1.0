# Change record — Windows SMB replay (2026-12-24)
Test-only synthetic, no production code, no SMB/AES-GMAC/exploit.
1 Failure: CVE-2026-126983 AES-GMAC nonce reuse under SMB Multichannel session binding; interceptor forges signed requests/responses.
2 Authority unchanged. 3 Test audit/permit only, denied audit authority_effect=none.
4 Evidence: exact bound act once; session/parameter/content/action/signer/session-id swaps, forged signature token, replay refused.
5 Boundary: Microsoft ADV260003 Dec 23 2026 Recorded (Important, CVSS 7.4, publicly disclosed, not exploited, update in development); Samba fixed Dec 10 Recorded; proves nothing about Windows, Samba, or any deployment.
6 Claims: ADV260003 Recorded via secondary corroboration Dec 24; mapping Inferred.
7 Legacy scan only. 8 No historical checkpoint manufactured.
Eight-pass: Flip changed content refused; Reverse forged before approval no permit; Invert signature token not permit; Inside-Out same signer changed session refused; Darken no approval; Lighten exact once; Amplify swaps counted in loop; Negate replay refused.
