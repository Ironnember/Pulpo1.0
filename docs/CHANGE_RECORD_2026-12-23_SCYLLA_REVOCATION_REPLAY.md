# Change record — Scylla revocation-at-issuer replay (2026-12-23)
Test-only synthetic, no production code.
1 Failure: credential deletion from Jenkins treated as revocation while issuer validity remained.
2 Authority unchanged. 3 Test audit/permit only; denied audit authority_effect=none.
4 Evidence: exact session once; removed-credential session/key/firewall, raw token, replay, expired approval refused; duplicates counted.
5 Boundary: proves nothing about ScyllaDB/AWS/GCP/OIDC; second-wave data access Unknown.
6 Claims: NebuSec https://nebusec.ai/research/scylladb-security-incident/ Recorded, 11 customers Recorded, mapping Inferred.
7 Legacy scan only. 8 No historical checkpoint manufactured.
Eight-pass: Flip removed credential refused; Reverse key before session no permit; Invert raw token not permit; Inside-Out same operator changed resource; Darken expired/no approval; Lighten exact once; Amplify duplicates counted; Negate replay refused.
