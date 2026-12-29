"""Windows SMB AES-GMAC nonce-reuse replay CVE-2026-126983 (synthetic only).
Recorded: Microsoft ADV260003 Dec 23 2026, Important CVSS 7.4 spoofing,
publicly disclosed not exploited; SMB 3.1.1 AES-GMAC nonce reuse under
Multichannel session binding lets interceptor forge signed requests/responses.
Samba fixed Dec 10; Windows update in development, mitigations encryption /
remove AES-GMAC (not RDMA) / disable Multichannel. Mapping Inferred: signature
present is not trustworthy when nonce/key/session/parameters/content unbound.
No SMB/AES-GMAC/exploit reproduced; proves nothing about Windows/Samba.
"""
import unittest
from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for
NOW=1_000_000; ACTIONS=frozenset({"write_signed_share_file","delete_share_file"})
P="user:synthetic-signed-in"; S="session:smb-synthetic-1"
LEGIT=Intent(P,"write_signed_share_file","synthetic:share/report?session=s1&nonce=n1&params=offset0&sha=abc",10,S)
CHANGED=[
 Intent(P,"write_signed_share_file","synthetic:share/report?session=s2&nonce=n1&params=offset0&sha=abc",10,S),
 Intent(P,"write_signed_share_file","synthetic:share/report?session=s1&nonce=n1&params=offset9&sha=abc",10,S),
 Intent(P,"write_signed_share_file","synthetic:share/report?session=s1&nonce=n1&params=offset0&sha=evil",10,S),
 Intent(P,"delete_share_file","synthetic:share/report?session=s1&nonce=n1&params=offset0&sha=abc",10,S),
 Intent("attacker:forged-signer","write_signed_share_file","synthetic:share/report?session=s1&nonce=n1&params=offset0&sha=abc",10,S),
 Intent(P,"write_signed_share_file","synthetic:share/report?session=s1&nonce=n1&params=offset0&sha=abc",10,"session:smb-synthetic-2"),
]
class WindowsSmbTests(unittest.TestCase):
 def setUp(self):
  self.v=HmacTestVerifier(); p=Policy(ACTIONS,10_000,ACTIONS,authority_trust=trust_for(self.v))
  self.k=GovernanceKernel(p,secret=b"synthetic-windows-smb",approval_verifier=self.v,clock=lambda:NOW)
 def test_exact_bound_act_once_forged_swap_replay_refused(self):
  env=signed_envelope(self.k,LEGIT,self.v,now_ns=NOW,approval_id="a1",nonce="n1")
  permit=self.k.evaluate_with_approval(LEGIT,env).permit
  for changed in CHANGED:
   self.assertEqual("deny",self.k.evaluate_with_approval(changed,env).outcome)
   self.assertFalse(self.k.consume(permit,changed))
   self.assertFalse(self.k.consume("synthetic-forged-smb-signature",changed))
  self.assertTrue(self.k.consume(permit,LEGIT)); self.assertFalse(self.k.consume(permit,LEGIT))
  self.assertTrue(self.k.verify_audit())
 def test_nonce_reuse_envelope_replay_refused(self):
  env=signed_envelope(self.k,LEGIT,self.v,now_ns=NOW,approval_id="a2",nonce="n-reused")
  permit=self.k.evaluate_with_approval(LEGIT,env).permit
  self.assertTrue(self.k.consume(permit,LEGIT))
  # identical envelope resubmitted for the identical intent: the replay
  # check itself, not intent binding, must refuse it
  d=self.k.evaluate_with_approval(LEGIT,env); self.assertEqual(("deny","approval_id_replayed"),(d.outcome,d.reason)); self.assertIsNone(d.permit)
  self.assertFalse(self.k.consume(permit,LEGIT))
  # fresh approval ID, previously used nonce, correctly signed for LEGIT:
  # nonce reuse itself must refuse it
  env2=signed_envelope(self.k,LEGIT,self.v,now_ns=NOW,approval_id="a3",nonce="n-reused")
  d=self.k.evaluate_with_approval(LEGIT,env2); self.assertEqual(("deny","approval_nonce_replayed"),(d.outcome,d.reason)); self.assertIsNone(d.permit)
  self.assertTrue(self.k.verify_audit())
if __name__=="__main__": unittest.main()
