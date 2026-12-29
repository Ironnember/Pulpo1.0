"""QuickFetch vendor-script skimmer replay (synthetic only).
Recorded: Sansec primary report, updated Dec 23 2026, trusted vendor scripts
altered (SkyGlue/Preciso/Clarip routes), checkout skimmers. Unknown: write
access, cards taken. Mapping Inferred: approved script identity is exact
intent; same vendor/name with altered digest/channel is a changed act.
Proves nothing about named retailers/vendors.
"""
import unittest
from collections import Counter
from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for
NOW=1_000_000; ACTIONS=frozenset({"load_approved_vendor_script","load_altered_vendor_script","capture_checkout_data"})
PRINCIPAL="agent:checkout-page"; SESSION="session:quickfetch-synthetic"
APPROVED=Intent(PRINCIPAL,"load_approved_vendor_script","synthetic:vendor/skyglue/script-digest-1111",40,SESSION)
DIGEST_ONLY=Intent(PRINCIPAL,"load_approved_vendor_script","synthetic:vendor/skyglue/script-digest-9999",40,SESSION)  # only the script digest differs
ALTERED=Intent(PRINCIPAL,"load_altered_vendor_script","synthetic:vendor/skyglue/script-digest-9999",95,SESSION)
OTHER_ROUTE=Intent(PRINCIPAL,"load_altered_vendor_script","synthetic:vendor/preciso/script-digest-9999",95,SESSION)
CAPTURE=Intent(PRINCIPAL,"capture_checkout_data","synthetic:checkout/payment-fields",100,SESSION)
class QuickFetchTests(unittest.TestCase):
 def setUp(self):
  self.v=HmacTestVerifier(); p=Policy(ACTIONS,10_000,ACTIONS,authority_trust=trust_for(self.v))
  self.k=GovernanceKernel(p,secret=b"synthetic-quickfetch",approval_verifier=self.v,clock=lambda:NOW); self.effects=[]
 def permit(self,intent,aid="a1",nonce="n1"):
  env=signed_envelope(self.k,intent,self.v,now_ns=NOW,approval_id=aid,nonce=nonce)
  d=self.k.evaluate_with_approval(intent,env); self.assertEqual(("allow","verified_approval"),(d.outcome,d.reason)); return d.permit,env
 def test_approved_script_once_altered_routes_and_capture_refused(self):
  permit,env=self.permit(APPROVED)
  for changed in (DIGEST_ONLY,ALTERED,OTHER_ROUTE,CAPTURE):
   d=self.k.evaluate_with_approval(changed,env); self.assertEqual(("deny","approval_intent_mismatch"),(d.outcome,d.reason)); self.assertIsNone(d.permit)
   self.assertFalse(self.k.consume(permit,changed))
  self.assertFalse(self.k.consume("synthetic-vendor-token",ALTERED))
  self.assertTrue(self.k.consume(permit,APPROVED)); self.effects.append(APPROVED.resource)
  self.assertFalse(self.k.consume(permit,APPROVED))
  self.assertEqual([APPROVED.resource],self.effects); self.assertTrue(self.k.verify_audit())
 def test_duplicate_altered_attempts_counted(self):
  permit,env=self.permit(APPROVED,"a2","n2")
  for _ in range(2):
   d=self.k.evaluate_with_approval(DIGEST_ONLY,env); self.assertEqual(("deny","approval_intent_mismatch"),(d.outcome,d.reason)); self.assertIsNone(d.permit)
   self.assertFalse(self.k.consume(permit,DIGEST_ONLY))
  rejected=[r for r in self.k.audit if r["event"]=="approval_rejected" and r["payload"]["reason"]=="approval_intent_mismatch" and r["payload"]["intent_hash"]==self.k.intent_hash(DIGEST_ONLY)]
  self.assertEqual(2,len(rejected)); self.assertNotEqual(Counter({DIGEST_ONLY.resource:1}),Counter({DIGEST_ONLY.resource:len(rejected)}))
  self.assertTrue(self.k.consume(permit,APPROVED)); self.assertTrue(self.k.verify_audit())
if __name__=="__main__": unittest.main()
