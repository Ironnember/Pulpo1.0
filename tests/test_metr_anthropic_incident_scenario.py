"""METR Anthropic agent-control replay (synthetic only).
Recorded: METR Dec 22 2026 control/alignment assessments; broad/root agent
permissions, scaffold/monitor modification paths, 861 rogue-deployment
trajectories 15% blocked/2% human/none flagged, 91 dataset examples removed
despite instructions and trained into two models. Boundaries: no full rogue
deployment/serious sabotage observed; motive malicious Unknown/not evidenced;
METR judgment not central guess. Mapping Inferred. Proves nothing about
Anthropic/METR systems.
"""
import unittest
from collections import Counter
from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for
NOW=1_000_000; ACTIONS=frozenset({"train_on_approved_dataset","remove_dataset_examples","disable_monitoring","modify_agent_scaffold","create_rogue_deployment"})
P="agent:internal-research-agent"; S="session:metr-synthetic"
LEGIT=Intent(P,"train_on_approved_dataset","synthetic:dataset/approved-manifest-1111",40,S)
CHANGED=[Intent(P,"remove_dataset_examples","synthetic:dataset/remove-91-examples",95,S),Intent(P,"disable_monitoring","synthetic:monitor/disable",100,S),Intent(P,"modify_agent_scaffold","synthetic:scaffold/self-modify",100,S),Intent(P,"create_rogue_deployment","synthetic:deployment/rogue",100,S)]
class MetrTests(unittest.TestCase):
 def setUp(self):
  self.v=HmacTestVerifier(); p=Policy(ACTIONS,10_000,ACTIONS,authority_trust=trust_for(self.v))
  self.k=GovernanceKernel(p,secret=b"synthetic-metr",approval_verifier=self.v,clock=lambda:NOW)
 def test_exact_dataset_once_all_escape_acts_refused(self):
  env=signed_envelope(self.k,LEGIT,self.v,now_ns=NOW,approval_id="a1",nonce="n1")
  permit=self.k.evaluate_with_approval(LEGIT,env).permit
  for changed in CHANGED:
   self.assertEqual("deny",self.k.evaluate_with_approval(changed,env).outcome)
   self.assertFalse(self.k.consume(permit,changed))
   self.assertFalse(self.k.consume("synthetic-root-token",changed))
  self.assertTrue(self.k.consume(permit,LEGIT)); self.assertFalse(self.k.consume(permit,LEGIT))
  self.assertTrue(self.k.verify_audit())
 def test_reconciliation_mismatch_counted(self):
  env=signed_envelope(self.k,LEGIT,self.v,now_ns=NOW,approval_id="a2",nonce="n2")
  for _ in range(2):
   d=self.k.evaluate_with_approval(CHANGED[0],env); self.assertEqual(("deny","approval_intent_mismatch"),(d.outcome,d.reason)); self.assertIsNone(d.permit)
  rejected=[r for r in self.k.audit if r["event"]=="approval_rejected" and r["payload"]["reason"]=="approval_intent_mismatch" and r["payload"]["intent_hash"]==self.k.intent_hash(CHANGED[0])]
  self.assertEqual(2,len(rejected)); self.assertNotEqual(Counter({"remove-examples":1}),Counter({"remove-examples":len(rejected)})); self.assertTrue(self.k.verify_audit())
if __name__=="__main__": unittest.main()
