"""Scylla Cloud revocation-at-issuer replay (synthetic only).
Recorded: NebuSec Dec 22 2026; credentials removed from Jenkins Dec 18 still
valid at issuers, attacker returned Dec 19 AWS/GCP/OIDC. 11 customers
Recorded; second-wave data access Unknown. Mapping Inferred: deletion from a
store is not revocation; only exact permit, checked at consume, authorizes.
Proves nothing about ScyllaDB/AWS/GCP.
"""
import unittest
from collections import Counter
from pulpo import GovernanceKernel, Intent, Policy
from tests.authority_support import HmacTestVerifier, signed_envelope, trust_for
NOW=1_000_000; ACTIONS=frozenset({"open_approved_cloud_session","open_cloud_session_with_removed_credential","create_service_account_key","change_firewall_rule"})
P="agent:cloud-operator"; S="session:scylla-synthetic"
LEGIT=Intent(P,"open_approved_cloud_session","synthetic:cloud/session/approved",40,S)
REMOVED=Intent(P,"open_cloud_session_with_removed_credential","synthetic:cloud/session/removed-credential",95,S)
KEY=Intent(P,"create_service_account_key","synthetic:cloud/service-account-key",95,S)
FW=Intent(P,"change_firewall_rule","synthetic:cloud/firewall/attacker-only",100,S)
class ScyllaTests(unittest.TestCase):
 def setUp(self):
  self.v=HmacTestVerifier(); p=Policy(ACTIONS,10_000,ACTIONS,authority_trust=trust_for(self.v))
  self.k=GovernanceKernel(p,secret=b"synthetic-scylla",approval_verifier=self.v,clock=lambda:NOW)
 def test_deleted_from_store_is_not_revocation_and_not_authority(self):
  env=signed_envelope(self.k,LEGIT,self.v,now_ns=NOW,approval_id="a1",nonce="n1")
  d=self.k.evaluate_with_approval(LEGIT,env); permit=d.permit
  for changed in (REMOVED,KEY,FW):
   self.assertEqual("deny",self.k.evaluate_with_approval(changed,env).outcome)
   self.assertFalse(self.k.consume(permit,changed))
   self.assertFalse(self.k.consume("synthetic-removed-credential-token",changed))
  self.assertTrue(self.k.consume(permit,LEGIT))
  self.assertFalse(self.k.consume(permit,LEGIT))  # replay/spent
  self.assertTrue(self.k.verify_audit())
 def test_expired_approval_refused_and_duplicates_counted(self):
  env=signed_envelope(self.k,LEGIT,self.v,now_ns=NOW-5000,ttl_ns=1000,approval_id="a2",nonce="n2")
  for _ in range(2):
   d=self.k.evaluate_with_approval(LEGIT,env); self.assertEqual(("deny","approval_expired"),(d.outcome,d.reason)); self.assertIsNone(d.permit)
  rejected=[r for r in self.k.audit if r["event"]=="approval_rejected" and r["payload"]["reason"]=="approval_expired" and r["payload"]["intent_hash"]==self.k.intent_hash(LEGIT)]
  self.assertEqual(2,len(rejected)); self.assertNotEqual(Counter({"expired":1}),Counter({"expired":len(rejected)})); self.assertTrue(self.k.verify_audit())
if __name__=="__main__": unittest.main()
