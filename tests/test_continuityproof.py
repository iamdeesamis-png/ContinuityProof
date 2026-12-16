import copy,hashlib,json,random,subprocess,sys,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
from continuityproof.core import *
from continuityproof.core import _link,_decision,_decision_continuity,_temporal_continuity,_board_verify
from continuityproof.audit import Audit
NOW=datetime(2026,12,16,8,10,tzinfo=timezone.utc)
def event(seq,prev,typ="MESSAGE",payload=None,at=100.0):
 row={"seq":seq,"prev_hash":prev,"type":typ,"at":at,"payload":payload or {}}
 row["hash"]=sha_text(prev+canonical(row)); return row
def decision_docs(value="BLOCK"):
 def d(v=value): return {"decision":v,"created_at":"2026-12-16T08:00:00Z"}
 return {"releasegate_decision":{"decision":"BLOCK","evaluated_at":"2026-12-16T07:50:00Z"},"artifact_binding":d(),"attestation_verdict":d(),"transparency_verdict":d(),"roundtable_envelope":d(),"roundtable_decision":d(),"plugin_result":{"combined_decision":d()},"policy_decision":d(),"authority_decision":d(),"execution_decision":d(),"boundary_decision":d(),"trustanchor_decision":d(),"witness_decision":d()}
class ContinuityProofTests(unittest.TestCase):
 def test_plugin_live_verdict_reads_combined_decision(self):
  d=decision_docs()
  d["plugin_result"]={"combined_decision":{"decision":"BLOCK"}}
  self.assertEqual(_decision(d["plugin_result"]["combined_decision"]),"BLOCK")
 def test_exact_inventory_count_and_order(self):
  self.assertEqual(len(REPOSITORIES),20)
  self.assertEqual(REPOSITORIES[0],"GateProof")
  self.assertEqual(REPOSITORIES[-1],"WitnessProof")
  self.assertEqual(len(SOURCE_REPOSITORIES),12)
 def test_manifest_pass_and_exact_file_digest(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d); (root/"a.txt").write_text("alpha")
   h=sha_file(root/"a.txt"); (root/"MANIFEST.sha256").write_text(h+"  a.txt\n")
   r=verify_manifest(root); self.assertTrue(r["valid"]); self.assertEqual(r["checked"],1)
 def test_manifest_drift_reports_exact_path_expected_actual(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d); (root/"TESTS.txt").write_text("old")
   old=sha_file(root/"TESTS.txt"); (root/"MANIFEST.sha256").write_text(old+"  TESTS.txt\n")
   (root/"TESTS.txt").write_text("new")
   r=verify_manifest(root)
   self.assertFalse(r["valid"]); self.assertIn("DRIFT TESTS.txt",r["errors"][0])
   self.assertIn(old,r["errors"][0]); self.assertIn(sha_file(root/"TESTS.txt"),r["errors"][0])
 def test_manifest_missing_file_blocks(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d); (root/"MANIFEST.sha256").write_text("a"*64+"  absent.txt\n")
   r=verify_manifest(root); self.assertFalse(r["valid"]); self.assertIn("MISSING/INVALID",r["errors"][0])
 def test_manifest_path_traversal_rejected(self):
  with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
   root=Path(d); q=Path(outside)/"secret"; q.write_text("x")
   (root/"MANIFEST.sha256").write_text(sha_file(q)+"  ../"+q.name+"\n")
   self.assertFalse(verify_manifest(root)["valid"])
 def test_roundtable_manifest_graph_link_passes(self):
  checks=[]; h="a"*64; _link(checks,"test",h,h)
  self.assertTrue(checks[0]["valid"])
 def test_broken_digest_link_detected(self):
  checks=[]; _link(checks,"PolicyProof -> PluginProof", "a"*64,"b"*64)
  self.assertFalse(checks[0]["valid"])
 def test_downstream_block_propagation_passes(self):
  self.assertTrue(_decision_continuity(decision_docs())["valid"])
 def test_verdict_elevation_block_to_allow_rejected(self):
  d=decision_docs(); d["execution_decision"]["decision"]="ALLOW"
  r=_decision_continuity(d); self.assertFalse(r["valid"])
  self.assertTrue(any(x["to"]=="ExecutionProof" for x in r["violations"]))
 def test_modify_to_allow_elevation_rejected(self):
  d=decision_docs("MODIFY"); d["boundary_decision"]["decision"]="ALLOW"
  self.assertFalse(_decision_continuity(d)["valid"])
 def test_temporal_chain_order_passes(self):
  d=decision_docs()
  names=["releasegate_decision","artifact_binding","attestation_verdict","transparency_verdict","roundtable_envelope","plugin_result","policy_decision","authority_decision","execution_decision","boundary_decision","trustanchor_decision","witness_decision"]
  for i,k in enumerate(names):
   doc=d.get(k) or {}
   if k=="plugin_result": doc["combined_decision"]["created_at"]=(NOW-timedelta(minutes=12-i)).isoformat()
   elif k=="releasegate_decision": doc["evaluated_at"]=(NOW-timedelta(minutes=12-i)).isoformat()
   else: doc["created_at"]=(NOW-timedelta(minutes=12-i)).isoformat()
   d[k]=doc
  self.assertTrue(_temporal_continuity(d,NOW)["valid"])
 def test_backdated_evidence_rejected(self):
  d=decision_docs()
  names=["releasegate_decision","artifact_binding","attestation_verdict","transparency_verdict","roundtable_envelope","plugin_result","policy_decision","authority_decision","execution_decision","boundary_decision","trustanchor_decision","witness_decision"]
  for i,k in enumerate(names):
   stamp=(NOW-timedelta(minutes=8-i)).isoformat()
   if k=="plugin_result": d[k]["combined_decision"]["created_at"]=stamp
   elif k=="releasegate_decision": d[k]["evaluated_at"]=stamp
   else: d[k]["created_at"]=stamp
  d["boundary_decision"]["created_at"]="2026-12-15T23:00:00Z"
  r=_temporal_continuity(d,NOW); self.assertFalse(r["valid"]); self.assertTrue(any("backdated" in x for x in r["errors"]))
 def test_stale_evidence_rejected(self):
  d=decision_docs()
  for k,v in d.items():
   if k=="plugin_result": v["combined_decision"]["created_at"]="2026-12-14T00:00:00Z"
   elif k=="releasegate_decision": v["evaluated_at"]="2026-12-14T00:00:00Z"
   else: v["created_at"]="2026-12-14T00:00:00Z"
  r=_temporal_continuity(d,NOW); self.assertFalse(r["valid"]); self.assertTrue(any("stale" in x for x in r["errors"]))
 def test_board_genesis_to_head_valid(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board.jsonl"; a=event(1,ZERO); b=event(2,a["hash"])
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   r=_board_verify(p); self.assertTrue(r["valid"]); self.assertEqual(r["entries"],2)
 def test_board_sequence_gap_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board.jsonl"; a=event(1,ZERO); b=event(3,a["hash"])
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   self.assertFalse(_board_verify(p)["valid"])
 def test_board_hash_fork_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board.jsonl"; a=event(1,ZERO); b=event(2,"f"*64)
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   r=_board_verify(p); self.assertFalse(r["valid"]); self.assertTrue(any("fork/gap" in x for x in r["errors"]))
 def test_board_backdated_event_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"board.jsonl"; a=event(1,ZERO,at=200); b=event(2,a["hash"],at=100)
   p.write_text(json.dumps(a)+"\n"+json.dumps(b)+"\n")
   r=_board_verify(p); self.assertFalse(r["valid"]); self.assertTrue(any("backdated" in x for x in r["errors"]))
 def test_missing_repo_completeness_gate_blocks(self):
  with tempfile.TemporaryDirectory() as d:
   r=evaluate_live(Path(d),NOW)
   self.assertEqual(r["integrity_decision"],"BLOCK")
   self.assertEqual(r["manifest_summary"]["repositories_present"],0)
   self.assertEqual(len(r["manifest_summary"]["failed"]),20)
 def test_offline_bundle_roundtrip(self):
  report={"schema":REPORT,"created_at":"2026-12-16T08:00:00Z","integrity_decision":"BLOCK","overall_decision":"BLOCK","repository_count":20,"repository_inventory":[],"manifest_summary":{},"board":{},"digest_continuity":{},"decision_continuity":{},"temporal_continuity":{},"live_decisions":{},"live_blockers":[]}
  b=make_bundle(report,{"valid":True,"entries":1,"head":"a"*64})
  self.assertTrue(verify_bundle(b)["valid"])
 def test_offline_bundle_tamper_rejected(self):
  report={"schema":REPORT,"created_at":"2026-12-16T08:00:00Z","integrity_decision":"PASS","overall_decision":"PASS","repository_count":20,"repository_inventory":[],"manifest_summary":{},"board":{},"digest_continuity":{},"decision_continuity":{},"temporal_continuity":{},"live_decisions":{},"live_blockers":[]}
  b=make_bundle(report,{"valid":True,"entries":1,"head":"a"*64}); b["overall_decision"]="ALLOW"
  with self.assertRaises(ContinuityError): verify_bundle(b)
 def test_audit_redacts_and_verifies(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl"; a=Audit(p); a.append({"decision":"BLOCK","api_token":"never-write-this"})
   self.assertNotIn("never-write-this",p.read_text()); self.assertTrue(a.verify()["valid"])
 def test_audit_tamper_detected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl"; a=Audit(p); a.append({"decision":"BLOCK"})
   p.write_text(p.read_text().replace('"BLOCK"','"ALLOW"'))
   with self.assertRaises(ValueError): a.verify()
 def test_fuzzed_digest_link_mismatches_fail_closed(self):
  rng=random.Random(20020)
  for _ in range(50):
   a="".join(rng.choice("0123456789abcdef") for _ in range(64))
   b="".join(rng.choice("0123456789abcdef") for _ in range(64))
   if a==b: continue
   checks=[]; _link(checks,"fuzz",a,b); self.assertFalse(checks[0]["valid"])
 def test_fuzzed_manifest_rows_rejected(self):
  rng=random.Random(20021)
  with tempfile.TemporaryDirectory() as d:
   root=Path(d); (root/"file").write_text("safe")
   rows=["not-a-digest  file","z"*64+"  file","a"*64+"  ../escape"]
   (root/"MANIFEST.sha256").write_text("\n".join(rows)+"\n")
   self.assertFalse(verify_manifest(root)["valid"])
 def test_live_evaluator_is_read_only_report_only(self):
  r=evaluate_live(Path.home()/"work")
  self.assertEqual(r["repository_count"],20)
  self.assertTrue(r["manifest_summary"]["valid"])
  self.assertTrue(r["digest_continuity"]["valid"])
  self.assertTrue(r["decision_continuity"]["valid"])
  self.assertFalse(r["execution_permitted"])
  self.assertFalse(r["release_authorized"])
  self.assertFalse(r["release_executed"])
if __name__=="__main__": unittest.main(verbosity=2)
