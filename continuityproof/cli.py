import argparse,json,sys
from pathlib import Path
from .core import *
from .audit import Audit
ROOT=Path(__file__).resolve().parents[1]
def main():
 p=argparse.ArgumentParser(prog="continuityproof",description="Offline read-only repository/board/decision continuity verifier.")
 s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("evaluate-live")
 x=s.add_parser("verify-bundle"); x.add_argument("path",nargs="?",default=str(ROOT/"examples/offline-continuity-bundle.json"))
 x=s.add_parser("verify-audit"); x.add_argument("path",nargs="?",default=str(ROOT/"examples/continuity-audit.jsonl"))
 a=p.parse_args()
 try:
  if a.cmd=="verify-audit": print(json.dumps(Audit(a.path).verify(),indent=2)); return 0
  if a.cmd=="verify-bundle": print(json.dumps(verify_bundle(json.loads(Path(a.path).read_text())),indent=2)); return 0
  report=evaluate_live()
  (ROOT/"examples/live-continuity-report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
  audit=Audit(ROOT/"examples/continuity-audit.jsonl")
  receipt=audit.append({"event":"live-continuity-evaluation","created_at":report["created_at"],"integrity_decision":report["integrity_decision"],"overall_decision":report["overall_decision"],"manifest_summary":report["manifest_summary"],"board_valid":report["board"]["valid"],"digest_links_valid":report["digest_continuity"]["valid"],"decision_continuity_valid":report["decision_continuity"]["valid"],"temporal_valid":report["temporal_continuity"]["valid"],"live_decisions":report["live_decisions"],"execution_permitted":False,"release_authorized":False})
  state=audit.verify(); bundle=make_bundle(report,state)
  (ROOT/"examples/offline-continuity-bundle.json").write_text(json.dumps(bundle,indent=2,sort_keys=True)+"\n")
  print(json.dumps({"integrity_decision":report["integrity_decision"],"overall_decision":report["overall_decision"],"repository_count":report["repository_count"],"manifest_summary":report["manifest_summary"],"board":{k:v for k,v in report["board"].items() if k!="errors"},"digest_continuity":{"valid":report["digest_continuity"]["valid"],"checks":len(report["digest_continuity"]["checks"]),"failed":report["digest_continuity"]["failed"]},"decision_continuity":report["decision_continuity"],"temporal_continuity":report["temporal_continuity"],"live_decisions":report["live_decisions"],"roundtable_module_verdicts":report["roundtable_module_verdicts"],"live_blockers":report["live_blockers"],"audit":receipt,"bundle_sha256":bundle["bundle_sha256"],"execution_permitted":False,"release_authorized":False},indent=2))
  return 0 if report["integrity_decision"]=="PASS" else 2
 except Exception as e:
  print(json.dumps({"decision":"BLOCK","error":type(e).__name__,"message":str(e)})); return 2
if __name__=="__main__": raise SystemExit(main())
