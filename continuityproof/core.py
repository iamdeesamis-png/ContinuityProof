from __future__ import annotations
import hashlib,hmac,json,re
from datetime import datetime,timezone,timedelta
from pathlib import Path
from typing import Any
API="1.0"; REPORT="ContinuityReport/1"; BUNDLE="ContinuityBundle/1"; ZERO="0"*64
REPOSITORIES=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof","DependencyProof","BuildProof","ReleaseGateProof","ArtifactBindingProof","AttestationProof","TransparencyProof","RoundTable","PluginProof","PolicyProof","AuthorityProof","ExecutionProof","BoundaryProof","TrustAnchorProof","WitnessProof")
SOURCE_REPOSITORIES=REPOSITORIES[:12]
HEX=re.compile(r"^[0-9a-f]{64}$")
ISO_RE=re.compile(r"^\[(\d{4}-\d\d-\d\dT[^\]]+)\]")
class ContinuityError(ValueError): pass
class ManifestError(ContinuityError): pass
class BoardError(ContinuityError): pass
class DigestLinkError(ContinuityError): pass
class DecisionError(ContinuityError): pass
class TemporalError(ContinuityError): pass
class CompletenessError(ContinuityError): pass
def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def sha_bytes(b): return hashlib.sha256(b).hexdigest()
def sha_file(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1024*1024),b""): h.update(b)
 return h.hexdigest()
def sha_text(s): return sha_bytes(s.encode())
def parse_time(s):
 if not isinstance(s,str): raise TemporalError("timezone-aware ISO-8601 timestamp required")
 try:
  d=datetime.fromisoformat(s.replace("Z","+00:00"))
  if d.tzinfo is None: raise ValueError()
  return d.astimezone(timezone.utc)
 except Exception as e: raise TemporalError("invalid timezone-aware timestamp: "+str(s)) from e
def iso(d=None): return (d or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat().replace("+00:00","Z")
def verify_manifest(repo_path:Path):
 mf=repo_path/"MANIFEST.sha256"
 if not mf.is_file(): return {"valid":False,"manifest_present":False,"checked":0,"errors":["MANIFEST.sha256 missing"],"manifest_sha256":None,"files":{}}
 errors=[]; files={}; seen=set(); checked=0
 try: lines=mf.read_text(encoding="utf-8").splitlines()
 except Exception as e: return {"valid":False,"manifest_present":True,"checked":0,"errors":["manifest unreadable: "+type(e).__name__],"manifest_sha256":sha_file(mf),"files":{}}
 for n,line in enumerate(lines,1):
  if not line.strip(): continue
  m=re.match(r"^([0-9a-fA-F]{64})  (.+)$",line)
  if not m: errors.append("line "+str(n)+": malformed sha256sum entry"); continue
  expected,rel=m.group(1).lower(),m.group(2)
  if rel in seen: errors.append("line "+str(n)+": duplicate path "+rel); continue
  seen.add(rel); p=(repo_path/rel)
  try:
   resolved=p.resolve(strict=True)
   if repo_path.resolve() not in resolved.parents: raise ValueError("path escapes repository")
   if not resolved.is_file(): raise ValueError("not a regular file")
   actual=sha_file(resolved); checked+=1
   files[rel]={"expected":expected,"actual":actual,"valid":hmac.compare_digest(expected,actual)}
   if not files[rel]["valid"]: errors.append("DRIFT "+rel+" expected="+expected+" actual="+actual)
  except Exception as e: errors.append("MISSING/INVALID "+rel+": "+str(e))
 return {"valid":not errors and checked>0,"manifest_present":True,"checked":checked,"errors":errors,"manifest_sha256":sha_file(mf),"files":files}
def read_json(p):
 try: return json.loads(p.read_text(encoding="utf-8"))
 except Exception: return None
def walk_hashes(obj,path=""):
 out=[]
 if isinstance(obj,dict):
  for k,v in obj.items():
   p=path+"."+str(k) if path else str(k)
   if isinstance(v,str) and HEX.fullmatch(v.lower()) and ("sha" in str(k).lower() or "digest" in str(k).lower() or str(k).lower() in ("hash","root_hash")): out.append((p,v.lower()))
   else: out.extend(walk_hashes(v,p))
 elif isinstance(obj,list):
  for i,v in enumerate(obj): out.extend(walk_hashes(v,path+"["+str(i)+"]"))
 return out
def _load_live(work):
 paths={
 "roundtable_envelope":("RoundTable","examples/live-envelope.json"),
 "roundtable_decision":("RoundTable","examples/live-decision.json"),
 "plugin_result":("PluginProof","examples/final-plugin-result.json"),
 "policy_decision":("PolicyProof","examples/live-policy-decision.json"),
 "authority_decision":("AuthorityProof","examples/live-authority-decision.json"),
 "execution_decision":("ExecutionProof","examples/live-execution-decision.json"),
 "boundary_decision":("BoundaryProof","examples/live-boundary-decision.json"),
 "trustanchor_decision":("TrustAnchorProof","examples/live-trust-anchor-decision.json"),
 "witness_decision":("WitnessProof","examples/live-witness-decision.json"),
 "releasegate_decision":("ReleaseGateProof","examples/release-decision.json"),
 "artifact_binding":("ArtifactBindingProof","examples/binding-record.json"),
 "attestation_verdict":("AttestationProof","examples/attestation-verdict.json"),
 "transparency_verdict":("TransparencyProof","examples/transparency-verdict.json"),
 }
 docs={}; files={}
 for key,(repo,rel) in paths.items():
  p=work/repo/rel; files[key]=str(p)
  docs[key]=read_json(p) if p.is_file() else None
 return docs,files
def _board_verify(path):
 p=Path(path); errors=[]; rows=[]; prev=ZERO; last_at=None; ids=set()
 if not p.is_file(): return {"valid":False,"entries":0,"head":ZERO,"errors":["board.jsonl missing"],"rows":[]}
 for n,line in enumerate(p.read_text(encoding="utf-8").splitlines(),1):
  if not line.strip(): continue
  try: row=json.loads(line)
  except Exception: errors.append("line "+str(n)+": invalid JSON"); continue
  h=row.get("hash"); body={k:v for k,v in row.items() if k!="hash"}
  if row.get("seq")!=len(rows)+1: errors.append("sequence gap/duplicate at line "+str(n))
  if row.get("prev_hash")!=prev: errors.append("previous-hash fork/gap at line "+str(n))
  expected=sha_text(prev+canonical(body))
  if not isinstance(h,str) or not hmac.compare_digest(h,expected): errors.append("event hash mismatch at line "+str(n))
  at=row.get("at")
  if not isinstance(at,(int,float)): errors.append("event timestamp missing at line "+str(n))
  elif last_at is not None and at<last_at: errors.append("backdated board event at line "+str(n))
  else: last_at=at
  payload=row.get("payload",{})
  if row.get("type")=="POST":
   item=(payload.get("item") or {}).get("id")
   if item in ids: errors.append("duplicate board item ID "+str(item))
   ids.add(item)
  rows.append(row); prev=h if isinstance(h,str) else prev
 return {"valid":not errors,"entries":len(rows),"head":prev,"errors":errors,"rows":rows}
def verify_board(work):
 bdir=work/"rt-message-board"; chain=_board_verify(bdir/"board.jsonl")
 errors=list(chain["errors"])
 status=read_json(bdir/"status.json") or {}
 board_md=(bdir/"board.md").read_text(encoding="utf-8") if (bdir/"board.md").is_file() else ""
 if status.get("entries")!=chain["entries"]: errors.append("status.json entry count does not match board chain")
 if status.get("last_hash")!=chain["head"]: errors.append("status.json head does not match board chain")
 items={}; solved=set()
 for r in chain["rows"]:
  p=r.get("payload",{}); typ=r.get("type")
  if typ=="POST":
   it=p.get("item",{}); items[it.get("id")]=it
  elif typ=="SOLVED": solved.add(p.get("id"))
 for iid,it in items.items():
  if iid and it.get("title") and it["title"] not in board_md: errors.append("board.md missing item title "+str(iid))
 logp=bdir/"LIVE_LOG.md"
 if not logp.is_file(): errors.append("LIVE_LOG.md missing"); log=""
 else: log=logp.read_text(encoding="utf-8")
 if "witnessproof-repo19" not in log and "WitnessProof Repo19" not in log: errors.append("LIVE_LOG missing Repo19 checkpoint")
 repo20=next((x for x in items.values() if x.get("key")=="continuityproof-repo20"),None)
 if repo20 is None: errors.append("board missing continuityproof-repo20 item")
 elif repo20.get("id") not in log: errors.append("LIVE_LOG missing continuityproof-repo20 board item ID")
 elif repo20.get("id") not in board_md: errors.append("board.md missing continuityproof-repo20 item ID")
 elif repo20.get("id") not in solved: errors.append("continuityproof-repo20 board item not SOLVED")
 # Require every repository to have a traceable mention in the live log.
 missing_log=[r for r in REPOSITORIES if r not in log]
 if missing_log: errors.append("LIVE_LOG missing repository mentions: "+",".join(missing_log))
 # Timestamped bracket records must be parseable and monotonic; legacy date-only headings are not treated as trusted timestamps.
 times=[]; bad=[]
 for line_no,line in enumerate(log.splitlines(),1):
  m=ISO_RE.match(line)
  if not m: continue
  try: t=parse_time(m.group(1)); times.append((line_no,t))
  except TemporalError: bad.append(line_no)
 for (ln,a),(ln2,b) in zip(times,times[1:]):
  if b<a: errors.append("LIVE_LOG backdated timestamp at line "+str(ln2))
 return {"valid":not errors,"board_chain_valid":chain["valid"],"entries":chain["entries"],"head":chain["head"],"status_matches":status.get("entries")==chain["entries"] and status.get("last_hash")==chain["head"],"board_markdown_items":len(items),"live_log_present":logp.is_file(),"live_log_timestamp_records":len(times),"unparseable_timestamp_lines":bad,"live_log_missing_repositories":missing_log,"errors":errors,"live_log_sha256":sha_file(logp) if logp.is_file() else None,"rows":chain["rows"],"items":items}
def _decision(d):
 if not isinstance(d,dict): return "MISSING"
 v=d.get("decision",d.get("verdict"))
 return v if v in ("ALLOW","MODIFY","BLOCK","NOT_VERIFIED") else "NOT_VERIFIED"
RANK={"BLOCK":0,"NOT_VERIFIED":0,"MODIFY":1,"ALLOW":2,"MISSING":0}
def _decision_continuity(docs):
 edges=[
 ("RoundTable","PluginProof"),("RoundTable","PolicyProof"),("PluginProof","PolicyProof"),
 ("RoundTable","AuthorityProof"),("PluginProof","AuthorityProof"),("PolicyProof","AuthorityProof"),
 ("RoundTable","ExecutionProof"),("PluginProof","ExecutionProof"),("PolicyProof","ExecutionProof"),("AuthorityProof","ExecutionProof"),
 ("RoundTable","BoundaryProof"),("PluginProof","BoundaryProof"),("PolicyProof","BoundaryProof"),("AuthorityProof","BoundaryProof"),
 ("ExecutionProof","BoundaryProof"),
 ("PolicyProof","TrustAnchorProof"),("AuthorityProof","TrustAnchorProof"),("ExecutionProof","TrustAnchorProof"),("BoundaryProof","TrustAnchorProof"),
 ("AuthorityProof","WitnessProof"),("PolicyProof","WitnessProof"),("ExecutionProof","WitnessProof"),("BoundaryProof","WitnessProof"),("TrustAnchorProof","WitnessProof")]
 names={"RoundTable":"roundtable_decision","PluginProof":"plugin_result","PolicyProof":"policy_decision","AuthorityProof":"authority_decision","ExecutionProof":"execution_decision","BoundaryProof":"boundary_decision","TrustAnchorProof":"trustanchor_decision","WitnessProof":"witness_decision"}
 vals={n:_decision(docs[k]["combined_decision"] if k=="plugin_result" and docs.get(k) else docs.get(k)) for n,k in names.items()}
 violations=[]
 for a,b in edges:
  if RANK[vals[b]]>RANK[vals[a]]: violations.append({"from":a,"from_decision":vals[a],"to":b,"to_decision":vals[b],"reason":"downstream verdict elevation"})
 env=docs.get("roundtable_envelope") or {}
 for mod in env.get("modules",[]):
  if isinstance(mod,dict) and mod.get("verdict") in RANK and RANK[vals["RoundTable"]]>RANK[mod["verdict"]]:
   violations.append({"from":mod.get("source_repo"),"from_decision":mod["verdict"],"to":"RoundTable","to_decision":vals["RoundTable"],"reason":"RoundTable aggregate verdict elevation"})
 plugin=docs.get("plugin_result") or {}
 combined=plugin.get("combined_decision") or {}
 base=combined.get("base_roundtable_decision")
 if base in RANK and RANK[vals["PluginProof"]]>RANK[base]:
  violations.append({"from":"RoundTable","from_decision":base,"to":"PluginProof","to_decision":vals["PluginProof"],"reason":"plugin aggregate verdict elevation"})
 return {"valid":not violations,"decisions":vals,"edges":[{"from":a,"to":b} for a,b in edges],"violations":violations}
def _link(checks,name,actual,expected):
 ok=isinstance(actual,str) and isinstance(expected,str) and hmac.compare_digest(actual,expected)
 checks.append({"link":name,"valid":ok,"actual":actual,"expected":expected})
def _digest_continuity(work,manifests,docs):
 checks=[]
 env=docs.get("roundtable_envelope") or {}; rd=docs.get("roundtable_decision") or {}
 # RoundTable must bind all twelve source repository manifest file digests.
 registry=env.get("module_registry",[])
 indexed={x.get("source_repo"):x for x in registry if isinstance(x,dict)}
 for repo in SOURCE_REPOSITORIES:
  _link(checks,"RoundTable module manifest: "+repo,(indexed.get(repo) or {}).get("source_manifest_sha256"),(manifests.get(repo) or {}).get("manifest_sha256"))
 _link(checks,"RoundTable decision -> envelope",rd.get("envelope_sha256"),env.get("envelope_sha256"))
 plugin=docs.get("plugin_result") or {}; pe=plugin.get("plugin_evidence") or {}; pc=plugin.get("combined_decision") or {}
 _link(checks,"PluginProof -> RoundTable decision",pe.get("roundtable_decision_sha256"),rd.get("decision_sha256"))
 _link(checks,"PluginProof -> RoundTable envelope",pe.get("roundtable_envelope_sha256"),env.get("envelope_sha256"))
 _link(checks,"PluginProof combined -> RoundTable decision",pc.get("base_decision_sha256"),rd.get("decision_sha256"))
 pol=docs.get("policy_decision") or {}; ev=pol.get("evidence") or {}
 _link(checks,"PolicyProof -> RoundTable decision",ev.get("roundtable_decision_sha256"),rd.get("decision_sha256"))
 _link(checks,"PolicyProof -> RoundTable envelope",ev.get("roundtable_envelope_sha256"),env.get("envelope_sha256"))
 _link(checks,"PolicyProof -> PluginProof decision",ev.get("plugin_decision_sha256"),pc.get("decision_sha256"))
 _link(checks,"PolicyProof -> PluginProof evidence",ev.get("plugin_evidence_sha256"),pe.get("envelope_sha256"))
 auth=docs.get("authority_decision") or {}; ae=auth.get("evidence") or {}
 for label,actual,expected in [
 ("AuthorityProof -> RoundTable decision",ae.get("roundtable_decision_sha256"),rd.get("decision_sha256")),
 ("AuthorityProof -> RoundTable envelope",ae.get("roundtable_envelope_sha256"),env.get("envelope_sha256")),
 ("AuthorityProof -> PluginProof decision",ae.get("plugin_decision_sha256"),pc.get("decision_sha256")),
 ("AuthorityProof -> PluginProof evidence",ae.get("plugin_evidence_sha256"),pe.get("envelope_sha256")),
 ("AuthorityProof -> PolicyProof decision",ae.get("policy_decision_sha256"),pol.get("decision_sha256")),
 ("AuthorityProof -> PolicyProof policy",ae.get("policy_sha256"),pol.get("policy_sha256"))]: _link(checks,label,actual,expected)
 exe=docs.get("execution_decision") or {}; ee=exe.get("evidence") or {}
 for label,actual,expected in [
 ("ExecutionProof -> RoundTable decision",ee.get("roundtable_decision_sha256"),rd.get("decision_sha256")),
 ("ExecutionProof -> RoundTable envelope",ee.get("roundtable_envelope_sha256"),env.get("envelope_sha256")),
 ("ExecutionProof -> PluginProof decision",ee.get("plugin_decision_sha256"),pc.get("decision_sha256")),
 ("ExecutionProof -> PluginProof evidence",ee.get("plugin_evidence_sha256"),pe.get("envelope_sha256")),
 ("ExecutionProof -> PolicyProof decision",ee.get("policy_decision_sha256"),pol.get("decision_sha256")),
 ("ExecutionProof -> PolicyProof policy",ee.get("policy_sha256"),pol.get("policy_sha256")),
 ("ExecutionProof -> AuthorityProof decision",ee.get("authority_decision_sha256"),auth.get("decision_sha256"))]: _link(checks,label,actual,expected)
 bound=docs.get("boundary_decision") or {}; be=bound.get("upstream_evidence") or {}
 for label,actual,expected in [
 ("BoundaryProof -> RoundTable decision",be.get("roundtable_decision_sha256"),rd.get("decision_sha256")),
 ("BoundaryProof -> RoundTable envelope",be.get("roundtable_envelope_sha256"),env.get("envelope_sha256")),
 ("BoundaryProof -> PluginProof decision",be.get("plugin_decision_sha256"),pc.get("decision_sha256")),
 ("BoundaryProof -> PluginProof evidence",be.get("plugin_evidence_sha256"),pe.get("envelope_sha256")),
 ("BoundaryProof -> PolicyProof decision",be.get("policy_decision_sha256"),pol.get("decision_sha256")),
 ("BoundaryProof -> PolicyProof policy",be.get("policy_sha256"),pol.get("policy_sha256")),
 ("BoundaryProof -> AuthorityProof decision",be.get("authority_decision_sha256"),auth.get("decision_sha256"))]: _link(checks,label,actual,expected)
 ta=docs.get("trustanchor_decision") or {}; up=ta.get("upstream_decisions") or {}
 for key,doc in [("authorityproof",auth),("boundaryproof",bound),("executionproof",exe),("policyproof",pol)]:
  _link(checks,"TrustAnchorProof decision -> "+key,up.get(key),_decision(doc))
 wit=docs.get("witness_decision") or {}; wu=wit.get("upstream_digests") or {}
 for key,doc_key in [("authorityproof","authority_decision"),("boundaryproof","boundary_decision"),("executionproof","execution_decision"),("policyproof","policy_decision"),("trustanchorproof","trustanchor_decision")]:
  repo={"authorityproof":"AuthorityProof","boundaryproof":"BoundaryProof","executionproof":"ExecutionProof","policyproof":"PolicyProof","trustanchorproof":"TrustAnchorProof"}[key]
  rel={"authorityproof":"examples/live-authority-decision.json","boundaryproof":"examples/live-boundary-decision.json","executionproof":"examples/live-execution-decision.json","policyproof":"examples/live-policy-decision.json","trustanchorproof":"examples/live-trust-anchor-decision.json"}[key]
  p=work/repo/rel; actual=sha_file(p) if p.is_file() else None
  _link(checks,"WitnessProof file digest -> "+repo,wu.get(key),actual)
 # Check the upstream decision fields recorded by WitnessProof.
 wup=wit.get("upstream_decisions") or {}
 for key,doc in [("authorityproof",auth),("boundaryproof",bound),("executionproof",exe),("policyproof",pol),("trustanchorproof",ta)]:
  _link(checks,"WitnessProof verdict -> "+key,wup.get(key),_decision(doc))
 return {"valid":all(x["valid"] for x in checks),"checks":checks,"failed":[x for x in checks if not x["valid"]]}
def _temporal_continuity(docs,now=None,max_age_seconds=86400):
 now=now or datetime.now(timezone.utc)
 chain=[("ReleaseGateProof",docs.get("releasegate_decision"),"evaluated_at"),("ArtifactBindingProof",docs.get("artifact_binding"),"created_at"),("AttestationProof",docs.get("attestation_verdict"),"created_at"),("TransparencyProof",docs.get("transparency_verdict"),"created_at"),("RoundTable",docs.get("roundtable_envelope"),"created_at"),("PluginProof",(docs.get("plugin_result") or {}).get("combined_decision"),"created_at"),("PolicyProof",docs.get("policy_decision"),"created_at"),("AuthorityProof",docs.get("authority_decision"),"created_at"),("ExecutionProof",docs.get("execution_decision"),"created_at"),("BoundaryProof",docs.get("boundary_decision"),"created_at"),("TrustAnchorProof",docs.get("trustanchor_decision"),"created_at"),("WitnessProof",docs.get("witness_decision"),"created_at")]
 errors=[]; stamps=[]; prev=None
 for name,doc,field in chain:
  if not isinstance(doc,dict) or not doc.get(field): errors.append(name+": timestamp missing"); continue
  try: t=parse_time(doc[field])
  except TemporalError as e: errors.append(name+": "+str(e)); continue
  if prev and t<prev[1]: errors.append(name+": backdated relative to "+prev[0])
  if t>now+timedelta(minutes=5): errors.append(name+": timestamp is in the future")
  if (now-t).total_seconds()>max_age_seconds: errors.append(name+": evidence stale")
  stamps.append({"repository":name,"created_at":iso(t)})
  prev=(name,t)
 return {"valid":not errors,"ordered":not any("backdated" in e for e in errors),"fresh":not any("stale" in e or "future" in e for e in errors),"timestamps":stamps,"errors":errors}
def evaluate_live(work=None,now=None,max_age_seconds=86400):
 work=Path(work or Path.home()/"work").resolve(); now=now or datetime.now(timezone.utc)
 inventory=[]; manifests={}; all_valid=True; file_index={}
 for name in REPOSITORIES:
  p=work/name
  if not p.is_dir():
   manifests[name]={"valid":False,"errors":["repository missing"],"checked":0,"manifest_sha256":None}; all_valid=False; continue
  m=verify_manifest(p); manifests[name]=m; all_valid=all_valid and m["valid"]
  for rel,rec in m["files"].items(): file_index[(name,rel)]=rec["actual"]
  inventory.append({"name":name,"manifest_valid":m["valid"],"manifest_sha256":m["manifest_sha256"],"checked":m["checked"],"errors":m["errors"]})
 docs,docpaths=_load_live(work)
 board=verify_board(work)
 links=_digest_continuity(work,manifests,docs)
 decisions=_decision_continuity(docs)
 temporal=_temporal_continuity(docs,now,max_age_seconds)
 # Validate each explicit decision's no-execution invariants.
 guards=[]
 for key,doc in docs.items():
  if isinstance(doc,dict):
   for field in ("execution_permitted","release_authorized","release_executed"):
    if doc.get(field) is True: guards.append(key+"."+field+" unexpectedly true")
   ex=doc.get("execution")
   if isinstance(ex,dict) and any(ex.get(k) is True for k in ("permitted","release_authorized","release_executed")): guards.append(key+".execution boundary unexpectedly true")
 # Cross-check RoundTable envelope registry and all 12 modules.
 env=docs.get("roundtable_envelope") or {}; mods=env.get("modules",[])
 mod_names={x.get("source_repo") for x in mods if isinstance(x,dict)}
 missing_modules=sorted(set(SOURCE_REPOSITORIES)-mod_names)
 if missing_modules: guards.append("RoundTable module evidence missing: "+",".join(missing_modules))
 # Live decision values are observed, never inferred from manifest integrity.
 live_decisions={name:_decision(docs[key]) for name,key in [
 ("RoundTable","roundtable_decision"),("PluginProof","plugin_result"),("PolicyProof","policy_decision"),("AuthorityProof","authority_decision"),("ExecutionProof","execution_decision"),("BoundaryProof","boundary_decision"),("TrustAnchorProof","trustanchor_decision"),("WitnessProof","witness_decision"),("ReleaseGateProof","releasegate_decision"),("ArtifactBindingProof","artifact_binding"),("AttestationProof","attestation_verdict"),("TransparencyProof","transparency_verdict")]}
 live_decisions["PluginProof"]=_decision((docs.get("plugin_result") or {}).get("combined_decision"))
 module_verdicts={x.get("source_repo"):x.get("verdict") for x in mods if isinstance(x,dict) and x.get("source_repo")}
 integrity_errors=[]
 if not all_valid: integrity_errors.append("one or more repository manifests failed or repositories are missing")
 if not board["valid"]: integrity_errors.extend(board["errors"])
 if not links["valid"]: integrity_errors.append("one or more cross-repository digest links failed")
 if not decisions["valid"]: integrity_errors.append("downstream verdict elevation detected")
 if not temporal["valid"]: integrity_errors.extend(temporal["errors"])
 if guards: integrity_errors.extend(guards)
 integrity="PASS" if not integrity_errors else "BLOCK"
 # Overall remains BLOCK if any critical live gate is BLOCK/NOT_VERIFIED/MISSING.
 live_blockers=[k+"="+v for k,v in live_decisions.items() if v in ("BLOCK","NOT_VERIFIED","MISSING")]
 overall="BLOCK" if integrity!="PASS" or live_blockers else "PASS"
 return {"schema":REPORT,"api_version":API,"created_at":iso(now),"repository_count":len(REPOSITORIES),"repository_inventory":inventory,"manifest_summary":{"valid":all_valid,"repositories_present":len(inventory),"repositories_required":len(REPOSITORIES),"files_checked":sum(x["checked"] for x in manifests.values()),"failed":[k for k,v in manifests.items() if not v["valid"]]},"integrity_decision":integrity,"integrity_errors":integrity_errors,"board":{k:v for k,v in board.items() if k not in ("rows","items")},"digest_continuity":links,"decision_continuity":decisions,"temporal_continuity":temporal,"live_decisions":live_decisions,"roundtable_module_verdicts":module_verdicts,"live_blockers":live_blockers,"overall_decision":overall,"execution_capability_created":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"limitations":["Manifest hashes prove local byte consistency, not trusted authorship or producer identity.","Cross-repository graph checks only explicit, discoverable digest fields; opaque or undocumented references remain NOT VERIFIED.","LIVE_LOG is a plain-text operational record and is not cryptographically chained into board.jsonl; consistency is semantic and snapshot-hash based.","Filesystem mtimes and host clocks are not authenticated trusted time.","Decision continuity does not turn technical ALLOW into execution or release authority.","The 20 named repositories are the exact requested inventory present on Penguin; 12 source repos + 7 additional repos + WitnessProof = 20, not 19."] ,"assurance":"READ_ONLY_LOCAL_EVIDENCE"}
def make_bundle(report,audit_state):
 b={"schema":BUNDLE,"version":1,"created_at":report["created_at"],"integrity_decision":report["integrity_decision"],"overall_decision":report["overall_decision"],"repository_count":report["repository_count"],"repository_inventory":report["repository_inventory"],"manifest_summary":report["manifest_summary"],"board":report["board"],"digest_continuity":report["digest_continuity"],"decision_continuity":report["decision_continuity"],"temporal_continuity":report["temporal_continuity"],"live_decisions":report["live_decisions"],"live_blockers":report["live_blockers"],"execution_permitted":False,"release_authorized":False,"release_executed":False,"audit_summary":{"valid":audit_state.get("valid") is True,"entries":audit_state.get("entries",0),"head":audit_state["head"]},"read_only":True}
 b["bundle_sha256"]=sha_text(canonical(b)); return b
def verify_bundle(b):
 if not isinstance(b,dict) or b.get("schema")!=BUNDLE: raise ContinuityError("unsupported offline bundle")
 if b.get("read_only") is not True or any(b.get(k) is not False for k in ("execution_permitted","release_authorized","release_executed")): raise ContinuityError("bundle execution/release guard invalid")
 if not isinstance(b.get("audit_summary"),dict) or b["audit_summary"].get("valid") is not True or not HEX.fullmatch(str(b["audit_summary"].get("head",""))): raise ContinuityError("bundle audit summary invalid")
 expected=sha_text(canonical({k:v for k,v in b.items() if k!="bundle_sha256"}))
 if not hmac.compare_digest(str(b.get("bundle_sha256","")),expected): raise ContinuityError("bundle digest mismatch")
 return {"valid":True,"integrity_decision":b["integrity_decision"],"overall_decision":b["overall_decision"],"repositories":b["repository_count"],"audit_head":b["audit_summary"]["head"],"audit_entries":b["audit_summary"]["entries"]}
