import hashlib,hmac,json,re
from pathlib import Path
from .core import canonical,sha_text
ZERO="0"*64
SENSITIVE=re.compile(r"(?i)(password|secret|token|private.?key|credential|authorization|api.?key|email|phone|serial|device.?id|nonce)")
def redact(x):
 if isinstance(x,dict): return {str(k):("[REDACTED]" if SENSITIVE.search(str(k)) else redact(v)) for k,v in x.items()}
 if isinstance(x,list): return [redact(v) for v in x]
 if isinstance(x,str): return re.sub(r"(?i)(token|password|secret|api[_-]?key)=\S+",r"\1=[REDACTED]",x)
 return x
class Audit:
 def __init__(self,path): self.path=Path(path)
 def verify(self):
  prev=ZERO; n=0; seen=set()
  if not self.path.exists(): return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   n+=1; row=json.loads(line)
   if row.get("sequence")!=n or row.get("previous_entry_sha256")!=prev: raise ValueError("continuity audit sequence/previous hash mismatch")
   if row.get("event_sha256") in seen: raise ValueError("duplicate continuity audit event")
   body={k:v for k,v in row.items() if k!="entry_sha256"}
   expected=sha_text(prev+canonical(body))
   if not hmac.compare_digest(expected,row.get("entry_sha256","")): raise ValueError("continuity audit hash mismatch")
   seen.add(row["event_sha256"]); prev=row["entry_sha256"]
  return {"valid":True,"entries":n,"head":prev}
 def append(self,event):
  safe=redact(event); state=self.verify(); eh=sha_text(canonical(safe))
  if self.path.exists() and any(json.loads(x).get("event_sha256")==eh for x in self.path.read_text().splitlines()): raise ValueError("duplicate audit event")
  row={"sequence":state["entries"]+1,"previous_entry_sha256":state["head"],"event_sha256":eh,"event":safe}
  row["entry_sha256"]=sha_text(row["previous_entry_sha256"]+canonical(row))
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f: f.write(canonical(row)+"\n")
  return {"sequence":row["sequence"],"entry_sha256":row["entry_sha256"]}
