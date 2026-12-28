#!/usr/bin/env python3
"""ADM-08 delivery guarantees: 429/408 Retry-After, exhaustion, failed requeue, queue full + audit rotation."""
from __future__ import annotations
import importlib.util, json, os, shutil, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")

class R(BaseHTTPRequestHandler):
    def do_POST(self):
        n=int(self.headers.get("content-length","0")); body=self.rfile.read(n)
        try: payload=json.loads(body)
        except Exception: payload={}
        action=payload.get("action","")
        rec={"path":self.path,"time":time.time(),"action":action,"body":body,"headers":dict(self.headers)}
        self.server.records.append(rec)
        mode=self.server.mode
        if mode=="retry429" and action=="token.create" and not getattr(self.server,"seen429",False):
            self.server.seen429=True; self.send_response(429); self.send_header("retry-after","1"); self.end_headers(); return
        if mode=="retry408" and action=="token.create" and not getattr(self.server,"seen408",False):
            self.server.seen408=True; self.send_response(408); self.end_headers(); return
        if mode=="always429" and action=="token.create" and not self.server.accept:
            self.send_response(429); self.send_header("retry-after","1"); self.end_headers(); return
        if mode=="huge429" and action=="token.create":
            self.send_response(429); self.send_header("retry-after","7200"); self.end_headers(); return
        self.send_response(204); self.end_headers()
    def log_message(self,*a): pass

def receiver(mode="accept", port=0):
    s=ThreadingHTTPServer(("127.0.0.1",port),R); s.records=[]; s.mode=mode; s.accept=False
    threading.Thread(target=s.serve_forever,daemon=True).start(); return s

def start(root,port,extra_env=None):
 cfg=root/"config.toml"; site=root/"site"; site.mkdir(exist_ok=True); (site/"index.html").write_text("ok")
 cfg.write_text(f'''config_version=2
[logging]
level="warn"
[control_api]
enabled=true
unix_socket="{root}/api.sock"
state_dir="{root}/state"
request_timeout_ms=3000
[[server]]
listen="127.0.0.1:{port}"
server_name=["base.test"]
routes=["site"]
[[route]]
name="site"
match={{path="/"}}
root="{site}"
''')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")}); env.update(extra_env or {})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 for _ in range(100):
  if (root/"api.sock").exists(): break
  if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
  time.sleep(.1)
 return proc,(root/"state/control-api-bootstrap-token").read_text().strip()

def stop(proc):
 proc.terminate()
 try: proc.wait(5)
 except subprocess.TimeoutExpired: proc.kill()

def mk(conn,admin,url):
 s,_,b=adm.request(conn,"POST","/api/v2/webhooks",admin,{"name":"delivery","url":url,"allow_http":True,"allow_private":True}); return s,(json.loads(b) if s==201 else b.decode())

def event(conn,admin,name):
 s,_,_=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":"viewer","scopes":["read"],"resources":["*"]}); return s

def wait_for(fn,timeout=12):
 end=time.time()+timeout
 while time.time()<end:
  v=fn()
  if v: return v
  time.sleep(.1)
 return None

def main():
 roots=[]; procs=[]
 try:
  # 429 retry with Retry-After; 408 retry; exhaustion + failed requeue.
  root=Path(tempfile.mkdtemp(prefix="adm08-delivery-")); roots.append(root); port=adm.free_port()
  r429=receiver("retry429"); r408=receiver("retry408"); r429x=receiver("always429")
  proc,admin=start(root,port); procs.append(proc); conn=adm.U(str(root/"api.sock"))
  s,c=mk(conn,admin,f"http://127.0.0.1:{r429.server_port}/hook"); check("429 webhook created",s==201,str(c)[:100])
  event(conn,admin,"retry-429")
  ok=wait_for(lambda: [x for x in r429.records if x["action"]=="token.create"] if len([x for x in r429.records if x["action"]=="token.create"])>=2 else None,8)
  tok=[x for x in r429.records if x["action"]=="token.create"]
  check("429 retried",ok is not None and len(tok)>=2,str(len(tok)))
  if len(tok)>=2: check("429 honored Retry-After",tok[1]["time"]-tok[0]["time"]>=0.8,f"{tok[1]['time']-tok[0]['time']:.2f}s")
  s,c=mk(conn,admin,f"http://127.0.0.1:{r408.server_port}/hook"); check("408 webhook created",s==201,str(c)[:100])
  event(conn,admin,"retry-408")
  ok=wait_for(lambda: len([x for x in r408.records if x["action"]=="token.create"])>=2,10)
  check("408 retried",ok is not None,str(len([x for x in r408.records if x["action"]=="token.create"])))
  rh=receiver("huge429")
  s,c=mk(conn,admin,f"http://127.0.0.1:{rh.server_port}/hook"); check("huge Retry-After webhook created",s==201,str(c)[:100]); hid=c.get("id","")
  s=event(conn,admin,"retry-huge"); check("huge Retry-After event",s==201,str(s))
  hrow=None; end=time.time()+8
  while time.time()<end:
   st,_,b=adm.request(conn,"GET",f"/api/v2/webhooks/{hid}/deliveries",admin)
   if st==200:
    rows=json.loads(b)
    if rows and rows[0].get("attempts",0)>=1: hrow=rows[0]; break
   time.sleep(.2)
  if hrow:
   delta=hrow.get("next_unix",0)-time.time()
   check("Retry-After >3600 capped at 3600 (earlier than 7200)",3500<=delta<=3610 and "retry_after=3600" in (hrow.get("last_error") or ""),f"delta={delta:.1f} err={hrow.get('last_error')}")
  else: check("Retry-After >3600 capped at 3600 (earlier than 7200)",False,"no delivery row")
  adm.request(conn,"DELETE",f"/api/v2/webhooks/{hid}",admin)
  s,c=mk(conn,admin,f"http://127.0.0.1:{r429x.server_port}/hook"); check("exhaustion webhook created",s==201,str(c)[:100]); wid=c.get("id","")
  s=event(conn,admin,"retry-exhausted"); check("exhaustion event",s==201,str(s))
  rows=None
  end=time.time()+30
  while time.time()<end:
   st,_,b=adm.request(conn,"GET",f"/api/v2/webhooks/{wid}/deliveries",admin)
   if st==200:
    rr=json.loads(b)
    failed=[x for x in rr if x.get("failed") and x.get("attempts",0)>=8]
    if failed: rows=failed; break
   time.sleep(.3)
  check("8 attempts reach failed",bool(rows),str(rows)[:180] if rows else "none")
  if rows:
   did=rows[0]["delivery_id"]
   check("failed keeps error", "429" in (rows[0].get("last_error") or ""),str(rows[0].get("last_error")))
   r429x.accept=True
   st,_,b=adm.request(conn,"POST",f"/api/v2/webhooks/{wid}/deliveries/{did}/retry",admin)
   check("failed delivery requeued",st==200 and json.loads(b).get("failed") is False,str(b)[:160])
   ok=wait_for(lambda: [x for x in r429x.records if x["action"]=="token.create" and x["headers"].get("x-exyonq-delivery")==did] if len([x for x in r429x.records if x["action"]=="token.create" and x["headers"].get("x-exyonq-delivery")==did])>=2 else None,8)
   check("requeued delivery uses same id",ok is not None,str([x["headers"].get("x-exyonq-delivery") for x in r429x.records if x["action"]=="token.create"]))
  stop(proc); procs.remove(proc)
  for s in (r429,r408,r429x,rh): s.shutdown(); s.server_close()
  # Queue full while audit rotates; unadmitted events are counted as dropped.
  root2=Path(tempfile.mkdtemp(prefix="adm08-queue-")); roots.append(root2); port2=adm.free_port(); qport=adm.free_port()
  proc,admin=start(root2,port2,{"EXYONQ_WEBHOOK_QUEUE_MAX":"2","EXYONQ_AUDIT_MAX_BYTES":"1024","EXYONQ_AUDIT_KEEP":"2"}); procs.append(proc); conn=adm.U(str(root2/"api.sock"))
  s,c=mk(conn,admin,f"http://127.0.0.1:{qport}/hook"); check("queue-full webhook created",s==201,str(c)[:100]); qid=c.get("id","")
  for i in range(45): event(conn,admin,f"queue-{i}")
  time.sleep(3)
  st,_,b=adm.request(conn,"GET","/api/v2/webhooks",admin); webhooks=json.loads(b); w=[x for x in webhooks if x["id"]==qid][0]
  st,_,b=adm.request(conn,"GET",f"/api/v2/webhooks/{qid}/deliveries",admin); pending=json.loads(b)
  check("queue bound holds",len(pending)==2,str(len(pending)))
  check("audit rotation gap visible as dropped",w.get("dropped",0)>0,str(w.get("dropped")))
  q=receiver("accept", qport)
  ok=wait_for(lambda: len(q.records)>=2,10)
  check("bound deliveries survive receiver recovery",ok is not None,str(len(q.records)))
  check("unadmitted events were not claimed delivered",len(q.records)<45,str(len(q.records)))
  stop(proc); procs.remove(proc); q.shutdown(); q.server_close()
 finally:
  for p in procs: stop(p)
  for r in roots: shutil.rmtree(r,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM08_DELIVERY_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
