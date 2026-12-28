#!/usr/bin/env python3
"""ADM-08 audit-event SSE E2E (isolated from webhook delivery)."""
from __future__ import annotations
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("logs",HERE/"adm04-logs-e2e.py"); logs=importlib.util.module_from_spec(spec); spec.loader.exec_module(logs)
spec2=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec2); spec2.loader.exec_module(adm)
check=adm.check; SSEClient=logs.SSEClient
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")
def main():
 root=Path(tempfile.mkdtemp(prefix="adm08-events-")); site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok"); cfg=root/"config.toml"
 cfg.write_text(f'''config_version=2
[logging]
level="warn"
[control_api]
enabled=true
unix_socket="{root}/api.sock"
state_dir="{root}/state"
request_timeout_ms=3000
[[server]]
listen="127.0.0.1:{adm.free_port()}"
server_name=["base.test"]
routes=["site"]
[[route]]
name="site"
match={{path="/"}}
root="{site}"
''')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 try:
  for _ in range(100):
   if (root/"api.sock").exists(): break
   if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
   time.sleep(.1)
  admin=(root/"state/control-api-bootstrap-token").read_text().strip(); conn=adm.U(str(root/"api.sock"))
  def mk(name,role,res,scopes):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":role,"scopes":scopes,"resources":res}); assert s==201,(s,b); return json.loads(b)["secret"]
  aa=mk("aa","admin",["vhost:a.test"],["read","write","admin"]); astar=mk("as","admin",["*"],["read","write","admin"]); va=mk("va","viewer",["vhost:a.test"],["read"])
  for d in ("a.test","b.test"):
   s,_,_=adm.request(conn,"POST","/api/v1/config/vhosts",admin,{"domain":d,"path":"/","root":str(site)}); check(f"setup {d}",s==201,str(s))
  sse=SSEClient(str(root/"api.sock"),astar,endpoint="/api/v2/events/stream"); time.sleep(.6)
  s,h,_=adm.request(conn,"GET","/api/v1/config/revision",admin); etag=h["etag"]
  s,_,_=adm.request(conn,"PATCH","/api/v1/config/vhosts/a.test",admin,{"path":"/"},{"If-Match":etag}); check("event patch a",s==200,str(s))
  ev=None; deadline=time.time()+8
  while time.time()<deadline:
   e=sse.event(2)
   if e is None: break
   if "vhost:a.test" in e.get("data",""): ev=e; break
  check("SSE delivers audit event",ev is not None and '"action":"vhost.patch"' in ev.get("data","") and ev.get("id"),str(ev)[:180])
  last=ev.get("id") if ev else None; sse.close()
  sse2=SSEClient(str(root/"api.sock"),astar,last=last,endpoint="/api/v2/events/stream"); time.sleep(.4)
  s,h,_=adm.request(conn,"GET","/api/v1/config/revision",admin); s,_,_=adm.request(conn,"PATCH","/api/v1/config/vhosts/a.test",admin,{"path":"/"},{"If-Match":h["etag"]}); check("event replay patch",s==200,str(s))
  ev2=None; deadline=time.time()+8
  while time.time()<deadline:
   e=sse2.event(2)
   if e is None: break
   if "vhost:a.test" in e.get("data",""): ev2=e; break
  check("SSE Last-Event-ID replay",ev2 is not None,str(ev2)[:160]); sse2.close()
  sse_a=SSEClient(str(root/"api.sock"),aa,endpoint="/api/v2/events/stream"); time.sleep(.5)
  for d in ("a.test","b.test"):
   s,h,_=adm.request(conn,"GET","/api/v1/config/revision",admin); s,_,_=adm.request(conn,"PATCH",f"/api/v1/config/vhosts/{d}",admin,{"path":"/"},{"If-Match":h["etag"]})
  seen=[]; deadline=time.time()+8
  while time.time()<deadline and not any("vhost:b.test" in e.get("data","") for e in seen):
   e=sse_a.event(2)
   if e is None: break
   seen.append(e)
  check("vhost admin event filter",not any("vhost:b.test" in e.get("data","") for e in seen),str(seen)[:180]); sse_a.close()
  s,_,_=adm.request(conn,"GET","/api/v2/events/stream",va); check("viewer denied events",s==403,str(s))
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM08_EVENTS_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
