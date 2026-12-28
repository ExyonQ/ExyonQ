#!/usr/bin/env python3
"""ADM-08 roadmap event families from real operations (config/backup/job/health)."""
from __future__ import annotations
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("logs",HERE/"adm04-logs-e2e.py"); logs=importlib.util.module_from_spec(spec); spec.loader.exec_module(logs)
spec2=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec2); spec2.loader.exec_module(adm)
check=adm.check; SSEClient=logs.SSEClient
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")
def main():
 root=Path(tempfile.mkdtemp(prefix="adm08-roadmap-")); site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok"); port=adm.free_port(); cfg=root/"config.toml"
 cfg.write_text(f'''config_version=2
[logging]
level="warn"
[control_api]
enabled=true
unix_socket="{root}/api.sock"
state_dir="{root}/state"
request_timeout_ms=5000
[[server]]
listen="127.0.0.1:{port}"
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
  def collect(n,timeout=12):
   out=[]; end=time.time()+timeout
   while time.time()<end and len(out)<n:
    e=sse.event(1)
    if e is None: break
    try: out.append((e,json.loads(e.get("data","{}"))))
    except Exception: pass
   return out
  sse=SSEClient(str(root/"api.sock"),admin,endpoint="/api/v2/events/stream"); time.sleep(.5)
  # backup.finished
  s,_,b=adm.request(conn,"POST","/api/v1/backups",admin,{}); check("backup create",s==201,str(s))
  got=collect(1); ev=[(e,p) for e,p in got if p.get("action")=="backup.create"]
  check("backup.finished event arrives",bool(ev) and ev[0][1].get("event")=="backup.finished" and ev[0][0].get("event")=="backup.finished",str([(p.get('action'),p.get('event')) for _,p in got]))
  # config apply job with health gate
  effective=sorted((root/"state").glob("*.effective.toml"))[0].read_text()
  s,h,_=adm.request(conn,"GET","/api/v1/config/revision",admin); etag=h.get("etag")
  s,_,b=adm.request(conn,"POST","/api/v1/config/apply",admin,{"config":effective,"health_gate":True,"health_gate_timeout_ms":1000},{"If-Match":etag}); check("apply job accepted",s==202,str((s,b[:120])))
  jid=json.loads(b).get("job_id","") if s==202 else ""
  end=time.time()+15; job=None
  while time.time()<end:
   s,_,b=adm.request(conn,"GET",f"/api/v2/jobs/{jid}",admin)
   if s==200:
    job=json.loads(b)
    if job.get("state") not in ("pending","running"): break
   time.sleep(.1)
  check("apply job finished",job is not None and job.get("state")=="succeeded",str(job)[:160])
  got=collect(8,timeout=10)
  kinds={(p.get("action"),p.get("event"),p.get("result")) for _,p in got}
  check("config.changed event",any(a=="config.apply" and e=="config.changed" for a,e,_ in kinds),str(kinds))
  check("job.finished event",any(a=="job.finished" and e=="job.finished" for a,e,_ in kinds),str(kinds))
  check("health.changed event",any(a=="health.changed" and e=="health.changed" for a,e,_ in kinds),str(kinds))
  sse.close()
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM08_ROADMAP_EVENTS_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
