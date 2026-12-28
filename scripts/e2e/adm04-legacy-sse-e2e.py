#!/usr/bin/env python3
"""Legacy token sources and live SSE invalidation."""
from __future__ import annotations
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("logs",HERE/"adm04-logs-e2e.py"); logs=importlib.util.module_from_spec(spec); spec.loader.exec_module(logs)
spec2=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec2); spec2.loader.exec_module(adm)
check=adm.check; SSEClient=logs.SSEClient
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")

def main():
 root=Path(tempfile.mkdtemp(prefix="adm04-legacy-")); site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok")
 port=adm.free_port(); logf=root/"access.log"; tokf=root/"legacy-token"; cfg=root/"config.toml"
 tokf.write_text("exq_sk_v1_legacyold\n"); tokf.chmod(0o600)
 cfg.write_text("config_version=2\n[logging]\nlevel=\"info\"\nformat=\"json\"\n[logging.file]\nenabled=true\n"
  f'path="{logf}"\n[control_api]\nenabled=true\nunix_socket="{root/"api.sock"}"\nstate_dir="{root/"state"}"\ntoken_file="{tokf}"\n'
  f'[[server]]\nlisten="127.0.0.1:{port}"\nserver_name=["a.test"]\nroutes=["site"]\n'
  f'[[route]]\nname="site"\nmatch={{path="/"}}\nroot="{site}"\n')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 try:
  for _ in range(100):
   if (root/"api.sock").exists(): break
   time.sleep(.1)
  conn=adm.U(str(root/"api.sock"))
  def hit(path):
   import http.client
   c=http.client.HTTPConnection("127.0.0.1",port,timeout=3); c.request("GET",path,headers={"Host":"a.test"}); r=c.getresponse(); r.read(); c.close()
  sse=SSEClient(str(root/"api.sock"),"exq_sk_v1_legacyold")
  check("legacy file token opens SSE",sse.status==200,str(sse.status))
  time.sleep(0.6)
  ev=None
  for _ in range(12):
   hit("/legacy-before"); time.sleep(.2)
   e=sse.event(1)
   if e is not None and "/legacy-before" in e.get("data",""):
    ev=e; break
  admtok=(root/"state/control-api-bootstrap-token").read_text().strip(); ps,_,pb=adm.request(conn,"GET","/api/v1/logs?limit=3",admtok); check("legacy debug page",ps==200,pb[:500])
  check("legacy stream delivers before rotation",ev is not None and "/legacy-before" in ev.get("data",""),f"{ev} size={logf.stat().st_size if logf.exists() else 'missing'}")
  # Atomic replacement of the legacy full-token file.
  new=tokf.with_suffix(".new"); new.write_text("exq_sk_v1_legacynew\n"); new.chmod(0o600); new.replace(tokf)
  hit("/legacy-after"); evs=[]; deadline=time.time()+5
  while time.time()<deadline:
   e=sse.event(2)
   if e is None: break
   evs.append(e)
   if e.get("event")=="auth": break
  check("rotated legacy stream closes with auth",any(e.get("event")=="auth" for e in evs),str(evs)[:160])
  check("rotated legacy stream gets no marker",not any("/legacy-after" in e.get("data","") for e in evs),str(evs)[:160])
  s,_,_=adm.request(conn,"GET","/api/v1/logs?limit=1","exq_sk_v1_legacyold"); check("old legacy token rejected",s==401,str(s))
  s,_,_=adm.request(conn,"GET","/api/v1/logs?limit=1","exq_sk_v1_legacynew"); check("new legacy token accepted",s==200,str(s))
  sse.close()
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM04_LEGACY_SSE_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
