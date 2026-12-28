#!/usr/bin/env python3
"""ADM-08 WAF block -> real access-log SSE event, vhost isolation and secret check."""
from __future__ import annotations
import http.client, importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("logs",HERE/"adm04-logs-e2e.py"); logs=importlib.util.module_from_spec(spec); spec.loader.exec_module(logs)
spec2=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec2); spec2.loader.exec_module(adm)
check=adm.check; SSEClient=logs.SSEClient
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")
def main():
 root=Path(tempfile.mkdtemp(prefix="adm08-waf-sse-")); site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok")
 port=adm.free_port(); logf=root/"access.log"
 cfg=root/"config.toml"
 cfg.write_text(f'''config_version=2
[logging]
level="info"
format="json"
[logging.file]
enabled=true
path="{logf}"
[control_api]
enabled=true
unix_socket="{root}/api.sock"
state_dir="{root}/state"
request_timeout_ms=3000
[[server]]
listen="127.0.0.1:{port}"
server_name=["a.test"]
routes=["site"]
[[server]]
listen="127.0.0.1:{port}"
server_name=["b.test"]
routes=["site"]
[[route]]
name="site"
match={{path="/"}}
root="{site}"
''')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 try:
  for _ in range(150):
   if (root/"api.sock").exists(): break
   if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
   time.sleep(.1)
  admin=(root/"state/control-api-bootstrap-token").read_text().strip(); conn=adm.U(str(root/"api.sock"))
  ready=False; end=time.time()+15
  while time.time()<end:
   try:
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=3); c.request("GET","/",headers={"Host":"a.test"}); r=c.getresponse(); r.read(); c.close()
    if r.status==200: ready=True; break
   except OSError: pass
   if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
   time.sleep(.2)
  if not ready: raise RuntimeError("WAF server did not become ready: "+proc.stderr.read()[-1000:])
  def mk(name,res):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":"admin","scopes":["read","write","admin"],"resources":res})
   assert s==201,(s,b); return json.loads(b)["secret"]
  aa=mk("aa",["vhost:a.test"]); ab=mk("ab",["vhost:b.test"])
  sa=SSEClient(str(root/"api.sock"),aa); sb=SSEClient(str(root/"api.sock"),ab); time.sleep(.7)
  def attack(host):
   c=http.client.HTTPConnection("127.0.0.1",port,timeout=8)
   c.request("POST","/attack?token=SUPERSECRET",body="var=1234 OR 1=1",headers={"Host":host,"Content-Type":"application/x-www-form-urlencoded","User-Agent":"OWASP CRS test agent"})
   r=c.getresponse(); r.read(); c.close(); return r.status
  st_a=attack("a.test"); st_b=attack("b.test")
  check("real WAF blocks a.test",st_a==403,str(st_a)); check("real WAF blocks b.test",st_b==403,str(st_b))
  def get_event(client,timeout=8):
   end=time.time()+timeout
   while time.time()<end:
    e=client.event(2)
    if e is None: continue
    if e.get("event") in ("waf.blocked","log"): return e
   return None
  ea=get_event(sa); eb=get_event(sb)
  if ea is None or eb is None:
   print("SSE_DBG_EA",ea,"EB",eb,"LOGTAIL",logf.read_text()[-1500:] if logf.exists() else "missing")
  da=json.loads(ea.get("data","{}")) if ea else {}; db=json.loads(eb.get("data","{}")) if eb else {}
  check("SSE emits waf.blocked event",ea is not None and ea.get("event")=="waf.blocked",str(ea)[:220])
  check("waf.blocked carries real fields",da.get("host")=="a.test" and da.get("path")=="/attack" and da.get("status")==403 and da.get("outcome")=="waf_block" and da.get("request_id"),str(da)[:240])
  check("vhost b gets its own waf.blocked",eb is not None and eb.get("event")=="waf.blocked" and db.get("host")=="b.test" and db.get("outcome")=="waf_block",str(eb)[:220])
  check("no cross-vhost event",da.get("host")=="a.test" and db.get("host")=="b.test",f"a={da.get('host')} b={db.get('host')}")
  check("no query/token/secret in SSE data","SUPERSECRET" not in (ea or {}).get("data","")+(eb or {}).get("data","") and "token=" not in (ea or {}).get("data","")+(eb or {}).get("data",""),str((ea,eb))[:200])
  sa.close(); sb.close()
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  if not os.environ.get("EXYONQ_KEEP"): shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM08_WAF_SSE_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
