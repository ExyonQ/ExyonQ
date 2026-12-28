#!/usr/bin/env python3
"""ADM-04 focused RBAC matrix over the real Admin API."""
from __future__ import annotations
import json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
import importlib.util
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")

def main():
 root=Path(tempfile.mkdtemp(prefix="adm04-rbac-")); site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok")
 port=adm.free_port(); cfg=root/"config.toml"; logf=root/"access.log"
 cert=root/"cert.pem"; key=root/"key.pem"
 subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=a.test","-addext","subjectAltName=DNS:a.test","-keyout",str(key),"-out",str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 cfg.write_text("config_version = 2\n[logging]\nlevel=\"warn\"\nformat=\"json\"\n[logging.file]\nenabled=true\n"
  f'path="{logf}"\n[modules.metrics]\nenabled=true\npath="/metrics"\nhealth_path="/exyonq-metrics-health"\n'
  f'[control_api]\nenabled=true\nunix_socket="{root/"api.sock"}"\nstate_dir="{root/"state"}"\n'
  f'[[server]]\nlisten="127.0.0.1:{port}"\nserver_name=["base.test"]\nroutes=["site"]\n'
  f'[server.tls]\ncert="{cert}"\nkey="{key}"\n'
  f'[[route]]\nname="site"\nmatch={{path="/"}}\nroot="{site}"\n')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 try:
  for _ in range(100):
   if (root/"api.sock").exists(): break
   if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
   time.sleep(.1)
  admin=(root/"state/control-api-bootstrap-token").read_text().strip(); conn=adm.U(str(root/"api.sock"))
  def mk(name,role,res,scopes=None):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":role,"scopes":scopes or (["read","write","admin"] if role=="admin" else ["read","write"] if role=="operator" else ["read"]),"resources":res}); assert s==201,(s,b); return json.loads(b)["secret"]
  aa=mk("aa","admin",["vhost:a.test"]); av=mk("av","admin",["vhost:*"]); ag=mk("ag","admin",["global"]); astar=mk("astar","admin",["*"])
  va=mk("va","viewer",["vhost:a.test"]); oa=mk("oa","operator",["vhost:a.test"])
  # Setup vhosts with the global admin.
  for d in ("a.test","b.test"):
   s,_,b=adm.request(conn,"POST","/api/v1/config/vhosts",astar,{"domain":d,"listen":f"127.0.0.1:{port}","path":"/","root":str(site)}); check(f"setup vhost {d}",s==201,str(s))
  def domains(tok):
   s,_,b=adm.request(conn,"GET","/api/v1/config/vhosts",tok); return s,[v["domain"] for v in json.loads(b)] if s==200 else []
  s,ds=domains(aa); check("admin vhost:a list only a",s==200 and ds==["a.test"],str(ds))
  s,ds=domains(av); check("admin vhost:* list all",s==200 and set(ds)=={"base.test","a.test","b.test"},str(ds))
  s,ds=domains(ag); check("admin global has no vhost list",s==200 and ds==[],str(ds))
  s,ds=domains(astar); check("admin * list all",s==200 and set(ds)=={"base.test","a.test","b.test"},str(ds))
  s,_,_=adm.request(conn,"GET","/api/v1/config/vhosts/b.test",aa); check("admin vhost:a cannot read b",s==404,str(s))
  s,_,_=adm.request(conn,"GET","/api/v1/config/vhosts/b.test",va); check("viewer vhost:a cannot read b",s==404,str(s))
  s,_,_=adm.request(conn,"PATCH","/api/v1/config/vhosts/b.test",aa,{"root":str(site)},{"If-Match":'"rev-999"'}); check("admin vhost:a cannot patch b",s==404,str(s))
  s,_,_=adm.request(conn,"POST","/api/v1/config/vhosts",aa,{"domain":"b.test","root":str(site)}); check("admin vhost:a cannot create b",s==403,str(s))
  s,_,_=adm.request(conn,"GET","/api/v1/config/vhosts/a.test",va); check("viewer vhost:a reads a",s==200,str(s))
  s,_,_=adm.request(conn,"PATCH","/api/v1/config/vhosts/a.test",va,{"root":str(site)},{"If-Match":'"rev-1"'}); check("viewer cannot patch a",s==403,str(s))
  # Global operations.
  for label,tok,expected in (("admin vhost:a stats",aa,403),("admin global stats",ag,200),("admin * stats",astar,200)):
   s,_,_=adm.request(conn,"GET","/api/v1/stats",tok); check(label,s==expected,str(s))
  for label,tok,expected in (("admin vhost:a tokens",aa,403),("admin vhost:* tokens",av,403),("admin global tokens",ag,200)):
   s,_,_=adm.request(conn,"GET","/api/v2/tokens",tok); check(label,s==expected,str(s))
  s,_,_=adm.request(conn,"POST","/api/v2/tokens",aa,{"name":"escalate","role":"admin","resources":["*"]}); check("limited admin cannot create admin token",s==403,str(s))
  s,_,_=adm.request(conn,"GET","/api/v2/audit",aa); check("limited admin cannot read audit",s==403,str(s))
  s,_,_=adm.request(conn,"POST","/api/v1/reload",aa); check("limited admin cannot reload",s==403,str(s))
  s,_,_=adm.request(conn,"POST","/api/v1/config/apply",aa,{"config":"config_version = 2\n"}); check("limited admin cannot apply global config",s==403,str(s))
  s,_,_=adm.request(conn,"GET","/api/v1/backups",aa); check("limited admin cannot list backups",s==403,str(s))
  s,_,_=adm.request(conn,"GET","/api/v1/metrics",aa); check("limited admin cannot read metrics",s==403,str(s))
  s,_,_=adm.request(conn,"GET","/api/v1/metrics",ag); check("global admin reads metrics",s==200,str(s))
  # Certificates: mutation denied; inventory filtered.
  body={"cert_pem":cert.read_text(),"key_pem":key.read_text(),"domains":["a.test"]}
  s,_,_=adm.request(conn,"POST","/api/v1/tls/certificates",aa,body); check("limited admin cannot import cert",s==403,str(s))
  s,_,ib=adm.request(conn,"POST","/api/v1/tls/certificates",astar,body); check("global admin imports cert",s in (200,201),f"{s} {ib[:160]!r}")
  s,_,b=adm.request(conn,"GET","/api/v1/tls/certificates",aa); data=json.loads(b) if s==200 else []
  s2,_,ball=adm.request(conn,"GET","/api/v1/tls/certificates",astar)
  check("admin vhost:a cert inventory filtered",s==200 and data and all("a.test" in (x.get("domains") or []) for x in data),f"aa={data[:3]} all={ball[:400]!r}")
  s,_,b=adm.request(conn,"GET","/api/v1/tls/certificates",mk("ab","admin",["vhost:b.test"])); data=json.loads(b) if s==200 else []
  check("admin vhost:b sees no a cert",s==200 and data==[],str(data)[:120])
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM04_RBAC_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
