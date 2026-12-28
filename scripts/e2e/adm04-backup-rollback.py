#!/usr/bin/env python3
"""Prove a restore reload failure rolls back and reports failure."""
from __future__ import annotations
import importlib.util, json, os, subprocess, tempfile, threading, time, shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("adm04b", HERE/"adm04-backups-e2e.py")
adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=os.environ.get("EXYONQ_BIN","target/debug/exyonq")

def main():
 root=Path(tempfile.mkdtemp(prefix="adm04-back-rollback-"))
 site=root/"site"; site.mkdir(); (site/"index.html").write_text("old\n")
 cfg=root/"config.toml"; port=adm.free_port()
 cfg.write_text("config_version = 2\n[logging]\nlevel=\"warn\"\n[control_api]\nenabled=true\n"
  f'unix_socket = "{root/"api.sock"}"\nstate_dir = "{root/"state"}"\n'
  f'[[server]]\nlisten = "127.0.0.1:{port}"\nserver_name=["managed.rollback.test"]\nroutes=["site"]\n'
  f'[[route]]\nname="site"\nmatch={{ path="/" }}\nroot="{site}"\n')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"control.sock"),
  "EXYONQ_CACHE_PURGE_SOCKET":str(root/"purge.sock"),
  "EXYONQ_CONTROL_API_TEST_HOLD":"after_config_write","EXYONQ_CONTROL_API_TEST_HOLD_DIR":str(root),
  "EXYONQ_CONTROL_API_TEST_HOLD_MS":"3000"})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 sock=root/"api.sock"
 try:
  deadline=time.time()+20
  while time.time()<deadline and not sock.exists():
   if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
   time.sleep(0.1)
  admin=(root/"state"/"control-api-bootstrap-token").read_text().strip()
  conn=adm.U(str(sock))
  s,_,_=adm.request(conn,"POST","/api/v1/config/vhosts",admin,{"domain":"added.rollback.test","listen":f"127.0.0.1:{port}","path":"/","root":str(site)})
  check("rollback vhost created",s==201,str(s))
  s,_,body=adm.request(conn,"POST","/api/v1/backups",admin); check("rollback backup created",s==201,str(s)); bid=json.loads(body)["id"]
  s,headers,_=adm.request(conn,"GET","/api/v1/config/revision",admin); etag=headers["etag"]
  s,_,_=adm.request(conn,"PATCH","/api/v1/config/vhosts/added.rollback.test",admin,{"root":str(root/"changed")},{"If-Match":etag}); check("rollback mutation applied",s==200,str(s))
  s,headers,rev_body=adm.request(conn,"GET","/api/v1/config/revision",admin); etag=headers["etag"]; rev_before=json.loads(rev_body)["revision"]
  try:
   (root/"hold-after_config_write").unlink()
  except FileNotFoundError:
   pass
  result={}
  def restore():
   try:
    c=adm.U(str(sock)); result["r"]=adm.request(c,"POST",f"/api/v1/backups/{bid}/restore",admin,{"health_gate":False},{"If-Match":etag})
   except Exception as exc: result["e"]=repr(exc)
  th=threading.Thread(target=restore); th.start()
  hold=root/"hold-after_config_write"
  for _ in range(100):
   if hold.exists(): break
   time.sleep(0.05)
  check("rollback reached config-write hold",hold.exists())
  eff=list((root/"state").glob("control-api-*.effective.toml"))
  check("rollback found effective config",len(eff)==1,str(eff))
  if eff: eff[0].write_text("broken = [\n")
  th.join(20)
  status,_,body=result.get("r",(0,{},b"")); check("restore accepted as job",status==202,str(status))
  job=adm.poll_job(conn,json.loads(body)["job_id"],admin) if status==202 else {}
  check("restore job reports reload failure",job.get("state")=="failed" and "reload" in str(job.get("error","")).lower(),str(job))
  s,_,rev=adm.request(conn,"GET","/api/v1/config/revision",admin)
  check("failed restore keeps revision",s==200 and json.loads(rev)["revision"]==rev_before,str(rev))
  s,_,body=adm.request(conn,"GET","/api/v1/config/vhosts/added.rollback.test",admin)
  check("failed restore keeps changed vhost",s==200 and json.loads(body)["root"]==str(root/"changed"),str(body)[:120])
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM04_BACKUP_ROLLBACK={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
