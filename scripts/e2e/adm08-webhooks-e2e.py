#!/usr/bin/env python3
"""ADM-08 HTTP audit webhook E2E."""
from __future__ import annotations
import hashlib, hmac, importlib.util, json, os, shutil, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")
RECEIVED=[]
class R(BaseHTTPRequestHandler):
    def do_POST(self):
        n=int(self.headers.get("content-length","0")); RECEIVED.append((dict(self.headers),self.rfile.read(n)))
        self.send_response(204); self.end_headers()
    def log_message(self,*a): pass
def main():
 root=Path(tempfile.mkdtemp(prefix="adm08-webhooks-")); cfg=root/"config.toml"; site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok")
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
 srv=ThreadingHTTPServer(("127.0.0.1",adm.free_port()),R); threading.Thread(target=srv.serve_forever,daemon=True).start()
 try:
  for _ in range(100):
   if (root/"api.sock").exists(): break
   time.sleep(.1)
  admin=(root/"state/control-api-bootstrap-token").read_text().strip(); conn=adm.U(str(root/"api.sock"))
  def mk(name,role,res,scopes):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":role,"scopes":scopes,"resources":res}); assert s==201,(s,b); return json.loads(b)["secret"]
  aa=mk("aa","admin",["vhost:a.test"],["read","write","admin"]); ag=mk("ag","admin",["global"],["read","write","admin"]); va=mk("va","viewer",["vhost:a.test"],["read"])
  s,_,_=adm.request(conn,"GET","/api/v2/webhooks",aa); check("limited admin denied",s==403,str(s))
  s,_,_=adm.request(conn,"GET","/api/v2/webhooks",va); check("viewer denied",s==403,str(s))
  for bad in ("https://127.0.0.1/hook","http://u@127.0.0.1/hook","http://127.0.0.1/hook?x=1"):
   s,_,_=adm.request(conn,"POST","/api/v2/webhooks",admin,{"name":"bad","url":bad,"allow_http":True,"allow_private":True}); check(f"invalid URL {bad}",s==400,str(s))
  url=f"http://127.0.0.1:{srv.server_port}/hook"
  s,_,b=adm.request(conn,"POST","/api/v2/webhooks",admin,{"name":"audit","url":url,"allow_http":True,"allow_private":True}); c=json.loads(b) if s==201 else {}
  check("create webhook",s==201 and c.get("secret"),str(c)[:120]); secret=c.get("secret","")
  s,_,b=adm.request(conn,"GET","/api/v2/webhooks",admin); text=b.decode(); check("list redacts secret",s==200 and secret not in text and "secret" not in text,text[:120])
  s,_,_=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":"event","role":"viewer","scopes":["read"],"resources":["*"]}); check("audit event",s==201,str(s))
  deadline=time.time()+8
  token_received=[]
  while time.time()<deadline:
   token_received=[(h,b) for h,b in RECEIVED if json.loads(b).get("action")=="token.create"]
   if token_received: break
   time.sleep(.2)
  check("webhook delivered",len(RECEIVED)>=1,str(len(RECEIVED)))
  if token_received:
   h,b=token_received[0]; expect="sha256="+hmac.new(secret.encode(),b,hashlib.sha256).hexdigest()
   check("HMAC signature",h.get("x-exyonq-signature")==expect,str(h.get("x-exyonq-signature")))
   payload=json.loads(b); check("audit payload",payload.get("action")=="token.create" and str(payload.get("resource","")).startswith("token:"),str(payload)[:150])
   check("secret not in payload",secret not in b.decode())
  s,_,_=adm.request(conn,"DELETE",f"/api/v2/webhooks/{c.get('id','')}",admin); check("delete webhook",s==200,str(s))
  before=len(RECEIVED); adm.request(conn,"POST","/api/v2/tokens",admin,{"name":"after","role":"viewer","scopes":["read"],"resources":["*"]}); time.sleep(1.2)
  check("deleted webhook stopped",len(RECEIVED)==before,str((before,len(RECEIVED))))
 finally:
  srv.shutdown(); srv.server_close(); proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM08_WEBHOOKS_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
