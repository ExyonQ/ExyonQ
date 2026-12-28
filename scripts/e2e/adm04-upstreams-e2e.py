#!/usr/bin/env python3
"""ADM-04 upstream admin state E2E."""
from __future__ import annotations
import http.client, importlib.util, json, os, shutil, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")
class Up(BaseHTTPRequestHandler):
    def do_GET(self):
        b=self.server.body; self.send_response(200); self.send_header("content-length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self,*a): pass

def main():
 root=Path(tempfile.mkdtemp(prefix="adm04-upstreams-")); port=adm.free_port(); ua=adm.free_port(); ua2=adm.free_port(); ub=adm.free_port(); cfg=root/"config.toml"
 cfg.write_text(f'''config_version=2
[logging]
level="warn"
[control_api]
enabled=true
unix_socket="{root}/api.sock"
state_dir="{root}/state"
[[server]]
listen="127.0.0.1:{port}"
server_name=["a.test"]
routes=["ra"]
[[server]]
listen="127.0.0.1:{port}"
server_name=["b.test"]
routes=["rb"]
[[route]]
name="ra"
match={{path="/a/"}}
upstream="backend-a"
[[route]]
name="rb"
match={{path="/b/"}}
upstream="backend-b"
[[upstream]]
name="backend-a"
timeout_ms=2000
[[upstream.endpoints]]
id="a1"
address="127.0.0.1"
port={ua}
weight=1
[[upstream.endpoints]]
id="a2"
address="127.0.0.1"
port={ua2}
weight=1
[[upstream]]
name="backend-b"
timeout_ms=2000
[[upstream.endpoints]]
id="b1"
address="127.0.0.1"
port={ub}
''')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 srv_a=ThreadingHTTPServer(("127.0.0.1",ua),Up); srv_a.body=b"a1\n"
 srv_a2=ThreadingHTTPServer(("127.0.0.1",ua2),Up); srv_a2.body=b"a2\n"
 srv_b=ThreadingHTTPServer(("127.0.0.1",ub),Up); srv_b.body=b"b1\n"
 for s in (srv_a,srv_a2,srv_b): threading.Thread(target=s.serve_forever,daemon=True).start()
 try:
  for _ in range(100):
   if (root/"api.sock").exists(): break
   if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
   time.sleep(.1)
  admin=(root/"state/control-api-bootstrap-token").read_text().strip(); conn=adm.U(str(root/"api.sock"))
  def mk(name,role,res,scopes):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":role,"scopes":scopes,"resources":res}); assert s==201,(s,b); return json.loads(b)["secret"]
  aa=mk("aa","admin",["vhost:a.test"],["read","write","admin"]); ab=mk("ab","admin",["vhost:b.test"],["read","write","admin"])
  ag=mk("ag","admin",["global"],["read","write","admin"]); astar=mk("as","admin",["*"],["read","write","admin"]); va=mk("va","viewer",["vhost:a.test"],["read"])
  def get(tok,path):
   s,_,b=adm.request(conn,"GET",path,tok); return s,json.loads(b) if s==200 else b.decode()
  def patch(tok,path,body):
   s,_,b=adm.request(conn,"PATCH",path,tok,body); return s,json.loads(b) if s==200 else b.decode()
  s,rows=get(aa,"/api/v1/upstreams"); check("admin a sees own upstream only",s==200 and {r["upstream"] for r in rows}=={"backend-a"},str(rows))
  s,rows=get(ab,"/api/v1/upstreams"); check("admin b sees own upstream only",s==200 and [r["upstream"] for r in rows]==["backend-b"],str(rows))
  s,rows=get(ag,"/api/v1/upstreams"); check("global sees all upstreams",s==200 and {r["upstream"] for r in rows}=={"backend-a","backend-b"},str(rows))
  s,_=get(aa,"/api/v1/upstreams/backend-b"); check("admin a cannot read b upstream",s==403,str(s))
  s,_=get(va,"/api/v1/upstreams"); check("viewer denied upstreams",s==403,str(s))
  s,_=patch(aa,"/api/v1/upstreams/backend-b/members/b1",{"enabled":False}); check("admin a cannot patch b member",s==403,str(s))
  s,_=patch(ab,"/api/v1/upstreams/backend-a/members/a1",{"enabled":False}); check("admin b cannot patch a member",s==403,str(s))
  s,_=patch(aa,"/api/v1/upstreams/backend-a/members/missing",{"enabled":False}); check("unknown member rejected",s==404,str(s))
  s,_=patch(aa,"/api/v1/upstreams/backend-a/members/a1",{}); check("empty patch rejected",s==400,str(s))
  s,_=patch(aa,"/api/v1/upstreams/backend-a/members/a1",{"weight":100001}); check("huge weight rejected",s==400,str(s))
  # Initial traffic works; weight=0 removes a member from selection.
  def hit(path):
   c=http.client.HTTPConnection("127.0.0.1",port,timeout=4); c.request("GET",path,headers={"Host":"a.test"}); r=c.getresponse(); b=r.read(); c.close(); return r.status,b
  check("initial upstream 200",hit("/a/x")[0]==200)
  s,row=patch(aa,"/api/v1/upstreams/backend-a/members/a2",{"weight":0}); check("weight=0 member",s==200 and row.get("weight")==0,str(row))
  responses=[hit("/a/x") for _ in range(12)]
  check("weight=0 removes a2 from real selection",all(code==200 and body==b"a1\n" for code,body in responses),str(responses[:3]))
  s,row=patch(aa,"/api/v1/upstreams/backend-a/members/a2",{"weight":1}); check("restore a2 weight",s==200 and row.get("weight")==1,str(row))
  s,row=patch(aa,"/api/v1/upstreams/backend-a/members/a1",{"weight":0}); check("weight=0 a1",s==200 and row.get("weight")==0,str(row))
  s,row=patch(aa,"/api/v1/upstreams/backend-a/members/a2",{"enabled":False}); check("disable a2",s==200 and row.get("enabled") is False,str(row))
  code,_=hit("/a/x"); check("weight=0 a1 + disabled a2 fails",500<=code<600,str(code))
  s,row=patch(aa,"/api/v1/upstreams/backend-a/members/a1",{"weight":1}); check("restore a1 weight",s==200 and row.get("weight")==1,str(row))
  s,row=patch(aa,"/api/v1/upstreams/backend-a/members/a2",{"enabled":True,"weight":1}); check("restore a2",s==200 and row.get("enabled") is True and row.get("weight")==1,str(row))
  check("restored upstream 200",hit("/a/x")[0]==200)
  # Admin state across reload: set a2 weight=0, reload, then verify real traffic.
  s,row=patch(aa,"/api/v1/upstreams/backend-a/members/a2",{"weight":0}); check("reload setup weight",s==200,str(row))
  s,_,_=adm.request(conn,"POST","/api/v1/reload",astar,{}); check("reload with upstream state",s==200,str(s))
  s,rows=get(ag,"/api/v1/upstreams"); a2=[r for r in rows if r["upstream"]=="backend-a" and r["endpoint_id"]=="a2"]
  check("reload retains weight=0",a2 and a2[0]["weight"]==0,str(a2))
  responses=[hit("/a/x") for _ in range(8)]
  check("reload keeps a2 out of selection",all(body==b"a1\n" for _,body in responses),str(responses[:3]))
  # global grant may mutate; star too.
  s,row=patch(ag,"/api/v1/upstreams/backend-a/members/a1",{"weight":2}); check("global grant mutates member",s==200 and row.get("weight")==2,str(row))
  s,row=patch(astar,"/api/v1/upstreams/backend-a/members/a1",{"weight":1}); check("* mutates member",s==200 and row.get("weight")==1,str(row))
  # Restart: observe what admin state survives (runtime state is in-memory today).
  proc.terminate(); proc.wait(5)
  (root/"api.sock").unlink(missing_ok=True)
  proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
  for _ in range(100):
   if (root/"api.sock").exists(): break
   if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
   time.sleep(.1)
  conn=adm.U(str(root/"api.sock")); admin=(root/"state/control-api-bootstrap-token").read_text().strip()
  s,rows=get(ag,"/api/v1/upstreams"); a2=[r for r in rows if r["upstream"]=="backend-a" and r["endpoint_id"]=="a2"]
  print(f"UPSTREAM_RESTART_A2_WEIGHT={a2[0]['weight'] if a2 else 'missing'}")
  check("restart control API readable",s==200 and bool(a2),str(rows)[:160])
  check("restart upstream serves traffic",hit("/a/x")[0]==200)
 finally:
  for s in (srv_a,srv_a2,srv_b):
   s.shutdown(); s.server_close()
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM04_UPSTREAMS_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
