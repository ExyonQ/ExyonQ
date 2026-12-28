#!/usr/bin/env python3
"""ADM-04 cache purge E2E: real backend cache, upstream counts, RBAC and queries."""
from __future__ import annotations
import http.client, importlib.util, json, os, shutil, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")

STATE={"version":"v1","hits":{},"delay":0.0}
class Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        STATE["hits"][self.path]=STATE["hits"].get(self.path,0)+1
        if STATE["delay"]: time.sleep(STATE["delay"])
        body=f"{STATE['version']}:{self.path}".encode()
        self.send_response(200); self.send_header("content-length",str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self,*a): pass

def start(root, cache=True):
    site=root/"site"; site.mkdir(exist_ok=True); (site/"index.html").write_text("ok")
    up=adm.free_port(); port=adm.free_port(); cfg=root/"config.toml"
    cache_cfg='cache="c1"' if cache else ''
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
upstream="backend"
{cache_cfg}
[[route]]
name="rb"
match={{path="/b/"}}
upstream="backend"
{cache_cfg}
[[upstream]]
name="backend"
target="http://127.0.0.1:{up}"
timeout_ms=2000
[[cache_policy]]
name="c1"
ttl_seconds=120
[[cache_policy]]
name="c2"
ttl_seconds=120
[full_page_cache]
enabled=false
[full_page_cache.key]
query=["x"]
''')
    env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
    proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    for _ in range(100):
        if (root/"api.sock").exists(): break
        if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
        time.sleep(.1)
    srv=ThreadingHTTPServer(("127.0.0.1",up),Upstream); threading.Thread(target=srv.serve_forever,daemon=True).start()
    return proc,srv,port,(root/"state/control-api-bootstrap-token").read_text().strip()

def stop(proc,srv):
    srv.shutdown(); srv.server_close(); proc.terminate()
    try: proc.wait(5)
    except subprocess.TimeoutExpired: proc.kill()

def hit(port,host,path):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=5); c.request("GET",path,headers={"Host":host}); r=c.getresponse(); b=r.read(); c.close(); return r.status,b

def main():
 root=Path(tempfile.mkdtemp(prefix="adm04-cache-")); proc=srv=None
 try:
  proc,srv,port,admin=start(root)
  conn=adm.U(str(root/"api.sock"))
  def mk(name,role,res,scopes):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":role,"scopes":scopes,"resources":res}); assert s==201,(s,b); return json.loads(b)["secret"]
  aa=mk("aa","admin",["vhost:a.test"],["read","write","admin"]); ab=mk("ab","admin",["vhost:b.test"],["read","write","admin"])
  astar=mk("as","admin",["*"],["read","write","admin"]); ag=mk("ag","admin",["global"],["read","write","admin"]); va=mk("va","viewer",["vhost:a.test"],["read"])
  def purge(tok,url):
   s,_,b=adm.request(conn,"POST","/api/v1/cache/purge",tok,{"url":url}); return s,json.loads(b) if s==200 else b.decode()
  # Fill A and B, then prove HIT by upstream count.
  check("a fill v1",hit(port,"a.test","/a/item")[1]==b"v1:/a/item")
  check("a hit",hit(port,"a.test","/a/item")[1]==b"v1:/a/item" and STATE["hits"]["/a/item"]==1,str(STATE["hits"]))
  check("b fill v1",hit(port,"b.test","/b/item")[1]==b"v1:/b/item")
  check("b hit",hit(port,"b.test","/b/item")[1]==b"v1:/b/item" and STATE["hits"]["/b/item"]==1,str(STATE["hits"]))
  STATE["version"]="v2"
  check("cached a ignores upstream change",hit(port,"a.test","/a/item")[1]==b"v1:/a/item")
  s,v=purge(aa,"http://a.test/a/item"); check("admin a purges own URL",s==200 and v.get("purged_entries",0)>=1,str(v))
  check("a refetches v2",hit(port,"a.test","/a/item")[1]==b"v2:/a/item" and STATE["hits"]["/a/item"]==2,str(STATE["hits"]))
  check("b remains cached v1",hit(port,"b.test","/b/item")[1]==b"v1:/b/item",str(STATE["hits"]))
  check("a v2 cached again",hit(port,"a.test","/a/item")[1]==b"v2:/a/item" and STATE["hits"]["/a/item"]==2,str(STATE["hits"]))
  s,_=purge(aa,"http://b.test/b/item"); check("admin a cannot purge b",s==403,str(s))
  s,_=purge(ab,"http://a.test/a/item"); check("admin b cannot purge a",s==403,str(s))
  s,_=purge(ag,"http://a.test/a/item"); check("global-only admin cannot purge vhost",s==403,str(s))
  s,_=purge(va,"http://a.test/a/item"); check("viewer cannot purge",s==403,str(s))
  s,v=purge(astar,"http://b.test/b/item"); check("global * purges b",s==200 and v.get("purged_entries",0)>=1,str(v))
  # Exact query variants: fill v1, change upstream, then purge only x=1.
  STATE["version"]="v1"
  check("q1 fill",hit(port,"a.test","/a/q?x=1")[1]==b"v1:/a/q?x=1")
  check("q2 fill",hit(port,"a.test","/a/q?x=2")[1]==b"v1:/a/q?x=2")
  STATE["version"]="v2"
  s,v=purge(aa,"http://a.test/a/q?x=1"); check("purge exact query",s==200 and v.get("query_included") is True and v.get("purged_entries",0)>=1,str(v))
  check("q1 refetch v2",hit(port,"a.test","/a/q?x=1")[1]==b"v2:/a/q?x=1")
  check("q2 remains v1",hit(port,"a.test","/a/q?x=2")[1]==b"v1:/a/q?x=2")
  # In-flight purge contract: purge is not a barrier. A response already in
  # flight may fill the cache after the purge and be served on the next GET.
  STATE["version"]="v1"; STATE["delay"]=1.0
  result={}
  def race():
   result["r"]=hit(port,"a.test","/a/race")
  th=threading.Thread(target=race); th.start(); time.sleep(.3)
  s,v=purge(aa,"http://a.test/a/race"); check("in-flight purge is a no-op if not yet filled",s==200 and v.get("not_found") is True,str(v))
  th.join(5); STATE["delay"]=0.0
  check("in-flight response completed",result.get("r",(0,b""))[0]==200,str(result))
  check("in-flight fill may repopulate after purge",hit(port,"a.test","/a/race")[1]==b"v1:/a/race" and STATE["hits"]["/a/race"]==1,str(STATE["hits"]))
  # Absent/invalid and idempotent no-op.
  s,v=purge(aa,"http://a.test/a/already-gone"); check("absent entry is idempotent success",s==200 and v.get("not_found") is True and v.get("purged_entries")==0,str(v))
  for bad in ("file:///etc/passwd","http://a.test","http://a.test:8080/a/item","http://user@a.test/a/item","http://a.test/a/item#frag"):
   s,_=purge(aa,bad); check(f"invalid URL rejected {bad}",s==400,str(s))
  # Cache disabled: separate process, explicit 503.
  root2=Path(tempfile.mkdtemp(prefix="adm04-cache-off-")); p2=None
  try:
   p2,s2,port2,admin2=start(root2,cache=False); c2=adm.U(str(root2/"api.sock"))
   s,_,b=adm.request(c2,"POST","/api/v1/cache/purge",admin2,{"url":"http://a.test/a/item"}); check("disabled cache returns 503",s==503,str(s))
   stop(p2,s2); p2=None
  finally:
   if p2: p2.terminate()
   shutil.rmtree(root2,ignore_errors=True)
 finally:
  if proc and srv: stop(proc,srv)
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM04_CACHE_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
