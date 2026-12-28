#!/usr/bin/env python3
"""ADM-04 logs pagination/SSE E2E against the real Admin API."""
from __future__ import annotations
import http.client, json, os, shutil, socket, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
import importlib.util
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")

class SSEClient:
    def __init__(self,path,token,last=None,endpoint="/api/v1/logs/stream"):
        self.s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); self.s.settimeout(8); self.s.connect(path)
        h=f"GET {endpoint} HTTP/1.1\r\nHost: localhost\r\nX-ExyonQ-Server-Token: {token}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n"
        if last is not None: h+=f"Last-Event-ID: {last}\r\n"
        self.s.sendall((h+"\r\n").encode())
        self.buf=b""; self.chunk=b""
        while b"\r\n\r\n" not in self.buf:
            self.buf+=self.s.recv(4096)
        head,self.buf=self.buf.split(b"\r\n\r\n",1)
        self.status=int(head.split()[1]); self.headers=head.decode("latin1").lower()
    def _chunk(self):
        while b"\n" not in self.buf:
            self.buf+=self.s.recv(4096)
        line,self.buf=self.buf.split(b"\n",1); size=int(line.strip().split(b";")[0],16)
        while len(self.buf)<size+2:
            self.buf+=self.s.recv(4096)
        data,self.buf=self.buf[:size],self.buf[size+2:]
        return data
    def event(self,timeout=8):
        end=time.time()+timeout
        while time.time()<end:
            try:
                if b"\n\n" not in self.chunk:
                    self.chunk+=self._chunk()
            except (TimeoutError, socket.timeout):
                return None
            if b"\n\n" in self.chunk:
                raw,self.chunk=self.chunk.split(b"\n\n",1)
                ev={}; data=[]
                for line in raw.decode("utf-8","replace").splitlines():
                    if line.startswith("event: "): ev["event"]=line[7:]
                    elif line.startswith("id: "): ev["id"]=line[4:]
                    elif line.startswith("data: "): data.append(line[6:])
                    elif line.startswith(":"): ev["comment"]=line
                if data: ev["data"]="".join(data)
                return ev
        return None
    def close(self):
        try: self.s.close()
        except OSError: pass


def main():
 root=Path(tempfile.mkdtemp(prefix="adm04-logs-"))
 site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok")
 logf=root/"access.log"; port=adm.free_port(); cfg=root/"config.toml"
 cfg.write_text("config_version = 2\n[logging]\nlevel=\"info\"\nformat=\"json\"\n[logging.file]\nenabled=true\n"
  f'path="{logf}"\n[control_api]\nenabled=true\nunix_socket="{root/"api.sock"}"\nstate_dir="{root/"state"}"\n'
  f'[[server]]\nlisten="127.0.0.1:{port}"\nserver_name=["a.test"]\nroutes=["site"]\n'
  f'[[route]]\nname="site"\nmatch={{path="/"}}\nroot="{site}"\n')
 env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
 proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
 try:
  for _ in range(100):
   if (root/"api.sock").exists(): break
   time.sleep(.1)
  admin=(root/"state/control-api-bootstrap-token").read_text().strip(); conn=adm.U(str(root/"api.sock"))
  def mk(name,res):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":"viewer","scopes":["read"],"resources":res}); return json.loads(b)["secret"]
  viewer_a=mk("va",["vhost:a.test"]); viewer_all=mk("vall",["vhost:*"]); viewer_global=mk("vg",["global"])
  def mka(name,res):
   s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":"admin","scopes":["read","write","admin"],"resources":res}); return json.loads(b)["secret"]
  admin_a=mka("aa",["vhost:a.test"]); admin_global=mka("ag",["global"]); admin_all=mka("aall",["*"])
  def hit(host,path,extra=None):
   c=http.client.HTTPConnection("127.0.0.1",port,timeout=3); h={"Host":host}; h.update(extra or {}); c.request("GET",path,headers=h); r=c.getresponse(); r.read(); c.close()
  for i in range(4): hit("a.test",f"/a{i}")
  for i in range(3): hit("b.test",f"/b{i}")  # no server for b -> still access log? likely 404 host
  time.sleep(.4)
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=2",admin); page=json.loads(b) if s==200 else {}
  check("logs page admin",s==200 and len(page.get("entries",[]))==2,str(s))
  check("logs page has next offset",page.get("next_offset")==2,str(page))
  s2,_,b2=adm.request(conn,"GET","/api/v1/logs?limit=2&offset=2",admin); page2=json.loads(b2) if s2==200 else {}
  check("logs pagination advances",s2==200 and page2.get("entries") and page2["entries"][0]["id"] != page["entries"][-1]["id"],str(page2)[:120])
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=1",viewer_a); va=json.loads(b) if s==200 else {}
  check("vhost viewer sees only own host",s==200 and all(e.get("host")=="a.test" for e in va.get("entries",[])),str(va))
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=100",viewer_all); va=json.loads(b) if s==200 else {}
  check("vhost:* sees vhost entries",s==200 and any(e.get("host")=="a.test" for e in va.get("entries",[])),str(s))
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=100",viewer_global); vg=json.loads(b) if s==200 else {}
  check("global grant does not grant vhost log entries",s==200 and all(not e.get("host") for e in vg.get("entries",[])),str(vg))
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=100",admin_a); aa=json.loads(b) if s==200 else {}
  check("admin vhost:a sees only a",s==200 and all(e.get("host")=="a.test" for e in aa.get("entries",[])),str(aa)[:120])
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=100",admin_global); ag=json.loads(b) if s==200 else {}
  check("admin global sees no vhost entries",s==200 and all(not e.get("host") for e in ag.get("entries",[])),str(ag)[:120])
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=100",admin_all); aall=json.loads(b) if s==200 else {}
  check("admin * sees vhosts",s==200 and any(e.get("host")=="a.test" for e in aall.get("entries",[])),str(s))
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=99999&offset=999999",admin); check("logs limits rejected",s==400,str(s))
  check("no token in logs response",admin.encode() not in json.dumps(page).encode())
  # Query, Authorization and Cookie values must never enter log entries.
  hit("a.test","/LAB_PATH_9f?token=LAB_QUERY_9f",{"Authorization":"Bearer LAB_AUTH_9f","Cookie":"session=LAB_COOKIE_9f"})
  s,_,b=adm.request(conn,"GET","/api/v1/logs?limit=5",admin); sens=b.decode()
  check("query string absent from pagination", "LAB_QUERY_9f" not in sens)
  check("authorization absent from pagination", "LAB_AUTH_9f" not in sens)
  check("cookie absent from pagination", "LAB_COOKIE_9f" not in sens)
  check("client path present (documented sensitivity)", "/LAB_PATH_9f" in sens, sens[:150])
  # Pagination remains usable while entries are appended.
  ok=True
  for i in range(10):
   hit("a.test",f"/append{i}")
   s2,_,b2=adm.request(conn,"GET","/api/v1/logs?limit=2&offset=0",admin)
   ok = ok and s2==200
  check("pagination while appending",ok)
  # SSE start before the triggering request.
  sse=SSEClient(str(root/"api.sock"),admin); check("SSE authenticated",sse.status==200 and "text/event-stream" in sse.headers,str(sse.status))
  hit("a.test","/stream-one")
  ev=sse.event(8)
  check("SSE delivers access event",ev is not None and ev.get("event")=="log" and "/stream-one" in ev.get("data",""),str(ev)[:160])
  last=ev.get("id") if ev else None
  sse.close()
  # Admin vhost:a SSE must not receive b.test; admin * must.
  sse_a=SSEClient(str(root/"api.sock"),admin_a)
  hit("a.test","/admin-sse-a"); ea=sse_a.event(8)
  check("admin vhost:a SSE delivers a",ea is not None and "/admin-sse-a" in ea.get("data",""),str(ea)[:120])
  hit("b.test","/admin-sse-b"); eb=sse_a.event(1.5)
  check("admin vhost:a SSE filters b",eb is None,str(eb)[:120])
  sse_a.close()
  sse_g=SSEClient(str(root/"api.sock"),admin_global); time.sleep(0.4)
  hit("a.test","/admin-global-sse"); eg=sse_g.event(1.5)
  check("admin global SSE receives no vhost entries",eg is None,str(eg)[:120])
  sse_g.close()
  sse_all=SSEClient(str(root/"api.sock"),admin_all)
  hit("b.test","/admin-sse-b2"); eall=sse_all.event(8)
  check("admin * SSE delivers b",eall is not None and "b.test" in eall.get("data",""),str(eall)[:120])
  sse_all.close()
  hit("a.test","/stream-two")
  sse2=SSEClient(str(root/"api.sock"),admin,last=last)
  ev2=None; deadline=time.time()+8
  while time.time()<deadline:
   candidate=sse2.event(3)
   if candidate is None: break
   ev2=candidate
   if "/stream-two" in candidate.get("data",""): break
  check("SSE Last-Event-ID reconnect delivers new event",ev2 is not None and ev2.get("event")=="log" and "/stream-two" in ev2.get("data",""),str(ev2)[:160])
  sse2.close()
  # Token revocation/expiry is checked at handshake and on new requests; an
  # already-open stream is not retroactively torn down.
  s,_,b=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":"expiring","role":"viewer","scopes":["read"],"resources":["vhost:a.test"],"expires_at":int(time.time())+2})
  exp_tok=json.loads(b)["secret"]
  sse_exp=SSEClient(str(root/"api.sock"),exp_tok)
  hit("a.test","/before-expiry"); epre=sse_exp.event(8)
  check("expiring token stream starts",epre is not None and "/before-expiry" in epre.get("data",""),str(epre)[:120])
  time.sleep(3)
  hit("a.test","/after-expiry")
  eexp=[]; deadline=time.time()+5
  while time.time()<deadline:
   e=sse_exp.event(2)
   if e is None: break
   eexp.append(e)
   if e.get("event")=="auth": break
  check("expired stream closes with auth",any(e.get("event")=="auth" for e in eexp),str(eexp)[:160])
  check("expired stream gets no new marker",not any("/after-expiry" in e.get("data","") for e in eexp),str(eexp)[:160])
  s,_,_=adm.request(conn,"GET","/api/v1/logs?limit=1",exp_tok); check("expired token rejected on new request",s==401,str(s))
  sse_exp.close()
  rev_tok=mk("revoked",["vhost:a.test"])
  s,_,b=adm.request(conn,"GET","/api/v2/tokens",admin); data=json.loads(b); items=data if isinstance(data,list) else data.get("tokens",[])
  rev_id=next((t["id"] for t in items if t.get("name")=="revoked"),None)
  sse_rev=SSEClient(str(root/"api.sock"),rev_tok)
  hit("a.test","/before-revoke"); ebr=sse_rev.event(8)
  check("revocable token stream starts",ebr is not None and "/before-revoke" in ebr.get("data",""),str(ebr)[:120])
  s,_,_=adm.request(conn,"DELETE",f"/api/v2/tokens/{rev_id}",admin); check("token revoked",s==200,str(s))
  hit("a.test","/after-revoke")
  erev=[]; deadline=time.time()+5
  while time.time()<deadline:
   e=sse_rev.event(2)
   if e is None: break
   erev.append(e)
   if e.get("event")=="auth": break
  check("revoked stream closes with auth",any(e.get("event")=="auth" for e in erev),str(erev)[:160])
  check("revoked stream gets no new marker",not any("/after-revoke" in e.get("data","") for e in erev),str(erev)[:160])
  s,_,_=adm.request(conn,"GET","/api/v1/logs?limit=1",rev_tok); check("revoked token rejected on new request",s==401,str(s))
  sse_rev.close()
  sse_valid=SSEClient(str(root/"api.sock"),viewer_a)
  hit("a.test","/valid-after-revoke"); evalid=sse_valid.event(8)
  check("another valid token still streams",evalid is not None and "/valid-after-revoke" in evalid.get("data",""),str(evalid)[:120])
  sse_valid.close()
  # Fast copytruncate refill: file is already longer than the old offset before
  # the next poll; the byte anchor must still detect the rewrite.
  hit("a.test","/pre-refill"); time.sleep(.4)
  old_len=logf.stat().st_size if logf.exists() else 0
  sse_fast=SSEClient(str(root/"api.sock"),admin)
  time.sleep(0.6)
  with open(logf,"w") as f: f.write("filler-not-an-access-event\n"*(old_len//20+20000))
  hit("a.test","/fast-refill")
  events=[]
  deadline=time.time()+8
  while time.time()<deadline and not any("/fast-refill" in e.get("data","") for e in events):
   e=sse_fast.event(3)
   if e: events.append(e)
  check("fast refill produces gap",any(e.get("event")=="gap" for e in events),str(events)[:160])
  check("fast refill delivers new line",any("/fast-refill" in e.get("data","") for e in events),str(events)[:160])
  sse_fast.close()
  # Copytruncate: same inode, shorter file.
  sse_ct=SSEClient(str(root/"api.sock"),admin)
  time.sleep(0.6)
  logf.write_text("")
  hit("a.test","/copytruncate")
  events=[]
  deadline=time.time()+8
  while time.time()<deadline and not any("/copytruncate" in e.get("data","") for e in events):
   e=sse_ct.event(3)
   if e: events.append(e)
  check("copytruncate produces gap",any(e.get("event")=="gap" for e in events),str(events)[:160])
  check("copytruncate delivers new line",any("/copytruncate" in e.get("data","") for e in events),str(events)[:160])
  sse_ct.close()
  # Same-anchor rewrite limitation: the 64-byte anchor can be preserved
  # deliberately, so an insertion before the old offset is indistinguishable.
  # The stream must not claim a gap it cannot prove; the hidden line is lost.
  def access_line(path):
   return (json.dumps({"event":"access","host":"a.test","path":path,"status":200,"client_ip":"127.0.0.1","request_id":"same-anchor","outcome":"static","protocol":"http"})+"\n").encode()
  hidden=access_line("/hidden-same-anchor"); marker=access_line("/marker-same-anchor")
  def rewrite_same(path, data):
   # Overwrite in place without a truncate-to-zero window; the test is about
   # the 64-byte anchor limitation, not an observable truncation race.
   with path.open("r+b") as f:
    f.seek(0); f.write(data); f.truncate(len(data))
  sse_same=SSEClient(str(root/"api.sock"),admin); time.sleep(.6)
  old=logf.read_bytes(); off=len(old); anchor=old[-64:] if len(old)>=64 else old
  prefix=b"x"*max(0,off-len(anchor)-len(hidden))
  rewrite_same(logf, prefix+hidden+anchor+marker)
  evs=[]; deadline=time.time()+5
  while time.time()<deadline and not any("/marker-same-anchor" in e.get("data","") for e in evs):
   e=sse_same.event(2)
   if e is None: break
   evs.append(e)
  check("same-anchor rewrite has no provable gap",not any(e.get("event")=="gap" for e in evs),str(evs)[:160])
  check("same-anchor hidden pre-offset line is not recovered",not any("/hidden-same-anchor" in e.get("data","") for e in evs),str(evs)[:160])
  sse_same.close()
  # Reconnect with the old Last-Event-ID has the same inherent limitation.
  old_inode=os.stat(logf).st_ino; old_off=logf.stat().st_size
  sse_same2=SSEClient(str(root/"api.sock"),admin,last=f"{old_inode}:{old_off}"); time.sleep(.6)
  old=logf.read_bytes(); off=len(old); anchor=old[-64:] if len(old)>=64 else old
  prefix=b"x"*max(0,off-len(anchor)-len(hidden))
  rewrite_same(logf, prefix+hidden+anchor+marker)
  evs2=[]; deadline=time.time()+5
  while time.time()<deadline and not any("/marker-same-anchor" in e.get("data","") for e in evs2):
   e=sse_same2.event(2)
   if e is None: break
   evs2.append(e)
  check("same-anchor reconnect has no provable gap",not any(e.get("event")=="gap" for e in evs2),str(evs2)[:160])
  sse_same2.close()
  # Rotation: rename current file, create a new one; the stream must emit gap.
  # Let the stream task capture the pre-rotation inode/offset first.
  sse3=SSEClient(str(root/"api.sock"),admin); time.sleep(1.5)
  old=root/"access.log.old"; logf.rename(old); logf.write_text("")
  ev3=sse3.event(8)
  check("SSE signals log rotation gap",ev3 is not None and ev3.get("event")=="gap",str(ev3)[:160])
  sse3.close()
  sse4=SSEClient(str(root/"api.sock"),admin,last=last)
  ev4=sse4.event(8)
  check("SSE stale Last-Event-ID after rotation signals gap",ev4 is not None and ev4.get("event")=="gap",str(ev4)[:160])
  sse4.close(); time.sleep(2.0)
  # Consumer ceiling: eight authenticated streams, the ninth is rejected.
  held=[]
  for _ in range(8):
   c=SSEClient(str(root/"api.sock"),admin); held.append(c)
  ninth=SSEClient(str(root/"api.sock"),admin)
  check("SSE consumer ceiling enforced",ninth.status==503,str(ninth.status))
  ninth.close()
  for c in held: c.close()
  hit("a.test","/after-close")
  time.sleep(1.0)
  reopened=SSEClient(str(root/"api.sock"),admin)
  check("SSE permit released after client close",reopened.status==200,str(reopened.status))
  reopened.close()
  # Many consumers bounded: one open stays, no worker blockage.
  clients=[]
  for _ in range(3): clients.append(SSEClient(str(root/"api.sock"),admin))
  hit("a.test","/after-streams")
  s,_,_=adm.request(conn,"GET","/api/v1/logs?limit=1",admin); check("API responsive with SSE consumers",s==200,str(s))
  for c in clients: c.close()
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM04_LOGS_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
