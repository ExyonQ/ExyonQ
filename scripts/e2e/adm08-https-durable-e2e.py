#!/usr/bin/env python3
"""ADM-08 HTTPS verification, SSRF policy and durable webhook delivery E2E."""
from __future__ import annotations
import datetime, hashlib, hmac, importlib.util, ipaddress, json, os, shutil, ssl, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")

def now(): return datetime.datetime.now(datetime.timezone.utc)
def key(): return rsa.generate_private_key(public_exponent=65537,key_size=2048)
def pem_key(k): return k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
def pem_cert(c): return c.public_bytes(serialization.Encoding.PEM).decode()
def make_ca(tmp):
 k=key(); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"lab-ca")])
 cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
  .serial_number(x509.random_serial_number()).not_valid_before(now()-datetime.timedelta(hours=1))
  .not_valid_after(now()+datetime.timedelta(days=2)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(k,hashes.SHA256()))
 (tmp/"ca.key").write_text(pem_key(k)); (tmp/"ca.pem").write_text(pem_cert(cert)); return k,cert
def issue(tmp,ca_key,ca_cert,name,san,expired=False,days=2):
 k=key(); subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
 nb=now()-datetime.timedelta(days=2) if expired else now()-datetime.timedelta(hours=1)
 na=now()-datetime.timedelta(days=1) if expired else now()+datetime.timedelta(days=2)
 builder=(x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject).public_key(k.public_key())
  .serial_number(x509.random_serial_number()).not_valid_before(nb).not_valid_after(na))
 if san.startswith("IP:"):
  builder=builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san[3:]))]),critical=False)
 else:
  builder=builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san[4:])]),critical=False)
 cert=builder.sign(ca_key,hashes.SHA256())
 (tmp/f"{name}.key").write_text(pem_key(k)); (tmp/f"{name}.pem").write_text(pem_cert(cert)); return cert

class R(BaseHTTPRequestHandler):
 def do_POST(self):
  n=int(self.headers.get("content-length","0")); body=self.rfile.read(n)
  self.server.records.append({"time":time.time(),"path":self.path,"headers":dict(self.headers),"body":body})
  if self.server.delay: time.sleep(self.server.delay)
  self.send_response(204); self.end_headers()
 def log_message(self,*a): pass

def receiver(port=0,tls=None,delay=0):
 srv=ThreadingHTTPServer(("127.0.0.1",port),R); srv.records=[]; srv.delay=delay
 if tls:
  cert,keyfile=tls; ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,keyfile); srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
 threading.Thread(target=srv.serve_forever,daemon=True).start(); return srv

def start(root,port):
 cfg=root/"config.toml"; site=root/"site"; site.mkdir(exist_ok=True); (site/"index.html").write_text("ok")
 cfg.write_text(f'''config_version=2
[logging]
level="warn"
[control_api]
enabled=true
unix_socket="{root}/api.sock"
state_dir="{root}/state"
request_timeout_ms=3000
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
 for _ in range(100):
  if (root/"api.sock").exists(): break
  if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
  time.sleep(.1)
 tok=(root/"state/control-api-bootstrap-token").read_text().strip()
 return proc,tok
def stop(proc):
 proc.terminate()
 try: proc.wait(5)
 except subprocess.TimeoutExpired: proc.kill()
def mk_wh(conn,admin,url,**extra):
 body={"name":"h","url":url,"allow_private":True,**extra}
 s,_,b=adm.request(conn,"POST","/api/v2/webhooks",admin,body); return s,(json.loads(b) if s==201 else b.decode())

def main():
 root=Path(tempfile.mkdtemp(prefix="adm08-https-")); port=adm.free_port(); proc=None; receivers=[]
 try:
  ca_key,ca_cert=make_ca(root); ca_pem=(root/"ca.pem").read_text()
  issue(root,ca_key,ca_cert,"good","IP:127.0.0.1")
  issue(root,ca_key,ca_cert,"wrong","DNS:wrong.test")
  issue(root,ca_key,ca_cert,"expired","IP:127.0.0.1",expired=True)
  http=receiver(); receivers.append(http)
  good=receiver(tls=(str(root/"good.pem"),str(root/"good.key"))); receivers.append(good)
  wrong=receiver(tls=(str(root/"wrong.pem"),str(root/"wrong.key"))); receivers.append(wrong)
  expired=receiver(tls=(str(root/"expired.pem"),str(root/"expired.key"))); receivers.append(expired)
  proc,admin=start(root,port); conn=adm.U(str(root/"api.sock"))
  def event(name):
   s,_,_=adm.request(conn,"POST","/api/v2/tokens",admin,{"name":name,"role":"viewer","scopes":["read"],"resources":["*"]}); check(f"event {name}",s==201,str(s))
  def wait_record(srv,action,timeout=8):
   end=time.time()+timeout
   while time.time()<end:
    for r in srv.records:
     try: p=json.loads(r["body"])
     except Exception: continue
     if p.get("action")==action: return r,p
    time.sleep(.1)
   return None,None
  # HTTPS valid with lab CA.
  s,c=mk_wh(conn,admin,f"https://127.0.0.1:{good.server_port}/hook",ca_pem=ca_pem); check("HTTPS webhook created",s==201,str(c)[:120]); secret=c.get("secret","")
  event("https-ok"); r,p=wait_record(good,"token.create")
  check("HTTPS valid delivery",p is not None,str(len(good.records)))
  if p:
   expected="sha256="+hmac.new(secret.encode(),r["body"],hashlib.sha256).hexdigest()
   check("HTTPS HMAC over sent bytes",r["headers"].get("x-exyonq-signature")==expected,r["headers"].get("x-exyonq-signature"))
   openssl=os.environ.get("EXYONQ_OPENSSL_BIN","openssl")
   out=subprocess.run([openssl,"dgst","-sha256","-hmac",secret,"-binary"],input=r["body"],capture_output=True)
   independent="sha256="+out.stdout.hex()
   check("independent OpenSSL HMAC matches",out.returncode==0 and r["headers"].get("x-exyonq-signature")==independent,independent)
   check("delivery id is in signed body and header",r["headers"].get("x-exyonq-delivery")==p.get("delivery_id")==p.get("delivery_id") and p.get("delivery_id")==f"{c['id']}:{p.get('seq')}",str(p.get("delivery_id")))
  # Untrusted CA (native roots only) must not deliver.
  s,c=mk_wh(conn,admin,f"https://127.0.0.1:{good.server_port}/untrusted"); check("untrusted-CA webhook created",s==201,str(s))
  event("https-untrusted"); time.sleep(2)
  untrusted_hits=[r for r in good.records if r["path"]=="/untrusted"]
  check("untrusted CA not delivered",not untrusted_hits,str(len(untrusted_hits)))
  s,_,b=adm.request(conn,"GET",f"/api/v2/webhooks/{c.get('id')}/deliveries",admin); rows=json.loads(b)
  check("untrusted CA fails permanently",any(d.get("failed") for d in rows),str(rows)[:160])
  # Wrong hostname.
  s,c=mk_wh(conn,admin,f"https://127.0.0.1:{wrong.server_port}/hook",ca_pem=ca_pem); check("wrong-host webhook created",s==201,str(s))
  before=len(wrong.records); event("https-wrong"); time.sleep(2)
  check("wrong hostname not delivered",len(wrong.records)==before,str((before,len(wrong.records))))
  # Expired certificate.
  s,c=mk_wh(conn,admin,f"https://127.0.0.1:{expired.server_port}/hook",ca_pem=ca_pem); check("expired webhook created",s==201,str(s))
  before=len(expired.records); event("https-expired"); time.sleep(2)
  check("expired certificate not delivered",len(expired.records)==before,str((before,len(expired.records))))
  # HTTP requires explicit insecure opt-in.
  s,_=mk_wh(conn,admin,f"http://127.0.0.1:{http.server_port}/hook"); check("http without opt-in rejected",s==400,str(s))
  s,c=mk_wh(conn,admin,f"http://127.0.0.1:{http.server_port}/hook",allow_http=True); check("http with explicit opt-in created",s==201,str(c)[:100])
  event("http-ok"); r,p=wait_record(http,"token.create"); check("HTTP explicit delivery",p is not None,str(len(http.records)))
  # SSRF policy: metadata always denied; private denied without allow_private.
  s,c=mk_wh(conn,admin,"http://169.254.169.254/hook",allow_http=True,allow_private=True); check("metadata+allow_private webhook created (policy at delivery)",s==201,str(s))
  event("ssrf-metadata"); time.sleep(2)
  s,_,b=adm.request(conn,"GET",f"/api/v2/webhooks/{c.get('id')}/deliveries",admin); rows=json.loads(b)
  check("metadata denied even with allow_private",any(d.get("failed") for d in rows),str(rows)[:160])
  s,c=mk_wh(conn,admin,f"http://127.0.0.1:{http.server_port}/hook",allow_http=True,allow_private=False); check("private-denied webhook created",s==201,str(s))
  event("ssrf-private"); time.sleep(2)
  s,_,b=adm.request(conn,"GET",f"/api/v2/webhooks/{c.get('id')}/deliveries",admin); rows=json.loads(b)
  check("private destination requires allow_private",any(d.get("failed") for d in rows),str(rows)[:160])
  # Durable: receiver down while event recorded, ExyonQ restart, then receiver up.
  dur_port=adm.free_port(); dur_url=f"http://127.0.0.1:{dur_port}/hook"
  s,c=mk_wh(conn,admin,dur_url,allow_http=True); check("durable webhook created",s==201,str(s)); dsec=c.get("secret","")
  event("durable-event"); time.sleep(1)
  stop(proc); proc=None
  dur=receiver(port=dur_port); receivers.append(dur)
  proc,admin2=start(root,port); conn=adm.U(str(root/"api.sock"))
  r,p=wait_record(dur,"token.create",timeout=15)
  check("durable delivery after restart",p is not None and p.get("action")=="token.create",str(len(dur.records)))
  if p:
   expected="sha256="+hmac.new(dsec.encode(),r["body"],hashlib.sha256).hexdigest()
   check("durable signature",r["headers"].get("x-exyonq-signature")==expected,str(r["headers"].get("x-exyonq-signature")))
  # Slow receiver does not block a fast receiver and duplicate confirmation retries with same id.
  slow=receiver(delay=8); receivers.append(slow); fast=receiver(); receivers.append(fast)
  s,sc=mk_wh(conn,admin,f"http://127.0.0.1:{slow.server_port}/hook",allow_http=True)
  s,fc=mk_wh(conn,admin,f"http://127.0.0.1:{fast.server_port}/hook",allow_http=True)
  t0=time.time(); event("concurrency"); r,p=wait_record(fast,"token.create",timeout=6)
  check("fast target not blocked by slow target",p is not None and time.time()-t0<5,str((time.time()-t0,len(fast.records))))
  end=time.time()+15
  while time.time()<end:
   slow_token=[r for r in slow.records if json.loads(r["body"]).get("action")=="token.create"]
   if len(slow_token)>=2: break
   time.sleep(.2)
  ids={r["headers"].get("x-exyonq-delivery") for r in slow_token}
  check("retry produces duplicate with stable id",len(slow_token)>=2 and len(ids)==1,str((len(slow_token),ids)))
 finally:
  if proc: stop(proc)
  for s in receivers:
   try: s.shutdown(); s.server_close()
   except Exception: pass
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM08_HTTPS_DURABLE_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
