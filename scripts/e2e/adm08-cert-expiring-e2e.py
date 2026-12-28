#!/usr/bin/env python3
"""ADM-08 cert.expiring producer from the real certificate inventory."""
from __future__ import annotations
import importlib.util, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("logs",HERE/"adm04-logs-e2e.py"); logs=importlib.util.module_from_spec(spec); spec.loader.exec_module(logs)
spec2=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec2); spec2.loader.exec_module(adm)
spec3=importlib.util.spec_from_file_location("tls",HERE/"adm08-https-durable-e2e.py"); tls=importlib.util.module_from_spec(spec3); spec3.loader.exec_module(tls)
check=adm.check; SSEClient=logs.SSEClient
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")
def main():
 root=Path(tempfile.mkdtemp(prefix="adm08-cert-expiring-")); site=root/"site"; site.mkdir(); (site/"index.html").write_text("ok"); port=adm.free_port()
 ca_key,ca_cert=tls.make_ca(root); tls.issue(root,ca_key,ca_cert,"near","DNS:localhost",days=20)
 cfg=root/"config.toml"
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
server_name=["localhost"]
routes=["site"]
[server.tls]
cert="{root}/near.pem"
key="{root}/near.key"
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
  admin=(root/"state/control-api-bootstrap-token").read_text().strip()
  # Replay from the start; the startup inventory scan produced cert.expiring.
  sse=SSEClient(str(root/"api.sock"),admin,last="0",endpoint="/api/v2/events/stream")
  ev=None; deadline=time.time()+8
  while time.time()<deadline:
   e=sse.event(2)
   if e is None: break
   if e.get("event")=="cert.expiring":
    ev=json.loads(e.get("data","{}")); break
  check("cert.expiring emitted from real inventory",ev is not None and ev.get("event")=="cert.expiring" and str(ev.get("resource","")).startswith("cert:"),str(ev)[:180])
  sse.close()
 finally:
  proc.terminate()
  try: proc.wait(5)
  except subprocess.TimeoutExpired: proc.kill()
  shutil.rmtree(root,ignore_errors=True)
 failed=[n for n,ok in adm.CHECKS if not ok]
 print(f"ADM08_CERT_EXPIRING_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
 return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
