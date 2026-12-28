#!/usr/bin/env python3
"""ADM-04 metrics E2E: real module counters, healthy/failing upstream, RBAC."""
from __future__ import annotations
import http.client, json, os, shutil, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
HERE=Path(__file__).resolve().parent
import importlib.util
spec=importlib.util.spec_from_file_location("adm",HERE/"adm04-backups-e2e.py"); adm=importlib.util.module_from_spec(spec); spec.loader.exec_module(adm)
check=adm.check
BIN=sys.argv[1] if len(sys.argv)>1 else os.environ.get("EXYONQ_BIN","target/debug/exyonq")

class Upstream(BaseHTTPRequestHandler):
    hits = 0
    def do_GET(self):
        Upstream.hits += 1
        body=b"upstream-ok\n"; self.send_response(200); self.send_header("content-length",str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self,*a): pass

def free_port(): return adm.free_port()

def start(root, metrics_enabled=True, with_upstream=True):
    site=root/"site"; site.mkdir(exist_ok=True); (site/"index.html").write_text("ok")
    up_port=free_port(); srv_port=free_port(); cfg=root/"config.toml"
    cfg.write_text("config_version = 2\n[logging]\nlevel=\"warn\"\n"
      f'[modules.metrics]\nenabled={"true" if metrics_enabled else "false"}\npath="/metrics"\nhealth_path="/exyonq-metrics-health"\n'
      f'[control_api]\nenabled=true\nunix_socket="{root/"api.sock"}"\nstate_dir="{root/"state"}"\n'
      f'[[server]]\nlisten="127.0.0.1:{srv_port}"\nserver_name=["proxy.test"]\nroutes=["proxy"]\n'
      f'[[route]]\nname="proxy"\nmatch={{path="/"}}\nupstream="backend"\n'
      f'[[upstream]]\nname="backend"\ntarget="http://127.0.0.1:{up_port}"\ntimeout_ms=2000\n')
    env=dict(os.environ); env.update({"EXYONQ_CONFIG":str(cfg),"EXYONQ_CONTROL_SOCKET":str(root/"c.sock"),"EXYONQ_CACHE_PURGE_SOCKET":str(root/"p.sock")})
    proc=subprocess.Popen([BIN,"serve","-c",str(cfg)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    for _ in range(100):
        if (root/"api.sock").exists(): break
        if proc.poll() is not None: raise RuntimeError(proc.stderr.read())
        time.sleep(.1)
    up=None
    if with_upstream:
        up=ThreadingHTTPServer(("127.0.0.1",up_port),Upstream); threading.Thread(target=up.serve_forever,daemon=True).start()
    return proc, up, (root/"state/control-api-bootstrap-token").read_text().strip(), srv_port

def stop(proc,up=None):
    if up: up.shutdown(); up.server_close()
    proc.terminate()
    try: proc.wait(5)
    except subprocess.TimeoutExpired: proc.kill()

def hit(port,path="/"):
    try:
        c=http.client.HTTPConnection("127.0.0.1",port,timeout=5); c.request("GET",path,headers={"Host":"proxy.test"}); r=c.getresponse(); body=r.read(); c.close(); return r.status,body
    except Exception as exc: return 0,repr(exc).encode()

def metric(text,name):
    for line in text.splitlines():
        if line.startswith(name+" "): return int(float(line.split()[1]))
    return None

def main():
    root=Path(tempfile.mkdtemp(prefix="adm04-metrics-"))
    proc=up=None
    try:
        proc,up,admin,port=start(root)
        cfg_conn=adm.U(str(root/"api.sock"))
        def token(name,role,res):
            s,_,b=adm.request(cfg_conn,"POST","/api/v2/tokens",admin,{"name":name,"role":role,"scopes":["read","write","admin"] if role=="admin" else ["read"],"resources":res}); return json.loads(b)["secret"]
        t_va=token("va","admin",["vhost:a.test"]); t_global=token("tg","admin",["global"]); t_all=token("ta","admin",["*"]); t_vh=token("tv","viewer",["vhost:a.test"])
        def metrics(tok):
            s,_,b=adm.request(cfg_conn,"GET","/api/v1/metrics",tok); return s,b
        s,b=metrics(t_va); check("admin vhost:a denied global metrics",s==403,str(s))
        s,b=metrics(t_vh); check("viewer vhost denied metrics",s==403,str(s))
        s,b=metrics(t_global); check("admin global metrics allowed",s==200,str(s))
        s,b=metrics(t_all); check("admin * metrics allowed",s==200,str(s))
        s,b=metrics(admin); check("bootstrap global metrics allowed",s==200,str(s))
        check("metrics content type/text",b"exyonq_http_requests_total" in b if s==200 else False)
        before={k:metric(b.decode(),k) for k in ("exyonq_http_requests_total","exyonq_http_responses_2xx_total","exyonq_http_responses_5xx_total")}
        check("metrics counters present",all(v is not None for v in before.values()),str(before))
        code,_=hit(port,"/one"); check("one healthy request",code==200,str(code))
        s,b=metrics(admin); one={k:metric(b.decode(),k) for k in before}
        check("one request delta is 1",one["exyonq_http_requests_total"]-before["exyonq_http_requests_total"]==1,str((before,one)))
        check("one 2xx delta is 1",one["exyonq_http_responses_2xx_total"]-before["exyonq_http_responses_2xx_total"]==1,str((before,one)))
        for _ in range(5):
            code,_=hit(port,"/healthy"); check("healthy proxy request",code==200,str(code))
        s,b=metrics(admin); after_ok={k:metric(b.decode(),k) for k in before}
        check("five requests delta is 5",after_ok["exyonq_http_requests_total"]-one["exyonq_http_requests_total"]==5,str((one,after_ok)))
        check("five 2xx delta is 5",after_ok["exyonq_http_responses_2xx_total"]-one["exyonq_http_responses_2xx_total"]==5,str((one,after_ok)))
        check("upstream saw exactly 6 healthy requests",Upstream.hits==6,str(Upstream.hits))
        up.shutdown(); up.server_close(); up=None
        codes=[]
        for _ in range(3):
            code,_=hit(port,"/down"); codes.append(code)
        check("real upstream failure returns 5xx",all(500<=c<600 for c in codes),str(codes))
        s,b=metrics(admin); after_fail={k:metric(b.decode(),k) for k in before}
        check("three failures add 3 5xx",after_fail["exyonq_http_responses_5xx_total"]-after_ok["exyonq_http_responses_5xx_total"]==3,str((after_ok,after_fail)))
        check("three failures add 3 requests",after_fail["exyonq_http_requests_total"]-after_ok["exyonq_http_requests_total"]==3,str((after_ok,after_fail)))
        check("no token in metrics",admin.encode() not in b)
        check("no secret marker in metrics",b"upstream-ok" not in b)
        stop(proc,up); proc=None
        # Disabled module: explicit unavailable, not zeroes-as-success.
        root2=Path(tempfile.mkdtemp(prefix="adm04-metrics-off-"))
        try:
            p2=None,None,None,None
            proc,up,admin2,port2=start(root2,metrics_enabled=False,with_upstream=False)
            c2=adm.U(str(root2/"api.sock")); s,_,b=adm.request(c2,"GET","/api/v1/metrics",admin2)
            check("metrics disabled returns 503",s==503,str(s))
            stop(proc,up); proc=None
        finally: shutil.rmtree(root2,ignore_errors=True)
    finally:
        if proc: stop(proc,up)
        shutil.rmtree(root,ignore_errors=True)
    failed=[n for n,ok in adm.CHECKS if not ok]
    print(f"ADM04_METRICS_E2E={'PASS' if not failed else 'FAIL'} checks={len(adm.CHECKS)} failed={len(failed)}")
    return 0 if not failed else 1
if __name__=="__main__": raise SystemExit(main())
