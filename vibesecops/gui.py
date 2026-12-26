"""Local browser UI for running bounded VibeSecOps reviews."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .checklist import CONTROLS
import json
from pathlib import Path
import subprocess
import sys
import webbrowser

PAGE = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BifrostSec · Security review</title><style>
:root{color-scheme:dark;--bg:#08111f;--panel:#101d30;--line:#22334a;--text:#e7eef8;--muted:#94a5ba;--cyan:#59e1d1;--gold:#efc467;--red:#ff8787}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% -20%,#123445 0,transparent 45%),var(--bg);color:var(--text);font:15px/1.5 Inter,ui-sans-serif,system-ui,sans-serif}main{max-width:1040px;margin:auto;padding:30px 22px 56px}.top{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding:0 0 22px}.brand{display:flex;align-items:center;gap:13px}.logo{display:grid;place-items:center;width:42px;height:42px;border:1px solid #3d8c91;border-radius:13px;color:var(--cyan);font-size:23px}.brand h1{font-size:19px;letter-spacing:.08em;margin:0}.brand small{display:block;color:var(--muted);letter-spacing:0;font-size:12px}.local{font-size:12px;color:var(--cyan);border:1px solid #225e5e;padding:5px 9px;border-radius:20px}.hero{padding:37px 0 22px}.eyebrow{color:var(--cyan);font-size:12px;letter-spacing:.15em;text-transform:uppercase}.hero h2{font-size:clamp(27px,5vw,42px);line-height:1.12;letter-spacing:-.035em;margin:9px 0}.hero p{color:var(--muted);max-width:650px;margin:0}.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}.card{background:linear-gradient(150deg,#132238,#0e1929);border:1px solid var(--line);border-radius:16px;padding:20px}.card h3{margin:0 0 5px;font-size:17px}.card p{margin:0 0 17px;color:var(--muted);font-size:13px}.field{display:flex;gap:9px}.field input{min-width:0;flex:1;background:#091422;border:1px solid #2b4059;border-radius:9px;color:var(--text);padding:11px 12px;font:inherit}.field input:focus{outline:2px solid #388a8c}.btn{background:var(--cyan);color:#06211f;border:0;border-radius:9px;padding:10px 15px;font-weight:700;cursor:pointer;font:inherit}.btn:hover{filter:brightness(1.08)}.btn:disabled{opacity:.5;cursor:wait}.select{width:100%;padding:10px;background:#091422;border:1px solid #2b4059;color:var(--text);border-radius:9px;margin-bottom:10px;font:inherit}.out{margin-top:17px;display:none;background:#08131f;border:1px solid var(--line);border-radius:12px;padding:15px}.out.show{display:block}.summary{display:flex;gap:9px;flex-wrap:wrap;margin-bottom:12px}.pill{padding:5px 9px;border-radius:18px;font-size:12px;background:#17364a;color:#a7e9ed}.pill.find{color:#ffd394;background:#3b2d1d}.finding{border-top:1px solid #1e2c3f;padding:10px 0}.finding strong{font-size:13px}.finding span{font-size:11px;color:var(--gold);margin-left:6px;text-transform:uppercase}.finding p{margin:3px 0 0;color:var(--muted)}.empty{color:var(--cyan);font-size:13px}.error{color:var(--red)}.foot{margin-top:17px;color:var(--muted);font-size:12px}.wide{grid-column:1/-1}.control-details{margin-top:12px}.control-details summary{cursor:pointer;color:var(--cyan);padding:9px 0}.controls{margin-top:12px;border-top:1px solid var(--line)}.control{display:grid;grid-template-columns:28px 180px 150px 1fr;gap:10px;padding:10px;border-bottom:1px solid var(--line);font-size:12px}.control b{color:var(--cyan)}.control em{color:var(--gold);font-style:normal;text-transform:uppercase}.control small{color:var(--muted)}@media(max-width:700px){.grid{grid-template-columns:1fr}.wide{grid-column:auto}.top{align-items:flex-start}}
</style></head><body><main><header class="top"><div class="brand"><div class="logo">✦</div><div><h1>BIFROSTSEC</h1><small>Application security review</small></div></div><span class="local">● LOCAL ONLY</span></header><section class="hero"><div class="eyebrow">Developer security toolkit</div><h2>Review your app before it ships.</h2><p>Run source checks and inspect security headers on a local website you own. Findings stay on this machine.</p></section><section class="grid"><article class="card"><h3>Source review</h3><p>Scan supported files without running your application.</p><div class="field"><input id="path" placeholder="Project folder path, e.g. /home/me/app"><button class="btn" onclick="runSource()">Scan source</button></div><div id="sourceOut" class="out"></div></article><article class="card"><h3>Local website check</h3><p>One read-only request to an explicit loopback URL.</p><div class="field"><input id="url" value="http://127.0.0.1:8766/insecure"><button class="btn" onclick="runWeb()">Check headers</button></div><div id="webOut" class="out"></div></article><article class="card wide"><h3>27-point application security checklist</h3><p>Review all controls and their verification guidance. Scanner results do not mark untested controls as passed.</p><select class="select" id="history"><option value="">Skip Git history</option><option value="yes">Include bounded recent Git history</option></select><div class="field"><input id="checkPath" placeholder="Project folder path"><button class="btn" onclick="runChecklist()">Run review</button></div><div id="checkOut" class="out"></div><details class="control-details"><summary>View checklist verification criteria</summary><div id="controlList" class="controls"></div></details></article></section><div class="foot">BifrostSec runs locally at 127.0.0.1. Header checks never follow redirects or send credentials. Findings are review signals, not a security certification.</div></main><script>
async function scan(mode,outId,body){let o=document.getElementById(outId);if((mode==='source'||mode==='checklist')&&!body.directory.trim()){o.className='out show';o.innerHTML='<div class=\"error\">Enter a project folder path first.</div>';return}if(mode==='checklist')document.getElementById('controlList').innerHTML='';o.className='out show';o.innerHTML='<span class="pill">Scanning…</span>';try{let r=await fetch('/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mode,...body})}),d=await r.json();if(!r.ok)throw Error(d.error||'Scan failed');render(o,d)}catch(e){o.innerHTML='<div class="error">'+esc(e.message)+'</div>'}}function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}function render(o,d){let s=d.summary||{},cov=d.coverage||{};let pills=Object.entries(s).filter(([,v])=>typeof v==='number'&&v>0).map(([k,v])=>`<span class="pill ${k==='high'||k==='medium'||k==='manual_fail'?'find':''}">${esc(k.replaceAll('_',' '))}: ${v}</span>`).join('');let f=d.findings||[];o.innerHTML=`<div class="summary">${pills||'<span class="pill">No findings</span>'}</div>`+(f.length?f.map(x=>`<div class="finding"><strong>${esc(x.rule)}</strong><span>${esc(x.severity)}</span><p>${esc(x.message)}</p></div>`).join(''):'<div class="empty">No scanner findings for this check.</div>')+`<div class="foot">${esc(JSON.stringify(cov))}</div>`;if(d.controls)document.getElementById('controlList').innerHTML=d.controls.map(c=>`<div class="control"><b>${String(c.id).padStart(2,'0')}</b><strong>${esc(c.title)}</strong><em>${esc(c.status.replaceAll('_',' '))}</em><small>${esc(c.verification)}</small></div>`).join('')}function runSource(){scan('source','sourceOut',{directory:document.getElementById('path').value})}function runWeb(){scan('web','webOut',{url:document.getElementById('url').value})}function runChecklist(){scan('checklist','checkOut',{directory:document.getElementById('checkPath').value,history:document.getElementById('history').value==='yes'})}
</script></body></html>'''


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/index.html"):
            self.send_error(404); return
        controls = [{"id": c.id, "title": c.title, "verification": c.verification} for c in CONTROLS]
        rows = "".join(f"<div class=\"control\"><b>{c['id']:02d}</b><strong>{c['title']}</strong><em>not verified</em><small>{c['verification']}</small></div>" for c in controls)
        page = PAGE.replace('<div id="controlList" class="controls"></div>',
                            '<div id="controlList" class="controls">' + rows + '</div>')
        data = page.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data))); self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers(); self.wfile.write(data)

    def do_POST(self):
        if self.path != "/scan":
            self.send_error(404); return
        try:
            if int(self.headers.get("Content-Length", "0")) > 8192: raise ValueError("Request too large")
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            mode = data.get("mode")
            if mode == "source":
                directory = data.get("directory", "").strip()
                if not directory:
                    raise ValueError("Enter a project folder path first")
                args = ["source", str(Path(directory).expanduser())]
            elif mode == "web": args = ["web", data.get("url", "")]
            elif mode == "checklist":
                directory = data.get("directory", "").strip()
                if not directory:
                    raise ValueError("Enter a project folder path first")
                args = ["checklist", str(Path(directory).expanduser())]
                if data.get("history"): args.append("--history")
            else: raise ValueError("Unsupported scan mode")
            result = subprocess.run([sys.executable, "-m", "vibesecops", *args, "--fail-on", "none"],
                                    capture_output=True, text=True, timeout=30, check=False)
            try: payload = json.loads(result.stdout)
            except json.JSONDecodeError: raise ValueError(result.stderr.strip() or "Scan failed")
            if result.returncode not in (0, 1): raise ValueError(result.stderr.strip() or "Scan could not complete")
            body = json.dumps(payload).encode(); self.send_response(200)
        except Exception as e:
            body = json.dumps({"error": str(e)}).encode(); self.send_response(400)
        self.send_header("Content-Type", "application/json; charset=utf-8"); self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(body)

    def log_message(self, *_): pass


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 8765), Handler)
    print("BifrostSec GUI: http://127.0.0.1:8765", flush=True)
    webbrowser.open("http://127.0.0.1:8765")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()


if __name__ == "__main__": main()
