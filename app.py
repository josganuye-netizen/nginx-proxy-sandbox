import sub_handler
import base64, html, json, os, shutil, socket, subprocess, time, uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote

CONFIG_PATH = "/app/config.json"
USERS_PATH = "/app/users.json"
SSH_USERS_PATH = "/app/ssh_users.json"
ENV_DOMAIN = os.environ.get("DOMAIN", "").strip()

def load_json(p):
    if os.path.exists(p):
        try:
            with open(p) as f: return json.load(f)
        except Exception: pass
    return []

def save_xray_users(users):
    with open(USERS_PATH, "w") as f: json.dump(users, f, indent=2)
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH) as f: data = json.load(f)
        uc = [{"id": u["id"], "email": u["name"]} for u in users]
        tc = [{"password": u["id"], "email": u["name"]} for u in users]
        for ib in data.get("inbounds", []):
            if "settings" in ib and "clients" in ib["settings"]:
                ib["settings"]["clients"] = tc if ib.get("protocol")=="trojan" else uc
        with open(CONFIG_PATH, "w") as f: json.dump(data, f, indent=2)
        subprocess.run(["pkill", "-x", "xray"], stderr=subprocess.DEVNULL)

def save_ssh_user(u, pw, dom):
    users = [x for x in load_json(SSH_USERS_PATH) if x.get("user") != u]
    users.append({"user": u, "pass": pw, "domain": dom})
    with open(SSH_USERS_PATH, "w") as f: json.dump(users, f, indent=2)
    subprocess.run(["useradd", "-M", "-s", "/bin/false", u], stderr=subprocess.DEVNULL)
    subprocess.run(["chpasswd"], input=f"{u}:{pw}".encode(), stderr=subprocess.DEVNULL)

def delete_ssh_user(u):
    users = [x for x in load_json(SSH_USERS_PATH) if x.get("user") != u]
    with open(SSH_USERS_PATH, "w") as f: json.dump(users, f, indent=2)
    subprocess.run(["userdel", "-f", u], stderr=subprocess.DEVNULL)

def get_cf_tok():
    if os.path.exists("/app/cf_token"):
        t = open("/app/cf_token").read().strip()
        if t: return t
    try:
        out = subprocess.check_output(["ps", "-ef"], text=True)
        for l in out.splitlines():
            if "cloudflared" in l and "--token" in l:
                pts = l.split("--token")[1].strip().split()
                if pts:
                    t = pts[0].strip("'\"")
                    open("/app/cf_token", "w").write(t)
                    return t
    except Exception:
        pass
    return ""

def ck_port(p):
    try:
        with socket.create_connection(("127.0.0.1", p), timeout=0.2): return True
    except Exception: return False

def get_stats():
    def rcpu():
        with open("/proc/stat") as f: p = [float(x) for x in f.readline().split()[1:8]]
        return p[3] + p[4], sum(p)
    try:
        i1, t1 = rcpu(); time.sleep(0.1); i2, t2 = rcpu()
        cpu = round(100.0 * (1.0 - (i2 - i1) / max(t2 - t1, 1.0)), 1)
    except Exception: cpu = 0.0
    mt = ma = 0
    try:
        with open("/proc/meminfo") as f:
            for l in f:
                if l.startswith("MemTotal:"): mt = int(l.split()[1]) // 1024
                elif l.startswith("MemAvailable:"): ma = int(l.split()[1]) // 1024
        mu = max(mt - ma, 0); mp = round((mu / max(mt, 1)) * 100.0, 1)
    except Exception: mu = mt = mp = 0
    try:
        du = shutil.disk_usage("/")
        dt, dus = round(du.total/(1024**3), 2), round(du.used/(1024**3), 2)
        dp = round((du.used / max(du.total, 1)) * 100.0, 1)
    except Exception: dt = dus = dp = 0
    try:
        with open("/proc/uptime") as f: sec = int(float(f.readline().split()[0]))
        d, r = divmod(sec, 86400); h, r = divmod(r, 3600); m, _ = divmod(r, 60)
        up = f"{d}d {h}h {m}m" if d else f"{h}h {m}m"
    except Exception: up = "-"
    cf = subprocess.run(["pgrep", "-f", "cloudflared"], stdout=subprocess.DEVNULL).returncode == 0
    svcs = {
        "Wrapper :8080": ck_port(8080), "Nginx :8081": ck_port(8081),
        "Xray Core": ck_port(18080), "Dropbear :2222": ck_port(2222),
        "UDPGW :7300": ck_port(7300), "Cloudflared": cf,
    }
    return {"cpu":cpu,"ram_u":mu,"ram_t":mt,"ram_p":mp,"disk_u":dus,"disk_t":dt,"disk_p":dp,"up":up,"svcs":svcs}

def make_vmess(uid, dom, port, net, path, tls, ps, sni=""):
    obj = {
        "v": "2", "ps": ps, "add": dom, "port": str(port), "id": uid,
        "aid": "0", "scy": "auto", "net": net,
        "type": "auto" if net == "xhttp" else "none",
        "host": dom, "path": path, "tls": "tls" if tls else "",
        "sni": (sni or dom) if tls else ""
    }
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return "vmess://" + base64.b64encode(raw).decode()
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): return
    def ck_val(self, k, d=""):
        ch = self.headers.get("Cookie", "")
        if ch:
            c = SimpleCookie(); c.load(ch)
            if k in c and unquote(c[k].value).strip(): return unquote(c[k].value).strip()
        return d
    def get_dom(self):
        s = self.ck_val("user_domain")
        if s: return s
        if ENV_DOMAIN: return ENV_DOMAIN
        h = self.headers.get("Host", "").split(":")[0].strip().lower()
        return h if h and h not in ("127.0.0.1", "localhost") else ""

    def do_GET(self):
        if self.path.startswith("/sub/"):
            return sub_handler.handle_sub(self)
        if self.path == "/api/stats":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(get_stats()).encode())
            return

        st, users, ssh_u = get_stats(), load_json(USERS_PATH), load_json(SSH_USERS_PATH)
        dom0, bug0 = self.get_dom(), self.ck_val("user_bug", "ava.game.naver.com")
        svcs_h = "".join(
            f'<div class="sp {"on" if v else "off"}">{"●" if v else "○"} {html.escape(k)}</div>'
            for k, v in st["svcs"].items()
        )

        x_rows = ""
        pts = [("xhttp","xhttp","XHTTP"),("httpupgrade","httpup","HTTPUP"),("ws","vless","WS")]
        for u in reversed(users):
            uid, nm, dm, pr = u.get("id",""), u.get("name","user"), u.get("domain", dom0), u.get("proto","all")
            sni = bug0 or dm
            vl, vm, tr = [], [], []
            for p in (443, 80):
                sec = f"tls&sni={sni}" if p == 443 else "none"
                for t, pa, lb in pts:
                    md = "&mode=auto" if t == "xhttp" else ""
                    vpa = pa.replace("vless", "vmess")
                    tpa = pa.replace("vless", "trojan")
                    vl.append(f"vless://{uid}@{dm}:{p}?encryption=none&security={sec}&type={t}&host={dm}&path=%2F{pa}{md}#{quote(nm)}-VLESS-{lb}-{p}")
                    vm.append(make_vmess(uid, dm, p, t, f"/{vpa}", p==443, f"{nm}-VMess-{lb}-{p}", sni))
                    tr.append(f"trojan://{uid}@{dm}:{p}?security={sec}&type={t}&host={dm}&path=%2F{tpa}{md}#{quote(nm)}-Trojan-{lb}-{p}")
            x_rows += f'''<div class="card"><div class="ch"><div><b>{html.escape(nm)}</b>
            <span class="bg">{html.escape(dm)}</span><span class="bg" style="color:#38bdf8">{html.escape(pr.upper())}</span></div>
            <form method="POST" action="/del-xray" style="margin:0">
            <input type="hidden" name="id" value="{html.escape(uid)}">
            <button class="del">Hapus</button></form></div>
            <div class="ub">{html.escape(uid)}</div>
            {f"""<div class="ps"><div class="pt" style="color:#38bdf8">VLESS</div><div class="g3">
            <button class="cb vl" onclick="cp('{vl[0]}')">XHTTP 443</button>
            <button class="cb vl" onclick="cp('{vl[1]}')">HTTPUP 443</button>
            <button class="cb vl" onclick="cp('{vl[2]}')">WS 443</button>
            <button class="cb nt" onclick="cp('{vl[3]}')">XHTTP 80</button>
            <button class="cb nt" onclick="cp('{vl[4]}')">HTTPUP 80</button>
            <button class="cb nt" onclick="cp('{vl[5]}')">WS 80</button></div></div>""" if pr in ("all","vless") else ""}
            {f"""<div class="ps"><div class="pt" style="color:#c084fc">VMess</div><div class="g3">
            <button class="cb vm" onclick="cp('{vm[0]}')">XHTTP 443</button>
            <button class="cb vm" onclick="cp('{vm[1]}')">HTTPUP 443</button>
            <button class="cb vm" onclick="cp('{vm[2]}')">WS 443</button>
            <button class="cb nt" onclick="cp('{vm[3]}')">XHTTP 80</button>
            <button class="cb nt" onclick="cp('{vm[4]}')">HTTPUP 80</button>
            <button class="cb nt" onclick="cp('{vm[5]}')">WS 80</button></div></div>""" if pr in ("all","vmess") else ""}
            {f"""<div class="ps"><div class="pt" style="color:#fb923c">Trojan</div><div class="g3">
            <button class="cb tr" onclick="cp('{tr[0]}')">XHTTP 443</button>
            <button class="cb tr" onclick="cp('{tr[1]}')">HTTPUP 443</button>
            <button class="cb tr" onclick="cp('{tr[2]}')">WS 443</button>
            <button class="cb nt" onclick="cp('{tr[3]}')">XHTTP 80</button>
            <button class="cb nt" onclick="cp('{tr[4]}')">HTTPUP 80</button>
            <button class="cb nt" onclick="cp('{tr[5]}')">WS 80</button></div></div>""" if pr in ("all","trojan") else ""}</div>'''
        s_rows = ""
        for s in reversed(ssh_u):
            su, sp, sd = s.get("user",""), s.get("pass",""), s.get("domain", dom0)
            bug = bug0 or sd
            p1 = f"GET wss://{sd}/ssh HTTP/1.1[crlf]Host: {sd}[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]"
            p2 = f"GET / HTTP/1.1[crlf]Host: {bug}[crlf]Connection: keep-alive[crlf][crlf][split]MKCOL /ssh HTTP/1.1[crlf]Host: {sd}[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]"
            s_rows += f'''<div class="card"><div class="ch"><div><b style="color:#34d399">{html.escape(su)}</b>
            <span class="bg">{html.escape(sd)}</span></div>
            <form method="POST" action="/del-ssh" style="margin:0">
            <input type="hidden" name="user" value="{html.escape(su)}">
            <button class="del">Hapus</button></form></div>
            <div class="ub">Pass: <b>{html.escape(sp)}</b> &bull; Path: /ssh &bull; UDPGW: 7300</div>
            <div class="g2">
            <button class="cb sh" onclick="cp('{sd}:443@{su}:{sp}')">Akun TLS 443</button>
            <button class="cb nt" onclick="cp('{sd}:80@{su}:{sp}')">Akun Non-TLS 80</button>
            <button class="cb py" onclick="cp('{p1}')">Payload WS</button>
            <button class="cb spb" onclick="cp('{p2}')">Payload Split MKCOL</button></div></div>'''

        if not x_rows: x_rows = '<div class="emp">Belum ada akun Xray.</div>'
        if not s_rows: s_rows = '<div class="emp">Belum ada akun SSH WS.</div>'

        h = f'''<!DOCTYPE html><html><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1"><title>Sandbox Panel</title>
        <style>*{{box-sizing:border-box}}body{{margin:0;padding:14px;background:#0b0f19;color:#f1f5f9;font-family:system-ui,sans-serif}}
        .w{{max-width:580px;margin:0 auto;padding-bottom:40px}}.hd{{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}}
        .hd h1{{font-size:17px;margin:0}}.hd span{{font-size:11px;color:#34d399;background:#064e3b;padding:3px 8px;border-radius:6px}}
        .tabs{{display:grid;grid-template-columns:repeat(3,1fr);gap:5px;background:#131b2e;padding:5px;border-radius:10px;border:1px solid #263354;margin-bottom:14px}}
        .tb{{background:none;color:#94a3b8;border:none;padding:8px;border-radius:7px;font-weight:600;font-size:13px;cursor:pointer}}
        .tb.act{{background:#3b82f6;color:#fff}}.pn{{display:none}}.pn.act{{display:block}}
        .sg{{display:grid;grid-template-columns:repeat(2,1fr);gap:9px;margin-bottom:12px}}
        .sc,.box,.card{{background:#131b2e;border:1px solid #263354;border-radius:12px;padding:12px;margin-bottom:12px}}.sc{{margin:0}}
        .sl{{font-size:11px;color:#94a3b8}}.sv{{font-size:19px;font-weight:700;margin:3px 0}}.ss{{font-size:11px;color:#94a3b8}}
        .bar{{height:5px;background:#0f172a;border-radius:9px;overflow:hidden;margin-top:6px}}.bf{{height:100%;background:#3b82f6}}
        .g2{{display:grid;grid-template-columns:repeat(2,1fr);gap:6px}}.g3{{display:grid;grid-template-columns:repeat(3,1fr);gap:5px}}
        .sp{{padding:6px 9px;border-radius:7px;font-size:12px;background:#19233c;border:1px solid #263354}}.on{{color:#34d399}}.off{{color:#f87171}}
        label{{display:block;font-size:11px;color:#94a3b8;margin-bottom:4px}}
        input{{width:100%;padding:9px 11px;border-radius:8px;border:1px solid #263354;background:#0f172a;color:#fff;font-size:13px;margin-bottom:9px}}
        .sub{{width:100%;padding:10px;border:none;border-radius:8px;font-weight:700;color:#fff;background:#3b82f6;cursor:pointer}}
        .rst{{background:#d97706;color:#fff;border:none;padding:5px 9px;border-radius:6px;font-size:11px;font-weight:600;cursor:pointer}}
        .ch{{display:flex;justify-content:space-between;align-items:center}}
        .bg{{font-size:11px;background:#19233c;color:#93c5fd;padding:2px 7px;border-radius:5px;margin-left:5px}}
        .ub{{font-size:11px;color:#94a3b8;background:#0f172a;padding:6px 8px;border-radius:6px;margin:7px 0;word-break:break-all}}
        .del{{background:#450a0a;color:#fca5a5;border:1px solid #991b1b;padding:3px 8px;border-radius:5px;font-size:11px;cursor:pointer}}
        .ps{{margin-top:8px;padding-top:7px;border-top:1px solid #263354}}.pt{{font-size:11px;font-weight:700;margin-bottom:5px}}
        .cb{{padding:7px 4px;border:none;border-radius:6px;color:#fff;font-size:11px;font-weight:600;cursor:pointer}}
        .vl{{background:#0284c7}}.vm{{background:#7e22ce}}.tr{{background:#ea580c}}.nt{{background:#334155}}
        .sh{{background:#059669}}.py{{background:#4f46e5}}.spb{{background:#db2777}}
        .emp{{text-align:center;color:#94a3b8;font-size:12px;padding:15px;background:#131b2e;border-radius:10px;border:1px dashed #263354}}
        #tst{{position:fixed;bottom:18px;left:50%;transform:translateX(-50%) translateY(80px);background:#10b981;color:#fff;padding:9px 16px;border-radius:99px;font-size:12px;font-weight:600;transition:.2s}}
        #tst.show{{transform:translateX(-50%) translateY(0)}}</style></head>
        <body><div class="w"><div class="hd"><h1>Sandbox Tunnel Panel</h1><span>Ubuntu 24.04</span></div>
        <div class="tabs"><button class="tb act" id="t-d" onclick="st('d')">Dashboard</button>
        <button class="tb" id="t-a" onclick="st('a')">Buat Akun</button>
        <button class="tb" id="t-l" onclick="st('l')">Akun ({len(users)+len(ssh_u)})</button></div>
        <div class="pn act" id="p-d"><div class="sg">
          <div class="sc"><div class="sl">CPU</div><div class="sv" id="c1">{st['cpu']}%</div><div class="bar"><div class="bf" id="b1" style="width:{min(st['cpu'],100)}%"></div></div></div>
          <div class="sc"><div class="sl">RAM</div><div class="sv" id="c2">{st['ram_p']}%</div><div class="ss" id="s2">{st['ram_u']}/{st['ram_t']} MB</div><div class="bar"><div class="bf" id="b2" style="width:{min(st['ram_p'],100)}%;background:#10b981"></div></div></div>
          <div class="sc"><div class="sl">DISK</div><div class="sv" id="c3">{st['disk_p']}%</div><div class="ss" id="s3">{st['disk_u']}/{st['disk_t']} GB</div><div class="bar"><div class="bf" id="b3" style="width:{min(st['disk_p'],100)}%;background:#a855f7"></div></div></div>
          <div class="sc"><div class="sl">UPTIME</div><div class="sv" id="c4">{st['up']}</div><div class="ss">Singapore</div></div>
        </div>
        <div class="box"><div class="ch" style="margin-bottom:9px"><b style="font-size:13px">Status Layanan</b>
        <form method="POST" action="/restart" style="margin:0"><button class="rst">Restart Services</button></form></div>
        <div class="g2" id="sg">{svcs_h}</div></div>
        <div class="box"><b style="font-size:13px;display:block;margin-bottom:8px">Default Domain & Bug Host</b>
        <form method="POST" action="/save-pref"><label>Domain Tunnel</label><input name="domain" value="{html.escape(dom0)}" required>
        <label>Bug Host / SNI (Payload Split & TLS)</label><input name="bug" value="{html.escape(bug0)}" required>
        <button class="sub" style="background:#0f766e">Simpan Preferensi</button></form></div>
        <div class="box"><b style="font-size:13px;display:block;margin-bottom:8px">Cloudflare Tunnel Token</b>
        <label>Token Aktif Saat Ini</label>
        <div class="ub" id="cftok" style="font-family:monospace">{html.escape(get_cf_tok() or "Belum ada token terdeteksi")}</div>
        <div class="g2" style="margin-bottom:10px">
          <button type="button" class="cb py" onclick="cp(document.getElementById('cftok').textContent)">Salin Token</button>
          <button type="button" class="cb nt" onclick="window.open('https://one.dash.cloudflare.com','_blank')">Buka Zero Trust</button>
        </div>
        <form method="POST" action="/save-token">
          <label>Ganti Token Baru</label>
          <input name="cf_token" placeholder="Tempel eyJhIjoi... token baru di sini" required>
          <button class="sub" style="background:#d97706">Simpan &amp; Terapkan Token</button>
        </form></div></div>
        <div class="pn" id="p-a"><div class="box"><b style="font-size:13px;display:block;margin-bottom:8px">Buat Akun Xray</b>
        <form method="POST" action="/add"><label>Protokol</label><select name="proto" style="width:100%;padding:10px;border-radius:8px;border:1px solid #263354;background:#0f172a;color:#fff;font-size:13px;margin-bottom:10px"><option value="vless">VLESS (WS / HTTPUpgrade / XHTTP)</option><option value="vmess">VMess (WS / HTTPUpgrade / XHTTP)</option><option value="trojan">Trojan (WS / HTTPUpgrade / XHTTP)</option><option value="all">Semua Protokol (VLESS + VMess + Trojan)</option></select><label>Username</label><input name="name" maxlength="20" required>
        <label>Domain</label><input name="domain" value="{html.escape(dom0)}" required>
        <button class="sub">Buat Akun Xray</button></form></div>
        <div class="box"><b style="font-size:13px;display:block;margin-bottom:8px">Buat Akun SSH WS</b>
        <form method="POST" action="/add-ssh"><label>Username</label><input name="user" maxlength="20" required>
        <label>Password</label><input name="pass" maxlength="20" required>
        <label>Domain</label><input name="domain" value="{html.escape(dom0)}" required>
        <button class="sub" style="background:#059669">Buat Akun SSH WS</button></form></div></div>
        <div class="pn" id="p-l"><div style="font-size:12px;color:#94a3b8;margin-bottom:6px"><b>XRAY ({len(users)})</b></div>{x_rows}
        <div style="font-size:12px;color:#94a3b8;margin:12px 0 6px"><b>SSH WS ({len(ssh_u)})</b></div>{s_rows}</div></div>
        <div id="tst">Disalin!</div><script>
        function st(x){{['d','a','l'].forEach(k=>{{document.getElementById('t-'+k).classList.toggle('act',k===x);document.getElementById('p-'+k).classList.toggle('act',k===x)}});localStorage.setItem('pt',x)}}
        const sv=localStorage.getItem('pt');if(sv&&['d','a','l'].includes(sv))st(sv);
        function cp(t){{const f=()=>{{const a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();document.execCommand('copy');document.body.removeChild(a);ts()}};navigator.clipboard?navigator.clipboard.writeText(t).then(ts).catch(f):f()}}
        function ts(){{const e=document.getElementById('tst');e.classList.add('show');setTimeout(()=>e.classList.remove('show'),1800)}}
        setInterval(()=>{{if(!document.getElementById('p-d').classList.contains('act'))return;fetch('/api/stats').then(r=>r.json()).then(d=>{{
        document.getElementById('c1').textContent=d.cpu+'%';document.getElementById('b1').style.width=Math.min(d.cpu,100)+'%';
        document.getElementById('c2').textContent=d.ram_p+'%';document.getElementById('s2').textContent=d.ram_u+'/'+d.ram_t+' MB';document.getElementById('b2').style.width=Math.min(d.ram_p,100)+'%';
        document.getElementById('c3').textContent=d.disk_p+'%';document.getElementById('s3').textContent=d.disk_u+'/'+d.disk_t+' GB';document.getElementById('b3').style.width=Math.min(d.disk_p,100)+'%';
        document.getElementById('c4').textContent=d.up;let h='';for(const[k,v]of Object.entries(d.svcs))h+=`<div class="sp ${{v?'on':'off'}}">${{v?'●':'○'}} ${{k}}</div>`;document.getElementById('sg').innerHTML=h}}).catch(()=>{{}})}},5000);
        </script>" + sub_handler.SUB_WIDGET + "</body></html>'''
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers(); self.wfile.write(h.encode())

    def do_POST(self):
        b = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="ignore"))
        users, cks = load_json(USERS_PATH), []
        cd = lambda r: "".join(c for c in r.strip().lower().replace("https://","").replace("http://","").split("/")[0] if c.isalnum() or c in ".-")[:60]
        if self.path == "/add":
            nm = "".join(c for c in b.get("name",["user"])[0] if c.isalnum() or c in "_-")[:20] or "user"
            dm = cd(b.get("domain",[""])[0])
            if dm: users.append({"id":str(uuid.uuid4()),"name":nm,"domain":dm,"proto":(b.get("proto",["vless"])[0] if b.get("proto",["vless"])[0] in ("vless","vmess","trojan","all") else "vless")}); save_xray_users(users); cks.append(f"user_domain={quote(dm)}; Path=/; Max-Age=31536000")
        elif self.path == "/del-xray":
            uid = b.get("id",[""])[0].strip()
            if uid: save_xray_users([u for u in users if u.get("id") != uid])
        elif self.path == "/add-ssh":
            u = "".join(c for c in b.get("user",[""])[0] if c.isalnum() or c in "_-")[:20]
            p = "".join(c for c in b.get("pass",[""])[0] if c.isalnum() or c in "_-@.")[:20]
            dm = cd(b.get("domain",[""])[0])
            if u and p and dm: save_ssh_user(u, p, dm); cks.append(f"user_domain={quote(dm)}; Path=/; Max-Age=31536000")
        elif self.path == "/del-ssh":
            u = "".join(c for c in b.get("user",[""])[0] if c.isalnum() or c in "_-")[:20]
            if u: delete_ssh_user(u)
        elif self.path == "/save-pref":
            dm, bg = cd(b.get("domain",[""])[0]), cd(b.get("bug",[""])[0])
            if dm: cks.append(f"user_domain={quote(dm)}; Path=/; Max-Age=31536000")
            if bg: cks.append(f"user_bug={quote(bg)}; Path=/; Max-Age=31536000")
        elif self.path == "/restart":
            subprocess.Popen(["bash","-c","pkill -x xray; nginx -s reload 2>/dev/null || nginx"], stderr=subprocess.DEVNULL)
        self.send_response(302)
        for ck in cks: self.send_header("Set-Cookie", ck)
        self.send_header("Location", "/"); self.end_headers()




if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 2053), Handler).serve_forever()
