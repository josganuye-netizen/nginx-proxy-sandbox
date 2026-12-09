import base64, json
from urllib.parse import urlparse, parse_qs, unquote

def handle_sub(h):
    u = urlparse(h.path)
    user = unquote(u.path.split("/sub/", 1)[1]).strip("/")
    if user == "_users":
        cfg = json.load(open("/app/config.json"))
        us = []
        for ib in cfg.get("inbounds", []):
            if ib.get("protocol") in ("vless", "vmess", "trojan"):
                for c in ib.get("settings", {}).get("clients", []):
                    e = str(c.get("email", "")).strip()
                    if e and e not in us: us.append(e)
        b = json.dumps(us).encode()
        h.send_response(200); h.send_header("Content-Type", "application/json"); h.send_header("Content-Length", str(len(b))); h.end_headers(); h.wfile.write(b); return
    qs = parse_qs(u.query)
    rh = h.headers.get("Host", "dan.wan17.de5.net").split(":")[0]
    host = "dan.wan17.de5.net" if rh in ("127.0.0.1", "localhost", "") else rh
    bug = (qs.get("bug", [host])[0]).strip() or host
    fmt = (qs.get("format", [""])[0]).lower().strip()
    pf = (qs.get("port", [""])[0]).strip()
    ua = h.headers.get("User-Agent", "").lower()
    mode = qs.get("mode", ["ws"])[0].lower().strip()
    srv, h_val, sni_val = (host, host, bug) if mode=="sni" else ((bug, f"{bug}.{host}", f"{bug}.{host}") if mode=="wc" and bug!=host else (bug, host, host))
    if not fmt:
        fmt = "singbox" if any(k in ua for k in ("sing-box", "sfa", "kunbox", "nekobox")) else ("clash" if any(k in ua for k in ("clash", "mihomo", "stash")) else "v2ray")
    pmodes = ((80, False),) if pf == "80" else (((443, True),) if pf == "443" else ((80, False), (443, True)))
    sfx = f"-{pf}" if pf in ("80", "443") else ""
    cfg = json.load(open("/app/config.json"))
    nodes = []
    for ib in cfg.get("inbounds", []):
        pr, st = ib.get("protocol"), ib.get("streamSettings", {})
        net = st.get("network")
        if pr not in ("vless", "vmess", "trojan") or net not in ("ws", "httpupgrade"): continue
        path = (st.get("wsSettings", {}).get("path") if net == "ws" else st.get("httpupgradeSettings", {}).get("path")) or f"/{pr}"
        for c in ib.get("settings", {}).get("clients", []):
            if c.get("email") == user:
                sec = c.get("password") if pr == "trojan" else c.get("id")
                for port, tls in pmodes:
                    nodes.append({"tag": f"{user}-{pr.upper()}-{'WS' if net=='ws' else 'HU'}-{'TLS' if tls else 'NTLS'}", "pr": pr, "net": net, "path": path, "sec": sec, "port": port, "tls": tls})
    if not nodes:
        h.send_response(404); h.end_headers(); h.wfile.write(b"User not found"); return
    if fmt == "singbox":
        tags = [n["tag"] for n in nodes]
        obs = [{"type": "selector", "tag": "PROXY", "outbounds": ["AUTO"] + tags, "default": "AUTO"}, {"type": "urltest", "tag": "AUTO", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "3m"}]
        for n in nodes:
            tr = {"type": "ws", "path": n["path"], "headers": {"Host": h_val}} if n["net"] == "ws" else {"type": "httpupgrade", "host": h_val, "path": n["path"]}
            ob = {"type": n["pr"], "tag": n["tag"], "server": srv, "server_port": n["port"], "transport": tr}
            if n["tls"]: ob["tls"] = {"enabled": True, "server_name": sni_val, "insecure": True}
            if n["pr"] == "trojan": ob["password"] = n["sec"]
            else:
                ob["uuid"] = n["sec"]
                if n["pr"] == "vmess": ob["security"] = "auto"
            obs.append(ob)
        obs += [{"type": "direct", "tag": "DIRECT"}]
        body = json.dumps({"dns": {"servers": [{"type": "udp", "tag": "cf", "server": "1.1.1.1", "detour": "PROXY"}, {"type": "local", "tag": "local"}]}, "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"], "auto_route": True, "stack": "system"}], "outbounds": obs, "route": {"final": "PROXY", "default_domain_resolver": "local"}}, indent=2).encode()
        ctype = "application/json"
    elif fmt == "clash":
        ls = ["proxies:"]
        for n in nodes:
            k = "password" if n["pr"] == "trojan" else "uuid"
            ex = "  cipher: auto\n  alterId: 0\n" if n["pr"] == "vmess" else ""
            tb = f"  tls: true\n  servername: {sni_val}\n  skip-cert-verify: true\n" if n["tls"] else "  tls: false\n"
            hu = "    v2ray-http-upgrade: true\n" if n["net"] == "httpupgrade" else ""
            ls.append(f"- name: {n['tag']}\n  type: {n['pr']}\n  server: {srv}\n  port: {n['port']}\n  {k}: {n['sec']}\n{ex}{tb}  network: ws\n  ws-opts:\n    path: {n['path']}\n    headers:\n      Host: {h_val}\n{hu}")
        ls.append("proxy-groups:\n- name: PROXY\n  type: select\n  proxies:\n" + "\n".join(f"  - {n['tag']}" for n in nodes))
        body, ctype = "\n".join(ls).encode(), "text/yaml"
    else:
        uris = []
        for n in nodes:
            sc = f"tls&sni={sni_val}&allowInsecure=1" if n["tls"] else "none"
            if n["pr"] == "vless": uris.append(f"vless://{n['sec']}@{srv}:{n['port']}?encryption=none&security={sc}&type={n['net']}&host={h_val}&path={n['path']}#{n['tag']}")
            elif n["pr"] == "trojan": uris.append(f"trojan://{n['sec']}@{srv}:{n['port']}?security={sc}&type={n['net']}&host={h_val}&path={n['path']}#{n['tag']}")
            else: uris.append("vmess://" + base64.b64encode(json.dumps({"v":"2","ps":n["tag"],"add":bug,"port":str(n["port"]),"id":n["sec"],"aid":"0","net":n["net"],"type":"none","host":host,"path":n["path"],"tls":"tls" if n["tls"] else "","sni":bug if n["tls"] else ""}).encode()).decode())
        body, ctype = base64.b64encode("\n".join(uris).encode()), "text/plain"
    h.send_response(200)
    h.send_header("Content-Type", ctype)
    h.send_header("Profile-Title", f"base64:{base64.b64encode((user+sfx).encode()).decode()}")
    h.send_header("Profile-Update-Interval", "12")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)

SUB_WIDGET = """
<div class="card" style="margin-top:16px;padding:16px;border-radius:12px;background:#111827;border:1px solid #1f2937">
  <h3 style="margin:0 0 12px 0;color:#38bdf8;font-size:16px">Subscription Group Generator</h3>
  <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
    <select id="subU" style="flex:1;min-width:110px;padding:8px;border-radius:6px;border:1px solid #4b5563;background:#1f2937;color:#fff">
      <option value="vallhost">vallhost</option>
    </select>
    <input id="subB" value="ava.game.naver.com" placeholder="Bug Host" style="flex:1;min-width:130px;padding:8px;border-radius:6px;border:1px solid #4b5563;background:#1f2937;color:#fff">
    <select id="subM" style="padding:8px;border-radius:6px;border:1px solid #4b5563;background:#1f2937;color:#fff"><option value="ws">WS</option><option value="sni">SNI</option><option value="wc">WC</option></select><select id="subP" style="padding:8px;border-radius:6px;border:1px solid #4b5563;background:#1f2937;color:#fff">
      <option value="80">Port 80 (NTLS)</option>
      <option value="443">Port 443 (TLS)</option>
    </select>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <button type="button" onclick="cpS('v2ray')" style="flex:1;padding:9px;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:bold;cursor:pointer">v2rayNG</button>
    <button type="button" onclick="cpS('singbox')" style="flex:1;padding:9px;border:none;border-radius:6px;background:#059669;color:#fff;font-weight:bold;cursor:pointer">Sing-box</button>
    <button type="button" onclick="cpS('clash')" style="flex:1;padding:9px;border:none;border-radius:6px;background:#d97706;color:#fff;font-weight:bold;cursor:pointer">Clash</button>
  </div>
  <div id="subOut" style="margin-top:10px;font-size:12px;color:#9ca3af;word-break:break-all"></div>
</div>
<script>
(function(){
  var sel = document.getElementById('subU');
  function fill(arr){
    if(!Array.isArray(arr) || !arr.length) return;
    sel.innerHTML = '';
    arr.forEach(function(u){
      var o = document.createElement('option');
      o.value = u; o.textContent = u;
      sel.appendChild(o);
    });
  }
  fetch('/sub/_users?t=' + Date.now()).then(function(r){ return r.json(); }).then(fill).catch(function(){});
})();
function cpS(fmt){
  var u = document.getElementById('subU').value.trim();
  var b = document.getElementById('subB').value.trim() || location.hostname;
  var p = document.getElementById('subP').value;
  var url = location.origin + '/sub/' + encodeURIComponent(u) + '?bug=' + encodeURIComponent(b) + '&mode=' + document.getElementById('subM').value + '&port=' + p + '&format=' + fmt;
  if(navigator.clipboard) navigator.clipboard.writeText(url);
  document.getElementById('subOut').innerText = 'Tersalin: ' + url;
}
</script>
"""
