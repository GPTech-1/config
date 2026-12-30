#!/usr/bin/env python3
"""Collect share links from sources.txt, keep the ones that really pass traffic, write sub.txt."""
import base64, json, os, random, re, socket, subprocess, sys, tempfile, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

KEEP, MINIMUM, MAX_TEST, BATCH = 200, 10, 4000, 50
XRAY = os.environ.get("XRAY", "./xray")
LINK = re.compile(r"(?:vless|vmess|trojan|ss)://[^\s<>\"'`]+")

def b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")

def fetch(source):
    if source.startswith("@"):  # public Telegram channel
        source = "https://t.me/s/" + source[1:]
    try:
        req = urllib.request.Request(source, headers={"User-Agent": "Mozilla/5.0"})
        text = urllib.request.urlopen(req, timeout=25).read(20_000_000).decode("utf-8", "ignore")
        if "://" not in text[:2000] and "<" not in text[:200]:
            text = b64(text)
        if "t.me/s/" in source:
            text = text.replace("<br/>", "\n").replace("&amp;", "&")
        found = LINK.findall(text)
        print(f"{len(found):6}  {source}")
        return found
    except Exception as e:
        print(f"  fail  {source}: {e}")
        return []

def stream(net, security, q):
    net = net or "tcp"
    s = {"network": net}
    host, path = q("host"), q("path") or "/"
    if net == "ws": s["wsSettings"] = {"path": path, "host": host}
    elif net == "httpupgrade": s["httpupgradeSettings"] = {"path": path, "host": host}
    elif net == "xhttp": s["xhttpSettings"] = {"path": path, "host": host, "mode": q("mode") or "auto"}
    elif net == "grpc": s["grpcSettings"] = {"serviceName": q("serviceName")}
    elif net in ("tcp", "raw"):
        if q("headerType") == "http":
            s["tcpSettings"] = {"header": {"type": "http", "request": {"path": [path], "headers": {"Host": [host]}}}}
    else: raise ValueError("transport")
    sni, fp = q("sni") or host, q("fp") or "chrome"
    if security == "tls":
        s["security"] = "tls"
        s["tlsSettings"] = {"serverName": sni, "fingerprint": fp}
        if q("alpn"): s["tlsSettings"]["alpn"] = q("alpn").split(",")
    elif security == "reality":
        s["security"] = "reality"
        s["realitySettings"] = {"serverName": sni, "fingerprint": fp, "publicKey": q("pbk"), "shortId": q("sid"), "spiderX": q("spx")}
    return s

def outbound(link):
    """The same formats the app understands."""
    scheme, body = link.split("://", 1)
    if scheme == "vmess":
        j = json.loads(b64(body.split("#")[0]))
        q = lambda k: str(j.get({"serviceName": "path", "headerType": "type"}.get(k, k), "") or "")
        st = {"address": str(j["add"]), "port": int(j["port"]), "id": j["id"], "security": j.get("scy") or "auto"}
        return {"protocol": "vmess", "settings": st, "streamSettings": stream(j.get("net"), j.get("tls"), q)}
    if scheme == "ss":
        b = body.split("#")[0].split("?")[0].rstrip("/")
        if "@" not in b: b = b64(b)
        user, host = b.rsplit("@", 1)
        user = urllib.parse.unquote(user)
        if ":" not in user: user = b64(user)
        method, password = user.split(":", 1)
        address, port = host.rsplit(":", 1)
        st = {"address": address.strip("[]"), "port": int(port), "method": method, "password": password}
        return {"protocol": "shadowsocks", "settings": st, "streamSettings": {"network": "tcp"}}
    u = urllib.parse.urlsplit(link)
    query = dict(urllib.parse.parse_qsl(u.query))
    q = lambda k: query.get(k, "")
    user = urllib.parse.unquote(u.netloc.rsplit("@", 1)[0])
    st = {"address": u.hostname, "port": int(u.port)}
    if scheme == "vless": st.update(id=user, encryption=q("encryption") or "none", flow=q("flow"))
    else: st["password"] = user
    security = q("security") or ("none" if scheme == "vless" else "tls")
    return {"protocol": scheme, "settings": st, "streamSettings": stream(q("type"), security, q)}

def reachable(item):
    try:
        s = item[1]["settings"]
        socket.create_connection((s["address"], s["port"]), 3).close()
        return True
    except Exception:
        return False

def passes(port):
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "--max-time", "8",
                        "--socks5-hostname", f"127.0.0.1:{port}", "https://www.gstatic.com/generate_204"],
                       capture_output=True, text=True)
    code, _, seconds = r.stdout.partition(" ")
    return float(seconds) if code == "204" else None

def test(items):
    """One core per batch, one local port per server. A config the core rejects splits the batch."""
    if not items: return []
    config = {"log": {"loglevel": "none"},
              "inbounds": [{"tag": f"i{n}", "protocol": "socks", "listen": "127.0.0.1", "port": 20000 + n} for n in range(len(items))],
              "outbounds": [dict(o, tag=f"o{n}") for n, (_, o) in enumerate(items)],
              "routing": {"rules": [{"type": "field", "inboundTag": [f"i{n}"], "outboundTag": f"o{n}"} for n in range(len(items))]}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(config, f)
    core = subprocess.Popen([XRAY, "run", "-c", f.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        if core.poll() is not None:
            half = len(items) // 2
            return test(items[:half]) + test(items[half:]) if half else []
        with ThreadPoolExecutor(len(items)) as pool:
            times = list(pool.map(passes, range(20000, 20000 + len(items))))
        return [(t, items[n][0]) for n, t in enumerate(times) if t]
    finally:
        core.kill()
        core.wait()
        os.unlink(f.name)

def rename(link, number):
    name = f"GPVPN-{number}"
    if link.startswith("vmess://"):
        j = json.loads(b64(link[8:].split("#")[0]))
        j["ps"] = name
        return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()
    return link.split("#")[0] + "#" + name

def main():
    sources = [l.strip() for l in open("sources.txt", encoding="utf-8") if l.strip() and not l.startswith("#")]
    if not sources: sys.exit("sources.txt is empty: add subscription links or @channels")
    with ThreadPoolExecutor(8) as pool:
        links = {l.split("#")[0]: l for found in pool.map(fetch, sources) for l in found}
    items = []
    for link in links.values():
        try: items.append((link, outbound(link)))
        except Exception: pass
    random.shuffle(items)
    print("unique:", len(items))
    with ThreadPoolExecutor(100) as pool:
        items = [i for i, ok in zip(items, pool.map(reachable, items)) if ok][:MAX_TEST]
    print("reachable:", len(items))
    good = []
    for start in range(0, len(items), BATCH):
        good += test(items[start:start + BATCH])
        print(f"tested {min(start + BATCH, len(items))}, working {len(good)}", flush=True)
        if len(good) >= KEEP * 2: break
    if len(good) < MINIMUM: sys.exit("too few working servers, sub.txt left unchanged")
    good.sort()
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(rename(l, n) for n, (_, l) in enumerate(good[:KEEP], 1)) + "\n")
    print("written:", min(len(good), KEEP))

if __name__ == "__main__":
    main()
