import re, html, base64, json, socket, requests
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor

CHANNELS = ["VmessProtocol", "v2rayngvpn", "Gp_config", "configraygan"]
PAT = re.compile(r'(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>"\'`]+')

def decode(s):
    try:
        return base64.urlsafe_b64decode(
            s.replace("+", "-").replace("/", "_") + "=" * (-len(s) % 4)
        ).decode()
    except Exception:
        return ""

def alive(link):
    if link.startswith(("hy2://", "hysteria2://")):
        return True  # UDP است و با این روش تست نمیشه
    try:
        body = link.split("://", 1)[1].split("#")[0]
        if link.startswith("vmess://"):
            j = json.loads(decode(body))
            host, port = j["add"], int(j["port"])
        else:
            if link.startswith("ss://") and "@" not in body:
                link = "ss://" + decode(body)
            u = urlsplit(link)
            host, port = u.hostname, u.port
        with socket.create_connection((host, port), timeout=3):
            return True
    except Exception:
        return False

found = {}
for ch in CHANNELS:
    try:
        r = requests.get(f"https://t.me/s/{ch}", timeout=20)
    except requests.RequestException as e:
        print(ch, "error", e)
        continue
    text = re.sub(r"<br\s*/?>|</?(?:pre|code|div)\b[^>]*>", "\n", r.text)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    for block in re.findall(r"[A-Za-z0-9+/]{60,}={0,2}", text):
        text += "\n" + decode(block)
    links = PAT.findall(text)
    kept = 0
    for link in links:
        if link.startswith("vless://") and not re.search(r"security=(tls|reality)|encryption=mlkem", link):
            continue
        found[link] = None
        kept += 1
    ss = sum(l.startswith("ss://") for l in links)
    print(ch, "status", r.status_code, "links", len(links), "ss", ss, "kept", kept)

links = list(found)
with ThreadPoolExecutor(30) as pool:
    good = [l for l, ok in zip(links, pool.map(alive, links)) if ok]

print("total", len(links), "alive", len(good))
if good:
    with open("sub.txt", "w") as f:
        f.write(base64.b64encode("\n".join(good).encode()).decode())
