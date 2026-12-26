import re, html, base64, requests

CHANNELS = ["VmessProtocol"]  # فقط اسم، بدون @ و لینک
PAT = re.compile(r'(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>"\'`]+')

def decode(s):
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4)).decode()
    except Exception:
        return ""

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
    print(ch, "status", r.status_code, "size", len(r.text), "links", len(links), "kept", kept)

print("total", len(found))
if found:
    with open("sub.txt", "w") as f:
        f.write(base64.b64encode("\n".join(found).encode()).decode())
