import re, html, base64, requests

CHANNELS = ["https://t.me/VmessProtocol", "channel2"]  # بدون @
PAT = re.compile(r'(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>"\']+')

found = {}
for ch in CHANNELS:
    try:
        page = requests.get(f"https://t.me/s/{ch}", timeout=20).text
    except requests.RequestException:
        continue
    text = re.sub(r"<br\s*/?>", "\n", page)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    for link in PAT.findall(text):
        found[link] = None

print(len(found), "configs")
if found:
    with open("sub.txt", "w") as f:
        f.write(base64.b64encode("\n".join(found).encode()).decode())
