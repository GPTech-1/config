"""Builds sub.txt from own.txt (yours, always first), channels.txt and sources.txt."""
import base64, html, json, re, socket, urllib.request
from concurrent.futures import ThreadPoolExecutor

LIMIT = 600
PAT = re.compile(r'(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s<>"\'`]+')

def lines(f):
    return [l.strip() for l in open(f, encoding='utf-8') if l.strip() and not l.startswith('#')]

def b64(s):
    return base64.b64decode(s.replace('-', '+').replace('_', '/') + '==').decode('utf-8', 'ignore')

def get(url):
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        return urllib.request.urlopen(req, timeout=20).read().decode('utf-8', 'ignore')
    except Exception as e:
        print('failed', url, e)
        return ''

def from_sub(url):
    body = get(url)
    if body and '://' not in body:
        try: body = b64(body.strip())
        except Exception: return []
    return PAT.findall(body)

def from_channel(name):
    page = get('https://t.me/s/' + name.lstrip('@'))
    text = html.unescape(re.sub(r'<br\s*/?>', '\n', page))
    found = PAT.findall(re.sub(r'</?(?:code|pre|a|b|i|div|span)[^>]*>', ' ', text))
    print(name, len(found))
    return found[::-1]  # newest first

def parse(link):
    """(identity without the name, host, port), or None."""
    try:
        if link.startswith('vmess://'):
            j = json.loads(b64(link[8:].split('#')[0]))
            j.pop('ps', None)
            return json.dumps(j, sort_keys=True), j['add'], int(j['port'])
        body = link.split('#')[0]
        rest = body.split('://')[1]
        if '@' not in rest: rest = b64(rest)
        host, port = re.search(r'@(\[[^\]]+\]|[^:/?]+):(\d+)', rest).groups()
        return body, host.strip('[]'), int(port)
    except Exception:
        return None

def alive(link):
    if link.startswith('hy'): return True
    p = parse(link)
    try:
        socket.create_connection((p[1], p[2]), 3).close()
        return True
    except Exception:
        return False

def rename(link, n):
    if link.startswith('vmess://'):
        j = json.loads(b64(link[8:].split('#')[0]))
        j['ps'] = f'GPVPN-{n}'
        return 'vmess://' + base64.b64encode(json.dumps(j).encode()).decode()
    return link.split('#')[0] + f'#GPVPN-{n}'

def round_robin(groups):
    for i in range(max(map(len, groups), default=0)):
        for g in groups:
            if i < len(g): yield g[i]

def main():
    with ThreadPoolExecutor(10) as ex:
        channels = list(ex.map(from_channel, lines('channels.txt')))
        subs = list(ex.map(from_sub, lines('sources.txt')))
    seen, own, other = set(), [], []
    for target, links in ((own, lines('own.txt')), (other, round_robin(channels + subs))):
        for link in links:
            p = parse(link)
            if p and p[0] not in seen:
                seen.add(p[0])
                target.append(link)
    with ThreadPoolExecutor(64) as ex:
        other = [l for l, ok in zip(other[:3000], ex.map(alive, other[:3000])) if ok]
    result = (own + other)[:LIMIT]
    # Never replace a good list with an empty one.
    if result:
        open('sub.txt', 'w', encoding='utf-8').write('\n'.join(rename(l, i) for i, l in enumerate(result, 1)) + '\n')
    print('own', len(own), 'others', len(other), 'written', len(result))

if __name__ == '__main__':
    main()
