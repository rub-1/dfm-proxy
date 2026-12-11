import ssl, http.client, re, ast, sys

URL_HOST = 'cdn.df.qq.com'
URL_PATH = '/G/CN/Shipping/IOS/1.201.37119.55/regeng26_12_09_20.zip'
ABC_HOST, ABC_PORT = '150.138.79.25', 8899
PATCH = '/opt/dfm/patch.zip'
TARGET = '/opt/dfm/proxyd.py'
MARK = 'EVT_REPLACED'


def download():
    ctx = ssl._create_unverified_context()
    c = http.client.HTTPSConnection(ABC_HOST, ABC_PORT, context=ctx, timeout=90)
    c.set_tunnel(URL_HOST, 443)
    c.request('GET', URL_PATH, headers={'User-Agent': 'UnityPlayer'})
    r = c.getresponse()
    d = r.read()
    print('DL', r.status, len(d))
    if r.status != 200 or len(d) < 100000:
        sys.exit('DOWNLOAD_FAILED')
    open(PATCH, 'wb').write(d)
    return len(d)


def patch():
    s = open(TARGET).read()
    if MARK in s:
        print('ALREADY_PATCHED')
        return
    m = re.search(r'^([ \t]+)buf = rest[ \t]*$', s, re.M)
    if not m:
        sys.exit('ANCHOR_NOT_FOUND')
    ind = m.group(1)
    lines = [
        "if host.lower() == 'cdn.df.qq.com' and 'regeng' in first:",
        "    try: _pb = open('" + PATCH + "','rb').read()",
        "    except Exception: _pb = b''",
        "    if _pb:",
        "        _e = chr(13) + chr(10)",
        "        _h = ('HTTP/1.1 200 OK' + _e + 'Content-Type: application/zip' + _e +",
        "              'Content-Length: ' + str(len(_pb)) + _e + 'Connection: close' + _e + _e)",
        "        tls.sendall(_h.encode() + _pb)",
        "        log({'host': host, 'event': '" + MARK + "', 'n': len(_pb)})",
        "        return",
    ]
    blk = '\n'.join(ind + l for l in lines)
    s2 = s[:m.end()] + '\n' + blk + s[m.end():]
    ast.parse(s2)
    open(TARGET, 'w').write(s2)
    print('PATCH_OK')


if __name__ == '__main__':
    n = download()
    patch()
    print('DONE patch.zip', n)
