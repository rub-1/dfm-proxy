import re, ast, sys, os

TARGET = '/opt/dfm/proxyd.py'
PATCH = '/opt/dfm/patch.zip'
MARK = 'EVT_REPLACED'
WANT_SHA = 'e99fcf0b1881d8ac0a6a53be1a3783193bbf0b37ff22dc0216ac5c87c010eed1'


def main():
    if not os.path.exists(PATCH):
        sys.exit('PATCH_ZIP_MISSING')
    size = os.path.getsize(PATCH)
    print('patch.zip', size)
    if size < 100000:
        sys.exit('PATCH_ZIP_TOO_SMALL')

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


main()
