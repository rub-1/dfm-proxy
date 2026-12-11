#!/usr/bin/env python3
"""DFM 热更代理 - Windows 单文件版（纯标准库，无需 openssl）"""
import os, socket, ssl, threading, sys, time, base64, json

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import x509mini as X

PORT = int(os.environ.get('DFM_PORT', '8899'))
PATCH = os.path.join(HERE, 'patch.zip')
CERTDIR = os.path.join(HERE, 'certs')
os.makedirs(CERTDIR, exist_ok=True)

WHITE_EXACT = ['cdn.df.qq.com', 'gcloudcdn.qq.com', 'tcdnos.com']
WHITE_SUFFIX = ['dfm.qq.com', 'garena.com', 'garenanow.com', 'garena.live', 'garenanow.net']

_lock = threading.Lock()


def parse_key(pem_text):
    der = base64.b64decode(''.join(pem_text.split('-----')[2].split()))

    def rd(start):
        tag = der[start]
        ln = der[start + 1]
        h = 2
        if ln & 0x80:
            n = ln & 0x7f
            ln = int.from_bytes(der[start + 2:start + 2 + n], 'big')
            h = 2 + n
        return tag, start + h, ln

    tag, body, blen = rd(0)
    o, end, fields = body, body + blen, []
    while o < end:
        tg, cs, ln = rd(o)
        fields.append((tg, cs, ln))
        o = cs + ln
    tg, cs, ln = fields[2]
    itag, ibody, ilen = rd(cs)
    o, iend, ints = ibody, ibody + ilen, []
    while o < iend:
        tg, c2, l2 = rd(o)
        ints.append(int.from_bytes(der[c2:c2 + l2], 'big'))
        o = c2 + l2
    ints = ints[1:]
    return {'n': ints[0], 'e': ints[1], 'd': ints[2], 'p': ints[3], 'q': ints[4]}


def load_pem(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


CA_KEY = parse_key(load_pem('ca.key'))
LEAF_KEY = parse_key(load_pem('leaf.key'))


def leaf_for(host):
    safe = host.replace(':', '_').replace('*', 'star')
    cp = os.path.join(CERTDIR, safe + '.pem')
    kp = os.path.join(CERTDIR, safe + '.key')
    if os.path.exists(cp) and os.path.exists(kp):
        return cp, kp
    with _lock:
        hosts = [] if host[:1].isdigit() else [host]
        der = X.cert(LEAF_KEY, CA_KEY, host, 'DFM MITM CA', hosts=hosts, days=180)
        open(cp, 'wb').write(X.pem(der).encode())
        open(kp, 'wb').write(X.pem_key(LEAF_KEY).encode())
    return cp, kp


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        return s.getsockname()[0]
    except Exception:
        return '127.0.0.1'
    finally:
        s.close()


ME = local_ip()


def log(rec):
    rec['t'] = time.strftime('%H:%M:%S')
    print(json.dumps(rec, ensure_ascii=False), flush=True)


def pac():
    return ('function FindProxyForURL(url,host){'
            'host=(host||"").toLowerCase();'
            'var P="PROXY %s:%d; DIRECT";'
            'if(isPlainHostName(host)||host==="localhost"||shExpMatch(host,"127.*")||'
            'shExpMatch(host,"10.*")||shExpMatch(host,"192.168.*")||shExpMatch(host,"172.*"))return "DIRECT";'
            'var H=["cdn.df.qq.com","gcloudcdn.qq.com","tcdnos.com"];'
            'for(var i=0;i<H.length;i++){if(host===H[i])return P;}'
            'var S=["dfm.qq.com","garena.com","garenanow.com","garena.live","garenanow.net"];'
            'for(var j=0;j<S.length;j++){var s=S[j];'
            'if(host===s||host.slice(-(s.length+1))==="."+s)return P;}'
            'return "DIRECT";}' % (ME, PORT))


def patch_bytes():
    try:
        if os.path.exists(PATCH):
            return open(PATCH, 'rb').read()
    except Exception:
        pass
    return None


def serve_http(conn):
    try:
        req = b''
        while b'\r\n\r\n' not in req:
            d = conn.recv(4096)
            if not d:
                return
            req += d
        line = req.split(b'\r\n')[0].decode('latin1', 'replace')
        parts = line.split(' ')
        path = parts[1] if len(parts) > 1 else '/'
        if path.startswith('http://'):
            path = '/' + path.split('/', 3)[-1]
        if path.startswith('/proxy.pac'):
            body, ctype = pac().encode(), 'application/x-ns-proxy-autoconfig'
        elif path.startswith('/ca.crt') or path.startswith('/ca.pem'):
            body, ctype = load_pem('ca.pem').encode(), 'application/x-x509-ca-cert'
        else:
            body, ctype = b'dfm proxy ok\n', 'text/plain'
        conn.sendall(('HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n'
                      'Connection: close\r\n\r\n' % (ctype, len(body))).encode() + body)
    except Exception as e:
        log({'err': 'http ' + str(e)[:80]})
    finally:
        try:
            conn.close()
        except Exception:
            pass


def handle(conn, addr):
    try:
        req = b''
        while b'\r\n\r\n' not in req:
            d = conn.recv(4096)
            if not d:
                return
            req += d
        first = req.split(b'\r\n')[0].decode('latin1', 'replace')
        if not first.upper().startswith('CONNECT'):
            return serve_http(conn)
        target = first.split(' ')[1]
        host, _, port = target.partition(':')
        port = int(port or 443)
        conn.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        cp, kp = leaf_for(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        tls = ctx.wrap_socket(conn, server_side=True)
        try:
            up = socket.create_connection((host, port), timeout=12)
            utls = ssl._create_unverified_context().wrap_socket(up, server_hostname=host)
        except Exception as e:
            log({'host': host, 'err': 'upstream ' + str(e)[:60]})
            return

        def c2s():
            try:
                while True:
                    d = tls.recv(65536)
                    if not d:
                        break
                    if host.lower() == 'cdn.df.qq.com' and b'regeng' in d and b'GET ' in d:
                        body = patch_bytes()
                        if body:
                            head = ('HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\n'
                                    'Content-Length: %d\r\nConnection: close\r\n\r\n' % len(body))
                            tls.sendall(head.encode() + body)
                            log({'host': host, 'event': 'EVT_REPLACED', 'n': len(body)})
                            return
                    if d[:4] in (b'GET ', b'POST') or d[:5] == b'HEAD ':
                        log({'host': host, 'req': d.split(b'\r\n')[0].decode('latin1', 'replace')[:160]})
                    utls.sendall(d)
            except Exception:
                pass
            finally:
                try:
                    utls.close()
                except Exception:
                    pass

        def s2c():
            try:
                while True:
                    d = utls.recv(65536)
                    if not d:
                        break
                    tls.sendall(d)
            except Exception:
                pass
            finally:
                try:
                    tls.close()
                except Exception:
                    pass

        t = threading.Thread(target=c2s, daemon=True)
        t.start()
        s2c()
        t.join(timeout=20)
    except Exception as e:
        log({'err': str(e)[:120]})
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', PORT))
    s.listen(50)
    print('=== dfmwin ===')
    print('LOCAL IP: %s' % ME)
    print('PAC     : http://%s:%d/proxy.pac' % (ME, PORT))
    print('CA      : http://%s:%d/ca.crt' % (ME, PORT))
    print('PATCH   : %s' % ('loaded' if os.path.exists(PATCH) else 'no patch.zip (passthrough)'))
    print('Ctrl+C to quit\n', flush=True)
    while True:
        c, a = s.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()


if __name__ == '__main__':
    main()
