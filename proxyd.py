#!/usr/bin/env python3
# dfm-mini: PAC + 热更 CDN 抓取代理（用系统 openssl 签证书，无第三方依赖）
import os, sys, ssl, socket, threading, socketserver, subprocess, json, time, hashlib

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
PUB  = os.environ.get('PUBLIC_HOST', '')
CA   = os.path.join(BASE, 'ca.pem'); CAK = os.path.join(BASE, 'ca.key')
CERTDIR = os.path.join(BASE, 'certs'); LOGF = os.path.join(BASE, 'access.log')
os.makedirs(CERTDIR, exist_ok=True)
LOCK = threading.Lock()

def sh(*a):
    return subprocess.run(a, capture_output=True, text=True)

def ensure_ca():
    if os.path.exists(CA) and os.path.exists(CAK):
        return
    sh('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','3650',
       '-keyout',CAK,'-out',CA,'-subj','/CN=DFM MITM CA',
       '-addext','basicConstraints=critical,CA:TRUE',
       '-addext','keyUsage=critical,keyCertSign,cRLSign')
    print('CA created ->', CA, flush=True)

def leaf(host):
    cp = os.path.join(CERTDIR, host + '.pem'); kp = os.path.join(CERTDIR, host + '.key')
    if os.path.exists(cp) and os.path.exists(kp):
        return cp, kp
    with LOCK:
        if os.path.exists(cp):
            return cp, kp
        k = os.path.join(CERTDIR, host + '.key')
        sh('openssl','req','-newkey','rsa:2048','-nodes','-keyout',k,'-out',k+'.csr',
           '-subj','/CN=' + host)
        ext = os.path.join(CERTDIR, host + '.ext')
        with open(ext,'w') as f:
            f.write('subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\n' % host)
        sh('openssl','x509','-req','-in',k+'.csr','-CA',CA,'-CAkey',CAK,'-CAcreateserial',
           '-days','365','-sha256','-extfile',ext,'-out',cp)
    return cp, kp

def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80)); return s.getsockname()[0]
    except Exception:
        return '127.0.0.1'
    finally:
        s.close()

ME = PUB or local_ip()

def log(o):
    o['t'] = time.strftime('%H:%M:%S')
    line = json.dumps(o, ensure_ascii=False)
    with open(LOGF, 'a', encoding='utf-8') as f: f.write(line + '\n')
    print(line, flush=True)

def pac():
    return ('function FindProxyForURL(url,host){'
            'host=(host||"").toLowerCase();'
            'var P="PROXY %s:%d; DIRECT";'
            'if(isPlainHostName(host)||host==="localhost"||shExpMatch(host,"127.*")||'
            'shExpMatch(host,"10.*")||shExpMatch(host,"192.168.*")||shExpMatch(host,"172.*"))return "DIRECT";'
            'return P;}' % (ME, PORT))

MITM_OK = ('.qq.com', 'garena', 'tcdnos.com', 'dfm')

class H(socketserver.StreamRequestHandler):
    timeout = 40
    def handle(self):
        try:
            line = self.rfile.readline(65536).decode('latin1').strip()
            if not line: return
            p = line.split()
            if len(p) < 3: return
            method, target = p[0], p[1]
            while True:
                h = self.rfile.readline(65536).decode('latin1')
                if h in ('\r\n','\n',''): break
            if target.startswith('/'):
                if target.split('?')[0] in ('/proxy.pac','/wpad.dat'):
                    b = pac().encode()
                    return self.send(200, b, 'application/x-ns-proxy-autoconfig')
                if target.split('?')[0] == '/ca.crt':
                    return self.send(200, open(CA,'rb').read(), 'application/x-x509-ca-cert')
                return self.send(200, b'dfm-mini up\n', 'text/plain')
            if method.upper() != 'CONNECT':
                return self.send(400, b'need CONNECT\n', 'text/plain')
            host, _, port = target.partition(':'); port = int(port or 443)
            self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            if not any(k in host.lower() for k in MITM_OK):
                log({'host': host, 'event': 'passthru'})
                return self.blind(host, port)
            cp, kp = leaf(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cp, kp)
            try: tls = ctx.wrap_socket(self.connection, server_side=True)
            except Exception as e:
                return log({'host': host, 'err': 'tls ' + str(e)[:70]})
            try:
                up = socket.create_connection((host, port), timeout=12)
                utls = ssl._create_unverified_context().wrap_socket(up, server_hostname=host)
            except Exception as e:
                return log({'host': host, 'err': 'up ' + str(e)[:70]})
            buf = b''
            import select
            try:
                while True:
                    r,_,_ = select.select([tls, utls], [], [], 30)
                    if not r: break
                    for s in r:
                        d = s.recv(65536)
                        if not d: return
                        if s is tls:
                            buf += d
                            if b'\r\n\r\n' in buf:
                                head, _, rest = buf.partition(b'\r\n\r\n')
                                first = head.split(b'\r\n')[0].decode('latin1')
                                pp = first.split(' ')
                                log({'host': host, 'path': pp[1][:180] if len(pp)>1 else '',
                                     'm': pp[0], 'req': first[:180]})
                                buf = rest
                        utls.sendall(d)
            except Exception:
                pass
            finally:
                for s in (tls, utls):
                    try: s.close()
                    except Exception: pass
        except Exception as e:
            try: log({'err': str(e)[:100]})
            except Exception: pass
    def blind(self, host, port):
        try: up = socket.create_connection((host, port), timeout=12)
        except Exception as e:
            return log({'host': host, 'err': 'connect ' + str(e)[:60]})
        import select
        try:
            while True:
                r,_,_ = select.select([self.connection, up], [], [], 30)
                if not r: break
                for s in r:
                    d = s.recv(65536)
                    if not d: return
                    (up if s is self.connection else self.connection).sendall(d)
        except Exception:
            pass
        finally:
            try: up.close()
            except Exception: pass
    def send(self, code, body, ct):
        self.wfile.write(b'HTTP/1.1 %d X\r\n' % code)
        self.wfile.write(b'Content-Type: ' + ct.encode() + b'\r\n')
        self.wfile.write(b'Content-Length: ' + str(len(body)).encode() + b'\r\nConnection: close\r\n\r\n')
        self.wfile.write(body)

class Srv(socketserver.ThreadingTCPServer):
    allow_reuse_address = True; daemon_threads = True

if __name__ == '__main__':
    ensure_ca()
    print('=== dfm-mini BUILD-20261211 port', PORT, 'host', ME, '===', flush=True)
    print('PAC -> http://%s:%d/proxy.pac' % (ME, PORT), flush=True)
    Srv(('0.0.0.0', PORT), H).serve_forever()
