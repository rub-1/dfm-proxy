"""Mini pure-python X.509 v3 + RSA (no deps). For MITM CA forge use only."""
import os, hashlib, hmac, base64, time

# ---------- DER ----------
def _len(n):
    if n < 0x80: return bytes([n])
    b = n.to_bytes((n.bit_length()+7)//8, 'big')
    return bytes([0x80 | len(b)]) + b
def tlv(tag, val): return bytes([tag]) + _len(len(val)) + val
def seq(*a): return tlv(0x30, b''.join(a))
def set_(*a): return tlv(0x31, b''.join(a))
def integer(n):
    if n == 0: return tlv(0x02, b'\x00')
    b = n.to_bytes((n.bit_length()+8)//8, 'big')
    return tlv(0x02, b)
def oid(s):
    p = [int(x) for x in s.split('.')]
    out = bytes([40*p[0] + p[1]])
    for v in p[2:]:
        st = [v & 0x7f]; v >>= 7
        while v: st.append((v & 0x7f) | 0x80); v >>= 7
        out += bytes(reversed(st))
    return tlv(0x06, out)
def bitstr(b, unused=0): return tlv(0x03, bytes([unused]) + b)
def octstr(b): return tlv(0x04, b)
def utf8(s): return tlv(0x0c, s.encode())
def ia5(s): return tlv(0x16, s.encode())
def utctime(t): return tlv(0x17, time.strftime('%y%m%d%H%M%SZ', time.gmtime(t)).encode())
def boolean(v): return tlv(0x01, b'\xff' if v else b'\x00')
def null(): return b'\x05\x00'
def ctx(n, val, cons=True): return tlv((0xa0 if cons else 0x80) | n, val)

# ---------- RSA ----------
def _is_prime(n, k=24):
    if n < 2: return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n % p == 0: return n == p
    d, s = n-1, 0
    while d % 2 == 0: d//=2; s+=1
    for _ in range(k):
        a = 2 + int.from_bytes(os.urandom(8),'big') % (n-3)
        x = pow(a, d, n)
        if x in (1, n-1): continue
        for _ in range(s-1):
            x = pow(x, 2, n)
            if x == n-1: break
        else: return False
    return True
def _prime(bits):
    while True:
        c = int.from_bytes(os.urandom(bits//8), 'big') | (1 << (bits-1)) | 1
        if _is_prime(c): return c
def gen_rsa(bits=2048, e=65537):
    while True:
        p, q = _prime(bits//2), _prime(bits//2)
        if p == q: continue
        phi = (p-1)*(q-1)
        if phi % e == 0: continue
        n = p*q
        if n.bit_length() != bits: continue
        return {'n': n, 'e': e, 'd': pow(e, -1, phi), 'p': p, 'q': q}
def rsa_sign(key, msg):
    h = hashlib.sha256(msg).digest()
    di = bytes.fromhex('3031300d060960864801650304020105000420') + h
    k = (key['n'].bit_length()+7)//8
    em = b'\x00\x01' + b'\xff'*(k-3-len(di)) + b'\x00' + di
    return pow(int.from_bytes(em,'big'), key['d'], key['n']).to_bytes(k,'big')

# ---------- X.509 ----------
SH256RSA = seq(oid('1.2.840.113549.1.1.11'), null())
RSAENC   = seq(oid('1.2.840.113549.1.1.1'), null())
def name(cn, org='null'):
    return seq(set_(seq(oid('2.5.4.3'), utf8(cn))), set_(seq(oid('2.5.4.10'), utf8(org))))
def spki(key):
    rsa = seq(integer(key['n']), integer(key['e']))
    return seq(RSAENC, bitstr(rsa))
def ext_basic_ca(is_ca):
    inner = seq(boolean(True)) if is_ca else seq()
    return seq(oid('2.5.29.19'), boolean(True), octstr(inner))
def ext_keyusage(bits):
    return seq(oid('2.5.29.15'), boolean(True), octstr(bitstr(bits)))
def ext_eku_server():
    return seq(oid('2.5.29.37'), octstr(seq(oid('1.3.6.1.5.5.7.3.1'))))
def ext_san(hosts):
    alts = b''.join(ctx(2, h.encode(), cons=False) for h in hosts)
    return seq(oid('2.5.29.17'), octstr(seq(alts)))
def ext_ski(key):
    rsa = seq(integer(key['n']), integer(key['e']))
    h = hashlib.sha1(rsa).digest()
    return seq(oid('2.5.29.14'), octstr(octstr(h)))
def ext_aki(issuer_key):
    rsa = seq(integer(issuer_key['n']), integer(issuer_key['e']))
    h = hashlib.sha1(rsa).digest()
    return seq(oid('2.5.29.35'), octstr(seq(ctx(0, h, cons=False))))

def cert(key, issuer_key, subject_cn, issuer_cn, serial=None, days=3650,
         is_ca=False, hosts=None):
    serial = serial or int.from_bytes(os.urandom(8),'big') >> 1
    exts = [ext_basic_ca(is_ca)]
    if is_ca:
        exts.append(ext_keyusage(b'\x06'))
    else:
        exts.append(ext_keyusage(b'\xa0'))
        exts.append(ext_eku_server())
        if hosts: exts.append(ext_san(hosts))
        exts.append(ext_aki(issuer_key))
    exts.append(ext_ski(key))
    now = time.time()
    tbs = seq(
        ctx(0, integer(2)),
        integer(serial),
        SH256RSA,
        name(issuer_cn),
        seq(utctime(now-86400), utctime(now+days*86400)),
        name(subject_cn),
        spki(key),
        ctx(3, seq(*exts)),
    )
    sig = rsa_sign(issuer_key, tbs)
    return seq(tbs, SH256RSA, bitstr(sig))

def pem(der, label='CERTIFICATE'):
    b = base64.b64encode(der).decode()
    body = '\n'.join(b[i:i+64] for i in range(0, len(b), 64))
    return f'-----BEGIN {label}-----\n{body}\n-----END {label}-----\n'
def pem_key(key):
    rsa = seq(integer(0), integer(key['n']), integer(key['e']), integer(key['d']),
              integer(key['p']), integer(key['q']),
              integer(key['d'] % (key['p']-1)), integer(key['d'] % (key['q']-1)),
              integer(pow(key['q'], -1, key['p'])))
    der = seq(integer(0), RSAENC, octstr(rsa))
    b = base64.b64encode(der).decode()
    body = '\n'.join(b[i:i+64] for i in range(0, len(b), 64))
    return f'-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n'
