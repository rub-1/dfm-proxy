import socket, hashlib

PORT = 8891
OUT = '/opt/dfm/patch.zip'

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', PORT))
s.listen(1)
print('WAIT listening on %d' % PORT, flush=True)
c, addr = s.accept()
print('CONN from', addr, flush=True)
h = hashlib.sha256()
f = open(OUT, 'wb')
n = 0
try:
    while True:
        d = c.recv(65536)
        if not d:
            break
        f.write(d)
        h.update(d)
        n += len(d)
finally:
    f.close()
    c.close()
    s.close()
print('GOT', n, flush=True)
print('SHA256', h.hexdigest(), flush=True)
