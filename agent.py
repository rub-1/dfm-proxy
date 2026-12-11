import socket, subprocess, threading, os, sys, time

PORT = int(os.environ.get('AGENT_PORT', '8892'))
TOKEN = b'dfm-9f3c1a7b'


def readn(c, n):
    buf = b''
    while len(buf) < n:
        d = c.recv(n - len(buf))
        if not d:
            raise EOFError
        buf += d
    return buf


def handle(c):
    try:
        while True:
            op = readn(c, 1)
            if op == b'C':
                n = int.from_bytes(readn(c, 4), 'big')
                payload = readn(c, n)
                tok, _, cmd = payload.partition(b'\n')
                if tok != TOKEN:
                    c.sendall(b'BADTOKEN')
                    return
                try:
                    p = subprocess.run(cmd.decode('utf-8', 'replace'), shell=True,
                                       capture_output=True, timeout=900)
                    out = (p.stdout or b'') + (p.stderr or b'')
                except Exception as e:
                    out = ('ERR ' + str(e)).encode()
                c.sendall(len(out).to_bytes(4, 'big') + out)
            elif op == b'P':
                pl = int.from_bytes(readn(c, 2), 'big')
                dl = int.from_bytes(readn(c, 8), 'big')
                path = readn(c, pl).decode()
                tok = readn(c, len(TOKEN))
                if tok != TOKEN:
                    c.sendall(b'BADTOKEN')
                    return
                data = readn(c, dl) if dl else b''
                open(path, 'wb').write(data)
                c.sendall(b'OK%d' % len(data))
            else:
                c.sendall(b'BADOP')
                return
    except Exception:
        pass
    finally:
        try:
            c.close()
        except Exception:
            pass


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', PORT))
    s.listen(8)
    print('AGENT READY %d' % PORT, flush=True)
    while True:
        c, a = s.accept()
        print('CONN', a, flush=True)
        threading.Thread(target=handle, args=(c,), daemon=True).start()


main()
