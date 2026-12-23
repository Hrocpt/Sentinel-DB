import os, socket, ssl, sys

host, port, ca, user = sys.argv[1:5]
ctx = ssl.create_default_context(cafile=ca)
sock = ctx.wrap_socket(socket.create_connection((host, int(port)), 10), server_hostname=host)
rd = sock.makefile("rb")

def reply():
    h = rd.readline().decode().rstrip("\r\n")
    if not h:
        sys.exit("mất kết nối")
    if h[0] == "$":
        n = int(h[1:])
        return "(nil)" if n < 0 else rd.read(n + 2)[:-2].decode()
    if h[0] == "*":
        return "\n".join(reply() for _ in range(int(h[1:])))
    return h

def send(args):
    parts = [a.encode() for a in args]
    sock.sendall(b"*%d\r\n" % len(parts) + b"".join(b"$%d\r\n%s\r\n" % (len(p), p) for p in parts))
    return reply()

r = send(["AUTH", user, os.environ["SENTINEL_LOGIN_PASSWORD"]])
if r != "+OK":
    sys.exit(r)
for line in sys.stdin:
    if line.split():
        print(send(line.split()))
