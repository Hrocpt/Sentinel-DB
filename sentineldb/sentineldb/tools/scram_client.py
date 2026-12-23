#!/usr/bin/env python3
"""Đăng nhập SCRAM-SHA-256 rồi gửi từng dòng lệnh đọc từ stdin.
Dùng: SENTINEL_LOGIN_PASSWORD=... python3 scram_client.py <tên> [cổng] [cert.pem]"""
import base64, getpass, hashlib, hmac, os, secrets, shlex, socket, ssl, sys

name = sys.argv[1]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 6380
ca = sys.argv[3] if len(sys.argv) > 3 else "data/tls/cert.pem"
password = os.environ.get("SENTINEL_LOGIN_PASSWORD") or getpass.getpass()
ctx = ssl.create_default_context(cafile=ca)
sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 10), server_hostname="127.0.0.1")
reader = sock.makefile("rb")

def reply():
    head = reader.readline().decode().rstrip("\r\n")
    if head.startswith("$"):
        n = int(head[1:])
        return None if n < 0 else reader.read(n + 2)[:-2].decode()
    if head.startswith("*"):
        return [reply() for _ in range(int(head[1:]))]
    return head

def send(*args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        b = a.encode()
        out += b"$%d\r\n%s\r\n" % (len(b), b)
    sock.sendall(out)
    return reply()

mac = lambda k, m: hmac.new(k, m.encode(), hashlib.sha256).digest()
b64 = lambda b: base64.b64encode(b).decode()
nonce = secrets.token_urlsafe(18)
bare = f"n={name},r={nonce}"
first = send("AUTH.SCRAM", "n,," + bare)
if not first.startswith("r=" + nonce):
    sys.exit(f"đăng nhập thất bại: {first}")
f = dict(x.split("=", 1) for x in first.split(","))
salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(f["s"]), int(f["i"]))
final = f"c=biws,r={f['r']}"
auth = f"{bare},{first},{final}"
key = mac(salted, "Client Key")
sig = mac(hashlib.sha256(key).digest(), auth)
answer = send("AUTH.SCRAM.FINAL", final + ",p=" + b64(bytes(a ^ b for a, b in zip(key, sig))))
if answer != "v=" + b64(mac(mac(salted, "Server Key"), auth)):
    sys.exit(f"đăng nhập thất bại: {answer}")
print("OK")
for line in sys.stdin:
    if line.strip():
        print(send(*shlex.split(line)))
