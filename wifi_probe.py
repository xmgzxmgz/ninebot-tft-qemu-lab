#!/usr/bin/env python3
"""Connect to QEMU wifi-chardev and log frames/WSM commands (first pass)."""
import socket, struct, sys, time, binascii

def recv_frames(sock, buf):
    out = []
    while True:
        i = buf.find(b'\xa6')
        if i < 0:
            buf = b''; break
        if i: buf = buf[i:]
        if len(buf) < 4: break
        typ = buf[1]; ln = buf[2] | (buf[3] << 8)
        if ln > 4000: buf = buf[1:]; continue
        if len(buf) < 4 + ln: break
        out.append((typ, buf[4:4+ln])); buf = buf[4+ln:]
    return out, buf

port = int(sys.argv[1]) if len(sys.argv) > 1 else 4605
s = socket.socket(); s.settimeout(0.2)
for _ in range(50):
    try:
        s.connect(('127.0.0.1', port)); break
    except OSError:
        time.sleep(0.2)
buf = b''; t0 = time.time(); n = 0
while time.time() - t0 < 26:
    try:
        d = s.recv(65536)
        if not d: break
        buf += d
    except socket.timeout:
        pass
    frames, buf = recv_frames(s, buf)
    for typ, p in frames:
        n += 1
        if n > 400: continue
        if typ == 2:
            if len(p) >= 1 and p[0:1] == b'R':
                print(f"[{time.time()-t0:5.2f}] WSM RESET", flush=True)
            else:
                ident = p[1] | (p[2] << 8); cmd = ident & 0x3F; pl = p[3:]
                print(f"[{time.time()-t0:5.2f}] WSM cmd=0x{cmd:02x} ident=0x{ident:04x} len={len(pl)} data={pl[:40].hex()}", flush=True)
        elif typ == 1:
            if len(p) > 4:
                f = p[4:]
                fc = f[0] | (f[1] << 8)
                print(f"[{time.time()-t0:5.2f}] 80211 if={p[0]} q={p[1]} flags={p[2]} len={len(f)} fc=0x{fc:04x} {f[:36].hex()}", flush=True)
        else:
            print(f"[{time.time()-t0:5.2f}] type={typ} len={len(p)}", flush=True)
print("total frames", n, flush=True)
