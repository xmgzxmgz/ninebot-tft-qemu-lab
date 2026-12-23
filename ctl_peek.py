#!/usr/bin/env python3
"""Peek guest memory via QEMU ctl-chardev: ctl_peek.py <port> <hexaddr> <bytes>"""
import socket, sys, time

def connect(port):
    s=socket.socket(); s.settimeout(3)
    for _ in range(80):
        try: s.connect(('127.0.0.1',port)); return s
        except OSError: time.sleep(0.1)
    raise SystemExit("ctl connect failed")

def main():
    port=int(sys.argv[1]); addr=int(sys.argv[2],16); length=int(sys.argv[3])
    s=connect(port)
    buf=b''; out=bytearray(); cur=addr; end=addr+length
    while cur < end:
        words=min(16, (end-cur+3)//4)
        s.sendall(("peek %x %d\n"%(cur,words)).encode())
        line=None; t0=time.time()
        while time.time()-t0 < 5:
            while b'\n' in buf:
                l,_,buf=buf.partition(b'\n')
                l=l.decode(errors='ignore').strip()
                if l.startswith('peek '):
                    line=l; break
            if line: break
            try:
                d=s.recv(8192)
                if not d: break
                buf+=d
            except socket.timeout:
                pass
        if not line:
            print("timeout at %x"%cur, file=sys.stderr); break
        parts=line.split()
        for w in parts[2:]:
            out += int(w,16).to_bytes(4,'little')
        cur += words*4
    sys.stdout.buffer.write(out)

main()
