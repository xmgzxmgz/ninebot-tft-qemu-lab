import socket, time, subprocess, hashlib, sys
def qmp(cmd):
    s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(3)
    s.connect('/tmp/qmp.sock'); time.sleep(0.15)
    try: s.recv(4096)
    except Exception: pass
    s.sendall(cmd.encode()); time.sleep(0.8)
    try: s.recv(8192)
    except Exception: pass
    s.close()
def shot(name):
    qmp('screendump /tmp/kt.ppm\n')
    subprocess.run(['sips','-s','format','png','/tmp/kt.ppm','--out',name], capture_output=True)
    return hashlib.md5(open(name,'rb').read()).hexdigest()[:8]
base=shot('/tmp/kt_0.png')
print("base", base)
for k in sys.argv[1:]:
    open('/tmp/vcu_keys','w').write(k)
    time.sleep(1.3)
    h=shot(f'/tmp/kt_{k}.png')
    print("key", k, h, "CHANGED" if h!=base else "same")
