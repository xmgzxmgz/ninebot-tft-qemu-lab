import socket, time, subprocess, hashlib, os
def qmp(cmd):
    s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2)
    s.connect('/tmp/qmp.sock'); time.sleep(0.08)
    try: s.recv(4096)
    except Exception: pass
    s.sendall(cmd.encode()); time.sleep(0.35)
    try: s.recv(8192)
    except Exception: pass
    s.close()
def shot_md5():
    qmp('screendump /tmp/kb.ppm\n')
    subprocess.run(['sips','-s','format','png','/tmp/kb.ppm','--out','/tmp/kb.png'], capture_output=True)
    return hashlib.md5(open('/tmp/kb.png','rb').read()).hexdigest()[:8]
base=shot_md5(); print("base",base,flush=True)
vals=list(range(1,257))+[512,1024,2048,4096]
changed=[]
for k in vals:
    open('/tmp/vcu_keys','w').write(str(k))
    time.sleep(0.55)
    h=shot_md5()
    if h!=base:
        changed.append((k,h))
        print("KEY",k,h,flush=True)
        subprocess.run(['cp','/tmp/kb.png',f'/tmp/key_{k}.png'])
        # try to return to base by pressing same key again? skip
print("changed:",changed)
