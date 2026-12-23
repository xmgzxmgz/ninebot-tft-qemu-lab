#!/bin/zsh
python3 - <<'PY'
import socket, time
s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect('/tmp/qmp.sock'); time.sleep(0.2); s.recv(4096)
s.sendall(b'screendump /tmp/shot.ppm\n'); time.sleep(1.2)
try: s.recv(4096)
except Exception: pass
s.close()
PY
sips -s format png /tmp/shot.ppm --out /tmp/shot.png >/dev/null 2>&1
