#!/bin/zsh
cd "$(dirname "$0")"
for attempt in 1 2 3 4; do
  pkill -f qemu-system-arm 2>/dev/null; pkill -f vcu_sim.py 2>/dev/null; pkill -f wifi_station.py 2>/dev/null
  sleep 1; rm -f /tmp/console.log /tmp/qemu_run.log /tmp/qmp.sock /tmp/vcu.log /tmp/sta.log /tmp/vcu_keys
  python3 vcu_sim.py 4602 > /tmp/vcu.log 2>&1 &
  sleep 0.5
  ../qemu-ninebot/build/qemu-system-arm -accel tcg,thread=multi -M bes2003-tft,flash0=/tmp/flash0.bin,flash1=/tmp/flash1.bin,pacer=on,wifi-chardev=wifi,wifi-netdev=wlan -chardev socket,id=wifi,host=127.0.0.1,port=4605,server=on,wait=off -netdev socket,id=wlan,udp=127.0.0.1:4700,localaddr=127.0.0.1:4701 -display none -monitor unix:/tmp/qmp.sock,server=on,wait=off -serial file:/tmp/console.log -serial null -serial tcp:127.0.0.1:4602 -serial null > /tmp/qemu_run.log 2>&1 &
  QPID=$!
  sleep 2
  python3 wifi_station.py 4605 "DIRECT-09hJbMvtw" "68379520" > /tmp/sta.log 2>&1 &
  linked=0
  for i in $(seq 1 35); do
    grep -q "LINK UP reported" /tmp/sta.log 2>/dev/null && { linked=1; break; }
    kill -0 $QPID 2>/dev/null || break
    sleep 1
  done
  if [ $linked = 1 ] && [ -S /tmp/qmp.sock ]; then
    echo "attempt $attempt linked"
    sleep 2
    python3 - <<'PY'
import socket, time, subprocess, os
def shot(name):
    s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(3)
    try:
        s.connect('/tmp/qmp.sock'); time.sleep(0.2)
        try: s.recv(4096)
        except Exception: pass
        s.sendall(b'screendump /tmp/shot.ppm\n'); time.sleep(1.0)
        try: s.recv(4096)
        except Exception: pass
        s.close()
        subprocess.run(['sips','-s','format','png','/tmp/shot.ppm','--out',name], capture_output=True)
        print("shot", name)
    except Exception as e:
        print("shot fail", e)
shot('/tmp/ui_0.png')
for k in ['5','5','6','3','2','1','64','1024']:
    open('/tmp/vcu_keys','w').write(k)
    time.sleep(1.2)
    shot(f'/tmp/ui_{k}.png')
PY
    break
  else
    echo "attempt $attempt failed (linked=$linked)"
    tail -2 /tmp/qemu_run.log | cut -c1-120
  fi
done
pkill -f qemu-system-arm 2>/dev/null; pkill -f vcu_sim.py 2>/dev/null; pkill -f wifi_station.py 2>/dev/null
