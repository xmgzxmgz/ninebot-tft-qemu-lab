#!/bin/zsh
cd "$(dirname "$0")"
pkill -f qemu-system-arm 2>/dev/null; pkill -f vcu_sim.py 2>/dev/null; pkill -f wifi_station.py 2>/dev/null
sleep 1
rm -f /tmp/console.log /tmp/qemu_run.log /tmp/qmp.sock /tmp/vcu.log /tmp/sta.log /tmp/screen.ppm
python3 vcu_sim.py 4602 > /tmp/vcu.log 2>&1 &
sleep 0.5
../qemu-ninebot/build/qemu-system-arm -accel tcg,thread=multi \
  -M bes2003-tft,flash0=/tmp/flash0.bin,flash1=/tmp/flash1.bin,pacer=on,wifi-chardev=wifi,wifi-netdev=wlan \
  -chardev socket,id=wifi,host=127.0.0.1,port=4605,server=on,wait=off \
  -netdev socket,id=wlan,udp=127.0.0.1:4700,localaddr=127.0.0.1:4701 \
  -display none -monitor unix:/tmp/qmp.sock,server=on,wait=off \
  -serial file:/tmp/console.log -serial null -serial tcp:127.0.0.1:4602 -serial null > /tmp/qemu_run.log 2>&1 &
QPID=$!
sleep 2
python3 wifi_station.py 4605 "DIRECT-09hJbMvtw" "68379520" > /tmp/sta.log 2>&1 &
SPID=$!
for i in $(seq 1 60); do
  if grep -q "LINK UP reported" /tmp/sta.log 2>/dev/null; then echo "linked after ${i}s"; break; fi
  if ! kill -0 $QPID 2>/dev/null; then echo "QEMU died at ${i}s"; break; fi
  sleep 1
done
sleep 8
echo "=== sta"; grep -a "LINK UP\|media\|RX UDP" /tmp/sta.log | head -12
echo "=== console navi/rtp"; grep -an "rtp\|rtcp\|navi\|frame type\|first packet\|udp recv\|decoder\|投屏" /tmp/console.log | tail -15 | cut -c1-220
echo "=== qemu"; tail -1 /tmp/qemu_run.log | cut -c1-220
python3 - <<'PY'
import socket, time
s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect('/tmp/qmp.sock'); time.sleep(0.3); s.recv(4096)
    s.sendall(b'screendump /tmp/screen.ppm\n'); time.sleep(1.5)
    try: s.recv(4096)
    except Exception: pass
    s.close(); print("screendump ok")
except Exception as e: print("screendump fail", e)
PY
pkill -f qemu-system-arm 2>/dev/null; pkill -f vcu_sim.py 2>/dev/null; pkill -f wifi_station.py 2>/dev/null
