#!/bin/zsh
cd "$(dirname "$0")"
./start_bg.sh >/dev/null
./shot.sh; cp /tmp/shot.png /tmp/shot_0.png
for k in 5 5 6 3 2 1 64 1024; do
  echo $k > /tmp/vcu_keys; sleep 1.2
  ./shot.sh; cp /tmp/shot.png /tmp/shot_k$k.png
done
pkill -f qemu-system-arm 2>/dev/null; pkill -f vcu_sim.py 2>/dev/null; pkill -f wifi_station.py 2>/dev/null
