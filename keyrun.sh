#!/bin/zsh
cd "$(dirname "$0")"
pkill -f qemu-system-arm 2>/dev/null; pkill -f vcu_sim.py 2>/dev/null; pkill -f wifi_station.py 2>/dev/null
sleep 1; rm -f /tmp/console.log /tmp/qemu_run.log /tmp/qmp.sock /tmp/vcu.log /tmp/sta.log /tmp/vcu_keys
python3 vcu_sim.py 4602 > /tmp/vcu.log 2>&1 &
sleep 0.5
../qemu-ninebot/build/qemu-system-arm -accel tcg,thread=multi -M bes2003-tft,flash0=/tmp/flash0.bin,flash1=/tmp/flash1.bin,pacer=on,wifi-chardev=wifi,wifi-netdev=wlan -chardev socket,id=wifi,host=127.0.0.1,port=4605,server=on,wait=off -netdev socket,id=wlan,udp=127.0.0.1:4700,localaddr=127.0.0.1:4701 -display none -monitor unix:/tmp/qmp.sock,server=on,wait=off -serial file:/tmp/console.log -serial null -serial tcp:127.0.0.1:4602 -serial null > /tmp/qemu_run.log 2>&1 &
sleep 2
python3 wifi_station.py 4605 "DIRECT-09hJbMvtw" "68379520" > /tmp/sta.log 2>&1 &
for i in $(seq 1 40); do grep -q "LINK UP reported" /tmp/sta.log 2>/dev/null && break; sleep 1; done
sleep 2
python3 keytest.py "$@"
pkill -f qemu-system-arm 2>/dev/null; pkill -f vcu_sim.py 2>/dev/null; pkill -f wifi_station.py 2>/dev/null
