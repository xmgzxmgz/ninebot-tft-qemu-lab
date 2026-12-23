#!/usr/bin/env python3
"""Minimal VCU/vehicle-bus responder for the QEMU bes2003-tft machine.

Re-implements the subset of huajiaoshu520/Ninebotqemu-iOS App/VirtualBus.swift
needed to let the AP firmware power on and publish ride/telemetry topics:
handshake (0x84), topic subscriptions (0xfd) and periodic 0xfe topic publishes.

Usage: vcu_sim.py [port]      (listens on 127.0.0.1:port, default 4602)
"""
import os
import socket
import struct
import sys
import time

GEAR = {"E": 0, "A": 3, "D": 7, "S": 8, "C": 1, "F": 2, "X1": 4, "X2": 5}
REQUIRED = {
    0: [(0x7E765289, 16), (0x7FF07632, 1), (0xCED8CD19, 4)],
    1: [(0x72DD56EA, 2), (0x42416F9F, 1)],
    2: [(0xA4F6D064, 8), (0xAC440AC5, 16), (0xDDAA7A89, 32), (0x179E08BC, 24),
        (0xCF64F87E, 16), (0x1B019A97, 16)],
}


def checksum(data: bytes) -> int:
    return (~sum(data)) & 0xFFFF


def le16(n: int) -> bytes:
    return struct.pack("<H", n & 0xFFFF)


class Vcu:
    def __init__(self, sock: socket.socket):
        self.s = sock
        self.buf = b""
        self.fields = {}       # topic id -> [(code, width)]
        self.published = {}    # topic id -> bytes
        self.powered = False
        self.power_due = None
        self.start_at = None
        self.boot_refresh = []
        self.next_replay = 1e18
        self.speed = 0.0
        self.watts = 0
        self.gear_code = GEAR["A"]
        self.soc = 85
        self.range_tenths = 740
        self.distance_m = 16011000
        self.air_temp = 24
        self.clock = 0
        self.next_clock = 0
        self.speed_sent = None
        self.gear_sent = None
        self.temp_sent = None
        self.clock_sent = None

    def send(self, cmd: int, index: int, body: bytes, source: int = 1):
        data = bytes([len(body), source, 0x23, cmd, index]) + body
        ck = le16(checksum(data))
        try:
            self.s.sendall(b"\x5a\xa5" + data + ck)
        except OSError:
            pass

    def update_clock(self, now):
        t = time.localtime()
        self.clock = (t.tm_hour << 16) | (t.tm_min << 8) | t.tm_sec
        self.next_clock = now + 60
        self.published.pop(2, None)

    def subscribe(self, body: bytes, now):
        if len(body) < 2 or (len(body) - 2) % 5 != 0:
            return
        tid = body[0]
        self.send(5, 0xFD, bytes([tid, 0]))
        if tid >= 4:
            return
        layout = []
        total = 0
        for i in range(2, len(body), 5):
            code = struct.unpack_from("<I", body, i)[0]
            width = body[i + 4]
            if width == 0:
                return
            total += width
            layout.append((code, width))
        if total > 254 * 8:
            return
        self.published.pop(tid, None)
        self.fields.pop(tid, None)
        req = REQUIRED.get(tid)
        if req and all(f in layout for f in req):
            self.fields[tid] = layout
            print(f"[vcu] subscribed topic {tid}: {len(layout)} fields", flush=True)
        elif tid == 3:
            print(f"[vcu] topic 3 (tires) layout: {len(layout)} fields (skipped)", flush=True)

    def parse_input(self, now):
        while len(self.buf) >= 9:
            p = 0
            if self.buf[p] != 0x5A or self.buf[p + 1] != 0xA5:
                self.buf = self.buf[1:]
                continue
            end = p + 9 + self.buf[p + 2]
            if end > len(self.buf):
                break
            body_end = end - 2
            ck = self.buf[end - 2] | (self.buf[end - 1] << 8)
            if ck != checksum(self.buf[p + 2:body_end]):
                self.buf = self.buf[p + 2:]
                continue
            frame = self.buf[p:end]
            self.buf = self.buf[end:]
            if frame[3] != 0x23 or frame[4] != 1:
                continue
            cmd, idx = frame[5], frame[6]
            body = frame[7:-2]
            if cmd == 2 and idx == 0x84 and body == b"\x01\x00":
                self.send(5, 0, b"\x84")
                if not self.powered and self.power_due is None:
                    self.power_due = now + 0.035
            elif cmd == 0x91 and idx == 0x84 and body == b"\x02":
                self.send(0x94, 0x84, b"\x01\x00")
            elif cmd == 1 and idx == 0xFC:
                self.send(4, 0xFC, b"\x00\x00")
            elif cmd == 2 and idx == 0xFD:
                self.subscribe(body, now)

    def publish_topic(self, tid: int, values: dict) -> bool:
        layout = self.fields.get(tid)
        if not layout:
            return False
        n = sum(w for _, w in layout)
        out = bytearray(1 + (n + 7) // 8)
        out[0] = tid
        offset = 0
        for code, width in layout:
            v = values.get(code, 0)
            if v:
                for bit in range(min(64, width)):
                    if (v >> bit) & 1:
                        b = offset + bit
                        out[1 + b // 8] |= 1 << (b % 8)
            offset += width
        out = bytes(out)
        if self.published.get(tid) == out:
            return False
        if tid == 0 and self.gear_sent != self.gear_code:
            self.send(3, 0x1E, b"\xff\x7f")
            self.gear_sent = self.gear_code
        self.send(3, 0xFE, out)
        self.published[tid] = out
        return True

    def tick(self, now):
        if self.power_due is not None and now >= self.power_due:
            self.send(2, 0x25, b"\x01\x00")
            self.power_due = None
            self.powered = True
            self.start_at = now + 0.4
            self.boot_refresh = [now + 2.5, now + 8.7, now + 18.7]
            self.next_replay = now + 4
            self.update_clock(now)
            print("[vcu] power on", flush=True)
        if not self.powered:
            return
        if now >= self.next_clock:
            self.update_clock(now)
        if now >= self.start_at:
            if self.boot_refresh and now >= self.boot_refresh[0]:
                self.boot_refresh.pop(0)
                self.published.clear()
                self.temp_sent = None
                self.speed_sent = None
                self.update_clock(now)
            self.publish(now)

    def publish(self, now):
        needs_speed = int(round(self.speed * 10))
        if self.speed_sent != needs_speed:
            self.send(3, 0x6C, le16(needs_speed))
            self.speed_sent = needs_speed
        if self.temp_sent != self.air_temp:
            self.send(0x67, 0, bytes([1, 2, 2, 1, 1, 3, 1, (self.air_temp + 50) & 0xFF]), source=9)
            self.temp_sent = self.air_temp
        if now >= self.next_replay:
            self.published.pop(3, None)
            self.next_replay = now + 4
        reading_sent = self.publish_topic(2, {
            0xA4F6D064: self.soc, 0xAC440AC5: self.range_tenths, 0xDDAA7A89: self.distance_m,
            0x179E08BC: self.clock, 0xCF64F87E: 2600, 0x1B019A97: 1300,
        })
        if reading_sent:
            return
        if self.publish_topic(1, {0x72DD56EA: 2, 0x42416F9F: 1}):
            return
        ride = {
            0x17B28D98: 0, 0x08890246: 0, 0x1710F8B1: 0, 0xE24A9D84: 0,
            0xB99B3395: 1,  # patch15 virtual READY
            0x7E765289: self.watts, 0x7FF07632: 0, 0xCED8CD19: self.gear_code,
            0x6FE56C44: needs_speed, 0x8CED06AD: needs_speed,
            0xDC08E820: 100, 0x6618C2BC: 0,
        }
        if self.publish_topic(0, ride):
            self.published.pop(3, None)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 4602
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)
    print(f"[vcu] listening on 127.0.0.1:{port}", flush=True)
    conn, _ = srv.accept()
    conn.setblocking(False)
    print("[vcu] QEMU connected", flush=True)
    vcu = Vcu(conn)
    last = time.monotonic()
    while True:
        now = time.monotonic()
        try:
            data = conn.recv(8192)
            if not data:
                break
            vcu.buf += data
            vcu.parse_input(now)
        except BlockingIOError:
            pass
        except OSError:
            break
        vcu.tick(now)
        try:
            if os.path.exists('/tmp/vcu_keys'):
                lines = open('/tmp/vcu_keys').read().split()
                os.remove('/tmp/vcu_keys')
                for w in lines:
                    word = int(w)
                    vcu.send(3, 0x61, le16(word))
                    time.sleep(0.08)
                    vcu.send(3, 0x61, b'\x00\x00')
                    time.sleep(0.08)
        except Exception:
            pass
        time.sleep(0.005)


if __name__ == "__main__":
    main()
