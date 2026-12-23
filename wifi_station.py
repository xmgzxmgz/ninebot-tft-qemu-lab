#!/usr/bin/env python3
"""Wi-Fi station model for QEMU bes2003-tft wifi-chardev (WPA2-PSK handshake).

Connects to QEMU's wifi-chardev (A6-framed), learns SSID/password from the
firmware's WSM commands / log, associates with the P2P GO (open auth + assoc),
performs the WPA2 4-way handshake (EAPOL-Key + AES-CMAC MIC) and finally
reports link-up (type 3) so QEMU bridges the wifi-netdev data plane.

Usage: wifi_station.py <chardev_port> <ssid> <password>
"""
import hashlib
import hmac
import socket
import struct
import sys
import threading
import time

# ------------------------- AES-128 (pure python) ---------------------------
SBOX = [
0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16]
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _expand_key(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _add_round_key(s, w, rnd):
    for c in range(4):
        for r in range(4):
            s[r][c] ^= w[rnd * 4 + c][r]


def _shift_rows(s):
    for r in range(1, 4):
        s[r] = s[r][r:] + s[r][:r]


def _mix_columns(s):
    for c in range(4):
        a = [s[r][c] for r in range(4)]
        s[0][c] = _xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
        s[1][c] = a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3]
        s[2][c] = a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3])
        s[3][c] = (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3])


def aes_encrypt_block(key, block):
    w = _expand_key(key)
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_round_key(s, w, 0)
    for rnd in range(1, 10):
        s = [[SBOX[b] for b in row] for row in s]
        _shift_rows(s)
        _mix_columns(s)
        _add_round_key(s, w, rnd)
    s = [[SBOX[b] for b in row] for row in s]
    _shift_rows(s)
    _add_round_key(s, w, 10)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def _gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def aes_decrypt_block(key, block):
    w = _expand_key(key)
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]
    _add_round_key(s, w, 10)
    for rnd in range(9, 0, -1):
        for r in range(1, 4):
            s[r] = s[r][-r:] + s[r][:-r]
        s = [[SBOX.index(b) for b in row] for row in s]
        _add_round_key(s, w, rnd)
        for c in range(4):
            a = [s[r][c] for r in range(4)]
            s[0][c] = _gf_mul(a[0], 14) ^ _gf_mul(a[1], 11) ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9)
            s[1][c] = _gf_mul(a[0], 9) ^ _gf_mul(a[1], 14) ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13)
            s[2][c] = _gf_mul(a[0], 13) ^ _gf_mul(a[1], 9) ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11)
            s[3][c] = _gf_mul(a[0], 11) ^ _gf_mul(a[1], 13) ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14)
    for r in range(1, 4):
        s[r] = s[r][-r:] + s[r][:-r]
    s = [[SBOX.index(b) for b in row] for row in s]
    _add_round_key(s, w, 0)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def aes_cmac(key, msg):
    L = int.from_bytes(aes_encrypt_block(key, b"\x00" * 16), "big")
    MASK = (1 << 128) - 1
    K1i = ((L << 1) & MASK) ^ (0x87 if L >> 127 else 0)
    K2i = ((K1i << 1) & MASK) ^ (0x87 if K1i >> 127 else 0)
    K1 = K1i.to_bytes(16, "big")
    K2 = K2i.to_bytes(16, "big")
    n = (len(msg) + 15) // 16
    if n == 0:
        n, last = 1, True
    else:
        last = (len(msg) % 16) == 0
    blocks = [msg[i * 16:(i + 1) * 16] for i in range(n)]
    if last:
        b = blocks[-1]
        if len(b) < 16:
            b = b + b"\x00" * (16 - len(b))
        blocks[-1] = bytes(a ^ b for a, b in zip(b, K1))
    else:
        padded = blocks[-1] + b"\x80" + b"\x00" * (15 - len(blocks[-1]))
        blocks[-1] = bytes(a ^ b for a, b in zip(padded, K2))
    x = b"\x00" * 16
    for blk in blocks:
        x = aes_encrypt_block(key, bytes(a ^ b for a, b in zip(x, blk)))
    return x


def aes_key_unwrap(kek, wrapped):
    n = (len(wrapped) // 8) - 1
    if n <= 0:
        return b""
    A = wrapped[:8]
    R = [wrapped[8 * i:8 * (i + 1)] for i in range(1, n + 1)]
    for j in range(5, -1, -1):
        for i in range(n, 0, -1):
            t = n * j + i
            A_enc = struct.pack(">Q", struct.unpack(">Q", A)[0] ^ t)
            B = aes_decrypt_block(kek, A_enc + R[i - 1])
            A = B[:8]
            R[i - 1] = B[8:]
    if A != struct.pack(">Q", 0xA6A6A6A6A6A6A6A6):
        return None
    return b"".join(R)


# ------------------------- WPA2 helpers ------------------------------------
def pmk_from_passphrase(ssid: bytes, password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password.encode(), ssid, 4096, 32)


def prf512(pmk, ap_mac, sta_mac, anonce, snonce):
    def prf(data):
        out = b""
        i = 0
        while len(out) < 64:
            out += hmac.new(pmk, data + bytes([i]), hashlib.sha1).digest()
            i += 1
        return out[:64]
    b = min(ap_mac, sta_mac) + max(ap_mac, sta_mac) + min(anonce, snonce) + max(anonce, snonce)
    return prf(b"Pairwise key expansion\x00" + b)


def parse_eapol(frame):
    """Return (eapol_bytes, key_info, replay, nonce, key_data) or None."""
    if len(frame) < 24 + 8 + 4:
        return None
    hl = 24
    if frame[0] & 0x80:  # QoS
        hl += 2
    if frame[1] & 0x40:  # protected: still 8-byte CCMP hdr
        hl += 8
    llc = frame[hl:hl + 8]
    if llc[:6] != b"\xaa\xaa\x03\x00\x00\x00" or llc[6:8] != b"\x88\x8e":
        return None
    eapol = frame[hl + 8:]
    if len(eapol) < 4 or eapol[1] != 3:
        return None
    elen = struct.unpack(">H", eapol[2:4])[0]
    eapol = eapol[:4 + elen]
    if len(eapol) < 4 + 95:
        return None
    body = eapol[4:]
    key_info = struct.unpack(">H", body[1:3])[0]
    replay = body[5:13]
    nonce = body[13:45]
    key_data_len = struct.unpack(">H", body[93:95])[0]
    key_data = body[95:95 + key_data_len]
    return eapol, key_info, replay, nonce, key_data


def build_eapol_key(key_info, replay, nonce, key_data, kck=None, mic_zero=True):
    body = bytearray(95 + len(key_data))
    body[0] = 2  # RSN descriptor
    struct.pack_into(">H", body, 1, key_info)
    struct.pack_into(">H", body, 3, 16)  # key length
    body[5:13] = replay
    body[13:45] = nonce
    body[45:61] = b"\x00" * 16  # key IV
    body[61:69] = b"\x00" * 8   # key RSC
    body[69:77] = b"\x00" * 8   # key ID / reserved
    # MIC at 77..93 zero for now
    struct.pack_into(">H", body, 93, len(key_data))
    body[95:] = key_data
    eapol = struct.pack(">BBH", 2, 3, len(body)) + bytes(body)
    if kck is not None:
        # key descriptor version 2 -> HMAC-SHA1-128 (hostapd WPA_KEY_INFO_TYPE_HMAC_SHA1_AES)
        mic = hmac.new(kck, eapol, hashlib.sha1).digest()[:16]
        eapol = eapol[:81] + mic + eapol[97:]
    return eapol


RSN_IE = bytes.fromhex("30140100000fac040100000fac040100000fac020000")


# ------------------------- 802.11 frames -----------------------------------
def mcast(mac):
    return mac[0] & 1


def build_auth(bssid, sta, seq=1):
    hdr = struct.pack("<HH", 0x00B0, 0) + bssid + sta + bssid + struct.pack("<H", 0)
    return hdr + struct.pack("<HHH", 0, seq, 0)


def build_assoc_req(bssid, sta, ssid):
    cap = 0x0431
    body = struct.pack("<HH", cap, 10)
    body += bytes([0, len(ssid)]) + ssid
    body += bytes([1, 8]) + bytes.fromhex("82848b960c121824")
    body += bytes([50, 4]) + bytes.fromhex("3048606c")
    body += RSN_IE
    hdr = struct.pack("<HH", 0x0000, 0) + bssid + sta + bssid + struct.pack("<H", 0x0010)
    return hdr + body


def build_data(bssid, sta, payload, to_ds=True, seq=1):
    if to_ds:
        fc = 0x0108
        addr1, addr2, addr3 = bssid, sta, bssid
    else:
        fc = 0x0208
        addr1, addr2, addr3 = sta, bssid, bssid
    hdr = struct.pack("<HH", fc, 0) + addr1 + addr2 + addr3 + struct.pack("<H", (seq & 0xFFF) << 4)
    return hdr + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + payload


# ------------------------- station state machine ---------------------------
class Station:
    def __init__(self, sock, ssid: bytes, password: str):
        self.s = sock
        self.ssid = ssid
        self.password = password
        self.sta = bytes.fromhex("021122334455")
        self.bssid = None
        self.anonce = None
        self.snonce = bytes(range(32, 64))
        self.replay = b"\x00" * 8
        self.ptk = None
        self.kck = None
        self.state = "init"
        self.seq = 1

    def send(self, frame, if_id=0, link_id=0, enc=0, rssi=-45):
        head = bytes([if_id, link_id, enc, rssi & 0xFF])
        body = head + frame
        pkt = b"\xa6\x01" + struct.pack("<H", len(body)) + body
        try:
            self.s.sendall(pkt)
        except OSError:
            pass

    def log(self, *a):
        print("[sta]", *a, flush=True)

    def announce_known(self):
        # flags: bit0 station known (bit1 link up not yet)
        body = bytes([0x01, 0, 0, 0x03]) + self.sta + self.bssid
        self.s.sendall(b"\xa6\x03" + struct.pack("<H", len(body)) + body)

    def start_auth(self):
        self.announce_known()
        self.log("sending auth to", self.bssid.hex(":"))
        self.send(build_auth(self.bssid, self.sta, 1))
        self.state = "auth_sent"

    def on_frame(self, frame):
        fc = frame[0] | (frame[1] << 8)
        ftype = (fc >> 2) & 3
        subtype = (fc >> 4) & 0xF
        if ftype == 0:
            if subtype == 11:  # auth
                status = struct.unpack("<H", frame[28:30])[0] if len(frame) >= 30 else -1
                self.log(f"auth resp status={status}")
                if status == 0:
                    self.log("sending assoc req")
                    self.send(build_assoc_req(self.bssid, self.sta, self.ssid))
                    self.state = "assoc_sent"
            elif subtype == 1:  # assoc resp
                status = struct.unpack("<H", frame[26:28])[0] if len(frame) >= 28 else -1
                self.log(f"assoc resp status={status}")
                if status == 0:
                    self.state = "assoc_done"
                else:
                    self.log("assoc failed, resp:", frame[24:60].hex())
            elif subtype == 0:  # assoc req (from someone else?) ignore
                pass
        elif ftype == 2:
            e = parse_eapol(frame)
            if not e:
                return
            eapol, key_info, replay, nonce, key_data = e
            msg = key_info >> 3
            self.log(f"EAPOL key_info=0x{key_info:04x} replay={replay.hex()} kd={len(key_data)} raw={eapol.hex()}")
            self.replay = replay
            pmk = pmk_from_passphrase(self.ssid, self.password)
            if (key_info & 0x0008) and (key_info & 0x0080) and not (key_info & 0x0100):
                # msg1: ANonce
                self.anonce = nonce
                self.ptk = prf512(pmk, self.bssid, self.sta, self.anonce, self.snonce)
                self.kck = self.ptk[:16]
                self.log("msg1 ANonce", self.anonce.hex(), "SNonce", self.snonce.hex())
                self.log("pmk", pmk.hex(), "ptk", self.ptk.hex())
                e2 = build_eapol_key(0x010A, replay, self.snonce, RSN_IE, kck=self.kck)
                self.log("msg2 eapol", e2.hex())
                self.log("sending msg2")
                self.seq += 1
                self.send(build_data(self.bssid, self.sta, e2, to_ds=True, seq=self.seq))
                self.state = "msg2_sent"
            elif (key_info & 0x0100) and (key_info & 0x0080):
                # msg3
                mic = eapol[81:97]
                chk = build_eapol_key(key_info, replay, nonce, key_data, kck=None)
                cm = hmac.new(self.kck, chk, hashlib.sha1).digest()[:16]
                if cm == mic:
                    self.log("msg3 MIC ok; sending msg4 + link up")
                    e4 = build_eapol_key(0x030A, replay, b"\x00" * 32, b"", kck=self.kck)
                    self.seq += 1
                    self.send(build_data(self.bssid, self.sta, e4, to_ds=True, seq=self.seq))
                    self.link_up()
                else:
                    self.log("msg3 MIC MISMATCH")
            else:
                pass  # msg4 etc ignore

    def link_up(self):
        body = bytes([0x03, 0, 0, 0x03]) + self.sta + self.bssid
        pkt = b"\xa6\x03" + struct.pack("<H", len(body)) + body
        try:
            self.s.sendall(pkt)
        except OSError:
            pass
        self.state = "link_up"
        self.log("LINK UP reported (prot=3)")
        self.start_media()

    # ---- minimal host IP stack on the QEMU socket netdev ----
    def start_media(self):
        self.host_ip = bytes([192, 168, 1, 2])
        self.guest_ip = bytes([192, 168, 1, 1])
        self.guest_mac = self.bssid
        self.hs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.hs.bind(("127.0.0.1", 4700))
        self.hs.settimeout(0.2)
        self.media_stop = False
        t = threading.Thread(target=self.media_loop, daemon=True)
        t.start()
        # ARP request for guest (informational; guest may learn us)
        self.send_arp_request()

    def _csum(self, data):
        if len(data) % 2:
            data += b"\x00"
        ssum = 0
        for i in range(0, len(data), 2):
            ssum += (data[i] << 8) | data[i + 1]
        while ssum >> 16:
            ssum = (ssum & 0xFFFF) + (ssum >> 16)
        return (~ssum) & 0xFFFF

    def send_eth(self, dst_mac, ethertype, payload):
        frame = dst_mac + self.sta + struct.pack(">H", ethertype) + payload
        try:
            self.hs.sendto(frame, ("127.0.0.1", 4701))
        except OSError:
            pass

    def send_arp_request(self):
        arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1) + self.sta + self.host_ip + b"\x00" * 6 + self.guest_ip
        self.send_eth(b"\xff" * 6, 0x0806, arp)

    def arp_reply(self, dst_mac, dst_ip, target_mac, target_ip):
        arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + self.sta + self.host_ip + target_mac + target_ip
        self.send_eth(dst_mac, 0x0806, arp)

    def send_udp(self, dst_port, payload, src_port=50000):
        udp_len = 8 + len(payload)
        udp_hdr = struct.pack(">HHHH", src_port, dst_port, udp_len, 0)
        pseudo = self.host_ip + self.guest_ip + struct.pack(">BBH", 0, 17, udp_len)
        ck = self._csum(pseudo + udp_hdr + payload)
        if ck == 0:
            ck = 0xFFFF
        udp_hdr = struct.pack(">HHHH", src_port, dst_port, udp_len, ck)
        total = 20 + udp_len
        ip = struct.pack(">BBHHHBBH", 0x45, 0, total, 0x1234, 0, 64, 17, 0) + self.host_ip + self.guest_ip
        ip = ip[:10] + struct.pack(">H", self._csum(ip)) + ip[12:]
        self.send_eth(self.guest_mac, 0x0800, ip + udp_hdr + payload)

    def media_loop(self):
        sent = 0
        last = time.time()
        while not self.media_stop:
            try:
                data, _ = self.hs.recvfrom(4096)
            except socket.timeout:
                data = None
            except OSError:
                break
            if data and len(data) >= 14:
                et = struct.unpack(">H", data[12:14])[0]
                if not getattr(self, "_dbg_n", 0) < 6:
                    pass
                else:
                    self._dbg_n = getattr(self, "_dbg_n", 0) + 1
                    print(f"[media] ETH len={len(data)} type=0x{et:04x} dst={data[0:6].hex()} src={data[6:12].hex()} {data[14:46].hex()}", flush=True)
                src_mac, dst_mac = data[6:12], data[0:6]
                if et == 0x0806 and len(data) >= 42:
                    op = struct.unpack(">H", data[20:22])[0]
                    sha, spa = data[22:28], data[28:32]
                    tpa = data[38:42]
                    if op == 1 and tpa == self.host_ip:
                        self.arp_reply(sha, spa, sha, spa)
                        print("[media] answered ARP for", ".".join(map(str, self.host_ip)), flush=True)
                elif et == 0x0800 and len(data) >= 34:
                    ihl = (data[14] & 0x0F) * 4
                    proto = data[23]
                    src_ip, dst_ip = data[26:30], data[30:34]
                    if proto == 17 and dst_ip == self.host_ip:
                        u = 14 + ihl
                        sport, dport, ulen = struct.unpack(">HHH", data[u:u+6])
                        payload = data[u+8:u+ulen]
                        print(f"[media] RX UDP {'.'.join(map(str,src_ip))}:{sport} -> :{dport} len={len(payload)} {payload[:48].hex()}", flush=True)
            now = time.time()
            if now - last > 1.0:
                last = now
                sent += 1
                # test payloads: try RTCP-ish on 5012 and RTP-ish on 5013
                # RTCP SR (28 bytes) on 5012
                rtcp = struct.pack(">BBHIIIIII", 0x80, 200, 6, 0x12345678, 0, 0, 0, 0, 0)
                self.send_udp(5012, rtcp, src_port=5012)
                # RTP with H.264 Annex-B NAL on 5013
                nal = bytes.fromhex("000000016742001fda014016ec0440000003004000000f03c60c6580")
                rtp = struct.pack(">BBHII", 0x80, 0x60, sent & 0xFFFF, sent * 3000, 0x11223344) + nal
                self.send_udp(5013, rtp, src_port=5013)
                self.send_udp(5012, rtp, src_port=5013)
                self.send_udp(5013, rtcp, src_port=5012)
                # MTH1 hello probe on 16869 (A7 theme service) to test A7 UDP reachability
                if sent == 1:
                    mth = b"MTH1" + bytes([1, 1, 0, 0]) + struct.pack("<IIII", 0x1122, 0, 0, 0)
                    self.send_udp(16869, mth, src_port=16869)
                if sent == 1:
                    print("[media] started sending test UDP to 192.168.1.1:5012/5013", flush=True)


def main():
    port = int(sys.argv[1])
    ssid = sys.argv[2].encode()
    password = sys.argv[3]
    s = socket.socket()
    s.settimeout(0.2)
    for _ in range(100):
        try:
            s.connect(("127.0.0.1", port))
            break
        except OSError:
            time.sleep(0.1)
    print("[sta] connected to wifi chardev", flush=True)
    sta = Station(s, ssid, password)
    sta.bssid = bytes.fromhex("008043557846")
    buf = b""
    t0 = time.time()
    started = False
    while time.time() - t0 < 600:
        try:
            d = s.recv(65536)
            if not d:
                break
            buf += d
        except socket.timeout:
            pass
        while True:
            i = buf.find(b"\xa6")
            if i < 0:
                buf = b""
                break
            if i:
                buf = buf[i:]
            if len(buf) < 4:
                break
            typ = buf[1]
            ln = buf[2] | (buf[3] << 8)
            if ln > 4000:
                buf = buf[1:]
                continue
            if len(buf) < 4 + ln:
                break
            p = buf[4:4 + ln]
            buf = buf[4 + ln:]
            if typ == 2:
                if p[:1] == b"C" and len(p) >= 3:
                    ident = p[1] | (p[2] << 8)
                    cmd = ident & 0x3F
                    if cmd == 0x17 and not started:
                        # AP started; wait a little for hostapd, then associate
                        started = True
                        time.sleep(0.4)
                        sta.start_auth()
                elif p[:1] == b"R":
                    sta.log("WSM reset")
            elif typ == 1 and len(p) > 4:
                sta.on_frame(p[4:])
        if sta.state == "link_up" and not getattr(sta, "_reported", False):
            sta._reported = True
            print("[sta] holding link up (chardev stays open)", flush=True)
    print("[sta] done state=", sta.state, flush=True)


if __name__ == "__main__":
    main()
