#!/usr/bin/env python3
"""Packet capture for the H1 negative scenarios (GigaLab has no tcpdump and nothing may be
downloaded, so this is a small AF_PACKET capture that writes a standard pcap file, readable
later with tcpdump -r or Wireshark).

  sniff.py capture <iface> <out.pcap>   capture until SIGTERM (run inside the namespace)
  sniff.py summary <in.pcap> <spec.json> classify the packets a node sent to its peers
  sniff.py stats <iface> <out.json> [peer-ip,...]
                                        count until SIGTERM, without storing the packets:
                                        per direction packets, DF set, IP fragments, size
                                        classes, largest packet, ICMP "fragmentation needed"
                                        (with the MTU it names); only packets to/from the
                                        peer addresses when given (all IPv4 otherwise; a TUN
                                        device carries raw IP). The first 400 packets also
                                        go to <out>.sample.pcap (headers only).

spec.json: {"src": "<node LAN ip>",
            "targets": {"<ip>": {"node": "a", "tcp": [ports], "udp": [ports]}, ...}}
"targets" are the other sites' public (NAT WAN) and LAN addresses; the ports are that
node's listener ports. Classes for packets from src to a target:
  udp-holepunch     UDP tunnel HolePunch packet (msg_type 5, 16-byte body)
  udp-other         any other UDP not to a listener port (punch follow-up, tunnel data)
  tcp-syn-punch     TCP SYN not to a listener port (TCP or FakeTCP punch dial)
  tcp-other         any other TCP segment not to a listener port (FakeTCP spray etc.)
  tcp-rst           a reset (the kernel answering a stray segment; not counted as a punch)
  udp-to-listener / tcp-to-listener
                    to an advertised listener port (the direct connector, not a punch)
"""
import json
import signal
import socket
import struct
import sys
import time

SNAPLEN = 192
ETH_P_ALL = 0x0003


def capture(iface, out):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(0.5)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    n = 0
    with open(out, "wb") as f:
        # pcap global header: magic, v2.4, tz 0, sigfigs 0, snaplen, LINKTYPE_ETHERNET
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, 1))
        f.flush()
        print("SNIFF_READY", iface, flush=True)
        last_flush = time.time()
        while not stop:
            try:
                data = sock.recv(65535)
            except socket.timeout:
                data = None
            except InterruptedError:
                continue
            now = time.time()
            if data:
                cut = data[:SNAPLEN]
                f.write(struct.pack("<IIII", int(now), int((now % 1) * 1e6), len(cut), len(data)))
                f.write(cut)
                n += 1
            if now - last_flush > 1:
                f.flush()
                last_flush = now
    print("SNIFF_DONE", iface, n, flush=True)


def packets(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic != 0xA1B2C3D4:
            raise SystemExit(f"{path}: not a little-endian pcap file")
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            ts_s, ts_us, incl, _orig = struct.unpack("<IIII", rec)
            data = f.read(incl)
            yield ts_s + ts_us / 1e6, data


def parse_ipv4(frame):
    """(src, dst, proto, sport, dport, tcp_flags, l4_payload) or None."""
    if len(frame) < 14:
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    off = 14
    if eth_type == 0x8100 and len(frame) >= 18:
        eth_type = struct.unpack("!H", frame[16:18])[0]
        off = 18
    if eth_type != 0x0800 or len(frame) < off + 20:
        return None
    ihl = (frame[off] & 0x0F) * 4
    proto = frame[off + 9]
    src = socket.inet_ntoa(frame[off + 12:off + 16])
    dst = socket.inet_ntoa(frame[off + 16:off + 20])
    l4 = frame[off + ihl:]
    sport = dport = flags = None
    payload = b""
    if proto == 17 and len(l4) >= 8:
        sport, dport = struct.unpack("!HH", l4[:4])
        payload = l4[8:]
    elif proto == 6 and len(l4) >= 14:
        sport, dport = struct.unpack("!HH", l4[:4])
        flags = l4[13]
        doff = (l4[12] >> 4) * 4
        payload = l4[doff:]
    return src, dst, proto, sport, dport, flags, payload


def classify(proto, dport, flags, payload, target):
    if proto == 17:
        if dport in target.get("udp", []):
            return "udp-to-listener"
        # UDPTunnelHeader: conn_id u32, msg_type u8, padding u8, len u16; HolePunch = 5
        if len(payload) >= 8 and payload[4] == 5 and len(payload) == 8 + 16:
            return "udp-holepunch"
        return "udp-other"
    if proto == 6:
        if dport in target.get("tcp", []):
            return "tcp-to-listener"
        if flags is not None and flags & 0x02 and not flags & 0x10:
            return "tcp-syn-punch"
        if flags is not None and flags & 0x04:
            return "tcp-rst"
        return "tcp-other"
    return f"ip-proto-{proto}"


def summary(path, spec_path):
    with open(spec_path) as f:
        spec = json.load(f)
    src = spec["src"]
    targets = spec["targets"]
    total = 0
    sent = 0
    first_ts = None
    counts = {}
    first = {}
    examples = {}
    other_dst = {}
    for ts, frame in packets(path):
        total += 1
        if first_ts is None:
            first_ts = ts
        p = parse_ipv4(frame)
        if not p:
            continue
        s, d, proto, _sport, dport, flags, payload = p
        if s != src:
            continue
        sent += 1
        if d not in targets:
            other_dst[d] = other_dst.get(d, 0) + 1
            continue
        cls = classify(proto, dport, flags, payload, targets[d])
        key = (cls, targets[d].get("node", "?"), d)
        counts[key] = counts.get(key, 0) + 1
        if key not in first:
            first[key] = ts - (first_ts or ts)
            examples[key] = f"{d}:{dport}"
    punch_classes = {"udp-holepunch", "udp-other", "tcp-syn-punch", "tcp-other"}
    out = {
        "captured": total,
        "sent_by_node": sent,
        "punch_packets": sum(n for (c, _, _), n in counts.items() if c in punch_classes),
        "listener_packets": sum(n for (c, _, _), n in counts.items() if c.endswith("-to-listener")),
        "classes": [
            {"class": c, "node": node, "dst": d, "count": n,
             "first_after_s": round(first[(c, node, d)], 1), "example": examples[(c, node, d)]}
            for (c, node, d), n in sorted(counts.items())
        ],
        "other_destinations": other_dst,
    }
    print(json.dumps(out, indent=1))


PACKET_OUTGOING = 4
SIZE_CLASSES = (1200, 1240, 1280, 1320, 1400, 1500)


def iface_is_raw_ip(iface):
    try:
        with open(f"/sys/class/net/{iface}/type") as f:
            return int(f.read().strip()) != 1  # 1 = Ethernet; a TUN device is 65534
    except OSError:
        return False


def new_dir_stats():
    return {"packets": 0, "bytes": 0, "df": 0, "fragments": 0, "max_ip_len": 0,
            "size_classes": {f"<={c}": 0 for c in SIZE_CLASSES} | {">1500": 0},
            "protocols": {}, "icmp_frag_needed": 0, "icmp_frag_needed_mtus": {},
            "syn_mss": {}, "big_sizes": {}, "first_ts": None, "last_ts": None}


def tcp_syn_mss(ip, ihl):
    """The MSS option of a TCP SYN (unfragmented first segment), or None."""
    if len(ip) < ihl + 20 or struct.unpack("!H", ip[6:8])[0] & 0x1FFF:
        return None
    tcp = ip[ihl:]
    if not tcp[13] & 0x02:
        return None
    doff = (tcp[12] >> 4) * 4
    opts, i = tcp[20:doff], 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        if kind == 2 and ln == 4 and i + 4 <= len(opts):
            return struct.unpack("!H", opts[i + 2:i + 4])[0]
        if ln < 2:
            break
        i += ln
    return None


def stats(iface, out, peers):
    raw_ip = iface_is_raw_ip(iface)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024 * 1024)
    sock.bind((iface, 0))
    sock.settimeout(0.5)
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    res = {"iface": iface, "raw_ip": raw_ip, "peers": sorted(peers),
           "out": new_dir_stats(), "in": new_dir_stats()}
    sample = open(out + ".sample.pcap", "wb")
    sample.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, 101 if raw_ip else 1))
    sampled = 0
    print("STATS_READY", iface, flush=True)
    while not stop:
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        off = 0 if raw_ip else 14
        if not raw_ip:
            if len(data) < 14 or struct.unpack("!H", data[12:14])[0] != 0x0800:
                continue
        ip = data[off:]
        if len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        outgoing = addr[2] == PACKET_OUTGOING
        remote = dst if outgoing else src
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] == 1 and len(ip) >= ihl + 8 and ip[ihl] == 3 and ip[ihl + 1] == 4:
            # "Fragmentation needed" comes from a router, not from the peer: always counted.
            d = res["out" if outgoing else "in"]
            d["icmp_frag_needed"] += 1
            mtu = str(struct.unpack("!H", ip[ihl + 6:ihl + 8])[0])
            d["icmp_frag_needed_mtus"][mtu] = d["icmp_frag_needed_mtus"].get(mtu, 0) + 1
            continue
        if peers and remote not in peers:
            continue
        d = res["out" if outgoing else "in"]
        total_len = struct.unpack("!H", ip[2:4])[0]
        flags_frag = struct.unpack("!H", ip[6:8])[0]
        proto = ip[9]
        d["packets"] += 1
        d["bytes"] += total_len
        if flags_frag & 0x4000:
            d["df"] += 1
        if flags_frag & 0x2000 or flags_frag & 0x1FFF:
            d["fragments"] += 1
        d["max_ip_len"] = max(d["max_ip_len"], total_len)
        if total_len >= 1100:  # exact IP lengths of the large packets (MTU evidence)
            d["big_sizes"][str(total_len)] = d["big_sizes"].get(str(total_len), 0) + 1
        now_ts = time.time()
        if d["first_ts"] is None:
            d["first_ts"] = now_ts
        d["last_ts"] = now_ts
        if proto == 6:
            mss = tcp_syn_mss(ip, ihl)
            if mss is not None:
                d["syn_mss"][str(mss)] = d["syn_mss"].get(str(mss), 0) + 1
        for c in SIZE_CLASSES:
            if total_len <= c:
                d["size_classes"][f"<={c}"] += 1
                break
        else:
            d["size_classes"][">1500"] += 1
        pname = {1: "icmp", 6: "tcp", 17: "udp"}.get(proto, str(proto))
        d["protocols"][pname] = d["protocols"].get(pname, 0) + 1
        if sampled < 400:
            now = time.time()
            cut = data[:SNAPLEN]
            sample.write(struct.pack("<IIII", int(now), int((now % 1) * 1e6), len(cut), len(data)))
            sample.write(cut)
            sampled += 1
    try:
        # struct tpacket_stats {unsigned int tp_packets, tp_drops}; SOL_PACKET 263, PACKET_STATISTICS 6
        tp_packets, tp_drops = struct.unpack("II", sock.getsockopt(263, 6, 8))
        res["kernel_packets"], res["kernel_drops"] = tp_packets, tp_drops
    except OSError:
        pass
    sample.close()
    with open(out, "w") as f:
        json.dump(res, f, indent=1)
    print("STATS_DONE", iface, flush=True)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "capture":
        capture(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "summary":
        summary(sys.argv[2], sys.argv[3])
    elif len(sys.argv) in (4, 5) and sys.argv[1] == "stats":
        peers = set(p for p in (sys.argv[4].split(",") if len(sys.argv) == 5 else []) if p)
        stats(sys.argv[2], sys.argv[3], peers)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
