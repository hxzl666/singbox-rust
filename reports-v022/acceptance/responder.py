import socket, struct, sys
# Userspace TCP/UDP/DNS responder on the OpenVPN server tun device.
# Sandbox BPF drops kernel delivery to listening sockets from non-lo ingress
# (proven by inject tests), so answer packets directly via AF_PACKET:
# capture client->server-IP packets, inject replies out the tun device,
# which OpenVPN encrypts back to the client.
dev, server_ip, logpath = sys.argv[1], sys.argv[2], sys.argv[3]
log = open(logpath, 'a', buffering=1)
rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
tx.bind((dev, 0))
def csum(data):
    if len(data) % 2: data += b'\x00'
    s = sum(struct.unpack('>%dH' % (len(data)//2), data))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
def send_ip(src, dst, proto, payload):
    ip = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(payload), 0x1234, 0x4000, 64, proto, 0) \
        + socket.inet_aton(src) + socket.inet_aton(dst)
    ip = ip[:10] + struct.pack('>H', csum(ip)) + ip[12:]
    tx.send(ip + payload)
def send_tcp(src, sport, dst, dport, seq, ack, flags, payload=b'', opts=b''):
    doff = (20 + len(opts)) // 4
    tcp = struct.pack('>HHIIBBHHH', sport, dport, seq, ack, doff << 4, flags, 65535, 0, 0) + opts + payload
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('>BBH', 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('>H', csum(pseudo + tcp)) + tcp[18:]
    send_ip(src, dst, 6, tcp)
def send_udp(src, sport, dst, dport, payload):
    udp = struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('>BBH', 0, 17, len(udp))
    udp = udp[:6] + struct.pack('>H', csum(pseudo + udp)) + udp[8:]
    send_ip(src, dst, 17, udp)
flows = {}
while True:
    pkt, addr = rx.recvfrom(65535)
    if len(pkt) > 14 and pkt[12:14] == b'\x08\x00':
        pkt = pkt[14:]
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        continue
    ihl = (pkt[0] & 0xf) * 4; proto = pkt[9]
    src = socket.inet_ntoa(pkt[12:16]); dst = socket.inet_ntoa(pkt[16:20])
    if dst != server_ip or src == server_ip:
        continue
    if proto == 6 and len(pkt) >= ihl + 20:
        sport, dport, seq, ack = struct.unpack('>HHII', pkt[ihl:ihl+12])
        doff = (pkt[ihl+12] >> 4) * 4; flags = pkt[ihl+13]
        data = pkt[ihl+doff:]
        if dport != 18080:
            continue
        key = (src, sport)
        if flags & 0x02:  # SYN
            flows[key] = {'cseq': seq, 'responded': False}
            log.write(f"TCP SYN peer={src}:{sport} seq={seq}\n")
            send_tcp(server_ip, dport, src, sport, 5000, seq + 1, 0x12, opts=b'\x02\x04\x05\x6a')
        elif data:
            req = data.decode(errors='replace')
            log.write(f"TCP DATA peer={src}:{sport} len={len(data)} req={req.splitlines()[0] if req else ''!r}\n")
            body = f"OVPN-E2E-OK peer={src}:{sport}\n".encode()
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
            send_tcp(server_ip, dport, src, sport, 5001, seq + len(data), 0x18, resp)
            send_tcp(server_ip, dport, src, sport, 5001 + len(resp), seq + len(data), 0x11)
            if key in flows:
                flows[key]['responded'] = True
        elif flags & 0x01:  # FIN
            log.write(f"TCP FIN peer={src}:{sport}\n")
            send_tcp(server_ip, dport, src, sport, 5001, seq + 1, 0x10)
    elif proto == 17 and len(pkt) >= ihl + 8:
        sport, dport, ln = struct.unpack('>HHH', pkt[ihl:ihl+6])
        payload = pkt[ihl+8:ihl+ln]
        if dport == 18082:
            log.write(f"UDP peer={src}:{sport} data={payload!r}\n")
            send_udp(server_ip, dport, src, sport, b"UDP-ECHO peer=" + src.encode() + b" data=" + payload)
        elif dport == 53:
            d = payload; i = 12; labels = []
            while d[i] != 0:
                l = d[i]; labels.append(d[i+1:i+1+l].decode()); i += 1 + l
            qname = '.'.join(labels); qend = i + 5
            log.write(f"DNS-QUERY peer={src}:{sport} name={qname}\n")
            resp = d[:2] + b'\x81\x80' + b'\x00\x01\x00\x01\x00\x00\x00\x00' + d[12:qend]
            resp += b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + socket.inet_aton(server_ip)
            send_udp(server_ip, 53, src, sport, resp)
