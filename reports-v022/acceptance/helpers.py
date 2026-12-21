import socket, struct, sys
mode = sys.argv[1]
if mode == 'udpecho':
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[2], int(sys.argv[3])))
    log = open(sys.argv[4], 'a', buffering=1)
    while True:
        d, a = s.recvfrom(65535); log.write(f"UDP-HIT peer={a[0]}:{a[1]} data={d!r}\n")
        s.connect(a); s.send(b"UDP-ECHO peer=" + a[0].encode() + b" data=" + d)
elif mode == 'dns':
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[2], 53))
    log = open(sys.argv[3], 'a', buffering=1); ans_ip = sys.argv[4]
    while True:
        d, a = s.recvfrom(65535)
        tid = d[:2]
        i = 12; labels = []
        while d[i] != 0:
            ln = d[i]; labels.append(d[i+1:i+1+ln].decode()); i += 1 + ln
        qname = '.'.join(labels); qend = i + 5
        log.write(f"DNS-QUERY peer={a[0]}:{a[1]} name={qname}\n")
        resp = tid + b'\x81\x80' + b'\x00\x01\x00\x01\x00\x00\x00\x00' + d[12:qend]
        resp += b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + socket.inet_aton(ans_ip)
        s.connect(a); s.send(resp)
elif mode == 'socksudp':
    pp, dst, dp, payload = int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5].encode()
    c = socket.create_connection(('127.0.0.1', pp), timeout=15)
    c.sendall(b'\x05\x01\x00'); r = c.recv(2); print('greeting reply', r.hex()); assert r == b'\x05\x00'
    c.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
    r = c.recv(10); print('associate reply', r.hex()); assert r[1] == 0, 'associate failed'
    relay = (socket.inet_ntoa(r[4:8]), struct.unpack('>H', r[8:10])[0])
    if relay[0] == '0.0.0.0': relay = ('127.0.0.1', relay[1])
    print('relay', relay)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(15); u.connect(relay)
    pkt = b'\x00\x00\x00\x01' + socket.inet_aton(dst) + struct.pack('>H', dp) + payload
    u.send(pkt)
    d, a = u.recvfrom(65535); print('udp reply from', a, 'raw', d)
    print('payload', d[10:].decode(errors='replace'))
