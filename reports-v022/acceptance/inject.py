import socket, struct, fcntl, os, subprocess, time, select, threading
TUNSETIFF = 0x400454ca; IFF_TUN = 0x0001; IFF_NO_PI = 0x1000
fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"tun-inj", IFF_TUN | IFF_NO_PI))
subprocess.run(["ip", "addr", "add", "10.8.0.1/24", "dev", "tun-inj"], check=True)
subprocess.run(["ip", "link", "set", "tun-inj", "up"], check=True)
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("10.8.0.1", 18080)); srv.listen(5); print("listening 10.8.0.1:18080")
def accept():
    try:
        c, a = srv.accept(); print("ACCEPT", a); c.sendall(b"hi\n"); c.close()
    except Exception as e:
        print("accept err", e)
threading.Thread(target=accept, daemon=True).start()
def csum(data):
    if len(data) % 2: data += b'\x00'
    s = sum(struct.unpack('>%dH' % (len(data)//2), data))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
src, dst = socket.inet_aton("10.8.0.2"), socket.inet_aton("10.8.0.1")
tcp = struct.pack('>HHIIBBHHH', 40000, 18080, 1000, 0, 5 << 4, 0x02, 65535, 0, 0)
pseudo = src + dst + struct.pack('>BBH', 0, 6, len(tcp))
tcp = tcp[:16] + struct.pack('>H', csum(pseudo + tcp)) + tcp[18:]
ip = struct.pack('>BBHHHBBH', 0x45, 0, 40, 1, 0x4000, 64, 6, 0) + src + dst
ip = ip[:10] + struct.pack('>H', csum(ip)) + ip[12:]
pkt = ip + tcp
print("inject SYN len", len(pkt), pkt.hex())
os.write(fd, pkt)
for i in range(5):
    r, _, _ = select.select([fd], [], [], 1)
    if not r:
        print("no reply", i); os.write(fd, pkt); continue
    data = os.read(fd, 65535)
    print("REPLY len", len(data), data.hex())
    if len(data) >= 40:
        print("src", socket.inet_ntoa(data[12:16]), "dst", socket.inet_ntoa(data[16:20]),
              "flags", hex(data[33]), "seq", struct.unpack('>I', data[24:28])[0],
              "ack", struct.unpack('>I', data[28:32])[0])
print(open('/proc/net/snmp').read())
