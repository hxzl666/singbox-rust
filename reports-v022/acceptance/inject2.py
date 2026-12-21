import socket, struct, fcntl, os, subprocess, select, threading, time
TUNSETIFF = 0x400454ca; IFF_TUN = 0x0001; IFF_NO_PI = 0x1000
fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", b"tun-inj", IFF_TUN | IFF_NO_PI))
subprocess.run(["ip", "addr", "add", "10.8.0.1/24", "dev", "tun-inj"], check=True)
subprocess.run(["ip", "link", "set", "tun-inj", "up"], check=True)
def csum(data):
    if len(data) % 2: data += b'\x00'
    s = sum(struct.unpack('>%dH' % (len(data)//2), data))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
src, dst = socket.inet_aton("10.8.0.2"), socket.inet_aton("10.8.0.1")
def ippkt(proto, payload):
    ip = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0) + src + dst
    ip = ip[:10] + struct.pack('>H', csum(ip)) + ip[12:]
    return ip + payload
# UDP listener
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("10.8.0.1", 18082)); u.settimeout(2)
payload = b"hello-udp"
udp = struct.pack('>HHHH', 40001, 18082, 8 + len(payload), 0) + payload
pseudo = src + dst + struct.pack('>BBH', 0, 17, len(udp))
udp = udp[:6] + struct.pack('>H', csum(pseudo + udp)) + udp[8:]
os.write(fd, ippkt(17, udp)); print("injected UDP")
try:
    print("UDP recv:", u.recvfrom(100))
except Exception as e:
    print("UDP recv err:", e)
# ICMP echo
icmp = struct.pack('>BBHHH', 8, 0, 0, 0x1234, 1) + b"pingdata"
icmp = icmp[:2] + struct.pack('>H', csum(icmp)) + icmp[4:]
os.write(fd, ippkt(1, icmp)); print("injected ICMP echo")
# TCP SYN to closed port 18099 (expect RST)
tcp = struct.pack('>HHIIBBHHH', 40000, 18099, 1000, 0, 5 << 4, 0x02, 65535, 0, 0)
pseudo = src + dst + struct.pack('>BBH', 0, 6, len(tcp))
tcp = tcp[:16] + struct.pack('>H', csum(pseudo + tcp)) + tcp[18:]
os.write(fd, ippkt(6, tcp)); print("injected SYN closed port")
for i in range(4):
    r, _, _ = select.select([fd], [], [], 1)
    if not r:
        print("tun no reply", i); continue
    data = os.read(fd, 65535)
    if data[0] >> 4 == 4:
        print("REPLY", socket.inet_ntoa(data[12:16]), "->", socket.inet_ntoa(data[16:20]),
              "proto", data[9], "len", len(data), data.hex())
    else:
        print("REPLY v6 len", len(data))
print([l for l in open('/proc/net/snmp').read().splitlines() if l.startswith(('Tcp:', 'Udp:', 'Icmp:'))][-3:])
