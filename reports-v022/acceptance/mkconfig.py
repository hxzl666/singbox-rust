import json,sys
# args: out port ca cert key [dns_ip]
out,port,ca,cert,key=sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4],sys.argv[5]
ob={"type":"openvpn","tag":"ovpn","server":"127.0.0.1","server_port":port,"proto":"udp",
 "cipher":"AES-256-GCM","data_ciphers":["AES-256-GCM","AES-128-GCM","CHACHA20-POLY1305"],
 "auth":"SHA256","ca_path":ca,"certificate_path":cert,"key_path":key,
 "tls_auth_path":"/tmp/ovpn-accept/ta.key","key_direction":1,
 "ping":5,"ping_restart":30,"handshake_timeout":15}
if len(sys.argv)>6:
    ob["remote_dns_resolve"]=True; ob["dns"]=[sys.argv[6]]
cfg={"log":{"level":"info","timestamp":True},
 "inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":17890}],
 "outbounds":[ob,{"type":"direct","tag":"direct"}],
 "route":{"final":"ovpn"}}
json.dump(cfg,open(out,'w'),indent=2)
