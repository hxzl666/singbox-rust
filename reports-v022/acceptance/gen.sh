set -eux
# v3 CA
openssl req -newkey rsa:2048 -nodes -keyout ca.key -x509 -days 3650 -subj "/CN=Accept Test CA v3" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt 2>/dev/null
# v3 server
openssl req -newkey rsa:2048 -nodes -keyout server.key -subj "/CN=server" -out server.csr 2>/dev/null
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n" > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile server.ext -out server.crt 2>/dev/null
# v3 client
openssl req -newkey rsa:2048 -nodes -keyout client.key -subj "/CN=client1" -out client.csr 2>/dev/null
printf "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n" > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile client.ext -out client.crt 2>/dev/null
# wrong CA (v3, unrelated)
openssl req -newkey rsa:2048 -nodes -keyout wrong-ca.key -x509 -days 3650 -subj "/CN=Wrong CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out wrong-ca.crt 2>/dev/null
# v1 CA + v1 server + v1 client (no extensions => v1)
openssl req -newkey rsa:2048 -nodes -keyout ca-v1.key -subj "/CN=Accept Test CA v1" -out ca-v1.csr 2>/dev/null
openssl x509 -req -in ca-v1.csr -signkey ca-v1.key -days 3650 -out ca-v1.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout server-v1.key -subj "/CN=server" -out server-v1.csr 2>/dev/null
openssl x509 -req -in server-v1.csr -CA ca-v1.crt -CAkey ca-v1.key -CAcreateserial -days 3650 -out server-v1.crt 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout client-v1.key -subj "/CN=client1" -out client-v1.csr 2>/dev/null
openssl x509 -req -in client-v1.csr -CA ca-v1.crt -CAkey ca-v1.key -CAcreateserial -days 3650 -out client-v1.crt 2>/dev/null
openvpn --genkey secret ta.key
for f in ca.crt server.crt client.crt wrong-ca.crt ca-v1.crt server-v1.crt client-v1.crt; do echo "== $f"; openssl x509 -in $f -noout -text | grep -E "Version:|Subject:|Issuer:"; done
