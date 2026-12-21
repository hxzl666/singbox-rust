#!/bin/bash
# INSIDE unshare -rn. Args: name serverconf|none tundev tunnelip clientcfg mode(e2e|wrongca|down)
set -u
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
cd /tmp/ovpn-accept
NAME=$1; SRVCONF=$2; TUNDEV=$3; TUNIP=$4; CLIENTCFG=$5; MODE=$6
SB=$HOME/workspace/singbox-rust/target/debug/sing-box
ip link set lo up
rm -f responder-$NAME.log hits-leak-$NAME.log singbox-$NAME.log
if [ "$SRVCONF" != none ]; then
  openvpn --config $SRVCONF --daemon ovpn-$NAME
  for i in $(seq 1 50); do ip addr show $TUNDEV 2>/dev/null | grep -q "inet $TUNIP" && break; sleep 0.2; done
  echo "== tun addr:"; ip -br addr show $TUNDEV
  python3 httpserver.py $TUNIP 18080 hits-dummy-$NAME.log >http-dummy-$NAME.log 2>&1 &
  python3 helpers.py udpecho $TUNIP 18082 udp-dummy-$NAME.log >udpecho-dummy-$NAME.log 2>&1 &
  python3 helpers.py dns $TUNIP dns-dummy-$NAME.log $TUNIP >dns-dummy-srv-$NAME.log 2>&1 &
  python3 responder.py $TUNDEV $TUNIP responder-$NAME.log >responder-err-$NAME.log 2>&1 &
fi
python3 httpserver.py 127.0.0.1 18081 hits-leak-$NAME.log >http-leak-$NAME.log 2>&1 &
sleep 1
echo "== direct control leak listener (127.0.0.1:18081):"
curl -s -m 5 http://127.0.0.1:18081/direct-control; echo "curl_exit=$?"
if [ "$MODE" = e2e ]; then
  echo "== direct control tunnel IP (expect sandbox EPERM, curl_exit=7):"
  curl -s -m 5 http://$TUNIP:18080/direct-control; echo "curl_exit=$?"
fi
$SB run -c $CLIENTCFG > singbox-$NAME.log 2>&1 &
SBPID=$!
for i in $(seq 1 50); do ss -tln | grep -q 17890 && break; sleep 0.2; done
echo "== singbox mixed:"; ss -tlnp | grep 17890 || echo NOT-LISTENING
if [ "$MODE" = e2e ]; then
  echo "== curl via socks to tunnel IP:"
  curl -s -m 20 -x socks5h://127.0.0.1:17890 http://$TUNIP:18080/via-tunnel; echo "curl_exit=$?"
  echo "== curl via socks to tunnel.test (remote DNS):"
  curl -s -m 20 -x socks5h://127.0.0.1:17890 http://tunnel.test:18080/via-dns; echo "curl_exit=$?"
  echo "== UDP echo via socks UDP associate:"
  timeout 25 python3 helpers.py socksudp 17890 $TUNIP 18082 hello-udp; echo "udp_exit=$?"
else
  echo "== curl via socks to tunnel IP (expect FAIL):"
  timeout 40 curl -s -m 35 -x socks5h://127.0.0.1:17890 http://$TUNIP:18080/should-not-arrive; echo "curl_exit=$?"
  echo "== curl via socks to 127.0.0.1:18081 leak listener (expect FAIL):"
  timeout 40 curl -s -m 35 -x socks5h://127.0.0.1:17890 http://127.0.0.1:18081/should-not-leak; echo "curl_exit=$?"
fi
sleep 1
echo "== responder log:"; cat responder-$NAME.log 2>/dev/null || echo "(none)"; cat responder-err-$NAME.log 2>/dev/null
echo "== leak listener hits:"; cat hits-leak-$NAME.log 2>/dev/null || echo "(none)"
echo "== singbox log:"; cat singbox-$NAME.log
kill $SBPID 2>/dev/null; pkill -x openvpn 2>/dev/null; kill %1 %2 2>/dev/null
exit 0
