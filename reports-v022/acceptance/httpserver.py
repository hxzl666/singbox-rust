import http.server, socket, sys, threading
hits=open(sys.argv[3],'a',buffering=1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=f"OVPN-E2E-OK peer={self.client_address[0]}:{self.client_address[1]} path={self.path}\n".encode()
        hits.write(f"HIT peer={self.client_address[0]} path={self.path}\n")
        self.send_response(200); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self,*a): pass
http.server.ThreadingHTTPServer((sys.argv[1],int(sys.argv[2])),H).serve_forever()
