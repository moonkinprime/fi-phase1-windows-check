# Принимает результаты из VM (НЕ часть инструкции): PUT /up/<имя> -> out/<имя>, POST /note -> out/notes.txt (и в лог задания)
import http.server, os, sys, re
OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
class H(http.server.BaseHTTPRequestHandler):
    def _body(self):
        n = int(self.headers.get('Content-Length', 0)); return self.rfile.read(n)
    def do_PUT(self):
        name = re.sub(r'[^A-Za-z0-9._-]', '_', self.path.rsplit('/', 1)[-1])
        open(os.path.join(OUT, name), 'wb').write(self._body()); self.send_response(200); self.end_headers()
    def do_POST(self):
        b = self._body().decode('utf-8', 'replace')
        with open(os.path.join(OUT, 'notes.txt'), 'a', encoding='utf-8') as f: f.write(b + '\n')
        print('VM:', b, flush=True); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('0.0.0.0', 8000), H).serve_forever()
