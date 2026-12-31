# A tiny fake internet for the QEMU run: DoH resolvers (1.1.1.3 filtered,
# 1.1.1.1 plain, seen from the guest) and the blocklist hosts, all TLS with a
# throwaway CA the test firmware trusts. Behaviour is switched through files in ./state
import http.server, json, os, socketserver, ssl, sys, base64, urllib.parse
import dns.message, dns.rrset, dns.rdatatype, dns.rcode
HERE = os.path.dirname(os.path.abspath(__file__)); ST = os.path.join(HERE, 'state'); os.makedirs(ST, exist_ok=True)
def on(f): return os.path.exists(os.path.join(ST, f))
LISTS = {'doh-vpn-proxy-bypass-onlydomains.txt': 'bypass', 'hosts': 'porn', 'nsfw-onlydomains.txt': 'nsfw', 'domainswild': 'oisd'}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def out(self, body, ctype, code=200, cut=0):
        self.send_response(code); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(body) + cut)); self.send_header('content-security-policy', 'x' * 3000); self.end_headers()
        self.wfile.write(body)
        if cut: self.close_connection = True
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); host = self.headers.get('Host', '')
        with open(os.path.join(ST, 'log'), 'a') as f: f.write(host + ' ' + u.path + '\n')
        d = urllib.parse.parse_qs(u.query).get('dns')
        if d:
            plain = host == 'cloudflare-dns.com'
            if on('all_down') or (on('family_down') and not plain): return self.out(b'down', 'text/plain', 503)
            q = dns.message.from_wire(base64.urlsafe_b64decode(d[0] + '=='))
            n = q.question[0].name.to_text().rstrip('.'); t = q.question[0].rdtype; r = dns.message.make_response(q)
            with open(os.path.join(ST, 'log'), 'a') as f: f.write('  q %s %s\n' % (n, host))
            if t == dns.rdatatype.A:
                a = {'raw.githubusercontent.com': '1.1.1.5', 'gitlab.com': '1.1.1.5', 'hagezi-mirror.dnsbunker.org': '1.1.1.5', 'nsfw.oisd.nl': '1.1.1.5', 'api.github.com': '1.1.1.5', 'github.com': '1.1.1.5', 'release-assets.githubusercontent.com': '1.1.1.5', 'rebind.example': '192.168.1.1', 'forcesafesearch.google.com': '216.239.38.120'}.get(n, '93.184.216.99' if plain else '93.184.216.34')
                r.answer.append(dns.rrset.from_text(q.question[0].name, 300, 'IN', 'A', a))
            if t == dns.rdatatype.HTTPS: r.answer.append(dns.rrset.from_text(q.question[0].name, 300, 'IN', 'HTTPS', '1 . alpn=h2 ipv4hint=' + ('192.168.1.1' if n == 'rebind.example' else '93.184.216.34')))
            return self.out(r.to_wire(), 'application/dns-message')
        # the public repository: one release with the firmware and the Windows app (state/ota.bin is the new firmware)
        V = os.environ.get('NEWV', '0.1.99'); R = '/cassiodeveloper/lumen/releases/'; OTA = 'lumen-dns-v%s-app-ota.bin' % V
        if host == 'api.github.com':
            if u.path != '/repos' + R + 'latest' or not on('ota.bin'): return self.out(b'{"message":"Not Found"}', 'application/json', 404)
            files = ['LUMEN-Windows-v0.1.7.zip', 'lumen-dns-v%s-esp32s3-eth-full.bin' % V, OTA, 'SHA256SUMS.txt']
            return self.out(json.dumps({'tag_name': 'v' + V, 'assets': [{'name': f, 'browser_download_url': 'https://github.com' + R + 'download/v' + V + '/' + f} for f in files]}).encode(), 'application/json')
        if host == 'github.com' and u.path == R + 'download/v' + V + '/' + OTA:
            self.send_response(302); self.send_header('Location', 'https://release-assets.githubusercontent.com/x/' + OTA + '?sig=' + 'a' * 700); self.send_header('Content-Length', '0'); return self.end_headers()
        if host == 'release-assets.githubusercontent.com' and u.path == '/x/' + OTA:
            return self.out(open(os.path.join(ST, 'ota.bin'), 'rb').read(), 'application/octet-stream')
        name = u.path.split('/')[-1]; k = LISTS.get(name)
        if not k: return self.out(b'no', 'text/plain', 404)
        if on('gitlab_down') and host == 'gitlab.com': return self.out(b'gone', 'text/plain', 404)
        if on('fail_' + k): return self.out(b'boom', 'text/plain', 500)
        if on('empty_' + k): return self.out(b'<html>login</html>\n', 'text/html')
        size = 50 if on('small_' + k) else 60000
        ver = 'v2' if on('v2') else 'v1'
        pre = '0.0.0.0 ' if k == 'porn' else ''
        body = ''.join('%s%s%d.%s.test\n' % (pre, k, i, ver) for i in range(size)).encode()
        if on('cut_' + k): return self.out(body[:len(body) // 2], 'text/plain', cut=len(body) - len(body) // 2)
        if host == 'hagezi-mirror.dnsbunker.org':   # the real one sends no Content-Length
            self.send_response(200); self.send_header('Content-Type', 'text/plain'); self.send_header('Transfer-Encoding', 'chunked'); self.end_headers()
            for i in range(0, len(body), 8000): p = body[i:i + 8000]; self.wfile.write(b'%x\r\n%s\r\n' % (len(p), p))
            return self.wfile.write(b'0\r\n\r\n')
        self.out(body, 'text/plain')
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; allow_reuse_address = True; request_queue_size = 64
    def handle_error(self, *a): pass
srv = S(('127.0.0.1', 8443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(HERE + '/certs/srv.pem', HERE + '/certs/srv.key')
bad = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); bad.load_cert_chain(HERE + '/certs/bad.pem', HERE + '/certs/srv.key')
def sni(sock, name, ctx):
    if on('mitm') and name and 'cloudflare' in name: sock.context = bad
c.sni_callback = sni
srv.socket = c.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
print('fake net up', flush=True); srv.serve_forever()
