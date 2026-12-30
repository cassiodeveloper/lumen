# Two fake upstream resolvers for the e2e test. 127.0.0.2 ignores "slow.example".
import socket, sys, threading
import dns.flags, dns.message, dns.rrset, dns.rdatatype

def serve(ip, ans):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 5300))
    while True:
        data, addr = s.recvfrom(1500)
        q = dns.message.from_wire(data)
        name = q.question[0].name.to_text().rstrip('.')
        if ip == '127.0.0.2' and name == 'slow.example':
            continue
        w = answer(data, ip, ans)
        if len(w) > 1232:
            r = dns.message.make_response(q); r.flags |= dns.flags.TC; w = r.to_wire()
        s.sendto(w, addr)

def answer(data, ip, ans):
    q = dns.message.from_wire(data)
    name = q.question[0].name.to_text().rstrip('.')
    r = dns.message.make_response(q)
    if q.question[0].rdtype == dns.rdatatype.A:
        a = {'forcesafesearch.google.com': '216.239.38.120', 'rebind.example': '192.168.1.1', 'nulled.example': '0.0.0.0',
             '192-168-1-9.x.plex.direct': '192.168.1.9'}.get(name, ans)
        r.answer.append(dns.rrset.from_text(q.question[0].name, 300, 'IN', 'A', a))
    if q.question[0].rdtype == dns.rdatatype.AAAA and name == 'rebind.example':
        r.answer.append(dns.rrset.from_text(q.question[0].name, 300, 'IN', 'AAAA', '::ffff:192.168.1.1'))
    if q.question[0].rdtype == dns.rdatatype.HTTPS:
        r.answer.append(dns.rrset.from_text(q.question[0].name, 300, 'IN', 'HTTPS', '1 . alpn=h2 ipv4hint=' + ('192.168.1.1' if name == 'rebind.example' else ans)))
    if name == 'big.example':   # answer too big for UDP: 60 TXT records
        r.answer.append(dns.rrset.from_text_list(q.question[0].name, 300, 'IN', 'TXT', ['"%03d%s"' % (i, 'x' * 200) for i in range(60)]))
    return r.to_wire()

def serve_tcp(ip, ans):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 5300)); s.listen(8)
    while True:
        c, _ = s.accept()
        n = int.from_bytes(c.recv(2), 'big'); data = b''
        while len(data) < n: data += c.recv(n - len(data))
        w = answer(data, ip, ans)
        c.sendall(len(w).to_bytes(2, 'big') + w); c.close()

for ip, ans in (('127.0.0.2', '93.184.216.34'), ('127.0.0.3', '93.184.216.3')):
    threading.Thread(target=serve, args=(ip, ans), daemon=True).start()
    threading.Thread(target=serve_tcp, args=(ip, ans), daemon=True).start()
print('upstreams up', flush=True)
threading.Event().wait()
