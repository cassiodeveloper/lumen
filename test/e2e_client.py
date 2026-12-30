# Queries the LUMEN DNS server running on 127.0.0.1:5353 and checks answers.
import socket, time, concurrent.futures as cf
import dns.flags, dns.message, dns.query, dns.rcode, dns.rdatatype

S, P = '127.0.0.1', 5353
fails = 0
def q(name, t='A', timeout=3):
    return dns.query.udp(dns.message.make_query(name, t), S, port=P, timeout=timeout)
def check(label, cond):
    global fails
    print(('ok   ' if cond else 'FAIL ') + label)
    fails += not cond
def addrs(r):
    return [x.to_text() for rr in r.answer for x in rr if rr.rdtype in (1, 28)]

check('blocked A -> 0.0.0.0', addrs(q('www.pornhub.com')) == ['0.0.0.0'])
check('blocked AAAA -> ::', addrs(q('pornhub.com', 'AAAA')) == ['::'])
check('TLD block .xxx', addrs(q('anything.xxx')) == ['0.0.0.0'])
check('bypass -> NXDOMAIN', q('dns.google').rcode() == dns.rcode.NXDOMAIN)
check('firefox canary -> NXDOMAIN', q('use-application-dns.net').rcode() == dns.rcode.NXDOMAIN)
check('forward via primary', addrs(q('example.org')) == ['93.184.216.34'])
t0 = time.time(); r = q('slow.example')
check('fallback to secondary (%.1fs)' % (time.time() - t0), addrs(r) == ['93.184.216.3'])
r = q('www.google.com.br')
cn = [x.to_text() for rr in r.answer if rr.rdtype == dns.rdatatype.CNAME for x in rr]
check('safesearch CNAME', cn == ['forcesafesearch.google.com.'] and addrs(r) == ['216.239.38.120'])
check('safesearch keeps question', r.question[0].name.to_text() == 'www.google.com.br.')
check('lumen.local -> device IP', addrs(q('lumen.local')) == ['127.0.0.1'])
check('rebinding A -> NXDOMAIN', q('rebind.example').rcode() == dns.rcode.NXDOMAIN)
check('rebinding hint in HTTPS -> NXDOMAIN', q('rebind.example', 'HTTPS').rcode() == dns.rcode.NXDOMAIN)
check('HTTPS record of a public site passes', len(q('example.org', 'HTTPS').answer) == 1)
check('rebinding mapped AAAA -> NXDOMAIN', q('rebind.example', 'AAAA').rcode() == dns.rcode.NXDOMAIN)
check('resolver block 0.0.0.0 passes', addrs(q('nulled.example')) == ['0.0.0.0'])
check('plex.direct may point home', addrs(q('192-168-1-9.x.plex.direct')) == ['192.168.1.9'])
check('big answer over UDP is cut (TC)', bool(q('big.example', 'TXT').flags & dns.flags.TC))
check('profile is not public', not q('_perfil.lumen.local', 'TXT').answer)
# garbage must not crash the server
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'\x00\x01garbage', (S, P))
check('survives garbage', addrs(q('example.org')) == ['93.184.216.34'])
def qt(name, t='A'):
    return dns.query.tcp(dns.message.make_query(name, t), S, port=P, timeout=5)
check('TCP blocked -> 0.0.0.0', addrs(qt('pornhub.com')) == ['0.0.0.0'])
check('TCP forward', addrs(qt('example.org')) == ['93.184.216.34'])
r = qt('big.example', 'TXT')
check('TCP big answer (%d bytes)' % len(r.to_wire()), sum(len(rr) for rr in r.answer) == 60)
r = qt('www.bing.com')
check('TCP safesearch CNAME', any(rr.rdtype == dns.rdatatype.CNAME for rr in r.answer))
r = q('1.0.0.127.in-addr.arpa', 'PTR')
check('PTR own IP -> lumen.lan', [x.to_text() for rr in r.answer for x in rr] == ['lumen.lan.'])
with cf.ThreadPoolExecutor(32) as ex:
    res = list(ex.map(lambda i: addrs(q('host%d.example.org' % i)), range(300)))
check('300 concurrent queries answered', all(a == ['93.184.216.34'] for a in res))
print('FAILED' if fails else 'ALL PASSED')
raise SystemExit(1 if fails else 0)
