# Whole-firmware checks against the board running in QEMU. usage: check.py claim | main | lock1 | lock2 | lock3 | boot | norelease | ota | refuse | fallback | nolist
import concurrent.futures as cf, hashlib, http.client, json, os, re, secrets, socket, subprocess, sys, time
import dns.edns, dns.exception, dns.message, dns.query, dns.rcode, dns.flags
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
HERE = os.path.dirname(os.path.abspath(__file__)); ST = HERE + '/state/'
PIN = '246810'; REC = open(ST + 'rec').read() if os.path.exists(ST + 'rec') else ''
fails = 0
def check(l, c, extra=''):
    global fails
    print(('ok   ' if c else 'FAIL ') + l, extra if not c else '', flush=True); fails += not c
def http_(m, path, body=None, cookie='', host='lumen.local', csrf=True):
    c = http.client.HTTPConnection('127.0.0.1', 8080, timeout=15)
    h = {'Host': host, 'Cookie': cookie}
    if csrf and m == 'POST': h['X-Lumen'] = '1'
    if body is not None and not isinstance(body, (str, bytes)): body = json.dumps(body)
    c.putrequest(m, path, skip_host=True)
    if body is not None: h['Content-Length'] = str(len(body))
    for k, v in h.items(): c.putheader(k, v)
    c.endheaders(); 
    if body: c.send(body.encode() if isinstance(body, str) else body)
    r = c.getresponse(); d = r.read()
    try: j = json.loads(d)
    except Exception: j = d
    return r.status, j, (r.getheader('Set-Cookie') or '').split(';')[0]
def q(n, t='A', tcp=False):
    m = dns.message.make_query(n, t)
    if tcp: return dns.query.tcp(m, '127.0.0.1', port=15353, timeout=8)
    for wait in (3, 3, 6):   # clients ask again; the emulated network card drops a frame now and then
        try: return dns.query.udp(m, '127.0.0.1', port=15353, timeout=wait)
        except dns.exception.Timeout: pass
    raise TimeoutError(n)
def A(r): return [x.to_text() for rr in r.answer for x in rr if rr.rdtype == 1]
def st(f, on=True):
    if on: open(ST + f, 'w').close()
    elif os.path.exists(ST + f): os.remove(ST + f)
class Seal:
    def __init__(s, code):
        k = hashlib.pbkdf2_hmac('sha256', code.replace('-', '').encode(), b'LUMEN-PAIR-1', 4096, 68); s.id, s.c, s.s = k[:4], k[4:36], k[36:]
    def ask(s, n, t='A', flip=False, timeout=6, app=None, ctr=None):   # ctr: the counter apps from 0.1.9 on put in the nonce
        nonce = secrets.token_bytes(12) if ctr is None else ctr.to_bytes(8, 'big') + secrets.token_bytes(4); aad = b'LMN1' + s.id + nonce; m = dns.message.make_query(n, t)
        if app: m.use_edns(0, payload=1232, options=[dns.edns.GenericOption(65001, app)])
        p = bytearray(aad + AESGCM(s.c).encrypt(nonce, m.to_wire(), aad))
        if flip: p[30] ^= 1
        s.sent = bytes(p); return s.send(s.sent, timeout)
    def send(s, p, timeout=6):   # also what somebody who recorded it would do
        nonce = p[8:20]; u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(timeout); u.sendto(p, ('127.0.0.1', 5453))
        try: d = u.recv(4096)
        except socket.timeout: return None
        assert d[:4] == b'LMN2'
        s.last = d
        return dns.message.from_wire(AESGCM(s.s).decrypt(d[4:16], d[16:], b'LMN2' + s.id + nonce))
def login(pin): return http_('POST', '/api/login', {'pin': pin})
def wait_update(ck):
    while True:
        s = http_('GET', '/api/status', cookie=ck)[1]
        if not s['updating']: return s
        time.sleep(.5)
def done(): print('FAILED' if fails else 'ALL PASSED'); sys.exit(bool(fails))
mode = sys.argv[1]
if mode == 'claim':   # a new board: nobody owns it, the wizard creates the PIN
    j = http_('GET', '/api/status')[1]; check('new board says so', set(j) == {'version', 'authed', 'lockout', 'setup'} and 0 < j['setup'] <= 1800, j)
    check('no PIN opens it', login('000000')[0] == 403 and login('')[0] == 403 and http_('GET', '/api/config')[0] == 401 and http_('POST', '/api/login', {'recovery': '', 'newpin': '123456'})[0] == 403)
    check('and it costs no tries', http_('GET', '/api/status')[1]['lockout'] == 0)
    check('setup needs the CSRF header', http_('POST', '/api/setup', {'pin': PIN}, csrf=False)[0] == 403)
    check('setup from another site refused', http_('POST', '/api/setup', {'pin': PIN}, host='evil.com')[0] == 421)
    for bad in ('12345', 'abcdef', '1234567890123', 123456, None): check('first PIN %r refused' % (bad,), http_('POST', '/api/setup', {'pin': bad})[0] == 400)
    s, j, ck = http_('POST', '/api/setup', {'pin': PIN}); check('PIN created', s == 200 and re.fullmatch(r'([A-HJ-NP-Z2-9]{4}-){2}[A-HJ-NP-Z2-9]{4}', j['recovery']), j)
    rec0 = j['recovery']; check('already inside, wizard open', http_('GET', '/api/status', cookie=ck)[1].get('wizard') is True)
    check('nobody else can claim it', http_('POST', '/api/setup', {'pin': '999999'})[0] == 409); check('no longer new', 'setup' not in http_('GET', '/api/status')[1])
    c = http_('GET', '/api/config', cookie=ck)[1]; check('router read from the network', (c['gw_now'], c['mask_now']) == ('1.1.1.2', '255.255.255.0'), c)
    for p in ('setup/done', 'recovery'): check('POST /api/%s needs PIN' % p, http_('POST', '/api/' + p, {})[0] == 401)
    check('new recovery code needs the PIN again', http_('POST', '/api/recovery', {'pin': '111111'}, cookie=ck)[0] == 403)
    s, j, _ = http_('POST', '/api/recovery', {'pin': PIN}, cookie=ck); check('new recovery code', s == 200 and j['recovery'] != rec0, j); open(ST + 'rec', 'w').write(j['recovery'])
    check('old recovery code is dead', http_('POST', '/api/login', {'recovery': rec0, 'newpin': '123456'})[0] == 403)
    check('wizard done', http_('POST', '/api/setup/done', {}, cookie=ck)[0] == 200 and http_('GET', '/api/status', cookie=ck)[1]['wizard'] is False)
    check('no secret in the serial log', PIN not in open(ST + 'serial.log', errors='replace').read() and j['recovery'] not in open(ST + 'serial.log', errors='replace').read()); check('PIN enters', login(PIN)[0] == 200); done()
def fw(ck): return http_('GET', '/api/status', cookie=ck)[1]
NEWV = os.environ.get('NEWV', '0.1.99')
if mode in ('norelease', 'ota', 'refuse'):   # after claim. norelease: no release yet. ota: state/ota.bin is a good build of version NEWV. refuse: it is one the board must not take
    ck = login(PIN)[2]; t = time.time(); old = fw(ck)
    while time.time() - t < 90:
        f = fw(ck)['fw']
        if f['latest'] or f['error']: break
        time.sleep(1)
    asked = open(ST + 'log').read()
    check('asks the lumen repository', '/repos/cassiodeveloper/lumen/releases/latest' in asked and '/lumen-dns/' not in asked)
    if mode == 'norelease': check('no release: nothing to install', f['available'] is False and 'nenhuma' in f['error'], f); check('update refused', http_('POST', '/api/fwupdate', {}, cookie=ck)[0] != 200); done()
    check('new version offered', f['latest'] == NEWV and f['available'] is True, f)
    check('update starts', http_('POST', '/api/fwupdate', {}, cookie=ck)[0] == 200); t = time.time(); v = ''
    if mode == 'refuse':
        while time.time() - t < 300:
            f = fw(ck)
            if f['fw']['state'] == 'error': break
            time.sleep(1)
        check('refused with a reason', f['fw']['state'] == 'error' and os.environ.get('WHY', 'assinatura') in f['fw']['error'], f['fw'])
        check('same version, never restarted', f['version'] == old['version'] and f['uptime'] >= old['uptime'], f); check('still filtering', A(q('nsfw5.v1.test')) == ['0.0.0.0']); done()
    while time.time() - t < 400 and v != NEWV:
        time.sleep(3)
        try: v = http_('GET', '/api/status')[1]['version']
        except Exception: pass
    check('board came back on the new version', v == NEWV, v)
    asked = open(ST + 'log').read(); check('took only the board file', asked.count('/download/') == 1 and '-app-ota.bin' in asked and '.zip' not in asked, asked[-600:])
    s, j, ck = login(PIN); check('same PIN after the update', s == 200); f = fw(ck); check('no wizard, nothing pending', not f.get('wizard') and not f['fw']['available'], f); done()
SAFE, OPEN = ['93.184.216.34'], ['93.184.216.99']   # who answered: a family resolver or the plain one
def status(ck): return http_('GET', '/api/status', cookie=ck)[1]
def until(f, limit):
    t = time.time()
    while time.time() - t < limit:
        try:
            if f(): return time.time() - t
        except TimeoutError: pass
        time.sleep(.5)
    return None
if mode == 'fallback':   # after claim, with lists
    ck = login(PIN)[2]; n = 0
    def fresh():
        global n; n += 1; return A(q('f%d.example.org' % n))
    check('normal', fresh() == SAFE and status(ck)['fallback'] is False)
    st('family_down'); t = time.time(); seen = [fresh() for _ in range(6)]; st('family_down', False)
    check('short failure (%.0fs): never the plain resolver' % (time.time() - t), OPEN not in seen, seen); check('and it recovers', until(lambda: fresh() == SAFE, 20) is not None and not status(ck)['fallback'])
    st('all_down'); time.sleep(35); check('internet out: no answer, not called a fallback', fresh() == [] and not status(ck)['fallback'])
    st('all_down', False); r = [fresh() for _ in range(10)]; check('internet back: straight to the family resolvers', OPEN not in r and SAFE in r, r)
    until(lambda: fresh() == SAFE, 20); st('family_down'); w = until(lambda: fresh() == OPEN, 90); check('all family resolvers out: house online again after %ss' % (w and round(w)), w and w > 15)
    s = status(ck); check('panel says so', s['fallback'] is True, s)
    check('lists still block', A(q('nsfw5.v1.test')) == ['0.0.0.0'] and A(q('www.porn9.v1.test')) == ['0.0.0.0'])
    check('bypass still closed', q('dns.google').rcode() == dns.rcode.NXDOMAIN); check('SafeSearch still on', A(q('www.google.com')) == ['216.239.38.120']); check('rebinding still refused', q('rebind.example').rcode() == dns.rcode.NXDOMAIN)
    check('TCP too', A(q('tcp.example.org', tcp=True)) == OPEN)
    t = time.time(); r = [fresh() for _ in range(40)]; check('40 lookups in %.1fs' % (time.time() - t), r == [OPEN] * 40 and time.time() - t < 20)
    st('family_down', False); w = until(lambda: not status(ck)['fallback'], 30); check('back to the family resolvers by itself in %ss' % (w and round(w)), w is not None)
    check('and answers are filtered again', [fresh() for _ in range(5)] == [SAFE] * 5); done()
if mode == 'nolist':   # after claim on a board whose lists never came (fail_* set)
    ck = login(PIN)[2]; check('no list', status(ck)['hashes'] == 0); check('filtered DNS works alone', A(q('a.example.org')) == SAFE)
    st('family_down'); t = time.time(); r = []
    while time.time() - t < 60: r.append(A(q('b%d.example.org' % len(r)))); time.sleep(2)
    check('nothing left to filter with: stays closed', not any(r), r)
    for f in ('bypass', 'porn', 'nsfw', 'oisd'): st('fail_' + f, False)
    http_('POST', '/api/update', {}, cookie=ck); w = until(lambda: status(ck)['hashes'] == 240000, 120); check('the board itself fetches the lists', w is not None, status(ck))
    w = until(lambda: A(q('c%d.example.org' % time.time())) == OPEN, 30); check('with lists, the house goes online', w is not None); check('and they block', A(q('nsfw5.v1.test')) == ['0.0.0.0'])
    st('family_down', False); check('back', until(lambda: not status(ck)['fallback'], 30) is not None); done()
if mode == 'lock1':
    ck = login(PIN)[2]
    for i in range(2): check('wrong PIN %d' % (i + 1), login('000000')[0] == 403)
    check('third one, on the PIN change of an open panel', http_('POST', '/api/pin', {'current': '000000', 'pin': '999999'}, cookie=ck)[0] == 403)
    check('no PIN change now, even with the right one', http_('POST', '/api/pin', {'current': PIN, 'pin': '999999'}, cookie=ck)[0] == 429)
    check('4th try refused even with the right PIN', login(PIN)[0] == 429); l = http_('GET', '/api/status')[1]['lockout']; check('5 minutes', 280 < l <= 300, l)
    check('recovery is locked too', http_('POST', '/api/login', {'recovery': REC, 'newpin': '12345678'})[0] == 429); done()
if mode == 'lock2':
    check('still owned after a restart', 'setup' not in http_('GET', '/api/status')[1] and http_('POST', '/api/setup', {'pin': '999999'})[0] == 409)
    l = http_('GET', '/api/status')[1]['lockout']; check('still locked after the plug was pulled', 200 < l <= 300, l); check('right PIN refused', login(PIN)[0] == 429); done()
if mode == 'lock3':
    check('wait over: a wrong PIN is again just wrong', login('000000')[0] == 403); check('right PIN enters', login(PIN)[0] == 200)
    for i in range(2): login('000000')
    check('success reset the count', login(PIN)[0] == 200)
    s, j, ck = http_('POST', '/api/login', {'recovery': REC.lower(), 'newpin': '87654321'}); check('recovery sets a new PIN', s == 200, j)
    s, j, ck = login('87654321'); check('new PIN works', s == 200); pr = lambda: http_('GET', '/api/pair', cookie=ck)[1]
    check('and can be changed from there', http_('POST', '/api/pin', {'current': '87654321', 'pin': '13579135'}, cookie=ck)[0] == 200 and login('13579135')[0] == 200)
    j = pr(); check('computer remembered after a restart', j[0]['ver'] == '0.1.9' and j[0]['seen'] == -1, j)
    d = json.load(open(ST + 'pair.json')); P = Seal.__new__(Seal); k = bytes.fromhex(d['key']); P.id, P.c, P.s = k[:4], k[4:36], k[36:]
    check('packet recorded before the restart: answered, still not seen', P.send(bytes.fromhex(d['old'])) is not None and pr()[0]['seen'] == -1, pr())
    check('the computer itself: seen', P.ask('example.org', ctr=time.time_ns()) is not None and 0 <= pr()[0]['seen'] < 5, pr())
    check('own list for the next test', http_('POST', '/api/config', {'deny': 'mau.example'}, cookie=ck)[0] == 200); done()
if mode == 'boot':   # after lock3 and "run.sh hold": BOOT was held for 10 s and the board restarted by itself
    j = http_('GET', '/api/status')[1]; check('nobody owns it again', j.get('setup', 0) > 0, j); check('old PIN is gone', login('13579135')[0] == 403)
    d = json.load(open(ST + 'pair.json')); P = Seal.__new__(Seal); k = bytes.fromhex(d['key']); P.id, P.c, P.s = k[:4], k[4:36], k[36:]
    check('paired computer gets silence', P.ask('example.org', ctr=time.time_ns(), timeout=1.5) is None)
    s, j, ck = http_('POST', '/api/setup', {'pin': PIN}); check('new PIN created', s == 200, j)
    check('no computer left', http_('GET', '/api/pair', cookie=ck)[1] == []); c = http_('GET', '/api/config', cookie=ck)[1]
    check('address from the router again', c['static_ip'] is False, c); check('the family lists stay', 'mau.example' in c['deny'] and A(q('mau.example')) == ['0.0.0.0'], c['deny']); check('still filtering', A(q('nsfw5.v2.test')) == ['0.0.0.0']); done()

# --- closed doors
s, j, _ = http_('GET', '/api/status'); check('status without PIN says little', s == 200 and set(j) == {'version', 'authed', 'lockout'}, j)
for p in ('profile', 'config', 'recent', 'pair'): check('GET /api/%s needs PIN' % p, http_('GET', '/api/' + p)[0] == 401)
for p in ('config', 'update', 'profile', 'fwcheck', 'fwupdate', 'pin', 'reboot', 'pair/new', 'pair/remove', 'logout'): check('POST /api/%s needs PIN' % p, http_('POST', '/api/' + p, {})[0] == 401)
for h in ('evil.com', '1.1.1.20.evil.com', '127.0.0.1:8080', ''): check('Host %r refused' % h, http_('GET', '/', host=h)[0] in (400, 421))
for h in ('lumen.local', 'LUMEN.lan', '1.1.1.20'): check('Host %r ok' % h, http_('GET', '/', host=h)[0] == 200)
check('phone page stays open', http_('GET', '/celular')[0] == 200 and http_('GET', '/celular/lumen.mobileconfig')[0] == 200)
check('login needs the CSRF header', http_('POST', '/api/login', {'pin': PIN}, csrf=False)[0] == 403)
check('10 KB nested login refused', http_('POST', '/api/login', '[' * 10000)[0] == 400)
check('short nested login refused', http_('POST', '/api/login', '[' * 250)[0] == 400)
s, j, ck = login(PIN); check('login', s == 200, j)
s, j, _ = http_('POST', '/api/config', '{"a":' + '[' * 9000, cookie=ck); check('nested JSON refused when logged in', s == 400)
s0 = http_('GET', '/api/status', cookie=ck)[1]; check('full status with PIN', s0['ip'] == '1.1.1.20' and s0['hashes'] == 240000, s0)
s, j, ck2 = login(PIN); check('second session', s == 200)
check('logout needs CSRF', http_('POST', '/api/logout', cookie=ck2, csrf=False)[0] == 403)
check('logout ends only its own', http_('POST', '/api/logout', '{}', cookie=ck2)[0] == 200 and http_('GET', '/api/config', cookie=ck2)[0] == 401 and http_('GET', '/api/config', cookie=ck)[0] == 200)
net = {'static_ip': True, 'ip': '1.1.1.20', 'gw': '1.1.1.99', 'mask': '255.255.255.0'}
check('network change without PIN refused', http_('POST', '/api/config', net, cookie=ck)[0] == 403)
check('network change with wrong PIN refused', http_('POST', '/api/config', {**net, 'pin': '111111'}, cookie=ck)[0] == 403)
check('nothing changed', not http_('GET', '/api/config', cookie=ck)[1]['static_ip'])
check('network change with PIN', http_('POST', '/api/config', {**net, 'gw': '1.1.1.2', 'pin': PIN}, cookie=ck)[0] == 200)
for bad in ('12345', '1234567890123', 'abcdef'): check('PIN %s refused' % bad, http_('POST', '/api/pin', {'current': PIN, 'pin': bad}, cookie=ck)[0] == 400)
check('PIN change without the current one refused', http_('POST', '/api/pin', {'pin': '999999'}, cookie=ck)[0] == 403)
check('PIN change with a wrong current one refused', http_('POST', '/api/pin', {'current': '111111', 'pin': '999999'}, cookie=ck)[0] == 403)
check('and the PIN is still the same', login(PIN)[0] == 200 and login('999999')[0] == 403 and login(PIN)[0] == 200)
check('OpenDNS no longer accepted', http_('POST', '/api/config', {'upstream': ['208.67.222.123']}, cookie=ck)[0] == 400)
# --- DNS
check('forward', A(q('example.org')) == ['93.184.216.34']); check('forward TCP', A(q('example.org', tcp=True)) == ['93.184.216.34'])
check('listed name blocked', A(q('www.nsfw7.v1.test')) == ['0.0.0.0'])
check('SafeSearch', A(q('www.google.com')) == ['216.239.38.120'])
check('rebinding refused', q('rebind.example').rcode() == dns.rcode.NXDOMAIN and q('rebind.example', 'HTTPS').rcode() == dns.rcode.NXDOMAIN); check('HTTPS record of a public site passes', q('example.org', 'HTTPS').rcode() == 0 and q('example.org', 'HTTPS').answer)
t = time.time()
with cf.ThreadPoolExecutor(20) as ex: r = list(ex.map(lambda i: A(q('h%d.example.org' % i)), range(200)))
check('200 lookups in %.1fs' % (time.time() - t), all(x == ['93.184.216.34'] for x in r))
st('log', False); 
# --- pairing
s, j, _ = http_('POST', '/api/pair/new', {}, cookie=ck); check('pair code', s == 200 and re.fullmatch(r'([A-HJ-NP-Z2-9]{4}-){2}[A-HJ-NP-Z2-9]{4}', j['code']), j)
P = Seal(j['code']); X = Seal('AAAA-BBBB-CCCC')
check('unknown key gets silence', X.ask('example.org', timeout=1.5) is None)
check('tampered packet gets silence', P.ask('example.org', flip=True, timeout=1.5) is None)
check('not listed before first use', http_('GET', '/api/pair', cookie=ck)[1] == [])
r = P.ask('_perfil.lumen.local', 'TXT'); check('profile 0', 'catholic=0' in str(r), r)
http_('POST', '/api/profile', {'catholic': True}, cookie=ck); check('profile 1', 'catholic=1' in str(P.ask('_perfil.lumen.local', 'TXT')))
check('profile not on port 53', not q('_perfil.lumen.local', 'TXT').answer)
check('sealed forward', A(P.ask('example.org')) == ['93.184.216.34']); check('sealed block', A(P.ask('nsfw9.v1.test')) == ['0.0.0.0'])
check('sealed block reaches the feed', http_('GET', '/api/recent', cookie=ck)[1][0]['d'] == 'nsfw9.v1.test')
j = http_('GET', '/api/pair', cookie=ck)[1]; check('listed', len(j) == 1 and 0 <= j[0]['seen'] < 5 and j[0]['ver'] == j[0]['name'] == '', j)
P.ask('_perfil.lumen.local', 'TXT', app=b'0.1.7 PC-<b>ANA'); j = http_('GET', '/api/pair', cookie=ck)[1]; check('app version and name', (j[0]['ver'], j[0]['name']) == ('0.1.7', 'PC-bANA'), j)
P.ask('_perfil.lumen.local', 'TXT', app=b'x' * 900); check('nonsense ignored', http_('GET', '/api/pair', cookie=ck)[1][0]['ver'] == '0.1.7')
s, j2, _ = http_('POST', '/api/pair/new', {}, cookie=ck); P2 = Seal(j2['code']); check('second computer', P2.ask('example.org') is not None and P.ask('example.org') is not None)
check('remove', http_('POST', '/api/pair/remove', {'id': P2.id.hex()}, cookie=ck)[0] == 200 and P2.ask('example.org', timeout=1.5) is None and P.ask('example.org') is not None)
# apps from 0.1.9 on count their packets: one recorded and sent again must leave no trace
prof = ('_perfil.lumen.local', 'TXT'); pr = lambda: http_('GET', '/api/pair', cookie=ck)[1][0]; blk = lambda: http_('GET', '/api/status', cookie=ck)[1]['stats']['blocked']
P.ask(*prof, app=b'0.1.7 OLD', ctr=5); old = P.sent; check('no counter yet: repeats still count (0.1.8 and older)', pr()['name'] == 'OLD' and P.send(old) is not None and pr()['seen'] < 3)
P.ask(*prof, app=b'0.1.9 PC-ANA', ctr=time.time_ns()); first = P.sent; check('app 0.1.9', (pr()['ver'], pr()['name']) == ('0.1.9', 'PC-ANA'), pr())
time.sleep(4); check('repeated packet: answered, computer not seen', P.send(first) is not None and pr()['seen'] >= 3, pr())
check('packet from before the update: answered, version and name stay', P.send(old) is not None and (pr()['ver'], pr()['name']) == ('0.1.9', 'PC-ANA') and pr()['seen'] >= 3, pr())
n = blk(); r = P.ask('nsfw12.v1.test', ctr=time.time_ns()); check('new packet: seen and counted', A(r) == ['0.0.0.0'] and blk() == n + 1 and pr()['seen'] < 3, (n, blk(), pr()))
r = P.send(P.sent); check('the same one again: blocked, not counted', A(r) == ['0.0.0.0'] and blk() == n + 1, (n, blk()))
json.dump({'key': (P.id + P.c + P.s).hex(), 'old': first.hex()}, open(ST + 'pair.json', 'w'))
# --- lists: a failed one never opens anything
def update(*flags):
    for f in flags: st(f)
    http_('POST', '/api/update', {}, cookie=ck); time.sleep(.3); bad = n = 0
    while True:
        n += 1; bad += A(q('oisd%d.v1.test' % (n * 7))) != ['0.0.0.0']
        s = http_('GET', '/api/status', cookie=ck)[1]
        if not s['updating'] and n > 5: break
    for f in flags:
        if f != 'v2': st(f, False)
    return s, n, bad
for f, i in (('fail_nsfw', 2), ('cut_oisd', 3), ('empty_bypass', 0)):
    s, n, bad = update('v2', f)
    check('%s: old list kept, the others added' % f, s['kept'] and not s['lists'][i]['ok'] and s['lists'][i - 1]['ok'] and s['lists'][i]['count'] == 60000 and s['hashes'] > 240000 and s['error'] == '1 lista(s) falharam', s)
    check('%s: protected all along (%d lookups)' % (f, n), bad == 0, bad)
    check('%s: still blocking v1, v2 already in' % f, A(q('porn5.v1.test')) == ['0.0.0.0'] and A(q('%s5.v1.test' % f.split('_')[1])) == ['0.0.0.0'] and A(q('porn5.v2.test')) == ['0.0.0.0'])
s, n, bad = update('v2', 'gitlab_down'); seen = open(ST + 'log').read(); check('the reserve was asked', 'hagezi-mirror.dnsbunker.org /wildcard/nsfw-onlydomains.txt' in seen); check('GitLab gone: the reserve answers', not s['kept'] and s['hashes'] == 240000 and A(q('nsfw5.v2.test')) == ['0.0.0.0'], s)
s, n, bad = update('v2', 'small_porn')
check('small list accepted, new version in', not s['kept'] and s['hashes'] == 180050 and s['lists'][1]['prev'] == 60000 and A(q('porn5.v2.test')) == ['0.0.0.0'] and A(q('nsfw5.v1.test')) != ['0.0.0.0'], s)
check('PIN change', http_('POST', '/api/pin', {'current': PIN, 'pin': PIN}, cookie=ck)[0] == 200)
# --- impostor resolver
subprocess.run(['pkill', '-f', 'fake_net.py']); st('mitm'); subprocess.Popen(['/usr/bin/python3', HERE + '/fake_net.py'], stdout=open(ST + 'net.log', 'w'), stderr=subprocess.STDOUT); time.sleep(1.5)
check('resolver with a forged certificate: no answer', q('fresh.example.org').rcode() == dns.rcode.SERVFAIL)
check('blocks still work then', A(q('nsfw1.v2.test')) == ['0.0.0.0'])
st('mitm', False); time.sleep(1); check('back to normal', A(q('fresh2.example.org')) == ['93.184.216.34'])
check('board never restarted', http_('GET', '/api/status', cookie=ck)[1]['uptime'] > s0['uptime'])
done()
