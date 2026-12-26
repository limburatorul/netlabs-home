"""
Net Labs Home's settings checked end to end: profiles, hours, own services, lifting, forwarding, the log's note, backup.
Against a fresh run on test ports (a new data folder, with internet):
  STATE_DIRECTORY=<empty folder> NETLABS_HOME_DNS_PORT=5399 NETLABS_HOME_WEB_PORT=3999 NETLABS_HOME_PAGE_HTTP_PORT=3980 NETLABS_HOME_PAGE_HTTPS_PORT=3943 netlabs-home
  then   python check.py
"""
import json, socket, struct, sys, urllib.request, datetime, time, hmac, hashlib, base64
BASE = 'http://127.0.0.1:3999/api/v1'
cookie = None
def call(method, path, body=None):
    global cookie
    r = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
        headers={'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/json', **({'Cookie': cookie} if cookie else {})})
    try:
        with urllib.request.urlopen(r) as f:
            if f.headers.get('Set-Cookie'): cookie = f.headers['Set-Cookie'].split(';')[0]
            return json.loads(f.read() or 'null')
    except urllib.error.HTTPError as e:
        return {'http': e.code, **(json.loads(e.read() or '{}') or {})}
def ask(name, src='127.0.0.1', kind=1, full=False):
    q = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0' + struct.pack('>HH', kind, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(6)
    s.sendto(q, ('127.0.0.1', 5399)); r = s.recv(4096)
    an = struct.unpack('>H', r[6:8])[0]; at = len(q); out = []
    for _ in range(an):
        at += 2; t, c, ttl, n = struct.unpack('>HHIH', r[at:at+10]); at += 10
        out.append('.'.join(map(str, r[at:at+4])) if t == 1 else '::' if t == 28 and not any(r[at:at+16]) else 'CNAME'); at += n
    if full: return out or f'rcode {r[3] & 15}'
    return 'blocked' if out == ['0.0.0.0'] else 'CNAME' if 'CNAME' in out else 'answered' if out else f'rcode {r[3] & 15}'
failed = 0
def check(ok, what):
    global failed
    print(('ok    ' if ok else 'FAIL  ') + what)
    failed += not ok

call('POST', '/setup', {'password': 'test-password-1'}); call('POST', '/login', {'password': 'test-password-1'})
# A fresh run downloads its first lists (35 MB) and builds their rules: 16 s on a small VM. The checks below take
# those rules for granted, so they are waited for here, two minutes at most.
for _ in range(240):
    if ask('doubleclick.net') == 'blocked': break
    time.sleep(0.5)
check(ask('doubleclick.net') == 'blocked', 'the first lists are in: a listed name is blocked')
now = datetime.datetime.now(); hm = lambda d: d.strftime('%H:%M'); today = (now.weekday() + 1) % 7
soon, later = hm(now + datetime.timedelta(hours=2)), hm(now + datetime.timedelta(hours=3))
base = {'lists': True, 'safeSearch': False, 'services': [], 'serviceHours': [], 'offline': []}

kids = call('POST', '/profiles', {'name': 'Kids'})['id']
check(call('PUT', '/clients/profile', {'device': '127.0.0.2', 'profile': kids}) == {'ok': True}, 'a device is put in the profile')
check(call('PUT', '/clients/profile', {'device': '127.0.0.3', 'profile': 'nope'}).get('http') == 404, 'not in a profile that isn\'t there')
check(call('PUT', '/policy', {'profile': kids, 'policy': {**base, 'services': ['youtube']}}) == {'ok': True}, 'the profile blocks YouTube')
check(ask('www.youtube.com', '127.0.0.2') == 'blocked' and ask('www.youtube.com') == 'answered', 'blocked for its device, not for the home')

# several hours: one that isn't now and one that is
hours = [{'from': soon, 'to': later, 'days': [today]}]
call('PUT', '/policy', {'profile': kids, 'policy': {**base, 'services': ['youtube'], 'serviceHours': hours}})
check(ask('www.youtube.com', '127.0.0.2') == 'answered', 'with hours that aren\'t now, the service is open')
call('PUT', '/policy', {'profile': kids, 'policy': {**base, 'services': ['youtube'], 'serviceHours': hours + [{'from': hm(now), 'to': soon, 'days': [today]}]}})
check(ask('www.youtube.com', '127.0.0.2') == 'blocked', 'a second stretch that is now blocks it')
check(call('PUT', '/policy', {'profile': kids, 'policy': {**base, 'offline': [{'from': '9', 'to': 'x', 'days': []}]}}).get('http') == 400, 'hours that don\'t read are refused')

# lifting
call('PUT', '/policy', {'profile': kids, 'policy': {**base, 'services': ['youtube'], 'offline': [{'from': hm(now), 'to': soon, 'days': [today]}]}})
check(ask('example.com', '127.0.0.2') == 'blocked', 'hours without internet block everything for the profile')
call('POST', '/policy/lift', {'profile': kids, 'minutes': 30})
check(ask('example.com', '127.0.0.2') == 'answered' and ask('www.youtube.com', '127.0.0.2') == 'answered' and ask('doubleclick.net', '127.0.0.2') == 'blocked', 'lifted: the hours and the service go, the lists stay')
p = [x for x in call('GET', '/profiles')['profiles'] if x['id'] == kids][0]
check(p['policy']['liftedUntil'] is not None and p['devices'] == ['127.0.0.2'], 'the profile says until when, and names its device')
call('PUT', '/policy', {'profile': kids, 'policy': {**base, 'services': ['youtube']}})
check(ask('www.youtube.com', '127.0.0.2') == 'answered', 'a change to the policy keeps it lifted')
call('POST', '/policy/lift', {'profile': kids, 'minutes': None})
check(ask('www.youtube.com', '127.0.0.2') == 'blocked', 'put back: blocked again')

# a service of the home's own
check(call('POST', '/services', {'name': 'Example', 'domains': 'not a domain'}).get('http') == 400, 'a service without domains is refused')
call('POST', '/services', {'name': 'Example', 'domains': 'example.com, example.org'})
own = [g for g in call('GET', '/services') if g['name'] == 'Your own'][0]['services'][0]
call('PUT', '/policy', {'profile': None, 'policy': {**base, 'services': [own['id']], 'safeSearch': True}})
check(ask('www.example.com') == 'blocked' and ask('www.example.com', '127.0.0.2') == 'answered', 'the home blocks its own service; the profile doesn\'t')
call('DELETE', '/services/' + own['id'])
check(ask('www.example.com') == 'answered' and call('GET', '/profiles')['home']['services'] == [], 'taken away: unblocked, and out of the policy')

# safe search and the log's note; a profile with the lists off
check(ask('www.google.com') == 'CNAME', 'safe search answers Google as an alias')
call('PUT', '/policy', {'profile': kids, 'policy': {**base, 'lists': False}})
check(ask('doubleclick.net', '127.0.0.2') == 'answered', 'a profile with the lists off isn\'t filtered')
notes = {(e['name'], e['note']) for e in call('GET', '/log?limit=20')}
check(('www.google.com', 'safe search') in notes and ('doubleclick.net', 'its profile has the lists off') in notes, 'the log says why: ' + str(sorted(n for _, n in notes if n)))

# names asked of another server: one that doesn't answer shows the route is taken
check(call('PUT', '/forwards', {'text': 'lan'}).get('http') == 400 and call('PUT', '/forwards', {'text': 'lan 127.0.0.1:5399'}).get('http') == 400, 'a route that doesn\'t read, or to this server, is refused')
call('PUT', '/forwards', {'text': '# the router\nexample.net 127.0.0.9:5999'})
check(ask('www.example.net') == 'rcode 2' and ask('example.org') == 'answered', 'a routed domain is asked of its server only (none there: no answer)')
call('PUT', '/forwards', {'text': ''})
check(ask('www.example.net') == 'answered', 'no routes: the upstreams again')

# a profile deleted: its device follows the home
call('PUT', '/policy', {'profile': None, 'policy': {**base, 'services': ['youtube']}})
call('DELETE', '/profiles/' + kids)
check(ask('www.youtube.com', '127.0.0.2') == 'blocked' and [c['profile'] for c in call('GET', '/clients') if c['address'] == '127.0.0.2'] == [None], 'the profile deleted: its device is the home\'s again')

# a device's name, and the pause
call('PUT', '/clients/name', {'address': '127.0.0.2', 'name': 'Tablet'})
check([c['name'] for c in call('GET', '/clients') if c['address'] == '127.0.0.2'] == ['Tablet'], 'a device is given a name')
check(ask('doubleclick.net') == 'blocked' and call('POST', '/pause', {'minutes': 5}) == {'ok': True} and ask('doubleclick.net') == 'answered', 'paused: the lists let names through')
check(call('POST', '/resume') == {'ok': True} and ask('doubleclick.net') == 'blocked', 'turned back on: blocked again')
check(call('GET', '/check?name=doubleclick.net')['blocked'] and not call('GET', '/check?name=example.org')['blocked'], 'the name check says what the filter does')
s = call('GET', '/summary?days=1')
check(s['queries'] > 20 and any(d['address'] == '127.0.0.2' for d in s['devices']) and len(s['upstreams']) >= 1, 'the dashboard counts the devices and the upstream servers')

# $important as AdGuard Home reads it, a record for every name under a domain, and a category for a profile
call('PUT', '/rules', {'text': '@@||doubleclick.net^\n||doubleclick.net^$important\n||example.org^\n@@||example.org^$important'})
check(ask('doubleclick.net') == 'blocked' and ask('example.org') == 'answered', 'an important block wins over an allow, an important allow over a block')
call('PUT', '/rules', {'text': ''})
call('PUT', '/records', {'text': '192.168.9.9 *.home.lab'})
check(ask('nas.home.lab') == 'answered' and ask('a.b.home.lab') == 'answered' and ask('home.lab') != 'answered', 'a starred record answers every name under its domain')
call('PUT', '/records', {'text': ''})
import time
teens = call('POST', '/profiles', {'name': 'Teens'})['id']; call('PUT', '/clients/profile', {'device': '127.0.0.3', 'profile': teens})
call('PUT', '/policy', {'profile': teens, 'policy': {**base, 'categories': ['adult']}})
for _ in range(60):
    if ask('www.pornhub.com', '127.0.0.3') == 'blocked': break
    time.sleep(1)
check(ask('www.pornhub.com', '127.0.0.3') == 'blocked' and ask('www.pornhub.com') != 'blocked', 'a category blocks for its profile only')
check('category' in call('GET', '/check?name=www.pornhub.com&device=127.0.0.3')['why'], 'the name check names the category')
call('PUT', '/rules', {'text': '@@||pornhub.com^'})
check(ask('www.pornhub.com', '127.0.0.3') != 'blocked', 'an allow rule of your own opens what a category blocks')
call('PUT', '/rules', {'text': ''}); call('DELETE', '/profiles/' + teens)
check(call('PUT', '/policy', {'profile': None, 'policy': {**base, 'categories': ['nope']}}).get('http') == 400, 'an unknown category is refused')

# how it asks and answers: the blocked answer's kind, a fallback server, every upstream at once
OPT = call('GET', '/options')
check(OPT['lookAlikes'] and OPT['versionCheck'] and not OPT['race'] and not OPT['rebinding'] and OPT['blockMode'] == 0, 'the options start as they should')
call('PUT', '/options', {**OPT, 'blockMode': 1}); nx = ask('doubleclick.net')
call('PUT', '/options', {**OPT, 'blockMode': 2}); refused = ask('doubleclick.net')
call('PUT', '/options', OPT)
check(nx == 'rcode 3' and refused == 'rcode 5' and ask('doubleclick.net') == 'blocked', 'a blocked name is answered as the options say: ' + nx + ', ' + refused)
check(call('PUT', '/options', {**OPT, 'blockMode': 7}).get('http') == 400 and call('PUT', '/options', {**OPT, 'fallback': ['127.0.0.1:5399']}).get('http') == 400, 'options that don\'t read, or a fallback that is this server, are refused')
UP = [u['address'] for u in call('GET', '/status')['dns']['upstreams']]
call('PUT', '/upstreams', {'servers': ['127.0.0.9:5999']})
check(ask('fallback-one.example.com') == 'rcode 2', 'with a dead upstream and no fallback, no answer')
call('PUT', '/options', {**OPT, 'fallback': ['1.1.1.1']})
check(ask('example.com') == 'answered', 'the fallback server answers when the upstream doesn\'t')
call('PUT', '/upstreams', {'servers': ['127.0.0.9:5999', '1.1.1.1']}); call('PUT', '/options', {**OPT, 'race': True})
began = time.time(); raced = ask('example.org'); took = time.time() - began
check(raced == 'answered' and took < 2, f'asked at once, the live server answers without waiting for the dead one ({took:.2f} s)')
call('PUT', '/options', OPT); call('PUT', '/upstreams', {'servers': UP})

# its own protections: look-alike names, an answer pointing at a home address, an alias of a blocked name
check(ask('xn--80ak6aa92e.com') == 'blocked', 'a name in Cyrillic letters drawn like Latin ones is blocked')
call('PUT', '/rules', {'text': '@@||xn--80ak6aa92e.com^'})
check(ask('xn--80ak6aa92e.com') != 'blocked', 'unless an allow rule of your own names it')
call('PUT', '/rules', {'text': ''})
check(ask('localtest.me') == 'answered', 'a public name answering 127.0.0.1 passes while the protection is off')
call('PUT', '/options', {**OPT, 'rebinding': True})
check(ask('localtest.me') == 'blocked' and ask('example.com') == 'answered', 'and is blocked when it is on; ordinary names are not')
check(any(e['name'] == 'localtest.me' and e['blockedBy'] == 'DNS rebinding protection' for e in call('GET', '/log?limit=10')), 'the log says why')
call('PUT', '/options', OPT)
before = ask('www.microsoft.com')
call('PUT', '/rules', {'text': '||edgekey.net^'})
check(before != 'blocked' and ask('www.microsoft.com') == 'blocked', 'a name is blocked when what it is an alias of is blocked')
call('PUT', '/rules', {'text': ''})

# a category for the ways around the filter
away = call('POST', '/profiles', {'name': 'Around'})['id']; call('PUT', '/clients/profile', {'device': '127.0.0.3', 'profile': away})
call('PUT', '/policy', {'profile': away, 'policy': {**base, 'categories': ['bypass']}})
for _ in range(60):
    if ask('nordvpn.com', '127.0.0.3') == 'blocked': break
    time.sleep(1)
check(ask('nordvpn.com', '127.0.0.3') == 'blocked' and ask('nordvpn.com') != 'blocked', 'the bypass category blocks a VPN\'s site for its profile only')
call('DELETE', '/profiles/' + away)

# the family's side: a daily time for a service, lifting keeps the rest, a request from the device, word sent
fam = call('POST', '/profiles', {'name': 'Family'})['id']; call('PUT', '/clients/profile', {'device': '127.0.0.3', 'profile': fam})
check(call('PUT', '/policy', {'profile': fam, 'policy': {**base, 'limits': {'nope': 5}}}).get('http') == 400 and call('PUT', '/policy', {'profile': fam, 'policy': {**base, 'limits': {'netflix': 0}}}).get('http') == 400, 'a daily time for an unknown service, or of no minutes, is refused')
call('PUT', '/policy', {'profile': fam, 'policy': {**base, 'limits': {'netflix': 4}, 'categories': ['gambling'], 'services': ['tiktok']}})
first = ask('www.netflix.com', '127.0.0.3'); usedNow = call('GET', '/usage?profile=' + fam).get('netflix', 0)
check(first != 'blocked' and usedNow >= 1, f'the first query within the day\'s time passes and counts ({usedNow} min marked)')
check(ask('www.netflix.com', '127.0.0.3') == 'blocked' and ask('www.netflix.com') != 'blocked', 'past its time the service is blocked for the profile, not for the home')
check('used up' in call('GET', '/check?name=www.netflix.com&device=127.0.0.3')['why'], 'the name check says the time is used up')
call('POST', '/policy/lift', {'profile': fam, 'minutes': 30})
kept = [x for x in call('GET', '/profiles')['profiles'] if x['id'] == fam][0]['policy']
check(ask('www.netflix.com', '127.0.0.3') != 'blocked' and kept['categories'] == ['gambling'] and kept['limits'] == {'netflix': 4} and kept['services'] == ['tiktok'], 'lifting opens it and keeps the categories, the limits and the services as they were')
call('POST', '/policy/lift', {'profile': fam, 'minutes': None})

# a device asks for what was blocked for it; the one who runs the filter says yes
def open_call(method, src, body=None):
    import http.client
    c = http.client.HTTPConnection('127.0.0.1', 3999, timeout=10, source_address=(src, 0))
    c.request(method, '/api/v1/ask', body=json.dumps(body) if body is not None else None, headers={'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/json'})
    r = c.getresponse(); data = json.loads(r.read() or 'null'); return r.status, data
ask('www.tiktok.com', '127.0.0.3')
st, seen = open_call('GET', '127.0.0.3')
check(st == 200 and any(b['name'] == 'www.tiktok.com' and b['reason'] == 'Blocked service: TikTok' for b in seen['blocked']), 'without signing in, a device sees what was blocked for it')
check(not any(b['name'] == 'www.tiktok.com' for b in open_call('GET', '127.0.0.4')[1]['blocked']), 'and not what was blocked for another')
check(open_call('POST', '127.0.0.3', {'name': 'never-asked.example'})[0] == 400, 'it can ask only for a name that was blocked for it')
check(open_call('POST', '127.0.0.3', {'name': 'www.tiktok.com'})[0] == 200, 'it asks for the name')
waiting = call('GET', '/requests')
check(len(waiting) == 1 and waiting[0]['name'] == 'www.tiktok.com' and waiting[0]['opens'] == 'lift', 'the request waits on the Dashboard')
call('POST', '/requests/' + waiting[0]['id'] + '/approve')
check(ask('www.tiktok.com', '127.0.0.3') != 'blocked' and call('GET', '/requests') == [], 'yes opens it for that device\'s profile, and the request is gone')
call('DELETE', '/profiles/' + fam)

# the page for blocked names (run with NETLABS_HOME_PAGE_HTTP_PORT=3980 NETLABS_HOME_PAGE_HTTPS_PORT=3943: 80 and 443 aren't the test's)
import http.client, ssl
def page(host, path='/', method='GET', body=None, headers={}, tls=False):
    if tls:   # with the name as SNI, as a browser sends it (Python sends none for an address)
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        c = http.client.HTTPSConnection('127.0.0.1', 3943, timeout=10, context=ctx)
        c.sock = ctx.wrap_socket(socket.create_connection(('127.0.0.1', 3943), timeout=10), server_hostname=host)
    else: c = http.client.HTTPConnection('127.0.0.1', 3980, timeout=10)
    c.request(method, path, body=body, headers={'Host': host, **headers})
    r = c.getresponse(); text = r.read().decode('utf-8', 'replace')
    cert = c.sock.getpeercert(binary_form=True) if tls else None
    return r.status, dict(r.getheaders()), text, cert
OPT = call('GET', '/options')
check(call('PUT', '/options', {**OPT, 'blockMode': 3}) == {'ok': True}, 'a blocked name can be answered with this server\'s page')
check(ask('doubleclick.net', full=True) == ['127.0.0.1'] and ask('doubleclick.net', kind=28) == 'rcode 0' and ask('example.org') == 'answered', 'A gets the address it was asked at, AAAA at an IPv4 address nothing; allowed names as ever')
check('page answers there' in (call('GET', '/status')['dns']['page'] or ''), 'Settings says the page answers: ' + str(call('GET', '/status')['dns']['page']))
st, hd, text, _ = page('doubleclick.net', '/some/path?x=1')
check(st == 200 and 'no-store' in hd.get('Cache-Control', '') and '<meta name="netlabs-home-blocked" content="doubleclick.net">' in text
      and '<meta name="netlabs-home-server" content="http://127.0.0.1:3999/">' in text and '<meta name="netlabs-home-reason" content="' in text
      and 'content=""' not in text.split('netlabs-home-reason')[1][:12], 'over http, the blocked name gets the page, with the meta tags')
st, hd, text, cert = page('doubleclick.net', tls=True)
check(st == 200 and 'netlabs-home-blocked" content="doubleclick.net"' in text and cert and b'doubleclick.net' in cert, 'over https too, with a certificate made for that name')
alpn = ssl.create_default_context(); alpn.check_hostname = False; alpn.verify_mode = ssl.CERT_NONE; alpn.set_alpn_protocols(['h2', 'http/1.1'])
with alpn.wrap_socket(socket.create_connection(('127.0.0.1', 3943), timeout=10), server_hostname='doubleclick.net') as s: proto = s.selected_alpn_protocol()
check(proto == 'h2', 'and HTTP/2 offered, as Kestrel offers it (DNS over HTTPS shares this TLS): ' + str(proto))
check(page('doubleclick.net', '/.netlabs-home/blocked.js')[0] == 200 and page('doubleclick.net', '/.netlabs-home/lang/de.json')[2].startswith('{'), 'its script and languages under the same name')
check(page('127.0.0.1')[0] == 302 and page('127.0.0.1')[1].get('Location') == 'http://127.0.0.1:3999/', 'this server\'s own address goes to the interface')
check(page('doubleclick.net', '/.netlabs-home/ask', 'POST', json.dumps({'note': 'for work'}), {'Content-Type': 'application/json'})[0] == 403, 'asking without the header is refused')
st = page('doubleclick.net', '/.netlabs-home/ask', 'POST', json.dumps({'note': 'for work'}), {'Content-Type': 'application/json', 'X-Requested-With': 'netlabs-home'})[0]
asked = [r for r in call('GET', '/requests') if r['name'] == 'doubleclick.net']
check(st == 200 and len(asked) == 1 and asked[0]['note'] == 'for work' and asked[0]['address'] == '127.0.0.1', 'the page asks for its name, with the note')
call('DELETE', '/requests/' + asked[0]['id']) if asked else None
check(page('never-asked.example', '/.netlabs-home/ask', 'POST', '{}', {'Content-Type': 'application/json', 'X-Requested-With': 'netlabs-home'})[0] == 400, 'a name not blocked for this device can\'t be asked for')
# DNS over HTTPS on the page's https port: its own name keeps its certificate and /dns-query, the others get the page
import subprocess, tempfile, os
cert_dir = tempfile.mkdtemp()
try:
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=home.test',
        '-addext', 'subjectAltName=DNS:home.test', '-keyout', os.path.join(cert_dir, 'k.pem'), '-out', os.path.join(cert_dir, 'c.pem')], check=True, capture_output=True)
    pem = lambda n: open(os.path.join(cert_dir, n)).read()
    check(call('PUT', '/encrypted', {'enabled': True, 'certificate': pem('c.pem'), 'key': pem('k.pem'), 'tlsPort': 8853, 'httpsPort': 3943}) == {'ok': True}, 'DNS over HTTPS takes the page\'s https port')
    q = struct.pack('>HHHHHH', 0, 0x0100, 1, 0, 0, 0) + b'\x07example\x03org\x00' + struct.pack('>HH', 1, 1)
    st, hd, _, cert = page('home.test', '/dns-query?dns=' + base64.urlsafe_b64encode(q).decode().rstrip('='), tls=True)
    check(st == 200 and hd.get('Content-Type') == 'application/dns-message' and b'home.test' in cert, 'its own name: its certificate, and DNS over HTTPS answers')
    st, _, text, cert = page('doubleclick.net', tls=True)
    check(st == 200 and 'netlabs-home-blocked" content="doubleclick.net"' in text and b'home.test' not in cert, 'another name there: the page, with a certificate of its own')
    call('PUT', '/encrypted', {'enabled': False, 'certificate': '', 'key': '', 'tlsPort': 853, 'httpsPort': 443})
    check(page('doubleclick.net', tls=True)[0] == 200, 'DNS over HTTPS off: the page takes the port back')
except (FileNotFoundError, subprocess.CalledProcessError) as e:
    print('skip  the page beside DNS over HTTPS: openssl is needed to make a test certificate (' + str(e) + ')')
call('PUT', '/options', OPT)
try: page('doubleclick.net'); closed = False
except OSError: closed = True
check(ask('doubleclick.net') == 'blocked' and closed and call('GET', '/status')['dns']['page'] is None, 'turned off: 0.0.0.0 again, and the page is gone')

# ready-made lists, the categories there are, and where word is sent
check(len(call('GET', '/lists/ready')) >= 10 and {c['id'] for c in call('GET', '/categories')} >= {'adult', 'gambling', 'bypass', 'piracy', 'dating', 'drugs', 'scams'}, 'the ready-made lists and the seven categories are offered')
note = call('GET', '/notify')
check(note['newDevices'] and not note['digest'] and not note['passwordSet'], 'notifications start with new devices on and nowhere to send')
check(call('PUT', '/notify', {**note, 'webhook': 'ftp://x'}).get('http') == 400 and call('PUT', '/notify', {**note, 'smtpHost': 'smtp.example.com', 'from': 'x', 'to': 'y'}).get('http') == 400, 'an address that isn\'t http(s), or mail without real addresses, is refused')
check(call('POST', '/notify/test').get('http') == 400, 'a test with nowhere to send says so')
call('PUT', '/notify', {**note, 'webhook': 'http://127.0.0.1:3999/api/v1/ping', 'smtpPassword': 'kept-secret'})
again = call('GET', '/notify')
check(again['passwordSet'] and 'smtpPassword' not in again and 'kept-secret' not in json.dumps(again), 'the mail password is kept and never given back')
sent = call('POST', '/notify/test')
check(sent.get('http') == 400 and 'web address' in sent.get('error', ''), 'a web address that refuses the message is reported: ' + str(sent.get('error', ''))[:60])
call('PUT', '/notify', {**note, 'webhook': '', 'smtpPassword': ''})

# rules for some devices, some kinds of query, or with an answer of their own
had = call('GET', '/lists')['customRules']
call('PUT', '/rules', {'text': had + '''
||example.org^$client=127.0.0.4
||example.net^$dnsrewrite=10.9.8.7
||iana.org^$dnstype=AAAA
||wikipedia.org^$denyallow=www.wikipedia.org
||example.edu^$dnsrewrite=NXDOMAIN;;
||mozilla.org^$client='The den'
'''})
check(ask('example.org', '127.0.0.4') == 'blocked' and ask('example.org') == 'answered', '$client: blocked for that device only')
check(ask('example.net', full=True) == ['10.9.8.7'], '$dnsrewrite: answered with the address of the rule')
check(ask('iana.org', kind=28, full=True) == ['::'] and ask('iana.org') == 'answered', '$dnstype: only that kind of query')
check(ask('wikipedia.org') == 'blocked' and ask('www.wikipedia.org') != 'blocked', '$denyallow: the name, but not the one kept out')
check(ask('example.edu') == 'rcode 3', '$dnsrewrite=NXDOMAIN;;: no such name')
check(ask('mozilla.org', '127.0.0.6') == 'answered', 'a rule for a named device leaves the others')
call('PUT', '/clients/name', {'address': '127.0.0.6', 'name': 'The den'})
check(ask('mozilla.org', '127.0.0.6') == 'blocked', 'and blocks the device once it has that name')
check(call('GET', '/check?name=example.org&device=127.0.0.4').get('blocked') is True, 'Check a name knows those rules')
call('PUT', '/rules', {'text': had}); call('PUT', '/clients/name', {'address': '127.0.0.6', 'name': ''})
check(ask('example.org', '127.0.0.4') == 'answered', 'gone with the rule')

# a profile's own upstream servers and lists
own = call('POST', '/profiles', {'name': 'Own'})['id']; call('PUT', '/clients/profile', {'device': '127.0.0.4', 'profile': own})
check(call('PUT', '/policy', {'profile': own, 'policy': {**base, 'upstreams': ['not a server']}}).get('http') == 400, 'a profile upstream that doesn\'t read is refused')
check(call('PUT', '/policy', {'profile': own, 'policy': {**base, 'upstreams': ['9.9.9.10']}}) == {'ok': True}, 'a profile takes an upstream server of its own')
check(ask('kernel.org', '127.0.0.4') == 'answered', 'its device is answered')
check(any(u['address'] == '9.9.9.10' for u in call('GET', '/summary?days=1')['upstreams']), 'by that server')
sources = [l['source'] for l in call('GET', '/lists')['lists']]
check(call('PUT', '/lists/scope', {'source': 'nope', 'profilesOnly': True}).get('http') == 404, 'no scope for a list that isn\'t there')
for s in sources: call('PUT', '/lists/scope', {'source': s, 'profilesOnly': True})
check(all(l['profilesOnly'] for l in call('GET', '/lists')['lists']) and ask('doubleclick.net') != 'blocked', 'a list kept for the profiles that pick it no longer blocks for the home')
call('PUT', '/policy', {'profile': own, 'policy': {**base, 'ownLists': sources}})
for _ in range(40):
    if ask('doubleclick.net', '127.0.0.4') == 'blocked': break
    time.sleep(0.5)
check(ask('doubleclick.net', '127.0.0.4') == 'blocked' and ask('doubleclick.net') != 'blocked', 'and blocks for the profile that picks it')
for s in sources: call('PUT', '/lists/scope', {'source': s, 'profilesOnly': False})
check(ask('doubleclick.net') == 'blocked', 'back for everyone')
call('DELETE', '/profiles/' + own)

# who may ask, what is kept, the devices remembered
acc = call('GET', '/access')
check(acc['statsDays'] == 30 and not acc['anonymize'] and acc['httpsPort'] == 0 and not acc['twoStep'], 'it starts with 30 days of numbers, addresses in the log, no HTTPS port, the password alone')
put = lambda **k: call('PUT', '/access', {'allowed': '', 'blocked': '', 'statsDays': 30, 'anonymize': False, 'httpsPort': 0, **k})
check(put(blocked='not an address').get('http') == 400 and put(allowed='203.0.113.5').get('http') == 400 and put(statsDays=60).get('http') == 400 and put(httpsPort=3999).get('http') == 400, 'what doesn\'t read is refused')
check(put(blocked='192.168.77.7' + chr(10) + '10.99.0.0/16', statsDays=90, anonymize=True) == {'ok': True}, 'it is saved')
acc = call('GET', '/access')
check(acc['blocked'].split() == ['192.168.77.7', '10.99.0.0/16'] and call('GET', '/summary?days=90')['keeps'] == 90, 'the numbers are kept 90 days')
ask('anon.example.com', '127.0.0.7')
check(not any(e.get('client') for e in call('GET', '/log?search=anon.example.com')), 'the log is kept without the device')
put()
seen = [c for c in call('GET', '/clients') if c['address'] == '127.0.0.2']
check(len(seen) == 1 and seen[0]['first'] and seen[0]['here'], 'a device is remembered with when it was first seen')
check(call('PUT', '/log/days', {'days': 365}) == {'ok': True} and call('PUT', '/log/days', {'days': 200}).get('http') == 400, 'the log can be kept a year')
call('PUT', '/log/days', {'days': 0})

# the second step of signing in
time.sleep(61)   # the tries are counted by the minute
def totp(secret, off=0):
    h = hmac.new(base64.b32decode(secret), struct.pack('>Q', int(time.time()) // 30 + off), hashlib.sha1).digest(); o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 1000000)
t = call('POST', '/totp/start')
check(len(t['secret']) == 32 and t['uri'].startswith('otpauth://totp/') and t['secret'] in t['uri'], 'a secret for the authenticator app')
check(call('POST', '/totp/confirm', {'code': totp(t['secret'], 9)}).get('http') == 400 and not call('GET', '/access')['twoStep'], 'a wrong code turns nothing on')
check(call('POST', '/totp/confirm', {'code': totp(t['secret'])}) == {'ok': True} and call('GET', '/setup')['twoStep'], 'the app\'s code turns it on')
check(call('POST', '/totp/start').get('http') == 409, 'a new secret isn\'t made while it is on')
check(call('POST', '/login', {'password': 'test-password-1'}).get('http') == 400, 'the password alone no longer signs in')
check(call('POST', '/login', {'password': 'test-password-1', 'code': totp(t['secret'])}) == {'ok': True}, 'with the code it does')
check('TotpSecret' not in json.loads(urllib.request.urlopen(urllib.request.Request(BASE + '/backup', headers={'Cookie': cookie})).read()), 'the secret isn\'t in the backup')
check(call('POST', '/totp/off', {'password': 'test-password-1'}) == {'ok': True} and not call('GET', '/setup')['twoStep'], 'the password turns it off')

# backup and restore carry them
kids = call('POST', '/profiles', {'name': 'Kids'})['id']; call('PUT', '/clients/profile', {'device': '127.0.0.2', 'profile': kids})
call('POST', '/services', {'name': 'Example', 'domains': 'example.com'}); call('PUT', '/forwards', {'text': 'lan 127.0.0.9'})
r = urllib.request.Request(BASE + '/backup', headers={'Cookie': cookie}); backup = json.loads(urllib.request.urlopen(r).read())
check('Encrypted' not in backup and 'Dhcp' not in backup and len(backup['Profiles']) == 1 and len(backup['CustomServices']) == 1, 'the backup has the profiles and services, not the certificate or DHCP')
call('DELETE', '/profiles/' + kids); call('PUT', '/forwards', {'text': ''})
check(call('POST', '/restore', backup) == {'ok': True} and len(call('GET', '/profiles')['profiles']) == 1 and call('GET', '/forwards')['text'] == 'lan 127.0.0.9', 'a restore brings them back')
backup['Devices'] = {'127.0.0.2': 'nope'}
check(call('POST', '/restore', backup).get('http') == 400, 'a backup naming a profile it doesn\'t have is refused')
# a backup with the history: the query log and the dashboard's numbers move with it
import io, zipfile
def post_zip(data):
    r = urllib.request.Request(BASE + '/restore/history', method='POST', data=data, headers={'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/zip', 'Cookie': cookie})
    try:
        with urllib.request.urlopen(r) as f: return json.loads(f.read())
    except urllib.error.HTTPError as e: return {'http': e.code, **(json.loads(e.read() or '{}') or {})}
def zipped(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w') as z:
        for name, data in files.items(): z.writestr(name, data)
    return b.getvalue()
call('PUT', '/log/days', {'days': 30})   # kept on disk (0 since the checks above)
for name in ('example.org', 'doubleclick.net', 'example.com'): ask(name)
time.sleep(2)   # the log is written once a second
whole = urllib.request.urlopen(urllib.request.Request(BASE + '/backup?history=true', headers={'Cookie': cookie})).read()
files = {n: zipfile.ZipFile(io.BytesIO(whole)).read(n) for n in zipfile.ZipFile(io.BytesIO(whole)).namelist()}
today = 'querylog/' + datetime.date.today().isoformat() + '.jsonl'
queries = call('GET', '/summary?days=1')['queries']
check(json.loads(files['backup.json'])['backupOf'] == 'Net Labs Home' and 'PasswordHash' not in json.loads(files['backup.json'])
      and {'dns-stats.json', 'stats-home.json', today} <= files.keys() and queries > 0, 'the backup with the history has the settings, the numbers and today\'s log, not the password')
call('DELETE', '/log')
check(post_zip(zipped({**files, 'dns-stats.json': '{"Hours":[],"Days":[]}'})) == {'ok': True} and call('GET', '/summary?days=1')['queries'] < queries,
      'a restore puts its numbers in place of these')
call('DELETE', '/log')
logged = len(call('GET', '/log?limit=1000'))
check(post_zip(whole) == {'ok': True} and call('GET', '/summary?days=1')['queries'] >= queries and len(call('GET', '/log?limit=1000')) >= min(1000, len(files[today].splitlines())) > logged,
      'and brings back the log and the numbers of the backup')
check(post_zip(zipped({'backup.json': files['backup.json'], '../config.json': '{}'})).get('http') == 400, 'a .zip with other files is refused')
check(post_zip(zipped({'backup.json': files['backup.json'], 'devices.json': 'nope'})).get('http') == 400, 'one whose history doesn\'t read too')
check(post_zip(b'not a zip').get('http') == 400, 'and what isn\'t a .zip')
for what, name, data in (('a statistics file with a part missing', 'stats-home.json', '{"Days":null}'), ('one with a device\'s numbers missing', 'stats-home.json', '{"Days":[{"Date":"2026-12-20","Devices":{"10.0.0.2":[]}}]}'),
                         ('a device that is nothing', 'devices.json', '{"10.0.0.2":null}'), ('dashboard numbers with a part missing', 'dns-stats.json', '{"Hours":null,"Days":null}')):
    check(post_zip(zipped({**files, name: data})).get('http') == 400 and 'http' not in call('GET', '/summary?days=1'), what + ' is refused, and the dashboard still answers')
# a day of the log changed on the way (stored uncompressed: only the .zip's checksum tells)
spoiled = zipped({**files, 'querylog/2026-12-01.jsonl': 'x' * 1000}).replace(b'x' * 1000, b'x' * 999 + b'y')
before = len(call('GET', '/log?limit=1000'))
check(post_zip(spoiled).get('http') == 400 and len(call('GET', '/log?limit=1000')) >= before > 0, 'a spoiled day of the log is refused, and the log here stays')
call('PUT', '/log/days', {'days': 0})
# Prometheus: the numbers with a key, nothing without
key = call('POST', '/keys', {'name': 'metrics'})['key']
def raw(path, headers={}):
    try:
        with urllib.request.urlopen(urllib.request.Request(BASE.replace('/api/v1', '') + path, headers=headers)) as f: return f.status, f.headers.get('Content-Type', ''), f.read().decode()
    except urllib.error.HTTPError as e: return e.code, '', ''
code, kind, text = raw('/api/v1/metrics', {'Authorization': 'Bearer ' + key})
check(code == 200 and kind.startswith('text/plain') and 'netlabs_home_queries_total ' in text and 'netlabs_home_upstream_up{server=' in text, 'the metrics, read with a key')
check(raw('/api/v1/metrics')[0] == 401, 'and not without one')

# a second server: here it follows itself, which is enough to see the key, the address and the taking of settings
check(call('PUT', '/follow', {'url': 'http://127.0.0.1:3999/api', 'key': key}).get('http') == 400, 'an address with a path is refused')
check(call('PUT', '/follow', {'url': 'http://127.0.0.1:3999', 'key': 'not-a-key'}).get('http') == 400, 'a key the other server refuses is said so')
check(call('PUT', '/follow', {'url': 'http://127.0.0.1:3999', 'key': key}) == {'ok': True} and call('GET', '/follow')['at'] and key not in json.dumps(call('GET', '/follow')), 'it follows with a key, and never gives the key back')
call('PUT', '/follow', {'url': '', 'key': ''})
check(not call('GET', '/follow')['keySet'], 'stopped, the key is forgotten')
call('DELETE', '/keys/metrics')

# the profile for iPhone, iPad and Mac, with a certificate made here for a test name
check(raw('/apple')[0] == 404, 'no Apple profile while encrypted DNS is off')
import subprocess, tempfile, os
cert_dir = tempfile.mkdtemp()
try:
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=home.test',
        '-addext', 'subjectAltName=DNS:home.test', '-keyout', os.path.join(cert_dir, 'k.pem'), '-out', os.path.join(cert_dir, 'c.pem')], check=True, capture_output=True)
    pem = lambda n: open(os.path.join(cert_dir, n)).read()
    check(call('PUT', '/encrypted', {'enabled': True, 'certificate': pem('c.pem'), 'key': pem('k.pem'), 'tlsPort': 8853, 'httpsPort': 8443}) == {'ok': True}, 'encrypted DNS with a certificate for home.test')
    code, kind, text = raw('/apple')
    check(code == 200 and kind.startswith('application/x-apple-aspen-config') and '<string>https://home.test:8443/dns-query</string>' in text and 'com.apple.dnsSettings.managed' in text, "the home's Apple profile names this server's DNS over HTTPS")
    away = call('POST', '/encrypted/away', {'name': 'Phone', 'profile': None})
    code, _, text = raw('/apple/' + away['token'])
    check(code == 200 and '/dns-query/' + away['token'] in text and 'Phone' in text, "a device's profile carries its token")
    check(raw('/apple/' + 'f' * 24)[0] == 404, 'a token that isn\'t one gets nothing')
    # a device that gets no answer gets none over HTTPS or TLS either, nor on a connection it already had; asked from this machine's own address
    import ssl
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('192.0.2.1', 9)); own = s.getsockname()[0]; s.close()
    q = struct.pack('>HHHHHH', 0, 0x0100, 1, 0, 0, 0) + b'\x0bdoubleclick\x03net\0' + struct.pack('>HH', 1, 1)
    trust = ssl._create_unverified_context()
    def over_https():
        try: return urllib.request.urlopen(f'https://{own}:8443/dns-query?dns=' + base64.urlsafe_b64encode(q).decode().rstrip('='), context=trust).status
        except urllib.error.HTTPError as e: return e.code
    def over_tls(line):
        line.sendall(struct.pack('>H', len(q)) + q)
        try: return len(line.recv(4096)) > 0
        except OSError: return False
    line = trust.wrap_socket(socket.create_connection((own, 8853), 6), server_hostname='home.test')
    check(over_https() == 200 and over_tls(line), 'a device at home is answered over HTTPS and TLS')
    kept = call('GET', '/access'); call('PUT', '/access', {**kept, 'blocked': own})
    check(over_https() == 403 and not over_tls(line), 'set to get no answer, it gets none there either')
    call('PUT', '/access', kept); line.close()
    call('DELETE', '/encrypted/away/Phone')
    call('PUT', '/encrypted', {'enabled': False, 'certificate': '', 'key': '', 'tlsPort': 853, 'httpsPort': 443})
except (FileNotFoundError, subprocess.CalledProcessError) as e:
    print('skip  the Apple profile: openssl is needed to make a test certificate (' + str(e) + ')')

# Let's Encrypt: only what is refused (a real order needs a name on the internet)
acme = lambda **k: call('PUT', '/acme', {'domain': 'dns.example.org', 'email': '', 'proof': 'http', 'token': '', 'agree': True, **k})
check(acme(agree=False).get('http') == 400 and acme(domain='not a name').get('http') == 400 and acme(proof='duckdns', token='t').get('http') == 400
      and acme(proof='cloudflare').get('http') == 400 and acme(email='x').get('http') == 400, "Let's Encrypt: no agreement, a bad name, a missing token or a bad address are refused")
check(call('GET', '/acme')['domain'] == '' and not call('GET', '/acme')['tokenSet'], 'and nothing was kept')

# IPv6 starts off
check(call('GET', '/ipv6')['on'] is False, 'IPv6 advertisements start off')

# Claude's connector: what an agent needs to look into the network and to block (Mcp.cs)
from concurrent.futures import ThreadPoolExecutor
def tool(called, /, **given):
    r = call('POST', '/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': called, 'arguments': given}})['result']
    text = r['content'][0]['text']
    return ('refused: ' + text) if r['isError'] else json.loads(text)
check('http' not in call('POST', '/mcp', {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}), 'the connector lists its tools')
rules_before = tool('get_lists')['customRules']
tool('add_custom_rules', rules=['||example.net^$client=127.0.0.9', '||mcp-no.example^$dnsrewrite=10.9.8.7'])
check(ask('example.net', '127.0.0.9') == 'blocked' and ask('example.net') == 'answered', 'an agent blocks a name for one device only')
check(ask('mcp-no.example', full=True) == ['10.9.8.7'], 'an agent has a name answered with an address')
held = tool('get_lists')['customRules']
check(str(tool('add_custom_rules', rules=['||fine.example^', '||bad.example^$ctag=x'])).startswith('refused') and tool('get_lists')['customRules'] == held, 'a rule the filter would skip is refused, and none is added')
with ThreadPoolExecutor(8) as together: list(together.map(lambda i: tool('add_rule', domain=f'side{i}.example', action='block'), range(8)))
check(all(f'||side{i}.example^' in tool('get_lists')['customRules'].split('\n') for i in range(8)), 'eight rules added side by side are all kept')
log = tool('get_query_log', device='127.0.0.9')
check(any(e['name'] == 'example.net' and e['blockedBy'] for e in log), 'the log has the device\'s blocked query')
at = log[0]['time']
check(all(e['time'] < at for e in tool('get_query_log', before=at, limit=1000)) and tool('get_query_log', since=at, device='127.0.0.9')[-1]['time'] == at, 'the log before a time it gave, and since it')
check(tool('get_query_log', since='2099-01-01T00:00') == [] and str(tool('get_query_log', since='yesterday')).startswith('refused'), 'nothing since the future; a time that doesn\'t read is refused')
access = call('GET', '/access')
tool('block_device', device='192.168.77.9', blocked=True)
check(call('GET', '/access') == {**access, 'blocked': (access['blocked'] + '\n192.168.77.9').strip()}, 'a device blocked, the rest of the access settings as they were')
tool('block_device', device='192.168.77.9', blocked=False)
check(call('GET', '/access') == access and str(tool('block_device', device='192.168.77.9', blocked=False)).startswith('refused'), 'and answered again; not twice')
check(all(str(tool('block_device', device=d, blocked=True)).startswith('refused') for d in ('192.168.20', '127.0.0.1', '::ffff:192.168.1.5', 'tablet')), 'an address that means another device, or none, is refused')
made = tool('create_profile', name='Agent')['id']
tool('set_policy', profile=made, changes={'services': ['tiktok']}); tool('set_device_profile', device='127.0.0.10', profile=made)
check(ask('www.tiktok.com', '127.0.0.10') == 'blocked' and ask('www.tiktok.com') != 'blocked', 'an agent makes a profile that blocks TikTok for its device')
check(set(tool('get_settings')) == {'options', 'records', 'forwards', 'access'}, 'the settings read in one go')
tool('set_device_profile', device='127.0.0.10'); call('DELETE', '/profiles/' + made); call('PUT', '/rules', {'text': rules_before})

# AdGuard Home's settings brought over (last: it changes how blocked names are answered)
check(call('POST', '/import/adguard', {'text': 'hello: there'}).get('http') == 400, 'a file that isn\'t AdGuard Home\'s is refused')
said = call('POST', '/import/adguard', {'text': '''http:
  address: 0.0.0.0:80
users:
  - name: admin
    password: $2a$10$abcdefghijklmnopqrstuv
dns:
  bind_hosts:
    - 0.0.0.0
  upstream_dns:
    - 9.9.9.9
    - '[/imported.lan/]192.168.1.1'
    - quic://dns.adguard-dns.com
  fallback_dns: []
  upstream_mode: parallel
  blocking_mode: nxdomain
  cache_optimistic: true
filtering:
  blocked_services:
    schedule:
      time_zone: Local
    ids:
      - tiktok
      - twitter
      - nonesuch
  safe_search:
    enabled: true
    bing: true
  rewrites:
    - domain: nas.imported.home
      answer: 192.168.1.10
  parental_enabled: false
filters:
  - enabled: false
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
    name: AdGuard DNS filter
    id: 1
user_rules:
  - '||imported.example^'
  - '@@||good.example^$important'
clients:
  persistent:
    - name: Imported TV
      ids:
        - 192.168.1.77
      tags: []
'''}).get('said') or []
for line in said: print('      ' + line)
lists = call('GET', '/lists'); home = call('GET', '/profiles')['home']; opts = call('GET', '/options')
check(len(said) >= 6 and '||imported.example^' in lists['customRules'] and '@@||good.example^$important' in lists['customRules'], 'the custom rules come over')
check(any(l['source'].endswith('filter_1.txt') and not l['enabled'] for l in lists['lists']), 'a list that was off there is here, off')
check({'tiktok', 'x'} <= set(home['services']) and home['safeSearch'], 'the blocked services (by the names here) and safe search')
check('nas.imported.home' in call('GET', '/records')['text'] and 'imported.lan 192.168.1.1' in call('GET', '/forwards')['text'], 'rewrites become local records, [/domain/] servers become forwards')
check(opts['blockMode'] == 1 and opts['race'] and opts['serveStale'], 'and how it asks and answers')
check(ask('nas.imported.home', full=True) == ['192.168.1.10'] and ask('imported.example') == 'rcode 3', 'and it answers by them')
print('all good' if not failed else f'{failed} failed'); sys.exit(1 if failed else 0)
