"""
Net Labs Home's settings checked end to end: profiles, hours, own services, lifting, forwarding, the log's note, backup.
Against a fresh run on test ports (a new data folder, with internet):
  STATE_DIRECTORY=<empty folder> NETLABS_HOME_DNS_PORT=5399 NETLABS_HOME_WEB_PORT=3999 netlabs-home   then   python check.py
"""
import json, socket, struct, sys, urllib.request, datetime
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
def ask(name, src='127.0.0.1'):
    q = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(6)
    s.sendto(q, ('127.0.0.1', 5399)); r = s.recv(4096)
    an = struct.unpack('>H', r[6:8])[0]; at = len(q); out = []
    for _ in range(an):
        at += 2; t, c, ttl, n = struct.unpack('>HHIH', r[at:at+10]); at += 10
        out.append('.'.join(map(str, r[at:at+4])) if t == 1 else 'CNAME'); at += n
    return 'blocked' if out == ['0.0.0.0'] else 'CNAME' if 'CNAME' in out else 'answered' if out else f'rcode {r[3] & 15}'
failed = 0
def check(ok, what):
    global failed
    print(('ok    ' if ok else 'FAIL  ') + what)
    failed += not ok

call('POST', '/setup', {'password': 'test-password-1'}); call('POST', '/login', {'password': 'test-password-1'})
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

# backup and restore carry them
kids = call('POST', '/profiles', {'name': 'Kids'})['id']; call('PUT', '/clients/profile', {'device': '127.0.0.2', 'profile': kids})
call('POST', '/services', {'name': 'Example', 'domains': 'example.com'}); call('PUT', '/forwards', {'text': 'lan 127.0.0.9'})
r = urllib.request.Request(BASE + '/backup', headers={'Cookie': cookie}); backup = json.loads(urllib.request.urlopen(r).read())
check('Encrypted' not in backup and 'Dhcp' not in backup and len(backup['Profiles']) == 1 and len(backup['CustomServices']) == 1, 'the backup has the profiles and services, not the certificate or DHCP')
call('DELETE', '/profiles/' + kids); call('PUT', '/forwards', {'text': ''})
check(call('POST', '/restore', backup) == {'ok': True} and len(call('GET', '/profiles')['profiles']) == 1 and call('GET', '/forwards')['text'] == 'lan 127.0.0.9', 'a restore brings them back')
backup['Devices'] = {'127.0.0.2': 'nope'}
check(call('POST', '/restore', backup).get('http') == 400, 'a backup naming a profile it doesn\'t have is refused')
print('all good' if not failed else f'{failed} failed'); sys.exit(1 if failed else 0)
