#!/bin/bash
# A made-up home for Net Labs Home's screenshots, on a Linux test machine, as root:
#
#   demo.sh up <netlabs-home binary>     seven devices at 192.168.1.20-26 (addresses added to lo), a week of sample
#                                        statistics (seed.py), a server on ports 3999 (interface) and 5399 (DNS),
#                                        names, a Kids profile, rules and records, and a few hundred real queries
#   demo.sh down                         all of it taken away again
#
# The server asks its real upstreams, so the machine needs internet. Its password is in $T/password, made here.
set -u
T=/tmp/nlh-demo
HERE=$(cd "$(dirname "$0")" && pwd)
DEVICES="20 21 22 23 24 25 26"

down() {
    pkill -f "$T/netlabs-home" 2>/dev/null
    for d in $DEVICES; do ip addr del 192.168.1.$d/32 dev lo 2>/dev/null; done
    rm -rf $T
}
[ "${1:-}" = down ] && { down; echo "taken away"; exit 0; }
[ "${1:-}" = up ] && [ -x "${2:-}" ] || { echo "usage: demo.sh up <netlabs-home binary> | demo.sh down"; exit 1; }

down; mkdir -p $T/data; cp "$2" $T/netlabs-home
for d in $DEVICES; do ip addr add 192.168.1.$d/32 dev lo; done
python3 "$HERE/seed.py" $T/data
STATE_DIRECTORY=$T/data NETLABS_HOME_DNS_PORT=5399 NETLABS_HOME_WEB_PORT=3999 setsid nohup $T/netlabs-home > $T/log 2>&1 &
for _ in $(seq 60); do curl -fs -m 1 http://127.0.0.1:3999/api/v1/ping >/dev/null && break; sleep 0.5; done
head -c 12 /dev/urandom | base64 | tr -d '/+=' > $T/password; chmod 600 $T/password
python3 - $T <<'EOF'
import json, random, socket, struct, sys, time, urllib.request
T = sys.argv[1]; password = open(T + '/password').read().strip(); cookie = None
def call(method, path, body=None):
    global cookie
    r = urllib.request.Request('http://127.0.0.1:3999/api/v1' + path, method=method, data=json.dumps(body).encode() if body is not None else None,
        headers={'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/json', **({'Cookie': cookie} if cookie else {})})
    with urllib.request.urlopen(r) as f:
        if f.headers.get('Set-Cookie'): cookie = f.headers['Set-Cookie'].split(';')[0]
        return json.loads(f.read() or 'null')
def ask(name, src):
    q = struct.pack('>HHHHHH', random.randrange(65536), 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((src, 0)); s.settimeout(5)
    try: s.sendto(q, ('127.0.0.1', 5399)); s.recv(4096)
    except OSError: pass

call('POST', '/setup', {'password': password})
for _ in range(240):   # the lists are downloaded at the first start
    if not call('GET', '/status')['dns']['fetching'] and call('GET', '/status')['dns']['rules'] > 100000: break
    time.sleep(1)
NAMES = {'20': 'Living room TV', '21': 'Work laptop', '22': "Kids' tablet", '23': 'Phone', '24': 'Game console', '25': 'Kitchen speaker', '26': 'Printer'}
ASKS = {
    '20': ['netflix.com', 'www.youtube.com', 'ads.youtube.com', 'api.netflix.com', 'scorecardresearch.com'],
    '21': ['api.github.com', 'outlook.office365.com', 'www.wikipedia.org', 'telemetry.microsoft.com', 'cdn.jsdelivr.net', 'sentry.io', 'www.google.com'],
    '22': ['www.youtube.com', 'www.tiktok.com', 'www.roblox.com', 'www.wikipedia.org', 'app-measurement.com', 'www.google.com'],
    '23': ['www.google.com', 'www.reddit.com', 'graph.facebook.com', 'www.instagram.com', 'googleads.g.doubleclick.net', 'weather.com'],
    '24': ['www.roblox.com', 'store.steampowered.com', 'www.youtube.com', 'www.google-analytics.com'],
    '25': ['spotify.com', 'time.windows.com', 'apple.com'],
    '26': ['time.windows.com', 'www.bbc.co.uk'],
}
random.seed(3)
for d in NAMES: ask('example.com', '192.168.1.' + d)   # each device seen once, so it can be named and put in a profile
for d, name in NAMES.items(): call('PUT', '/clients/name', {'address': '192.168.1.' + d, 'name': name})
kids = call('POST', '/profiles', {'name': 'Kids'})['id']
for d in ('22', '24'): call('PUT', '/clients/profile', {'device': '192.168.1.' + d, 'profile': kids})
KIDS = {'lists': True, 'safeSearch': True, 'services': ['youtube', 'tiktok', 'roblox', 'twitch', 'discord'], 'serviceHours': [], 'offline': []}
call('PUT', '/policy', {'profile': kids, 'policy': KIDS})
call('PUT', '/policy', {'profile': None, 'policy': {'lists': True, 'safeSearch': False, 'services': ['bet365', 'betano', 'pokerstars'], 'serviceHours': [], 'offline': []}})
call('PUT', '/rules', {'text': '! our own rules\n||ads.example.com^\n||telemetry.example.net^\n@@||login.example.org^\n0.0.0.0 tracker.example.com\n||ad*.example.org^\n'})
call('PUT', '/records', {'text': '192.168.1.10 nas.home files.home\n192.168.1.26 printer.home\nnas.home photos.home\n'})
order = [(d, n) for d, names in ASKS.items() for n in names for _ in range(5)]
random.shuffle(order)
for d, n in order: ask(n, '192.168.1.' + d)
# the hours without internet last: set before, they would have blocked the queries above in the evening
call('PUT', '/policy', {'profile': kids, 'policy': {**KIDS, 'offline': [{'from': '21:30', 'to': '07:00', 'days': [0, 1, 2, 3, 4]}, {'from': '23:00', 'to': '08:00', 'days': [5, 6]}]}})
print('devices', len(call('GET', '/clients')), 'queries in the week', call('GET', '/summary?days=7')['queries'], 'profile', kids)
EOF
echo "up: http://127.0.0.1:3999/ (password in $T/password)"
