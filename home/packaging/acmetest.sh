#!/bin/bash
# Let's Encrypt's own test server (Pebble) against a second Net Labs Home on this machine: http-01 on port 80.
# Pebble finds acme.home.test through the test Net Labs Home's DNS, which answers it with 127.0.0.1 (a local record).
# Needs Pebble unpacked in /tmp/pebble with its test certificates (certs/ from its repository's test/certs).
#   sudo bash acmetest.sh [netlabs-home binary; the installed one when left out]
set -u
# in a network namespace of its own: port 80 there is free (nginx holds this machine's), and nothing reaches the network
if [ -z "${IN_NS:-}" ]; then
    ip netns del nlhacme 2>/dev/null; ip netns add nlhacme; ip -n nlhacme link set lo up
    IN_NS=1 BIN=${1:-} ip netns exec nlhacme "$0"; ip netns del nlhacme; exit
fi
chmod +x /tmp/pebble/pebble-linux-amd64/linux/amd64/pebble
P=/tmp/pebble; T=/tmp/acmetest; BIN=${BIN:-$(systemctl show netlabs-home -p ExecStart --value | sed 's/.*path=\([^ ;]*\).*/\1/')}
pkill -f "pebble -config" 2>/dev/null; fuser -k 3998/tcp 2>/dev/null; sleep 1
rm -rf $T; mkdir -p $T/data
cat > $P/config.json <<'JSON'
{ "pebble": { "listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",
  "certificate": "certs/localhost/cert.pem", "privateKey": "certs/localhost/key.pem",
  "httpPort": 80, "tlsPort": 5001, "ocspResponderURL": "", "externalAccountBindingRequired": false } }
JSON
run() { env STATE_DIRECTORY=$T/data NETLABS_HOME_DNS_PORT=5398 NETLABS_HOME_WEB_PORT=3998 SSL_CERT_FILE=$P/certs/pebble.minica.pem "$BIN" >> $T/log 2>&1 & }
api() { python3 -c "
import json, sys, urllib.request
r = urllib.request.Request('http://127.0.0.1:3998/api/v1' + sys.argv[2], method=sys.argv[1], data=sys.argv[3].encode() if len(sys.argv) > 3 else None,
    headers={'X-Requested-With': 'netlabs-home', 'Content-Type': 'application/json', 'Cookie': open('$T/cookie').read() if sys.argv[2] != '/setup' else ''})
try:
    with urllib.request.urlopen(r) as f:
        c = f.headers.get('Set-Cookie')
        if c: open('$T/cookie', 'w').write(c.split(';')[0])
        print(f.read().decode())
except urllib.error.HTTPError as e: print(e.code, e.read().decode())
" "$@"; }
echo "binary: $BIN"
run; sleep 6
touch $T/cookie; api POST /setup '{"password":"test-password-1"}' >/dev/null
api PUT /records '{"text":"127.0.0.1 acme.home.test acme2.home.test"}'
fuser -k 3998/tcp; sleep 2
# Let's Encrypt's directory replaced by Pebble's (a setting the page doesn't show)
python3 - <<PY
import json; p = '$T/data/config.json'; c = json.load(open(p)); c.setdefault('Acme', {})['Directory'] = 'https://localhost:14000/dir'; json.dump(c, open(p, 'w'))
PY
run; sleep 6
api POST /login '{"password":"test-password-1"}' >/dev/null
dig +short @127.0.0.1 -p 5398 acme.home.test
(cd $P && PEBBLE_VA_NOSLEEP=1 ./pebble-linux-amd64/linux/amd64/pebble -config config.json -dnsserver 127.0.0.1:5398 > $T/pebble.log 2>&1 &); sleep 2
echo "ask: $(api PUT /acme '{"domain":"acme.home.test","email":"","proof":"http","token":"","agree":true}')"
for i in $(seq 1 40); do s=$(api GET /acme); echo "$s" | grep -q '"working":true' || break; sleep 2; done
echo "acme: $s"
echo "encrypted: $(api GET /encrypted | python3 -c 'import json,sys; e=json.load(sys.stdin); print(e["enabled"], e["running"], e["names"], e["expires"], e["error"])')"
openssl x509 -in $T/data/acme-certificate.pem -noout -subject -issuer -enddate 2>&1 | sed 's/^/  /'
echo "DoT handshake: $(echo | timeout 5 openssl s_client -connect 127.0.0.1:853 -servername acme.home.test 2>/dev/null | grep -E 'subject=|issuer=' | tr '\n' ' ')"
echo "again (no new order while it is valid): $(api PUT /acme '{"domain":"acme.home.test","email":"","proof":"http","token":"","agree":true}')"; sleep 3; api GET /acme
echo "second name, same account: $(api PUT /acme '{"domain":"acme2.home.test","email":"","proof":"http","token":"","agree":true}')"
for i in $(seq 1 40); do sleep 2; s=$(api GET /acme); echo "$s" | grep -q '"working":true' || break; done; echo "$s"
echo "accounts made at Pebble: $(grep -c 'sign-me-up' $T/pebble.log)"
echo "--- pebble"; grep -iE "error|valid|issued|order" $T/pebble.log | tail -8
echo "--- netlabs"; grep -iE "encrypt|error" $T/log | tail -5
fuser -k 3998/tcp 2>/dev/null; pkill -f "pebble -config"
