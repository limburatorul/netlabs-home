// Reads back the QR codes app.js makes, by the standard's rules, written apart from the encoder.
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const body = src.slice(src.indexOf('function qr(text)'), src.indexOf('// A button that shows'));
const node = () => ({ setAttribute() {}, append() {} });
global.document = { createElementNS: node };
const qr = new Function(body + '; return qr;')();

// ISO/IEC 18004 table: format bits of level M, masks 0 to 7
const FORMAT_M = ['101010000010010', '101000100100101', '101111001111100', '101101101001011', '100010111111001', '100000011001110', '100111110010111', '100101010100000'];
const VERSION7 = '000111110010010100';
const exp = [], log = [];
for (let i = 0, x = 1; i < 255; i++) { exp[i] = x; log[x] = i; x <<= 1; if (x & 256) x ^= 0x11D; }
const gmul = (a, b) => a && b ? exp[(log[a] + log[b]) % 255] : 0;
const BLOCKS = { 1: [10, 1], 2: [16, 1], 3: [26, 1], 4: [18, 2], 5: [24, 2], 6: [16, 4], 7: [18, 4], 8: [22, 4], 9: [22, 5], 10: [26, 5] };
const TOTAL = { 1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172, 7: 196, 8: 242, 9: 292, 10: 346 };
let failed = 0;
const check = (ok, what) => { console.log((ok ? 'ok    ' : 'FAIL  ') + what); failed += !ok; };

for (const text of ['http://192.168.1.2:3000/apple', 'http://192.168.100.200:3000/apple/0123456789abcdef01234567', 'https://home.example.org/apple/' + 'x'.repeat(60), 'ă'.repeat(100)]) {
  qr(text);
  const m = qr.matrix, fixed = qr.fixed, size = m.length, ver = (size - 17) / 4;
  // format, both copies
  let a = '', b = '';
  for (let i = 0; i <= 5; i++) a += +m[i][8];
  a += +m[7][8] + '' + +m[8][8] + +m[8][7];
  for (let i = 9; i < 15; i++) a += +m[8][14 - i];
  for (let i = 0; i < 8; i++) b += +m[8][size - 1 - i];
  for (let i = 8; i < 15; i++) b += +m[size - 15 + i][8];
  a = [...a].reverse().join(''); b = [...b].reverse().join('');
  const mask = FORMAT_M.indexOf(a);
  check(mask >= 0 && a === b && m[size - 8][8], `v${ver}: the format reads as level M, mask ${mask}, twice, with the dark module`);
  if (ver >= 7) {
    let v = ''; for (let i = 17; i >= 0; i--) v += +m[Math.floor(i / 3)][size - 11 + i % 3];
    check(ver !== 7 || v === VERSION7, `v${ver}: the version block`);
  }
  // finder corners and timing
  check(m[0][0] && m[0][6] && m[6][0] && !m[1][1] && m[2][2] && m[0][size - 1] && m[size - 1][0] && m[6][8] && !m[6][9], `v${ver}: finders and timing`);
  // the codewords back, unmasked
  const masks = [(x, y) => (x + y) % 2, (x, y) => y % 2, x => x % 3, (x, y) => (x + y) % 3, (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2,
    (x, y) => x * y % 2 + x * y % 3, (x, y) => (x * y % 2 + x * y % 3) % 2, (x, y) => ((x + y) % 2 + x * y % 3) % 2];
  const bits = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let v = 0; v < size; v++) for (let j = 0; j < 2; j++) {
      const x = right - j, y = ((right + 1) & 2) === 0 ? size - 1 - v : v;
      if (!fixed[y][x]) bits.push(m[y][x] !== (masks[mask](x, y) === 0));
    }
  }
  const words = []; for (let i = 0; i + 8 <= bits.length && words.length < TOTAL[ver]; i += 8) words.push(bits.slice(i, i + 8).reduce((s, x) => s << 1 | x, 0));
  const [ec, n] = BLOCKS[ver], total = TOTAL[ver], short = Math.floor(total / n), shorts = n - total % n;
  const dataLens = [...Array(n)].map((_, i) => short - ec + (i < shorts ? 0 : 1));
  const blocks = dataLens.map(() => []);
  let k = 0;
  for (let i = 0; i < Math.max(...dataLens); i++) for (let j = 0; j < n; j++) if (i < dataLens[j]) blocks[j].push(words[k++]);
  for (let i = 0; i < ec; i++) for (let j = 0; j < n; j++) blocks[j].push(words[k++]);
  // every block's syndromes are zero
  const good = blocks.every(bl => [...Array(ec)].every((_, i) => bl.reduce((s, c) => gmul(s, exp[i]) ^ c, 0) === 0));
  check(good, `v${ver}: every block's Reed-Solomon check holds`);
  const data = blocks.flatMap((bl, j) => bl.slice(0, dataLens[j]));
  const db = data.flatMap(w => [...Array(8)].map((_, i) => (w >> (7 - i)) & 1));
  const num = (at, len) => db.slice(at, at + len).reduce((s, x) => s * 2 + x, 0);
  const len = num(4, ver < 10 ? 8 : 16), start = 4 + (ver < 10 ? 8 : 16);
  const bytes = [...Array(len)].map((_, i) => num(start + 8 * i, 8));
  check(num(0, 4) === 4 && new TextDecoder().decode(new Uint8Array(bytes)) === text, `v${ver}: byte mode, and the text reads back`);
}
let threw = false; try { qr('x'.repeat(300)); } catch { threw = true; }
check(threw, 'too long a text is refused');
console.log(failed ? failed + ' failed' : 'all good'); process.exit(failed ? 1 : 0);
