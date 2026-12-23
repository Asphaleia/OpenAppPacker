// Verify the finished pack: count, exact canvas size, transparency, ink colour,
// border truncation risk (a sliced stroke shows up as a near-opaque edge pixel).
const fs = require('fs');
const path = require('path');
const { PNG } = require('pngjs');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT = path.join(ROOT, 'OpenAppPacker', 'src', 'OpenAppPacker', 'Assets', 'icons');
const SIZES = [16, 20, 24, 32, 48];
const leaves = [...new Set(fs.readdirSync(OUT).map(f => f.split('.')[0]))].sort();

let files = 0, bad = [], worstBorder = [], inks = new Map(), boxes = [];

for (const leaf of leaves) {
  for (const size of SIZES) {
    const p = path.join(OUT, `${leaf}.${size}.png`);
    if (!fs.existsSync(p)) { bad.push('MISSING ' + p); continue; }
    files++;
    const png = PNG.sync.read(fs.readFileSync(p));
    if (png.width !== size || png.height !== size) bad.push(`SIZE ${leaf}.${size}=${png.width}x${png.height}`);

    let minX = 1e9, minY = 1e9, maxX = -1, maxY = -1, border = 0, corner = 0;
    const at = (x, y) => (y * png.width + x) * 4 + 3;
    for (const [cx, cy] of [[0, 0], [size - 1, 0], [0, size - 1], [size - 1, size - 1]]) corner = Math.max(corner, png.data[at(cx, cy)]);
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const i = (y * png.width + x) * 4, a = png.data[i + 3];
        const edge = x === 0 || y === 0 || x === size - 1 || y === size - 1;
        if (edge) border = Math.max(border, a);
        if (a > 0) {
          if (x < minX) minX = x; if (x > maxX) maxX = x;
          if (y < minY) minY = y; if (y > maxY) maxY = y;
          const key = `${png.data[i]},${png.data[i + 1]},${png.data[i + 2]}`;
          inks.set(key, (inks.get(key) || 0) + 1);
        }
      }
    }
    if (corner !== 0) bad.push(`CORNER-INK ${leaf}.${size} a=${corner}`);
    if (maxX < 0) bad.push(`BLANK ${leaf}.${size}`);
    if (border > 200) bad.push(`SLICED ${leaf}.${size} borderAlpha=${border}`);
    worstBorder.push({ leaf, size, border });
    boxes.push({ leaf, size, w: maxX - minX + 1, h: maxY - minY + 1, l: minX, r: size - 1 - maxX, t: minY, b: size - 1 - maxY });
  }
}

worstBorder.sort((a, b) => b.border - a.border);
const inkTop = [...inks.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
console.log('roles        :', leaves.length);
console.log('png files    :', files, files === leaves.length * 5 ? '(roles x 5 = ok)' : '(COUNT MISMATCH)');
console.log('problems     :', bad.length ? bad.join('\n') : 'none');
console.log('top ink      :', inkTop.map(([k, v]) => `${k} x${v}`).join(' | '));
console.log('border alpha : max', worstBorder[0].border, `(${worstBorder[0].leaf}.${worstBorder[0].size})`, '| median', worstBorder[Math.floor(worstBorder.length / 2)].border);
for (const s of SIZES) {
  const set = boxes.filter(b => b.size === s);
  const avgW = (set.reduce((a, b) => a + b.w, 0) / set.length).toFixed(1);
  const avgH = (set.reduce((a, b) => a + b.h, 0) / set.length).toFixed(1);
  console.log(`  ${s}px: glyph box avg ${avgW}x${avgH} of ${s}`);
}
