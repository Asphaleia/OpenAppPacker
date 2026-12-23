// Audit the produced pack: count, canvas size, transparency, colour, centring, clipping.
const fs = require('fs');
const path = require('path');
const { PNG } = require('pngjs');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT = path.join(ROOT, 'OpenAppPacker', 'src', 'OpenAppPacker', 'Assets', 'icons');
const ROLES = fs.readdirSync(OUT).map(f => f.split('.')[0]);
const UNIQ = [...new Set(ROLES)].sort();
const SIZES = [16, 20, 24, 32, 48];

let files = 0, bad = [], colours = new Set(), rows = [];

for (const leaf of UNIQ) {
  for (const size of SIZES) {
    const p = path.join(OUT, `${leaf}.${size}.png`);
    if (!fs.existsSync(p)) { bad.push('MISSING ' + p); continue; }
    files++;
    const png = PNG.sync.read(fs.readFileSync(p));
    if (png.width !== size || png.height !== size) bad.push(`SIZE ${leaf}.${size} = ${png.width}x${png.height}`);

    // alpha coverage + ink colour + bounding box
    let minX = 1e9, minY = 1e9, maxX = -1, maxY = -1, opaque = 0, cornerAlpha = 0;
    const corners = [[0,0],[size-1,0],[0,size-1],[size-1,size-1]];
    for (const [cx, cy] of corners) cornerAlpha += png.data[(cy * png.width + cx) * 4 + 3];
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const i = (y * png.width + x) * 4;
        const a = png.data[i + 3];
        if (a > 8) {
          opaque++;
          if (x < minX) minX = x; if (x > maxX) maxX = x;
          if (y < minY) minY = y; if (y > maxY) maxY = y;
          if (a > 200) colours.add(`${png.data[i]},${png.data[i+1]},${png.data[i+2]}`);
        }
      }
    }
    if (cornerAlpha !== 0) bad.push(`OPAQUE-CORNER ${leaf}.${size}`);
    if (maxX < 0) { bad.push(`BLANK ${leaf}.${size}`); continue; }
    // clipping: a stroke touching the outer pixel row/col means the glyph is cut
    if (minX === 0 || minY === 0 || maxX === size - 1 || maxY === size - 1)
      bad.push(`EDGE ${leaf}.${size} bbox=${minX},${minY}-${maxX},${maxY}`);
    const w = maxX - minX + 1, h = maxY - minY + 1;
    const left = minX, right = size - 1 - maxX, top = minY, bottom = size - 1 - maxY;
    rows.push({ leaf, size, w, h, left, right, top, bottom, inkPct: +(100 * opaque / (size * size)).toFixed(1) });
  }
}

// centring: whole-pack symmetry stats
const drift = rows.map(r => ({ ...r, dx: r.right - r.left, dy: r.bottom - r.top }));
const worst = drift.slice().sort((a, b) => (Math.abs(b.dx) + Math.abs(b.dy)) - (Math.abs(a.dx) + Math.abs(a.dy))).slice(0, 6);

console.log('unique roles :', UNIQ.length);
console.log('png files    :', files);
console.log('ink colours  :', [...colours].join(' | '));
console.log('problems     :', bad.length ? bad.join('\n') : 'none');
console.log('worst off-centre (px, |dx|+|dy|):');
for (const w of worst) console.log(`  ${w.leaf}.${w.size}  l/r=${w.left}/${w.right} t/b=${w.top}/${w.bottom} box=${w.w}x${w.h} ink=${w.inkPct}%`);
