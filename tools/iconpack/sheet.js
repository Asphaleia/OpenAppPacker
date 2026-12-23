// Build inspection contact sheets: icons composited on white, nearest-neighbour zoomed.
const fs = require('fs');
const path = require('path');
const { PNG } = require('pngjs');

const ROOT = path.resolve(__dirname, '..', '..');
const OUT = path.join(ROOT, 'OpenAppPacker', 'src', 'OpenAppPacker', 'Assets', 'icons');
const SHEETS = path.join(ROOT, 'tools', 'iconpack', 'sheets');
fs.mkdirSync(SHEETS, { recursive: true });

function blank(w, h, rgb = [255, 255, 255]) {
  const p = new PNG({ width: w, height: h });
  for (let i = 0; i < p.data.length; i += 4) {
    p.data[i] = rgb[0]; p.data[i + 1] = rgb[1]; p.data[i + 2] = rgb[2]; p.data[i + 3] = 255;
  }
  return p;
}

function blit(dst, src, dx, dy, zoom = 1) {
  for (let y = 0; y < src.height * zoom; y++) {
    for (let x = 0; x < src.width * zoom; x++) {
      const si = (Math.floor(y / zoom) * src.width + Math.floor(x / zoom)) * 4;
      const di = ((dy + y) * dst.width + (dx + x)) * 4;
      const a = src.data[si + 3] / 255;
      if (a === 0) continue;
      for (let c = 0; c < 3; c++) dst.data[di + c] = Math.round(src.data[si + c] * a + dst.data[di + c] * (1 - a));
      dst.data[di + 3] = 255;
    }
  }
}

// 1) whole vocabulary at 32 px, 2x zoom, 8 per row
const leaves = [...new Set(fs.readdirSync(OUT).map(f => f.split('.')[0]))].sort();
const cell = 32 * 2 + 12, cols = 8;
const ov = blank(cols * cell + 12, Math.ceil(leaves.length / cols) * cell + 12, [250, 250, 251]);
leaves.forEach((leaf, i) => {
  const img = PNG.sync.read(fs.readFileSync(path.join(OUT, `${leaf}.32.png`)));
  blit(ov, img, 12 + (i % cols) * cell, 12 + Math.floor(i / cols) * cell, 2);
});
fs.writeFileSync(path.join(SHEETS, 'overview-32.png'), PNG.sync.write(ov));

// 2) the same role at 16 / 24 / 32, 8x nearest zoom, plus 1x for real-size look
const sizes = [16, 24, 32];
const zoom = 8, pad = 16;
let w = pad, h = 32 * zoom + pad * 2 + 40;
for (const s of sizes) w += s * zoom + pad + s + 8;
const z = blank(w, h, [255, 255, 255]);
let x = pad;
for (const s of sizes) {
  const img = PNG.sync.read(fs.readFileSync(path.join(OUT, `files.${s}.png`)));
  blit(z, img, x, pad, zoom);
  blit(z, img, x, pad + 32 * zoom + 8, 1);
  x += s * zoom + pad;
}
fs.writeFileSync(path.join(SHEETS, 'files-16-24-32.png'), PNG.sync.write(z));
console.log('sheets written to', SHEETS);
