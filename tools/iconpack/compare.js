// Compare candidate 16px stroke weights for the densest glyphs, zoomed 10x on white.
const fs = require('fs');
const path = require('path');
const { Resvg } = require('@resvg/resvg-js');
const { PNG } = require('pngjs');

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = path.join(__dirname, 'node_modules', 'lucide-static', 'icons');
const INK = '#2B3038';
const ZOOM = 10, PAD = 14;

function render(lucide, size, stroke, pad) {
  let svg = fs.readFileSync(path.join(SRC, lucide + '.svg'), 'utf8')
    .replace(/stroke="currentColor"/g, `stroke="${INK}"`)
    .replace(/stroke-width="2"/g, `stroke-width="${stroke}"`);
  const box = +(24 + pad * 2).toFixed(3);
  svg = svg.replace(/\bwidth="24"/, `width="${box}"`).replace(/\bheight="24"/, `height="${box}"`)
           .replace(/viewBox="0 0 24 24"/, `viewBox="${-pad} ${-pad} ${box} ${box}"`);
  return new Resvg(svg, { fitTo: { mode: 'width', value: size }, background: 'rgba(0,0,0,0)' }).render().asPng();
}

const icons = ['files', 'package', 'settings', 'list-tree', 'folder-plus', 'copy'];
const strokes = [2.0, 2.2, 2.4, 2.6, 3.0];
const cell = 16 * ZOOM + PAD;

const W = PAD + strokes.length * cell, H = PAD + icons.length * cell;
const out = new PNG({ width: W, height: H });
for (let i = 0; i < out.data.length; i += 4) { out.data[i] = 255; out.data[i+1] = 255; out.data[i+2] = 255; out.data[i+3] = 255; }

icons.forEach((lucide, r) => strokes.forEach((s, c) => {
  const img = PNG.sync.read(render(lucide, 16, s, 0.5));
  const dx = PAD + c * cell, dy = PAD + r * cell;
  for (let y = 0; y < 160; y++) for (let x = 0; x < 160; x++) {
    const si = (Math.floor(y / ZOOM) * 16 + Math.floor(x / ZOOM)) * 4;
    const di = ((dy + y) * W + dx + x) * 4;
    const a = img.data[si + 3] / 255;
    for (let k = 0; k < 3; k++) out.data[di + k] = Math.round(img.data[si + k] * a + 255 * (1 - a));
  }
}));
fs.writeFileSync(path.join(ROOT, 'tools', 'iconpack', 'sheets', 'stroke-compare.png'), PNG.sync.write(out));
console.log('rows: files, build, options, list-tree, folder-plus, copy; cols: stroke 2.0 2.2 2.4 2.6 3.0');
