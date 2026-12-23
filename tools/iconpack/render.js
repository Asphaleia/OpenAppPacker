// Rasterise the Lucide icon pack for Open App Packer.
// 31 roles x 5 sizes = 155 PNGs, dark ink on transparency.
const fs = require('fs');
const path = require('path');
const { Resvg } = require('@resvg/resvg-js');

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = path.join(__dirname, 'node_modules', 'lucide-static', 'icons');
const OUT = path.join(ROOT, 'OpenAppPacker', 'src', 'OpenAppPacker', 'Assets', 'icons');
const INK = '#2B3038';
const SIZES = [16, 20, 24, 32, 48];

// role (IconPack.FileLeaf) -> lucide file name
const ROLES = {
  'files': 'files',
  'registry': 'list-tree',
  'options': 'settings',
  'picture': 'image',
  'version': 'tag',
  'splash': 'monitor',
  'log': 'scroll-text',
  'new-project': 'file-plus',
  'open-project': 'folder-open',
  'save-project': 'save',
  'build': 'package',
  'add-files': 'file-plus-2',
  'add-directory': 'folder-plus',
  'import-directory': 'import',
  'delete': 'trash-2',
  'help': 'circle-help',
  'key': 'key-round',
  'reg-value': 'braces',
  'folder': 'folder',
  'folder-open': 'folder-open',
  'package': 'package',
  'drive': 'hard-drive',
  'file': 'file',
  'clear': 'eraser',
  'copy': 'copy',
  'warning': 'triangle-alert',
  'error': 'circle-x',
  'save': 'save',
  'plus': 'plus',
  'minus': 'minus',
  'info': 'info',
};

fs.mkdirSync(OUT, { recursive: true });

// Lucide draws on a 24-unit grid with stroke-width 2, which at 16 px lands on 1.33 px
// and anti-aliases to a grey haze. Nudge the weight up at the two smallest sizes only —
// 16 px to 2.6 units (1.73 px), 20 px to 2.2 units (1.83 px) — measured against the
// densest glyphs (files, package, settings) so the counters stay open instead of merging.
// 24 px and up keep Lucide's own stroke-width 2 exactly.
const PAD = { 16: 0.5, 20: 0.5, 24: 0, 32: 0, 48: 0 };

function strokeUnits(size) {
  if (size <= 16) return 2.6;
  if (size === 20) return 2.2;
  return 2;
}

// Small sizes get half a unit of margin so the widened stroke never lands on the
// outer pixel row; the grid stays 24 units so optical size matches the larger sizes.
function frame(svg, pad) {
  const box = +(24 + pad * 2).toFixed(3);
  return svg
    .replace(/\bwidth="24"/, `width="${box}"`)
    .replace(/\bheight="24"/, `height="${box}"`)
    .replace(/viewBox="0 0 24 24"/, `viewBox="${-pad} ${-pad} ${box} ${box}"`);
}

let written = 0;
const manifest = [];

for (const [leaf, lucide] of Object.entries(ROLES)) {
  const file = path.join(SRC, lucide + '.svg');
  let svg = fs.readFileSync(file, 'utf8');
  svg = svg
    .replace(/stroke="currentColor"/g, `stroke="${INK}"`)
    .replace(/stroke-width="2"/g, `stroke-width="${strokeUnits(24)}"`);

  for (const size of SIZES) {
    const body = frame(svg.replace(/stroke-width="[\d.]+"/g, `stroke-width="${strokeUnits(size)}"`), PAD[size]);
    const resvg = new Resvg(body, {
      fitTo: { mode: 'width', value: size },
      background: 'rgba(0,0,0,0)',
      font: { loadSystemFonts: false },
    });
    const png = resvg.render().asPng();
    const dest = path.join(OUT, `${leaf}.${size}.png`);
    fs.writeFileSync(dest, png);
    written++;
    const relDest = path.relative(ROOT, dest).split(path.sep).join('/');
    manifest.push({ leaf, lucide, size, bytes: png.length, dest: relDest });
  }
}

fs.writeFileSync(path.join(__dirname, 'manifest.json'), JSON.stringify(manifest, null, 1));
console.log(`wrote ${written} pngs for ${Object.keys(ROLES).length} roles -> ${OUT}`);
