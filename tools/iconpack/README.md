# Icon Pack Build

The application ships a rasterised subset of [Lucide](https://lucide.dev) (ISC licence, plus MIT
for the Feather-derived icons) as embedded PNGs under `OpenAppPacker/src/OpenAppPacker/Assets/icons`,
one file per role per size: `<leaf>.<size>.png`, where `<leaf>` is exactly what `IconPack.FileLeaf`
returns.

Regenerate after changing the mapping or the sizes:

```bash
cd tools/iconpack
npm install                     # lucide-static + @resvg/resvg-js + pngjs
node render.js                  # writes 31 roles x 5 sizes = 155 PNGs
node verify.js                  # counts, canvas size, transparency, ink colour, clipping
node sheet.js                   # contact sheets for eyeballing, in ./sheets
```

## Rules the Renderer Keeps

- 24-unit Lucide grid, transparent background, no tinting in the source: one ink colour,
  `#2B3038`. The shell tints each glyph at runtime (`IconPack.Tinted`) to the current theme's
  ink, so the same PNGs work on the dark theme and any vector fallback matches.
- 24 / 32 / 48 px use Lucide's own `stroke-width="2"` unchanged.
- 16 px uses 2.6 units and 20 px uses 2.2 units. At 16 px the stock 2 units is 1.33 device
  pixels and anti-aliases to grey haze; 2.6 is 1.73 px, which stays solid without closing
  the counters of the densest glyphs (`files`, `package`, `settings`). Both small sizes get
  half a unit of viewBox margin so the heavier stroke never lands on the outer pixel row.

## Role → Lucide File

| Role | Lucide | Role | Lucide |
| --- | --- | --- | --- |
| files | files | help | circle-help |
| registry | list-tree | key | key-round |
| options | settings | reg-value | braces |
| picture | image | folder | folder |
| version | tag | folder-open | folder-open |
| splash | monitor | package | package |
| log | scroll-text | drive | hard-drive |
| new-project | file-plus | file | file |
| open-project | folder-open | clear | eraser |
| save-project | save | copy | copy |
| build | package | warning | triangle-alert |
| add-files | file-plus-2 | error | circle-x |
| add-directory | folder-plus | save | save |
| import-directory | import | plus | plus |
| delete | trash-2 | minus | minus |
| | | info | info |

No substitutions were needed: every requested Lucide name exists in the installed package.
