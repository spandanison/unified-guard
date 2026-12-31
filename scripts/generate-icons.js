/**
 * Pure Node.js PNG generator for AegisGuard AI shield icons (zero dependencies).
 * Produces crisp anti-aliased RGBA PNG files in 16, 32, 48, and 128 px.
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const ICONS_DIR = path.resolve('icons');
fs.mkdirSync(ICONS_DIR, { recursive: true });

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crc]);
}

function createPng(size, pixelFn) {
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) {
    const rowStart = y * (size * 4 + 1);
    raw[rowStart] = 0; // filter type None
    for (let x = 0; x < size; x++) {
      const [r, g, b, a] = pixelFn(x, y, size);
      const idx = rowStart + 1 + x * 4;
      raw[idx] = r;
      raw[idx + 1] = g;
      raw[idx + 2] = b;
      raw[idx + 3] = a;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0))]);
}

function distToSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const lenSq = dx * dx + dy * dy;
  const t = lenSq === 0 ? 0 : Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / lenSq));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function clamp(v, lo = 0, hi = 255) {
  return Math.max(lo, Math.min(hi, Math.round(v)));
}

function insideShield(nx, ny, pad = 0) {
  // Normalized coordinates: x in [-1, 1], y in [-1, 1]
  const ax = Math.abs(nx) + pad;
  const top = -0.82 + pad;
  const mid = 0.02;
  const bot = 0.88 - pad;
  if (ny < top || ny > bot) return false;
  if (ny <= mid) {
    // Upper gently curved shoulders
    const shoulder = 0.72 - 0.12 * Math.pow((ny - mid) / (top - mid), 4);
    return ax <= shoulder;
  }
  // Taper smoothly to bottom point
  const t = (ny - mid) / (bot - mid);
  const width = 0.72 * (1 - Math.pow(t, 1.55));
  return ax <= width;
}

function renderIconPixel(x, y, size) {
  // 2x2 supersampling for crisp edges
  let rAcc = 0, gAcc = 0, bAcc = 0, aAcc = 0;
  const samples = [0.25, 0.75];
  for (const sy of samples) {
    for (const sx of samples) {
      const u = (x + sx) / size;
      const v = (y + sy) / size;
      const nx = (u - 0.5) * 2;
      const ny = (v - 0.5) * 2;

      // Dark rounded-square backdrop
      const br = 0.42;
      const bx = Math.max(Math.abs(nx) - (1 - br), 0);
      const by = Math.max(Math.abs(ny) - (1 - br), 0);
      const inBg = (bx * bx + by * by) <= br * br;

      if (!inBg) continue;

      let r = 10, g = 18, b = 36, a = 255;

      // Subtle glow inside backdrop
      const dist = Math.hypot(nx, ny);
      const glow = Math.max(0, 1 - dist * 1.15);
      r += glow * 10;
      g += glow * 32;
      b += glow * 48;

      if (insideShield(nx, ny, 0)) {
        // Outer cyan->emerald shield gradient
        const grad = (u + v) * 0.5;
        r = 14 + grad * 6;
        g = 165 + grad * 45;
        b = 233 - grad * 90;

        if (insideShield(nx, ny, 0.12)) {
          // Inner dark shield face
          r = 11 + grad * 8;
          g = 24 + grad * 18;
          b = 48 + grad * 14;

          // Smooth rounded-cap checkmark stroke inside inner shield
          const d1 = distToSegment(nx, ny, -0.28, -0.02, -0.06, 0.21);
          const d2 = distToSegment(nx, ny, -0.06, 0.21, 0.30, -0.22);
          if (Math.min(d1, d2) < 0.088) {
            r = 56;
            g = 232;
            b = 180;
          }
        }
      }

      rAcc += r; gAcc += g; bAcc += b; aAcc += a;
    }
  }
  return [clamp(rAcc / 4), clamp(gAcc / 4), clamp(bAcc / 4), clamp(aAcc / 4)];
}

for (const size of [16, 32, 48, 128]) {
  const buf = createPng(size, renderIconPixel);
  const out = path.join(ICONS_DIR, `icon${size}.png`);
  fs.writeFileSync(out, buf);
  console.log(`Generated ${out} (${buf.length} bytes)`);
}
