// The objects of the DriftGuard city. One unit is about one metre. Every object stands on z = 0.
"use strict";
const C = { violet: "#A15BFF", deep: "#552A9E", ink: "#1D1238", slate: "#5E4AA0", lav: "#BFA9F5", pale: "#E4DDFA", white: "#F7F3FF", red: "#FF3148", amber: "#FFA928", green: "#1FD69A", warm: "#FFD49A", dark: "#251A4A", wood: "#C79A6B", leaf: "#3E8F78" };
const glow = (c, k = 4, gi = 0) => ({ c, g: c, glow: k, gi });
const M = {
  wall: { c: "#F1ECFF", rough: 0.5 }, wall2: { c: "#D6CBF6", rough: 0.5 }, wall3: { c: "#A994E4", rough: 0.5 }, metal: { c: "#B4A9D8", rough: 0.25, spec: 0.12 }, darkmetal: { c: "#3F2F70", rough: 0.28, spec: 0.1 },
  screen: { c: "#150B2E", rough: 0.12, spec: 0.06 }, road: { c: "#4A2F80", rough: 0.32, spec: 0.05 }, slab: { c: "#A07FDC", c2: "#8D6BCD", grid: 0.5, line: 0.05, rough: 0.5 }, tile: { c: "#B095E6", rough: 0.45 }, side: { c: "#6A3FB0", rough: 0.6 }, rock: { c: "#5F3AA6", rough: 0.75 }, violet: { c: "#A15BFF", rough: 0.35, spec: 0.05 }, deep: { c: "#552A9E", rough: 0.4 }, paper: { c: "#FFFDF7", rough: 0.7 }, dash: { c: "#C9BBF2", rough: 0.5 },
};
const GLYPHS = { // 5 rows of 3
  0: "111101101101111", 1: "010110010010111", 2: "111001111100111", 3: "111001111001111", 4: "101101111001001", 5: "111100111001111", 6: "111100111101111", 7: "111001001001001", 8: "111101111101111", 9: "111101111001111",
  S: "111100111001111", H: "101101111101101", "{": "011010110010011", "}": "110010011010110", "!": "010010010000010", "?": "111001011000010", "<": "001010100010001", ">": "100010001010100", "/": "001001010100100", O: "111101101101111", K: "101101110101101", "+": "000010111010000", "-": "000000111000000",
};
// letters made of small blocks, on the front face (towards -y)
function letters(s, text, x, y, z, size, m, o = {}) {
  const px = size / 5, step = px * 4, wide = text.length * step - px, deep = o.deep ?? px * 0.7;
  [...text].forEach((ch, n) => { const g = GLYPHS[ch]; if (!g) return; for (let r = 0; r < 5; r++) for (let c = 0; c < 3; c++) if (g[r * 3 + c] === "1") s.box(x - wide / 2 + n * step + (c + 0.5) * px, y - deep / 2, z + (4 - r) * px, px * 1.02, deep, px * 1.02, m); });
}

function person(s, x, y, turn = 0, o = {}) {
  const coat = o.coat ?? C.amber, legs = o.legs ?? "#2F2160", skin = o.skin ?? "#E8B48C", hair = o.hair ?? "#2A1A2E";
  s.at(x, y, o.z ?? 0, turn, o.scale ?? 1, () => { // the person looks towards -y
    const sit = o.sit ? 0.42 : 0;
    if (o.sit) { for (const k of [-1, 1]) { s.bar([k * 0.13, 0, 0.62], [k * 0.14, -0.45, 0.6], 0.115, legs, { round: true }); s.bar([k * 0.14, -0.45, 0.6], [k * 0.14, -0.46, 0.12], 0.1, legs, { round: true }); } }
    else for (const k of [-1, 1]) { s.bar([k * 0.13, k * (o.walk ?? 0) * 0.2, 0.08], [k * 0.12, 0, 0.72], 0.11, legs, { r2: 0.13 }); s.box(k * 0.13, k * (o.walk ?? 0) * 0.2 - 0.05, 0, 0.19, 0.34, 0.11, "#1D1238", { r: 0.05 }); }
    const b = 0.66 - sit * 0.1;
    s.cyl(0, 0, b, 0.25, 0.5, coat, { r2: 0.29 }); s.ball(0, 0, b + 0.5, 0.29, coat, { sz: 0.55 }); s.ball(0, 0, b, 0.25, coat, { sz: 0.35 });
    s.cyl(0, 0, b + 0.55, 0.09, 0.16, skin); s.ball(0, -0.01, b + 0.86, 0.225, skin, { sz: 1.08 });
    s.ball(0, 0.045, b + 0.915, 0.235, hair, { sz: 0.98 }); if (o.bun) s.ball(0, 0.2, b + 1.05, 0.1, hair);
    if (o.helmet) { s.ball(0, 0.0, b + 0.95, 0.27, o.helmet, { sz: 0.85 }); s.cyl(0, -0.02, b + 0.93, 0.31, 0.04, o.helmet); }
    const hand = (k, to) => { const a = [k * 0.27, 0, b + 0.46], e = [(a[0] + to[0]) / 2 + k * 0.09, (a[1] + to[1]) / 2 + 0.06, (a[2] + to[2]) / 2 - 0.09]; s.bar(a, e, 0.085, coat, { round: true }); s.bar(e, to, 0.075, coat, { round: true }); s.ball(...to, 0.085, skin); };
    hand(-1, o.left ?? [-0.36, -0.08, b - 0.02]); hand(1, o.right ?? [0.36, -0.08, b - 0.02]);
  });
}
// a cube of code, with braces on its sides
function code(s, x, y, z, size, o = {}) {
  const skin = o.bad ? (o.hot ? { c: "#FF6A78", g: "#FF2A42", glow: 0.35, rough: 0.35 } : { c: "#FFC4CB", rough: 0.4 }) : { c: C.white, rough: 0.4 };
  const m = o.bad ? (o.hot ? glow("#FFFFFF", 3) : { c: "#E0162F", g: "#E0162F", glow: 0.8 }) : { c: "#7A2BFF", g: "#7A2BFF", glow: 0.9 }, text = o.bad ? "!" : "{}";
  s.at(x, y, z, o.turn ?? 0, 1, () => {
    s.box(0, 0, 0, size, size, size, skin, { r: size * 0.1 });
    letters(s, text, 0, -size / 2, size * 0.26, size * 0.5, m, { deep: size * 0.03 });
    s.at(0, 0, 0, -90, 1, () => letters(s, text, 0, -size / 2, size * 0.26, size * 0.5, m, { deep: size * 0.03 }));
  });
}
function lamp(s, x, y, o = {}) {
  const c = o.c ?? "#FFD9A0", h = o.h ?? 2.6;
  s.cyl(x, y, 0, 0.12, 0.12, M.darkmetal); s.cyl(x, y, 0, 0.045, h, M.darkmetal); s.ball(x, y, h + 0.12, 0.17, glow(c, 9)); s.light(x, y, h + 0.12, c, o.power ?? 5, { r: 0.18, fog: o.fog ?? 0.02 });
}
function tree(s, x, y, k = 1) { s.cyl(x, y, 0, 0.1 * k, 0.6 * k, C.wood); s.ball(x, y, 1.15 * k, 0.62 * k, { c: "#4FA58C", rough: 0.8 }, { sz: 1.1 }); s.ball(x + 0.3 * k, y - 0.18 * k, 0.9 * k, 0.4 * k, { c: "#3E8F78", rough: 0.8 }); s.ball(x - 0.28 * k, y + 0.1 * k, 0.95 * k, 0.42 * k, { c: "#47998A", rough: 0.8 }); }
function plant(s, x, y, z = 0) { s.at(x, y, z, 0, 1, () => { s.cyl(0, 0, 0, 0.13, 0.26, C.white, { r2: 0.17 }); for (let i = 0; i < 6; i++) s.at(0, 0, 0.26, i * 60, 1, () => s.ball(0.12, 0, 0.2, 0.1, { c: "#4FA58C", rough: 0.7 }, { sz: 2.1, sy: 0.6 })); }); }

// ------------------------------------------------------------------ the gate: two scanners, a barrier, a guard house
function scanner(s, y, c) { // an arch over the road (the road runs along y)
  for (const k of [-1, 1]) { s.box(k * 1.75, y, 0, 0.5, 0.9, 3.2, M.wall, { r: 0.12 }); s.box(k * 1.48, y, 0.25, 0.06, 0.5, 2.7, glow(c, 5)); s.box(k * 1.75, y - 0.46, 1.0, 0.26, 0.04, 1.3, glow(c, 1.2)); }
  s.box(0, y, 3.15, 4.0, 0.9, 0.62, M.wall, { r: 0.14 }); s.box(0, y, 3.06, 2.8, 0.4, 0.08, glow(c, 6)); s.box(0, y - 0.46, 3.3, 2.6, 0.04, 0.3, M.deep);
  s.light(0, y, 2.85, c, 9, { r: 0.35, fog: 0.05 });
}
function gate(s, o = {}) {
  scanner(s, 2.6, C.violet); scanner(s, -0.4, C.violet);
  // guard house
  s.box(-4.0, -3.2, 0, 2.3, 2.3, 2.5, M.wall, { r: 0.1 }); s.box(-4.0, -3.2, 2.5, 2.9, 2.9, 0.28, M.violet, { r: 0.1 });
  s.box(-4.0, -4.37, 1.05, 1.5, 0.05, 1.0, glow("#FFD9A0", 2.2)); s.box(-2.84, -3.2, 1.05, 0.05, 1.5, 1.0, glow("#FFD9A0", 2.2)); s.light(-4.0, -4.9, 1.6, "#FFD9A0", 2.2, { r: 0.3 });
  // barrier
  const up = o.open ? 62 : 0;
  s.box(-2.15, -3.4, 0, 0.42, 0.42, 1.25, M.deep, { r: 0.08 });
  s.at(-2.15, -3.4, 1.1, 0, 1, () => { const L = 4.4, a = up * RAD; s.prim(0, [Math.cos(a) * L / 2, 0, Math.sin(a) * L / 2], [L / 2, 0.07, 0.11], 0.05, qAxis([0, 1, 0], -up), { c: C.white, c2: o.open ? C.green : C.red, stripe: 1.15, rough: 0.4 }); });
  s.box(2.2, -3.4, 0, 0.36, 0.36, 1.0, M.deep, { r: 0.08 });
  // traffic light
  s.cyl(2.95, -3.4, 0, 0.07, 2.6, M.darkmetal); s.box(2.95, -3.4, 2.4, 0.5, 0.4, 1.25, "#1D1238", { r: 0.12 });
  s.ball(2.95, -3.6, 3.32, 0.16, o.open ? { c: "#5A2030" } : glow(C.red, 12)); s.ball(2.95, -3.6, 2.74, 0.16, o.open ? glow(C.green, 12) : { c: "#1E4A3C" });
  s.light(2.95, -4.0, o.open ? 2.74 : 3.32, o.open ? C.green : C.red, 3.5, { r: 0.16, fog: 0.05 });
}

// ------------------------------------------------------------------ small things
function screen(s, x, y, z, w, h, o = {}) { // a display that faces -y
  const kind = o.kind ?? "code", t = 0.03;
  s.box(x, y, z, w, 0.09, h, M.darkmetal, { r: 0.03 }); s.box(x, y - 0.05, z + 0.05, w - 0.1, 0.02, h - 0.1, M.screen);
  const put = (px, pz, pw, ph, c, k = 3) => s.box(x + px, y - 0.07, z + pz, pw, t, ph, glow(c, k));
  if (kind === "code") { const rows = o.rows ?? 6, tones = [C.violet, "#F7F3FF", C.lav, C.green, "#F7F3FF", C.amber, C.lav, C.violet]; for (let i = 0; i < rows; i++) { const indent = [0, 0.1, 0.1, 0.2, 0.1, 0][i % 6] * w, long = [0.42, 0.3, 0.5, 0.26, 0.38, 0.14][i % 6] * w, hh = (h - 0.3) / rows; put(-w / 2 + 0.13 + indent + long / 2, h - 0.14 - (i + 1) * hh + hh * 0.25, long, hh * 0.45, tones[(i + (o.shift ?? 0)) % 8], 2.4); if (i % 3 !== 2) put(-w / 2 + 0.2 + indent + long + w * 0.09, h - 0.14 - (i + 1) * hh + hh * 0.25, w * 0.16, hh * 0.45, tones[(i + 3) % 8], 1.6); } }
  if (kind === "bars") { const v = o.values ?? [0.5, 0.75, 0.6, 0.55, 0.7, 0.25, 0.5]; v.forEach((q, i) => put(-w / 2 + 0.18 + (i + 0.5) * (w - 0.36) / v.length, 0.16, (w - 0.36) / v.length * 0.6, (h - 0.36) * q, i === (o.hot ?? 1) ? C.red : C.violet, 2.6)); }
  if (kind === "nodes") { const p = [[-0.34, 0.5], [-0.12, 0.5], [0.1, 0.78], [0.1, 0.5], [0.1, 0.22], [0.34, 0.5]].map(([a, b]) => [x + a * w, y - 0.08, z + 0.05 + b * (h - 0.1)]); for (const [a, b] of [[0, 1], [1, 2], [1, 3], [1, 4], [2, 5], [3, 5], [4, 5]]) s.bar(p[a], p[b], 0.018, glow("#F7F3FF", 1.6)); p.forEach((q, i) => s.box(q[0], q[1], q[2] - h * 0.075, w * 0.1, 0.05, h * 0.15, glow([C.green, C.violet, C.red, C.amber, C.lav, C.green][i], 3), { r: 0.02 })); }
  if (kind === "alert") { put(0, h * 0.18, w * 0.12, h * 0.12, C.red, 6); put(0, h * 0.36, w * 0.1, h * 0.42, C.red, 6); }
  if (kind === "map") { for (let i = 0; i < 5; i++) put(0, 0.14 + i * (h - 0.28) / 4 - 0.01, w - 0.24, 0.012, C.violet, 1.2); for (let i = 0; i < 7; i++) put(-w / 2 + 0.12 + i * (w - 0.24) / 6, 0.12, 0.012, h - 0.26, C.violet, 1.2); put(w * 0.12, h * 0.42, 0.13, 0.13, C.red, 8); put(-w * 0.25, h * 0.62, 0.1, 0.1, C.green, 5); put(w * 0.3, h * 0.7, 0.1, 0.1, C.green, 5); put(-w * 0.1, h * 0.25, 0.1, 0.1, C.green, 5); }
}
function chair(s, x, y, turn, c = C.deep) { s.at(x, y, 0, turn, 1, () => { s.cyl(0, 0, 0.03, 0.3, 0.05, M.darkmetal, { r2: 0.1 }); s.cyl(0, 0, 0.05, 0.045, 0.42, M.metal); s.box(0, 0, 0.45, 0.56, 0.54, 0.1, c, { r: 0.05 }); s.box(0, 0.26, 0.6, 0.5, 0.08, 0.6, c, { r: 0.04 }); }); }
function desk(s, x, y, turn, o = {}) { // the person sits with the back to us, the screens face us
  s.at(x, y, 0, turn, o.scale ?? 1, () => {
    const w = o.w ?? 2.6; s.box(0, 0, 0.92, w, 1.1, 0.09, o.top ?? M.wall, { r: 0.04 }); for (const k of [-1, 1]) s.box(k * (w / 2 - 0.12), 0, 0, 0.09, 0.95, 0.92, M.wall3, { r: 0.03 });
    const n = o.screens ?? 1; for (let i = 0; i < n; i++) { const px = (i - (n - 1) / 2) * 1.18; s.cyl(px, 0.28, 1.0, 0.05, 0.2, M.darkmetal); s.box(px, 0.28, 1.0, 0.4, 0.24, 0.03, M.darkmetal); screen(s, px, 0.24, 1.16, 1.12, 0.74, { kind: (o.kinds ?? ["code"])[i % (o.kinds ?? ["code"]).length], shift: i * 2 }); }
    s.light(0, -0.25, 1.55, o.light ?? "#CDBEFF", 1.4, { r: 0.3 });
    s.box(-0.1, -0.24, 1.01, 0.72, 0.22, 0.03, M.wall2, { r: 0.01 });
    if (o.mug !== false) { s.cyl(w / 2 - 0.35, -0.2, 1.01, 0.075, 0.15, o.mugC ?? C.amber); }
    if (o.plant) plant(s, -w / 2 + 0.28, 0.2, 1.01);
    if (o.person !== false) { chair(s, 0, -0.95, 180); person(s, 0, -0.95, 180, { sit: true, left: [-0.26, -0.68, 1.05], right: [0.26, -0.68, 1.05], ...(o.person ?? {}) }); }
  });
}
function wallLine(s, a, b, h, m) { const d = sub([...b, 0], [...a, 0]), L = len(d); s.box((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, 0, Math.abs(d[0]) + 0.35, Math.abs(d[1]) + 0.35, h, m, { r: 0.08 }); }
function windows(s, x, y, z, w, h, cols, rows, face, lit) { // a grid of windows on the face -y ("r") or -x ("l")
  const cw = w / cols, ch = h / rows;
  for (let i = 0; i < cols; i++) for (let j = 0; j < rows; j++) {
    const on = lit(i, j), m = on ? glow(on === true ? C.warm : on, 1.9) : { c: "#5A45A8", rough: 0.12, spec: 0.1 }, a = -w / 2 + (i + 0.5) * cw, b = z + (j + 0.5) * ch - ch * 0.28;
    if (face === "r") s.box(x + a, y - 0.015, b, cw * 0.58, 0.06, ch * 0.56, m); else s.box(x - 0.015, y + a, b, 0.06, cw * 0.58, ch * 0.56, m);
  }
}

// ------------------------------------------------------------------ a door with a number, on the face towards -y
function door(s, x, y, text, o = {}) {
  const open = o.open, c = open ? C.red : C.green, w = o.w ?? 1.7, h = o.h ?? 2.6;
  s.box(x, y - 0.06, 0, w + 0.5, 0.3, h + 0.28, M.darkmetal, { r: 0.05 });
  if (open) {
    s.box(x, y - 0.2, 0.02, w, 0.05, h, glow(C.red, 5)); s.box(x, y - 0.21, 0.02, w * 0.55, 0.05, h * 0.9, glow("#FF8A80", 5));
    s.at(x + w / 2, y - 0.22, 0, o.angle ?? 112, 1, () => { s.box(-w / 2, 0, 0.04, w, 0.13, h - 0.06, M.metal, { r: 0.04 }); s.ball(-w + 0.2, -0.12, h * 0.48, 0.08, M.darkmetal); s.ball(-w + 0.2, 0.12, h * 0.48, 0.08, M.darkmetal); });
    s.light(x, y - 1.15, 1.35, C.red, o.power ?? 20, { r: 0.5, fog: o.fog ?? 0.06 });
  } else {
    s.box(x, y - 0.2, 0.02, w, 0.1, h, M.metal, { r: 0.04 }); for (const k of [0.25, 0.75]) s.box(x, y - 0.27, h * k - 0.08, w * 0.86, 0.05, 0.16, M.wall3, { r: 0.02 });
    s.cyl(x + w * 0.3, y - 0.26, h * 0.5, 0.17, 0.08, M.darkmetal, { dir: [0, -1, 0] }); s.box(x + w * 0.3, y - 0.36, h * 0.5 - 0.02, 0.36, 0.04, 0.05, M.wall); s.box(x + w * 0.3, y - 0.36, h * 0.5 - 0.16, 0.05, 0.04, 0.33, M.wall);
    s.light(x, y - 0.8, h + 0.35, C.green, 2.6, { r: 0.2, fog: 0.03 });
  }
  s.box(x, y - 0.12, h + 0.42, o.sign ?? 1.7, 0.2, 0.86, "#1D1238", { r: 0.07 }); letters(s, text, x, y - 0.22, h + 0.55, 0.58, glow(c, 5), { deep: 0.06 });
}
function silo(s, x, y, o = {}) { // the storage bucket
  const r = o.r ?? 2.1, h = o.h ?? 4.2;
  s.cyl(x, y, 0, r + 0.3, 0.25, M.wall3); s.cyl(x, y, 0.25, r * 0.94, h, M.wall, { r2: r }); for (const k of [0.18, 0.55, 0.9]) s.cyl(x, y, 0.25 + h * k, r * 1.02, 0.16, M.violet); s.cyl(x, y, h + 0.25, r * 1.06, 0.3, M.wall2); s.cyl(x, y, h + 0.55, r * 0.8, 0.3, M.wall3, { r2: r * 0.5 }); s.cyl(x, y, h + 0.85, 0.28, 0.22, M.darkmetal);
  s.at(x, y, 0, -45, 1, () => { // a padlock on the side that we see
    s.at(0, -r * 0.98, 0, 0, 1, () => { s.box(0, -0.12, 1.55, 1.0, 0.3, 0.78, glow(C.amber, 0.35), { r: 0.08 }); for (let i = 0; i < 9; i++) { const a0 = Math.PI * i / 9, a1 = Math.PI * (i + 1) / 9; s.bar([Math.cos(a0) * 0.3, -0.12, 2.42 + Math.sin(a0) * 0.32], [Math.cos(a1) * 0.3, -0.12, 2.42 + Math.sin(a1) * 0.32], 0.075, M.metal, { round: true }); } s.cyl(0, -0.26, 1.9, 0.1, 0.06, "#1D1238", { dir: [0, -1, 0] }); s.box(0, -0.29, 1.68, 0.08, 0.05, 0.22, "#1D1238"); });
  });
}
function keyKiosk(s, x, y) { // access rights: a turnstile with a big key
  s.at(x, y, 0, 0, 1, () => {
    s.box(0, 0, 0, 2.2, 1.5, 0.22, M.wall3, { r: 0.06 }); s.box(0, 0.2, 0.22, 1.5, 0.5, 2.0, M.wall, { r: 0.12 }); s.box(0, -0.07, 0.5, 1.1, 0.05, 1.5, M.deep);
    const m = glow(C.amber, 2.2); for (let i = 0; i < 12; i++) { const a = TAU12(i), b = TAU12(i + 1); s.bar([a[0] * 0.24, -0.14, 1.58 + a[1] * 0.24], [b[0] * 0.24, -0.14, 1.58 + b[1] * 0.24], 0.055, m, { round: true }); }
    s.box(0, -0.14, 0.72, 0.09, 0.08, 0.64, m); s.box(0.13, -0.14, 0.74, 0.2, 0.08, 0.08, m); s.box(0.1, -0.14, 0.92, 0.15, 0.08, 0.08, m);
  });
}
const TAU12 = i => [Math.cos(i * Math.PI / 6), Math.sin(i * Math.PI / 6)];

// ------------------------------------------------------------------ the cloud: a small city behind a wall
function adminHouse(s, x, y, o = {}) {
  s.at(x, y, 0, 0, 1, () => {
    s.box(0, 0, 0, 6.0, 4.6, 4.6, M.wall2, { r: 0.12 }); s.box(0, 0, 4.6, 6.5, 5.1, 0.35, M.wall3, { r: 0.1 }); s.box(-1.2, 0.6, 4.95, 1.6, 1.4, 0.7, M.wall, { r: 0.08 }); s.cyl(1.7, 1.0, 4.95, 0.35, 0.75, M.metal); s.cyl(1.7, 1.0, 5.7, 0.45, 0.12, M.darkmetal);
    windows(s, 0, -2.3, 3.0, 5.4, 1.3, 5, 1, "r", (i) => (i === 4 ? C.warm : false)); windows(s, -3.0, 0, 0.7, 3.8, 3.4, 3, 2, "l", (i, j) => (i + j) % 3 === 0);
    door(s, 0.9, -2.3, "22", o);
  });
}
function webHouse(s, x, y, o = {}) {
  s.at(x, y, 0, 0, 1, () => {
    const h = o.h ?? 8.4; s.box(0, 0, 0, 5.4, 5.0, h, M.wall, { r: 0.12 }); s.box(0, 0, h, 5.8, 5.4, 0.35, M.violet, { r: 0.1 }); s.box(0.8, 0.6, h + 0.35, 2.0, 1.8, 0.9, M.wall2, { r: 0.08 });
    s.cyl(-1.5, 1.0, h + 0.35, 0.05, 2.2, M.darkmetal); s.ball(-1.5, 1.0, h + 2.6, 0.12, glow(C.violet, 10));
    windows(s, 0, -2.5, 3.9, 4.8, h - 4.3, 4, 3, "r", (i, j) => (i * 7 + j * 3) % 5 < 3); windows(s, -2.7, 0, 0.8, 4.4, h - 1.2, 4, 5, "l", (i, j) => (i * 5 + j * 7) % 6 < 3);
    door(s, 0, -2.5, "443", { sign: 2.3 });
  });
}
function city(s, o = {}) { // 20 x 20
  s.box(0, 0, -1, 20, 20, 1, M.slab, { r: 0.22 }); s.box(0, 0, -2.4, 19.2, 19.2, 1.5, M.side, { r: 0.3 }); s.box(0.4, -0.6, -4.2, 16.4, 16.4, 2.2, M.rock, { r: 0.7 }); s.box(-0.8, -0.4, -5.8, 11, 11.6, 2.2, M.rock, { r: 0.8 }); for (const [x, y] of [[-7, -13.5], [-13.5, -4], [5, -13.5], [-13.5, 6]]) s.light(x, y, -6.5, "#9A5BFF", 26, { r: 0.8 }); s.box(0, 0, -7.0, 4.4, 4.2, 1.8, M.rock, { r: 0.7 });
  // streets
  s.box(0, -8.0, -0.985, 19.4, 3.0, 1, M.road); s.box(0.55, 1.2, -0.985, 2.4, 17, 1, M.road); s.box(-1, -1.0, -0.984, 17, 1.9, 1, M.road);
  for (let i = -4; i <= 4; i++) s.box(i * 2.1, -8.0, 0.012, 0.9, 0.12, 0.02, M.dash); for (let i = -2; i <= 3; i++) s.box(0.55, 1 + i * 2.1, 0.012, 0.1, 0.9, 0.02, M.dash);
  // the wall of the private network, with lamps on the posts
  if (o.wall !== false) { const w = { c: "#C3B3F0", rough: 0.5 }; for (const [a, b] of [[[-9.6, 9.6], [-1.4, 9.6]], [[2.4, 9.6], [9.6, 9.6]], [[9.6, 9.6], [9.6, -9.6]], [[-9.6, 9.6], [-9.6, 1.0]], [[-9.6, -3.0], [-9.6, -9.6]], [[-9.6, -9.6], [-5.6, -9.6]], [[5.4, -9.6], [9.6, -9.6]]]) { wallLine(s, a, b, 0.85, w); for (const p of [a, b]) { s.box(p[0], p[1], 0, 0.62, 0.62, 1.25, M.wall, { r: 0.08 }); s.box(p[0], p[1], 1.25, 0.34, 0.34, 0.14, glow(C.violet, 5)); } } }
  webHouse(s, 5.2, 4.9); adminHouse(s, -3.9, -3.9 + (o.shift ?? 0), o.door ?? {}); silo(s, -5.2, 5.2); keyKiosk(s, 5.6, -3.4);
  // two racks of servers
  for (const [x, y] of [[-1.5, 7.6], [-1.5, 6.2]]) { s.box(x, y, 0, 1.0, 1.1, 2.3, M.darkmetal, { r: 0.06 }); for (let j = 0; j < 6; j++) { s.box(x - 0.51, y, 0.25 + j * 0.33, 0.04, 0.9, 0.2, "#1D1238"); for (let i = 0; i < 4; i++) s.box(x - 0.54, y - 0.32 + i * 0.16, 0.31 + j * 0.33, 0.03, 0.07, 0.07, glow((i * 3 + j) % 4 ? C.green : C.amber, 4)); } }
  tree(s, 8.4, -0.8, 1.1); tree(s, 8.3, 0.9, 0.9); tree(s, -8.4, 1.9, 0.95); tree(s, 2.9, -5.6, 0.8); tree(s, -8.5, 8.4, 0.9);
  lamp(s, 2.6, -6.2); lamp(s, -8.3, -6.2); lamp(s, -0.9, 3.0); lamp(s, 8.3, -6.2);
  s.light(5.2, 1.0, 1.6, C.green, 3, { r: 0.3 }); s.light(-7.8, 3.4, 2.5, C.violet, 6, { r: 0.4 });
}

// ------------------------------------------------------------------ the watchtower: the detector
function tower(s, o = {}) {
  s.cyl(0, 0, 0, 2.0, 0.4, M.wall3); s.cyl(0, 0, 0.4, 1.55, 0.35, M.violet); s.cyl(0, 0, 0.75, 1.3, 7.6, M.wall, { r2: 0.92 });
  const R = z => 1.3 - 0.38 * (z - 0.75) / 7.6; for (const z of [2.9, 5.2]) s.cyl(0, 0, z, R(z) + 0.05, 0.55, M.violet, { r2: R(z + 0.55) + 0.05 });
  for (const [z, a] of [[1.8, 0], [4.0, 30], [6.2, -10]]) s.at(0, 0, z, a - 45, 1, () => { s.box(0, -R(z), -0.08, 0.62, 0.2, 0.95, M.wall3, { r: 0.05 }); s.box(0, -R(z) - 0.06, 0, 0.42, 0.16, 0.75, glow(C.warm, 2.6), { r: 0.05 }); });
  s.cyl(0, 0, 8.35, 1.7, 0.28, M.wall2); for (let i = 0; i < 16; i++) { const a = i * Math.PI / 8; s.cyl(Math.cos(a) * 1.55, Math.sin(a) * 1.55, 8.6, 0.035, 0.6, M.metal); const b = a + Math.PI / 8; s.bar([Math.cos(a) * 1.55, Math.sin(a) * 1.55, 9.2], [Math.cos(b) * 1.55, Math.sin(b) * 1.55, 9.2], 0.04, M.metal); }
  s.cyl(0, 0, 8.6, 0.85, 1.5, glow("#B79BFF", 3.2)); for (let i = 0; i < 6; i++) { const a = i * Math.PI / 3; s.cyl(Math.cos(a) * 0.9, Math.sin(a) * 0.9, 8.6, 0.05, 1.5, M.darkmetal); }
  s.cyl(0, 0, 10.1, 1.35, 0.2, M.wall2); s.cyl(0, 0, 10.3, 1.2, 1.3, M.violet, { r2: 0.08 }); s.ball(0, 0, 11.65, 0.16, glow("#FFFFFF", 8));
  s.light(0, 0, 9.4, "#A98BFF", 16, { r: 0.7, fog: 0.05 });
}
function beam(s, from, to, o = {}) { s.light(...from, o.c ?? "#A583FF", o.power ?? 900, { r: 0.12, to, angle: o.angle ?? 9, fog: o.fog ?? 0.05, reach: Math.hypot(to[0] - from[0], to[1] - from[1], to[2] - from[2]) * (o.reach ?? 1.12) }); }

// ------------------------------------------------------------------ the crane: Terraform builds and repairs
function crane(s, o = {}) {
  const H = o.h ?? 9, L = o.jib ?? 9, m = { c: "#EFE9FF", rough: 0.35, spec: 0.05 }, n = 7, half = 0.42;
  s.box(0, 0, 0, 2.2, 2.2, 0.4, M.wall3, { r: 0.08 });
  for (const a of [-1, 1]) for (const b of [-1, 1]) s.bar([a * half, b * half, 0.4], [a * half, b * half, H], 0.07, m);
  for (let i = 0; i < n; i++) { const z0 = 0.4 + (H - 0.4) * i / n, z1 = 0.4 + (H - 0.4) * (i + 1) / n, k = i % 2 ? 1 : -1; s.bar([-half, k * half, z0], [-half, -k * half, z1], 0.035, m); s.bar([k * half, -half, z0], [-k * half, -half, z1], 0.035, m); for (const q of [[[-half, -half], [half, -half]], [[-half, -half], [-half, half]]]) s.bar([...q[0], z1], [...q[1], z1], 0.035, m); }
  s.cyl(0, 0, H, 0.75, 0.22, M.darkmetal);
  s.at(0, 0, H + 0.2, o.turn ?? 0, 1, () => { // the arm points to -y
    s.box(0.15, 0.1, 0, 1.1, 1.3, 1.25, M.violet, { r: 0.1 }); s.box(0.15, -0.57, 0.3, 0.8, 0.05, 0.75, glow(C.warm, 2.2)); s.box(-0.42, 0.1, 0.3, 0.05, 0.9, 0.75, glow(C.warm, 2.2));
    const z = 1.25, w = 0.32, k = Math.round(L * 1.1);
    for (const a of [-1, 1]) s.bar([a * w, 0.4, z], [a * w, -L, z], 0.05, m); s.bar([0, 0.4, z + 0.62], [0, -L + 0.4, z + 0.62], 0.05, m);
    for (let i = 0; i < k; i++) { const a = 0.2 - (L + 0.2) * i / k, b = 0.2 - (L + 0.2) * (i + 0.5) / k, c = 0.2 - (L + 0.2) * (i + 1) / k; for (const q of [-1, 1]) { s.bar([q * w, a, z], [0, b, z + 0.62], 0.028, m); s.bar([0, b, z + 0.62], [q * w, c, z], 0.028, m); } }
    s.box(0, 2.0, z - 0.1, 0.8, 3.4, 0.2, m, { r: 0.05 }); s.box(0, 3.2, z - 0.85, 1.0, 0.9, 1.0, M.darkmetal, { r: 0.08 });
    s.bar([0, 0, z], [0, 0, z + 2.0], 0.08, m); s.bar([0, 0, z + 2.0], [0, -L * 0.72, z + 0.62], 0.022, M.metal); s.bar([0, 0, z + 2.0], [0, 3.2, z + 0.1], 0.022, M.metal); s.ball(0, 0, z + 2.1, 0.12, glow(C.red, 8));
    const hy = -(o.reach ?? L * 0.8), down = o.down ?? 4; s.box(0, hy, z - 0.2, 0.55, 0.5, 0.2, M.darkmetal, { r: 0.04 }); s.bar([0, hy, z - 0.2], [0, hy, z - down], 0.025, M.metal); s.box(0, hy, z - down - 0.3, 0.3, 0.3, 0.35, C.amber, { r: 0.06 });
    if (o.load !== false) { const b = o.size ?? 1.5; for (const q of [-1, 1]) for (const r of [-1, 1]) s.bar([0, hy, z - down - 0.3], [q * b * 0.42, hy + r * b * 0.42, z - down - 1.15], 0.02, M.metal); s.box(0, hy, z - down - 1.15 - b * 0.8, b, b, b * 0.8, M.wall, { r: 0.08 }); s.box(0, hy - b / 2, z - down - 1.15 - b * 0.55, b * 0.7, 0.05, b * 0.3, glow(C.violet, 3)); s.box(-b / 2, hy, z - down - 1.15 - b * 0.55, 0.05, b * 0.7, b * 0.3, glow(C.violet, 3)); }
  });
}
function blueprint(s, x, y, turn, k = 1) { // the plan of the city on a sloped table
  s.at(x, y, 0, turn, k, () => {
    for (const a of [-1, 1]) for (const b of [-1, 1]) s.bar([a * 1.0, b * 0.6, 0], [a * 0.9, b * 0.5, b > 0 ? 1.15 : 0.8], 0.05, M.metal);
    s.box(0, 0, 0.94, 2.5, 1.7, 0.09, M.wall3, { r: 0.03, tx: 16 }); s.box(0, -0.01, 1.03, 2.3, 1.5, 0.03, { c: "#4A25B8", g: "#C9B6FF", c2: "#CDBBFF", glow: 0.5, grid: 4, line: 0.035, rough: 0.6 }, { tx: 16 });
    const p = (a, b, w, d) => s.box(a, b * 0.96, 1.055 + b * 0.287, w, d, 0.03, glow("#F7F3FF", 1.6), { tx: 16 }); p(-0.7, 0.3, 0.5, 0.03); p(-0.7, -0.1, 0.5, 0.03); p(-0.95, 0.1, 0.03, 0.42); p(-0.45, 0.1, 0.03, 0.42); p(0.45, 0.35, 0.9, 0.03); p(0.45, -0.35, 0.9, 0.03); p(0.0, 0, 0.03, 0.72); p(0.9, 0, 0.03, 0.72);
  });
}

// ------------------------------------------------------------------ after the alarm
function caseFile(s, o = {}) { // the incident: a file on a stand, with a red lamp
  s.cyl(0, 0, 0, 1.5, 0.25, M.wall3); s.cyl(0, 0, 0.25, 1.2, 0.9, M.wall, { r2: 0.95 }); s.cyl(0, 0, 1.15, 1.35, 0.16, M.violet);
  s.at(0, 0, 1.35, 12, 1, () => { // the folder stands and leans back
    s.box(0.04, 0.16, 0, 1.9, 0.07, 1.55, { c: "#FFC766", rough: 0.6 }, { r: 0.03, tx: -14 }); s.box(-0.5, 0.36, 1.46, 0.7, 0.06, 0.24, { c: "#FFC766", rough: 0.6 }, { r: 0.03, tx: -14 }); s.box(0, 0.08, 0.08, 1.7, 0.05, 1.5, M.paper, { tx: -14 }); s.box(0, -0.12, 0, 1.9, 0.07, 1.25, { c: "#FFB53D", rough: 0.6 }, { r: 0.03, tx: -14 });
    s.box(0, -0.2, 0.42, 1.05, 0.05, 0.46, glow(C.red, 2.6), { r: 0.02, tx: -14 }); for (const q of [0.95, 1.06]) s.box(0, -0.07, q, 1.1, 0.04, 0.05, M.paper, { tx: -14 });
  });
  s.cyl(1.0, -0.55, 1.31, 0.17, 0.1, M.darkmetal); s.cyl(1.0, -0.55, 1.41, 0.13, 0.2, glow(C.red, 9)); s.ball(1.0, -0.55, 1.61, 0.13, glow(C.red, 9)); s.light(1.0, -0.75, 1.9, C.red, o.calm ? 1.2 : 6, { r: 0.2, fog: o.calm ? 0 : 0.08 });
}
function control(s, o = {}) { // the control room of the SOC, open on two sides (9 x 7.4)
  s.box(0, 0, 0, 9.2, 7.6, 0.16, { c: "#6A4DB8", rough: 0.35, spec: 0.05 }, { r: 0.05 }); s.box(0, 3.65, 0.16, 9.2, 0.3, 3.7, M.wall2, { r: 0.08 }); s.box(4.45, 0, 0.16, 0.3, 7.6, 3.7, M.wall3, { r: 0.08 });
  s.box(0, 3.65, 3.86, 9.3, 0.42, 0.14, glow(C.violet, 3)); s.box(4.45, 0, 3.86, 0.42, 7.7, 0.14, glow(C.violet, 3));
  s.at(0, 0, 0.16, 0, 1, () => {
    screen(s, -0.2, 3.44, 0.95, 4.4, 2.35, { kind: "nodes" }); screen(s, -3.4, 3.44, 2.1, 1.7, 1.2, { kind: "bars" }); screen(s, -3.4, 3.44, 0.8, 1.7, 1.2, { kind: "map" }); screen(s, 3.0, 3.44, 2.1, 1.6, 1.2, { kind: "alert" }); screen(s, 3.0, 3.44, 0.8, 1.6, 1.2, { kind: "code" });
    s.light(-0.2, 2.6, 2.3, "#C6B2FF", 9, { r: 0.8 }); s.light(3.0, 2.8, 2.7, C.red, 1.4, { r: 0.3 });
    desk(s, -2.3, 0.2, 0, { screens: 2, kinds: ["map", "bars"], person: { coat: C.amber, hair: "#4A2A1C", bun: true } }); desk(s, 1.7, 0.2, 0, { screens: 2, kinds: ["code", "alert"], person: { coat: "#FF9A3D", hair: "#1D1426" }, plant: true });
    plant(s, 3.9, -2.9); s.cyl(4.28, -0.6, 2.4, 0.62, 0.08, M.wall, { dir: [-1, 0, 0] }); s.cyl(4.2, -0.6, 2.4, 0.52, 0.03, "#1D1238", { dir: [-1, 0, 0] }); s.bar([4.15, -0.6, 2.4], [4.15, -0.6, 2.78], 0.03, glow("#F7F3FF", 3)); s.bar([4.15, -0.6, 2.4], [4.15, -0.85, 2.3], 0.03, glow(C.amber, 3));
    s.box(4.2, 1.9, 1.0, 0.12, 1.5, 1.9, M.deep, { r: 0.05 }); shield(s, 4.12, 1.9, 1.25, 1.35);
  });
}
function shield(s, x, y, z, h, o = {}) { // a shield made of thin slices; it looks to -x, or to -y with front
  const n = o.n ?? 15, half = h * 0.42, put = (a, z0, z1, m, d) => (o.front ? s.box(a, y - d / 2, z0, half * 2 / n * 1.02, d, z1 - z0, m) : s.box(x - d / 2, y + a, z0, d, half * 2 / n * 1.02, z1 - z0, m));
  for (let i = 0; i < n; i++) { const a = -half + (i + 0.5) * half * 2 / n, q = Math.abs(a) / half, low = z + h * (0.52 * Math.pow(q, 1.9)), top = z + h * (0.9 + 0.1 * (1 - q)); put(o.front ? a + x : a, low, top, o.m ?? glow(C.violet, 1.5), o.deep ?? 0.08); }
  const m = glow("#F7F3FF", 2.2), c = z + h * 0.55; for (const [p, q] of [[[-0.2, 0.02], [-0.04, -0.14]], [[-0.04, -0.14], [0.24, 0.2]]]) { const e = o.deep ?? 0.08, f = ([a, b]) => (o.front ? [x + a * h, y - e - 0.03, c + b * h] : [x - e - 0.03, y - a * h, c + b * h]); s.bar(f(p), f(q), h * 0.045, m, { round: true }); }
}
function safe(s, o = {}) { // Vault: a safe with a wheel
  s.box(0, 0, 0, 3.0, 2.6, 0.25, M.darkmetal, { r: 0.06 }); s.box(0, 0, 0.25, 2.8, 2.4, 2.8, { c: "#8F7FC4", rough: 0.28, spec: 0.1 }, { r: 0.18 }); s.box(0, -1.2, 0.5, 2.3, 0.1, 2.3, M.darkmetal, { r: 0.05 });
  s.cyl(0, -1.2, 1.65, 0.98, 0.26, { c: "#CFC5EC", rough: 0.22, spec: 0.14 }, { dir: [0, -1, 0] }); s.cyl(0, -1.42, 1.65, 0.72, 0.1, M.metal, { dir: [0, -1, 0] }); for (let i = 0; i < 10; i++) { const a = i * Math.PI / 5; s.cyl(Math.cos(a) * 0.86, -1.44, 1.65 + Math.sin(a) * 0.86, 0.06, 0.06, M.darkmetal, { dir: [0, -1, 0] }); }
  for (let i = 0; i < 3; i++) { const a = i * Math.PI / 3 + 0.3; s.bar([Math.cos(a) * 0.5, -1.62, 1.65 + Math.sin(a) * 0.5], [-Math.cos(a) * 0.5, -1.62, 1.65 - Math.sin(a) * 0.5], 0.05, C.violet, { round: true }); } s.cyl(0, -1.5, 1.65, 0.16, 0.22, M.darkmetal, { dir: [0, -1, 0] });
  s.box(1.08, -1.27, 2.2, 0.26, 0.06, 0.4, "#1D1238"); s.box(1.08, -1.31, 2.42, 0.16, 0.03, 0.08, glow(C.green, 7)); s.light(1.0, -1.8, 2.6, C.green, 0.9, { r: 0.1 });
}
function approve(s, o = {}) { // the human decision: a big button and the person who may press it
  s.cyl(0, 0, 0, 1.75, 0.28, M.wall3); s.cyl(0, 0, 0.28, 0.95, 0.9, M.wall, { r2: 0.82 }); s.cyl(0, 0, 1.18, 1.05, 0.14, M.darkmetal); s.cyl(0, 0, 1.32, 0.86, 0.1, glow(C.amber, 5)); s.cyl(0, 0, 1.42, 0.78, 0.26, { c: "#FF8A00", g: "#FF8A00", glow: 0.75, rough: 0.2, spec: 0.08 }, { r2: 0.72 }); s.at(0, 0, 1.7, -45, 1, () => { s.bar([-0.36, 0.02, 0], [-0.1, -0.24, 0], 0.075, glow("#FFFFFF", 2.4), { round: true }); s.bar([-0.1, -0.24, 0], [0.38, 0.28, 0], 0.075, glow("#FFFFFF", 2.4), { round: true }); });
  s.light(0, -0.3, 2.5, C.amber, 7, { r: 0.5, fog: 0.012 });
  person(s, -1.5, 0.75, o.turn ?? 64, { z: 0, right: [0.12, -0.72, 1.3], left: [-0.36, -0.1, 0.72], hair: "#3B2418", scale: o.scale ?? 1.25, ...(o.person ?? {}) });
}
function archive(s, o = {}) { // the history: a wall of records and a display
  s.box(0, 0.9, 0, 5.0, 0.8, 3.2, M.wall2, { r: 0.08 }); s.box(0, 0.5, 0.2, 4.7, 0.05, 2.8, M.deep);
  const tones = [C.lav, C.violet, "#F7F3FF", C.amber, C.lav, "#D6CBF6", C.violet, C.green]; for (let r = 0; r < 3; r++) { s.box(0, 0.38, 0.2 + r * 0.95, 4.7, 0.36, 0.07, M.wall); if (r < 2) for (let i = 0; i < 13; i++) { const h = 0.52 + ((i * 7 + r * 5) % 5) * 0.05; s.box(-2.14 + i * 0.355, 0.38, 0.27 + r * 0.95, 0.27, 0.3, h, { c: tones[(i * 3 + r * 2) % 8], rough: 0.6 }, { r: 0.02 }); } }
  screen(s, 0, 0.32, 2.2, 3.3, 1.35, { kind: "bars", hot: 6, values: [0.3, 0.35, 0.3, 0.4, 0.32, 0.36, 0.85, 0.34, 0.3, 0.38] }); s.light(0, -0.5, 2.6, "#CDBEFF", 3, { r: 0.4 });
}

// ------------------------------------------------------------------ more things for the stories
function car(s, x, y, turn, c = "#F7F3FF") { // it drives towards -y
  s.at(x, y, 0, turn, 1, () => {
    s.box(0, 0, 0.32, 1.6, 3.4, 0.62, { c, rough: 0.25, spec: 0.08 }, { r: 0.22 }); s.box(0, 0.25, 0.85, 1.36, 1.9, 0.6, { c: "#2B1B52", rough: 0.12, spec: 0.12 }, { r: 0.24 }); s.box(0, 0.25, 1.36, 1.2, 1.55, 0.12, { c, rough: 0.25, spec: 0.08 }, { r: 0.05 });
    for (const a of [-1, 1]) { for (const b of [-1.05, 1.1]) s.cyl(a * 0.68, b, 0.32, 0.32, 0.24, "#1D1238", { dir: [a, 0, 0] }); s.box(a * 0.52, -1.7, 0.6, 0.34, 0.06, 0.16, glow(C.warm, 8), { r: 0.02 }); s.box(a * 0.52, 1.7, 0.62, 0.34, 0.06, 0.14, glow(C.red, 6), { r: 0.02 }); }
    s.light(0, -2.6, 0.6, C.warm, 2.2, { r: 0.3 });
  });
}
function bot(s, x, y, z, turn, k = 1) { // a robot that looks for open ports
  s.at(x, y, z, turn, k, () => {
    s.box(0, 0, 0, 0.92, 0.78, 0.72, { c: "#2A1B4C", rough: 0.3, spec: 0.08 }, { r: 0.2 }); s.box(0, -0.37, 0.24, 0.66, 0.06, 0.26, "#120A24", { r: 0.03 }); s.ball(0, -0.4, 0.37, 0.12, glow(C.red, 12)); for (const a of [-1, 1]) { s.bar([a * 0.46, 0, 0.35], [a * 0.72, -0.1, 0.2], 0.05, "#4A3A78", { round: true }); s.cyl(a * 0.3, 0, -0.22, 0.05, 0.22, "#4A3A78"); }
    s.cyl(0, 0, 0.72, 0.025, 0.3, "#4A3A78"); s.ball(0, 0, 1.05, 0.07, glow(C.red, 12)); s.light(0, -0.75, 0.37, C.red, 0.7, { r: 0.12 });
  });
}
function padlock(s, x, y, k = 1, o = {}) { // it looks to -y
  s.at(x, y, 0, o.turn ?? 0, k, () => {
    s.box(0, 0, 0, 2.2, 0.95, 1.75, o.m ?? M.violet, { r: 0.24 }); s.box(0, -0.46, 0.16, 1.85, 0.06, 1.42, M.deep, { r: 0.03 }); s.cyl(0, -0.46, 0.98, 0.26, 0.1, glow(o.c ?? C.green, 3), { dir: [0, -1, 0] }); s.box(0, -0.53, 0.42, 0.15, 0.08, 0.5, glow(o.c ?? C.green, 3));
    for (const a of [-1, 1]) s.cyl(a * 0.68, 0, 1.6, 0.17, 0.75, M.metal); for (let i = 0; i < 24; i++) { const a = Math.PI * i / 24, b = Math.PI * (i + 1) / 24; s.bar([Math.cos(a) * 0.68, 0, 2.35 + Math.sin(a) * 0.68], [Math.cos(b) * 0.68, 0, 2.35 + Math.sin(b) * 0.68], 0.17, M.metal, { round: true }); }
  });
}
function photoCamera(s, x, y, turn, k = 1) { // the baseline is a photograph of the city; it looks to -y
  s.at(x, y, 0, turn, k, () => {
    for (let i = 0; i < 3; i++) { const a = i * 2 * Math.PI / 3 + 0.5; s.bar([0, 0, 1.55], [Math.cos(a) * 0.85, Math.sin(a) * 0.85, 0], 0.05, M.darkmetal, { r2: 0.04 }); }
    s.box(0, 0, 1.6, 1.5, 0.75, 1.0, M.violet, { r: 0.14 }); s.box(0, 0, 2.55, 0.6, 0.5, 0.2, M.deep, { r: 0.06 }); s.cyl(0, -0.36, 2.08, 0.4, 0.36, M.darkmetal, { dir: [0, -1, 0] }); s.cyl(0, -0.7, 2.08, 0.34, 0.06, M.wall, { dir: [0, -1, 0] }); s.cyl(0, -0.74, 2.08, 0.26, 0.05, { c: "#2B1B62", rough: 0.08, spec: 0.2 }, { dir: [0, -1, 0] });
    s.box(0.52, -0.38, 2.36, 0.26, 0.05, 0.14, glow("#FFFFFF", 9)); s.cyl(-0.5, 0, 2.6, 0.1, 0.1, C.red); s.light(0.5, -0.9, 2.4, "#FFFFFF", 5, { r: 0.15, fog: 0.05 });
  });
}
function thermometer(s, x, y, k = 1) { // the four severities, the pointer is on critical
  s.at(x, y, 0, 0, k, () => {
    s.cyl(0, 0, 0, 1.3, 0.25, M.wall3); s.box(0, 0, 0.25, 1.5, 0.7, 4.3, M.wall, { r: 0.18 }); const c = [C.green, "#F2D13C", "#FF8A1F", C.red]; c.forEach((q, i) => s.box(0.05, -0.36, 0.55 + i * 0.95, 0.95, 0.07, 0.8, glow(q, i === 3 ? 5 : 1.1), { r: 0.04 }));
    s.at(-0.95, -0.42, 3.8, 0, 1, () => { s.cyl(-0.45, 0, 0, 0.3, 0.75, C.ink, { dir: [1, 0, 0], r2: 0.02 }); }); s.light(0, -1.0, 3.8, C.red, 3.5, { r: 0.3 });
  });
}
function clock(s, x, y, r = 2.2) { // it lies flat: the timer in the middle of the loop
  s.cyl(x, y, 0, r + 0.25, 0.3, M.wall3); s.cyl(x, y, 0.3, r, 0.12, M.wall); for (let i = 0; i < 12; i++) { const a = i * Math.PI / 6; s.at(x, y, 0.42, i * 30, 1, () => s.box(0, r * 0.84, 0, i % 3 ? 0.08 : 0.16, i % 3 ? 0.2 : 0.36, 0.04, M.deep)); }
  s.bar([x, y, 0.5], [x + r * 0.35, y - r * 0.55, 0.5], 0.09, C.violet, { round: true }); s.bar([x, y, 0.52], [x - r * 0.2, y - r * 0.32, 0.52], 0.11, C.ink, { round: true }); s.cyl(x, y, 0.42, 0.18, 0.2, C.red);
}
function laptop(s, x, y, z, turn, o = {}) { // the screen looks to -y
  s.at(x, y, z, turn, o.scale ?? 1, () => { s.box(0, -0.3, 0, 1.0, 0.66, 0.05, M.metal, { r: 0.02 }); s.box(0, -0.26, 0.05, 0.86, 0.36, 0.012, C.ink); s.at(0, 0.04, 0.03, 0, 1, () => screen(s, 0, 0, 0, 1.0, 0.68, { kind: o.kind ?? "code", rows: 5 })); s.light(0, -0.4, 0.6, o.c ?? "#CDBEFF", o.power ?? 0.7, { r: 0.2 }); });
}
function magnifier(s, a, b, r = 0.42) { // from the hand a to the centre of the glass b; the glass looks to -y
  const d = unit(sub(b, a)); s.bar(a, sub(b, mul(d, r)), 0.06, C.ink, { round: true }); for (let i = 0; i < 18; i++) { const p = i * Math.PI / 9, q = (i + 1) * Math.PI / 9; s.bar([b[0] + Math.cos(p) * r, b[1], b[2] + Math.sin(p) * r], [b[0] + Math.cos(q) * r, b[1], b[2] + Math.sin(q) * r], 0.055, C.violet, { round: true }); }
}
