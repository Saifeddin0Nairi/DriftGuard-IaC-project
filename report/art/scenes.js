"use strict";
const NIGHT = { sun: [-0.42, -0.85, 0.95], sunColor: "#FFEFE4", sunPower: 2.5, sunRad: 0.2, skyTop: "#B79FE6", skyLow: "#54309C", sky: 0.62, bgTop: "#13072B", bgLow: "#2E125F", glow: "#8A3FE8", glowPower: 0.16, stars: 0.9, glowAt: [0.5, 0.45, 0.55, 0.35], bloom: 0.5, exposure: 1.0 };
const DAY = { sun: [-0.5, -0.8, 1.0], sunColor: "#FFF8F0", sunPower: 2.6, sunRad: 0.16, skyTop: "#E9E2FF", skyLow: "#FFFFFF", sky: 0.62, bgTop: "#FFFFFF", bloom: 0.2, bloomFrom: 1.8, exposure: 1.06, paper: true };
const plate = (s, r, m = M.slab) => { s.cyl(0, 0, -0.5, r, 0.5, m); s.cyl(0, 0, -1.2, r * 0.96, 0.7, M.side); };
const alone = (draw, look, width, r) => () => { const s = new Scene(); plate(s, r); draw(s); return { scene: s, cam: { look, width, az: 225, el: 33 }, env: NIGHT, ratio: 0.8 }; };

// a floating piece of land
function island(s, w, d, k = 1) {
  s.box(0, 0, -1, w, d, 1, M.slab, { r: 0.22 }); s.box(0, 0, -2.3, w - 0.8, d - 0.8, 1.4, M.side, { r: 0.3 });
  s.box(w * 0.04, -d * 0.03, -4.0, w * 0.74, d * 0.74, 2.1, M.rock, { r: 0.7 }); s.box(-w * 0.05, d * 0.04, -5.5, w * 0.46, d * 0.5, 2.0, M.rock, { r: 0.8 }); for (const [x, y] of [[-w * 0.3, -d / 2 - 3.5], [w * 0.3, -d / 2 - 3.5], [-w / 2 - 3.5, -d * 0.3], [-w / 2 - 3.5, d * 0.3]]) s.light(x, y, -6, "#9A5BFF", 22, { r: 0.8 }); s.box(0, 0, -6.6, w * 0.2, d * 0.26, 1.6, M.rock, { r: 0.6 });
}
function path(s, points, m, w = 0.34) { // a line of light on the ground
  for (let i = 0; i + 1 < points.length; i++) { const [a, b] = [points[i], points[i + 1]], dx = Math.abs(a[0] - b[0]), dy = Math.abs(a[1] - b[1]); s.box((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, 0.0, dx + w, dy + w, 0.05, m, { r: 0.02 }); }
}
function arrowOn(s, x, y, dir, m, k = 0.9) { s.at(x, y, 0.03, dir, k, () => { for (const a of [-1, 1]) s.bar([a * 0.75, 0.75, 0.05], [0, 0, 0.05], 0.17, m, { round: true }); }); }
function stairs(s, a, b, w, m, side) { // floating steps between two islands
  const n = Math.max(6, Math.round(Math.hypot(b[0] - a[0], b[1] - a[1], (b[2] - a[2]) * 1.2) / 0.95));
  for (let i = 0; i < n; i++) { const t = (i + 0.5) / n, p = [0, 1, 2].map(k => a[k] * (1 - t) + b[k] * t), alongX = Math.abs(b[0] - a[0]) > Math.abs(b[1] - a[1]); s.box(p[0], p[1], p[2] - 0.12, alongX ? 0.62 : w, alongX ? w : 0.62, 0.14, m, { r: 0.05 }); if (side) for (const q of [-1, 1]) s.box(p[0] + (alongX ? 0 : q * w * 0.46), p[1] + (alongX ? q * w * 0.46 : 0), p[2] + 0.02, alongX ? 0.62 : 0.09, alongX ? 0.09 : 0.62, 0.05, side); }
}

function world(o = {}) { // the whole architecture: three islands
  const s = new Scene(), V = glow("#A06BFF", 4), R = glow(C.red, 5), A = glow(C.amber, 4), G = glow(C.green, 4);
  // 1. before the deployment
  s.at(-3, 27, 9, 0, 1, () => {
    island(s, 12.4, 27); s.box(0, 0, -0.985, 3.0, 26.6, 1, M.road); for (let i = 0; i < 9; i++) if (Math.abs(i * 2.9 - 11.5 - 1) > 0) s.box(0, 11.6 - i * 2.9, 0.012, 0.1, 1.1, 0.02, M.dash);
    s.at(-3.4, 9.6, 0, -90, 1.25, () => desk(s, 0, 0, 0, { screens: 2, kinds: ["code", "code"], plant: true, person: { hair: "#54301F" } })); code(s, 0, 9.3, 0.02, 1.5); code(s, 0, 5.3, 0.02, 1.5);
    lamp(s, 4.6, 11.5); tree(s, 4.6, 8.0, 1.2); tree(s, -5.0, 5.7, 1.0);
    s.at(0, 0.4, 0, 0, 1, () => gate(s, { open: true })); code(s, 0, 1.4, 0.02, 1.4);
    // the package that was refused
    s.box(4.5, -0.9, 0, 2.3, 2.6, 0.12, M.darkmetal, { r: 0.05 }); s.wire(4.5, -0.9, 0.1, 2.2, 2.5, 1.9, 0.09, { c: "#C9BBF2", rough: 0.3 }); code(s, 4.5, -0.9, 0.14, 1.3, { bad: true }); s.light(4.5, -2.0, 0.9, C.red, 3.5, { r: 0.3 });
    s.at(3.6, -8.6, 0, 0, 1, () => crane(s, { h: 9.4, jib: 13.5, reach: 11.0, down: 5.4, turn: -14, size: 2.1 })); blueprint(s, -3.5, -8.4, 0, 1.5); lamp(s, -5.2, -12.0); s.light(-3.5, -9.6, 2.6, "#C6B2FF", 3, { r: 0.3 }); lamp(s, 5.0, -12.2);
    s.anchor("developer", -3.4, 9.6, 3.0); s.anchor("gate", 0, 3.0, 4.0); s.anchor("terraform", 3.6, -8.6, 12.4); s.anchor("refused", 4.5, -0.9, 2.2); s.anchor("plan", -3.5, -8.4, 1.9);
  });
  stairs(s, [-3, 13.6, 8.9], [-0.2, 9.8, 0.1], 2.4, M.tile, glow("#A06BFF", 3));
  // 2. the cloud
  city(s, { door: { open: true, power: 26 } });
  person(s, -1.0, -8.5, 160, { scale: 1.3, left: [-0.32, -0.5, 1.15], right: [0.3, -0.5, 1.0], hair: "#221426" });
  s.at(14.6, 1.4, -0.6, 0, 1.12, () => { s.cyl(0, 0, -1.0, 3.0, 1.0, M.slab); s.cyl(0, 0, -2.2, 2.8, 1.3, M.side); s.cyl(0, 0, -4.2, 1.4, 2.1, M.rock, { r2: 2.5 }); s.cyl(0, 0, -5.6, 0.5, 1.5, M.rock, { r2: 1.4 }); tower(s); });
  beam(s, [12.9, 0.5, 9.4], [-2.2, -7.4, 0.3], { power: 6500, angle: 6, fog: 0.09, reach: 1.03, c: "#C3A4FF" }); car(s, 6.2, -8.6, 90, "#E9DEFF");
  s.anchor("cloud", 5.2, 4.9, 10.8); s.anchor("door", -3.0, -6.6, 4.2); s.anchor("admin", -1.0, -8.5, 2.8); s.anchor("detector", 14.6, 1.4, 13.2);
  // 3. after the deployment
  s.at(-29, -3.4, -10, 0, 1, () => {
    island(s, 31, 13); s.at(11.6, -1.2, 0, 0, 1.25, () => caseFile(s)); s.at(8.6, 4.2, 0, 0, 1, () => safe(s)); s.at(0.6, 1.6, 0, 0, 1, () => control(s)); s.at(-8.2, -1.6, 0, 0, 1.2, () => approve(s)); s.at(-12.2, 4.1, 0, 0, 1, () => archive(s));
    path(s, [[11.6, -3.4], [11.6, -5.2], [-8.2, -5.2], [-8.2, -4.0]], A, 0.26); arrowOn(s, 11.6, -3.2, 180, A, 0.62); path(s, [[9.4, -1.2], [5.9, -1.2]], V, 0.26); arrowOn(s, 5.5, -1.2, -90, V, 0.62); path(s, [[8.6, 2.6], [8.6, -1.2]], glow(C.green, 3), 0.2);
    lamp(s, -14.4, -5.2); lamp(s, 14.4, 5.2); lamp(s, 3.6, -4.2); tree(s, 14.0, 2.6, 1.0); tree(s, -14.3, -2.4, 0.9);
    s.anchor("incident", 11.6, -1.2, 4.0); s.anchor("vault", 8.6, 4.2, 3.4); s.anchor("n8n", 0.6, 5.2, 4.6); s.anchor("approver", -8.2, -1.6, 3.4); s.anchor("history", -12.2, 4.9, 3.6);
  });
  stairs(s, [-10.2, -1.0, 0.0], [-13.2, -1.0, -9.8], 2.0, M.tile, glow("#A06BFF", 3));
  s.arc([16.4, -0.6, 6.5], [-15.6, -5.2, -5.0], 3, 0.13, V, { n: 34, dash: 0.55, bow: [5, -9.5] }); s.anchor("alarm", 5.6, -12.4, 3.4);
  s.arc([-37.0, -3.0, -6.0], [-8.2, 18.4, 11.0], 4, 0.13, G, { n: 40, dash: 0.55, bow: [-12, 6] }); s.anchor("repair", -34, 14, 6.4);
  return s;
}

// ------------------------------------------------------------------ cover: the city, one open door, and the watch
function cover() {
  const s = new Scene();
  city(s, { door: { open: true, power: 34, fog: 0.07 } }); person(s, 1.9, -8.7, 118, { scale: 1.3, walk: 1, hair: "#221426" }); car(s, 7.2, -8.6, 90, "#E9DEFF");
  bot(s, -6.6, -11.6, 1.6, 150, 0.9); bot(s, -4.0, -12.8, 2.5, 175, 0.8); bot(s, -8.8, -13.0, 2.9, 140, 0.7);
  s.at(14.2, 6.0, -1.0, 0, 1.45, () => { s.cyl(0, 0, -1.0, 3.0, 1.0, M.slab); s.cyl(0, 0, -2.2, 2.8, 1.3, M.side); s.cyl(0, 0, -4.2, 1.4, 2.1, M.rock, { r2: 2.5 }); s.cyl(0, 0, -5.6, 0.5, 1.5, M.rock, { r2: 1.4 }); tower(s); });
  beam(s, [12.4, 4.0, 12.6], [-2.4, -7.4, 0.0], { power: 11000, angle: 6.2, fog: 0.09, reach: 1.04, c: "#C3A4FF" });
  return { scene: s, cam: { look: [0.6, -2.2, 5.6], width: 18.6, az: 233, el: 25, dist: 46, persp: 60 }, env: { ...NIGHT, sunPower: 1.9, sky: 0.5, bgTop: "#0C0420", bgLow: "#1D0C42", glowAt: [0.52, 0.42, 0.55, 0.26], glowPower: 0.32, stars: 1.2 }, ratio: 1.4142 };
}

// ------------------------------------------------------------------ the story of a Friday evening
const NEAR = { look: [-1.2, -6.6, 2.3], width: 17, az: 230, el: 27 };
function street(o = {}) {
  const s = new Scene();
  s.box(0, 0, -1, 60, 60, 1, M.slab); s.box(0, -9.2, -0.985, 60, 3.4, 1, M.road); s.box(0, -5.0, -0.96, 60, 0.3, 1, M.wall3); for (let i = -9; i <= 9; i++) s.box(i * 2.1, -9.2, 0.012, 0.9, 0.12, 0.02, M.dash);
  adminHouse(s, -2.4, -2.2, o.door ?? {}); webHouse(s, 9, 2.5); silo(s, -11, 3.5); tree(s, 3.6, -4.0, 1.2); tree(s, -7.3, -3.6, 1.1); lamp(s, 5.4, -6.6, { h: 3.4 }); lamp(s, -8.4, -6.6, { h: 3.4 });
  return s;
}
function home() {
  const s = new Scene();
  s.box(0, 0, -0.4, 9, 8, 0.4, { c: "#B98A63", c2: "#A87A55", grid: 1.4, line: 0.04, rough: 0.5 }); s.box(0, 4.0, 0, 9, 0.3, 5, { c: "#8C6BC9", rough: 0.6 }); s.box(4.5, 0, 0, 0.3, 8.3, 5, { c: "#7A58B8", rough: 0.6 }); s.cyl(-0.4, -0.6, 0.0, 2.5, 0.05, { c: "#E4DDFA", rough: 0.9 });
  s.box(1.7, 3.83, 1.9, 2.4, 0.1, 1.9, M.wall); s.box(1.7, 3.77, 2.0, 2.2, 0.06, 1.7, glow("#2A1762", 1.2)); s.ball(2.3, 3.72, 3.25, 0.2, glow("#FFF3D6", 4), { sy: 0.2 }); s.box(1.7, 3.72, 2.0, 0.07, 0.06, 1.7, M.wall); s.box(1.7, 3.72, 2.8, 2.2, 0.06, 0.07, M.wall);
  s.at(-0.6, 0.9, 0, 0, 1.25, () => { s.box(0, 0, 0.92, 2.7, 1.1, 0.09, "#F7F3FF", { r: 0.04 }); for (const k of [-1, 1]) s.box(k * 1.2, 0, 0, 0.09, 0.95, 0.92, C.wood, { r: 0.03 }); laptop(s, 0, 0.28, 1.01, 0, { kind: "alert", scale: 1.15, c: C.red, power: 2.2 }); s.cyl(0.95, -0.15, 1.01, 0.08, 0.16, C.violet); chair(s, 0, -0.95, 180, "#7A58B8"); person(s, 0, -0.95, 180, { sit: true, left: [-0.26, -0.6, 1.08], right: [0.26, -0.6, 1.08], hair: "#221426" }); });
  s.cyl(-3.5, 2.9, 0, 0.4, 0.06, M.darkmetal); s.cyl(-3.5, 2.9, 0, 0.05, 3.0, M.darkmetal); s.cyl(-3.5, 2.9, 2.85, 0.62, 0.7, glow(C.warm, 2.4), { r2: 0.4 }); s.light(-3.5, 2.5, 2.5, C.warm, 20, { r: 0.4, fog: 0.015 });
  s.cyl(4.3, 1.4, 3.4, 0.7, 0.1, M.wall, { dir: [-1, 0, 0] }); s.cyl(4.2, 1.4, 3.4, 0.58, 0.03, "#1D1238", { dir: [-1, 0, 0] }); s.bar([4.14, 1.4, 3.4], [4.14, 1.4, 3.02], 0.04, glow("#F7F3FF", 3)); s.bar([4.14, 1.4, 3.4], [4.14, 1.18, 3.83], 0.035, glow(C.amber, 3));
  s.at(3.0, -1.8, 0, 90, 1, () => { s.box(0, 0, 0.15, 3.0, 1.2, 0.5, "#D9477A", { r: 0.16 }); s.box(0, -0.5, 0.4, 3.0, 0.35, 1.0, "#C93A6C", { r: 0.14 }); for (const k of [-1, 1]) s.box(k * 1.4, 0, 0.3, 0.35, 1.2, 0.6, "#C93A6C", { r: 0.13 }); }); plant(s, -3.4, -2.4); s.at(-3.4, 0.6, 0, 0, 2.2, () => plant(s, 0, 0));
  return { scene: s, cam: { look: [-0.2, 0.8, 1.9], width: 11.6, az: 230, el: 27 }, env: { ...NIGHT, sunPower: 1.1, sky: 0.45 }, ratio: 0.62 };
}
const frame6 = (draw, door, env = {}, cam = {}) => () => { const s = street({ door }); draw(s); return { scene: s, cam: { ...NEAR, ...cam }, env: { ...NIGHT, ...env }, ratio: 0.62 }; };
function monday() {
  const s = street({ door: { open: true, power: 26 } });
  blueprint(s, -7.6, -9.4, 0, 1.7); s.at(-7.6, -11.2, 0, 180, 1.45, () => { person(s, 0, 0, 0, { coat: C.lav, hair: "#7A3E22", bun: true, right: [0.3, -0.55, 1.3], left: [-0.34, -0.42, 0.95] }); });
  s.light(-7.6, -10.6, 3.2, "#FFFFFF", 5, { r: 0.4 });
  return { scene: s, cam: { look: [-3.6, -8.6, 2.0], width: 18.5, az: 230, el: 27 }, env: { ...NIGHT, sun: [-0.6, -0.6, 0.7], sunColor: "#FFD9AE", sunPower: 3.6, skyTop: "#E3C9F2", skyLow: "#B98CD8", sky: 0.85, exposure: 0.98, stars: 0 }, ratio: 0.62 };
}

// ------------------------------------------------------------------ before the deployment: the way of the code
function gateLine() {
  const s = new Scene(), V = glow("#B27BFF", 3);
  island(s, 14, 50); s.box(0, 0, -0.985, 3.0, 49.6, 1, M.road); for (let i = 0; i < 17; i++) s.box(0, 23.4 - i * 2.9, 0.012, 0.1, 1.1, 0.02, M.dash);
  s.at(-3.9, 20.2, 0, -90, 1.3, () => desk(s, 0, 0, 0, { screens: 2, kinds: ["code", "code"], plant: true, person: { hair: "#54301F" } })); code(s, 0, 20.0, 0.02, 1.6); lamp(s, 5.4, 22.6); tree(s, 5.2, 18.0, 1.3);
  s.at(0, 12.4, 0, 0, 1.1, () => scanner(s, 0, C.violet)); s.at(0, 7.4, 0, 0, 1.1, () => scanner(s, 0, C.violet)); code(s, 0, 15.2, 0.02, 1.6); code(s, 0, 10.0, 0.02, 1.6);
  s.at(0, 3.8, 0, 0, 1.1, () => { s.box(-4.0, -3.2, 0, 2.3, 2.3, 2.5, M.wall, { r: 0.1 }); s.box(-4.0, -3.2, 2.5, 2.9, 2.9, 0.28, M.violet, { r: 0.1 }); s.box(-4.0, -4.37, 1.05, 1.5, 0.05, 1.0, glow(C.warm, 2.2)); s.box(-5.17, -3.2, 1.05, 0.05, 1.5, 1.0, glow(C.warm, 2.2)); s.light(-4.0, -4.9, 1.6, C.warm, 2.2, { r: 0.3 }); s.box(-2.15, -3.4, 0, 0.42, 0.42, 1.25, M.deep, { r: 0.08 }); const a = 58 * RAD, L = 4.4; s.at(-2.15, -3.4, 1.1, 0, 1, () => s.prim(0, [Math.cos(a) * L / 2, 0, Math.sin(a) * L / 2], [L / 2, 0.07, 0.11], 0.05, qAxis([0, 1, 0], -58), { c: C.white, c2: C.green, stripe: 1.15, rough: 0.4 })); s.cyl(2.6, -3.4, 0, 0.07, 2.6, M.darkmetal); s.box(2.6, -3.4, 2.4, 0.5, 0.4, 1.25, C.ink, { r: 0.12 }); s.ball(2.6, -3.6, 3.32, 0.16, { c: "#5A2030" }); s.ball(2.6, -3.6, 2.74, 0.16, glow(C.green, 12)); s.light(2.6, -4.0, 2.74, C.green, 3.5, { r: 0.16, fog: 0.05 }); });
  s.box(4.7, 4.2, 0, 2.9, 5.0, 0.12, M.darkmetal, { r: 0.05 }); s.wire(4.7, 4.2, 0.1, 2.8, 4.9, 2.2, 0.1, { c: "#C9BBF2", rough: 0.3 }); code(s, 4.7, 5.4, 0.14, 1.5, { bad: true }); code(s, 4.7, 3.0, 0.14, 1.5, { bad: true }); s.light(4.7, 1.2, 1.1, C.red, 4, { r: 0.3 });
  code(s, 0, 2.0, 0.02, 1.6); s.at(0, -6.4, 0, 0, 1.1, () => scanner(s, 0, C.amber)); blueprint(s, -4.4, -6.6, 0, 1.45); code(s, 0, -3.8, 0.02, 1.6);
  s.at(4.4, -13.2, 0, 0, 1, () => crane(s, { h: 8.8, jib: 9.5, reach: 7.0, down: 4.6, turn: -32, size: 2.0 }));
  s.at(-0.6, -20.6, 0, 0, 0.62, () => { webHouse(s, 0, 0, { h: 7.2 }); }); photoCamera(s, -4.7, -16.6, -28, 1.35); lamp(s, 5.6, -22.6); tree(s, 5.0, -18.6, 1.2);
  s.anchor("n1", 0, 20.0, 2.6); s.anchor("n2", 0, 9.9, 5.4); s.anchor("n3", -4.4, 0.3, 4.2); s.anchor("n4", 4.7, 4.2, 3.2); s.anchor("n5", 0, -6.4, 4.9); s.anchor("n6", 4.4, -13.2, 11.6); s.anchor("n7", -4.7, -16.6, 4.6); s.anchor("checkov", 0, 12.4, 4.4); s.anchor("gitleaks", 0, 7.4, 4.4);
  return { scene: s, cam: { look: [0, 0, 1.5], width: 50, az: 225, el: 33 }, env: { ...NIGHT, stars: 0.7 }, ratio: 0.72 };
}
// ------------------------------------------------------------------ after the deployment: the loop
function loop() {
  const s = new Scene(), V = glow("#B27BFF", 4), R = 9.4, spot = (deg, r = R) => [Math.cos(deg * RAD) * r, Math.sin(deg * RAD) * r];
  s.cyl(0, 0, -1, 14, 1, M.slab); s.cyl(0, 0, -2.4, 13.4, 1.5, M.side); s.cyl(0, 0, -4.6, 7.5, 2.3, M.rock, { r2: 12 }); s.cyl(0, 0, -6.4, 2.5, 1.9, M.rock, { r2: 7 }); s.cyl(0, 0, -0.98, 6.1, 1, M.tile); clock(s, 0, 0, 2.9);
  for (let i = 0; i < 72; i++) { const a = i * 5, p = spot(a, 5.5), q = spot(a + 3.4, 5.5); s.bar([...p, 0.1], [...q, 0.1], 0.1, V, { round: true }); }
  // clockwise on the page, from the top: 45, -15, -75, -135, 165, 105 degrees
  const [a, b, c, d, e, f] = [45, -15, -75, -135, 165, 105].map(k => spot(k));
  for (const k of [15, -45, -105, -165, 135, 75]) { const p = spot(k, 5.5); s.at(p[0], p[1], 0.1, k, 1, () => { for (const t of [-1, 1]) s.bar([t * 0.62, 0.62, 0.1], [0, -0.05, 0.1], 0.17, glow("#FFFFFF", 3), { round: true }); }); }
  s.at(a[0], a[1], 0, 0, 0.88, () => tower(s)); s.at(b[0], b[1], 0, 0, 1.05, () => thermometer(s, 0, 0)); 
  s.at(c[0], c[1], 0, 0, 1, () => { s.box(0, 0.3, 0, 4.4, 1.0, 0.3, M.wall3, { r: 0.08 }); for (const k of [-1, 1]) s.box(k * 1.5, 0.3, 0.3, 0.2, 0.3, 0.8, M.darkmetal); screen(s, 0, 0.2, 1.0, 4.2, 2.6, { kind: "nodes" }); s.light(0, -1.2, 2.2, "#C6B2FF", 4, { r: 0.5 }); });
  s.at(d[0], d[1], 0, 0, 1.15, () => approve(s)); s.at(e[0], e[1], 0, 0, 0.8, () => { crane(s, { h: 5.4, jib: 5.0, reach: 3.8, down: 3.0, turn: -78, size: 1.5 }); });
  s.at(f[0], f[1], 0, 0, 0.78, () => { s.box(0, 0.6, 0, 3.6, 1.6, 4.4, M.wall2, { r: 0.12 }); door(s, 0, -0.2, "22", {}); });
  [["n1", a, 11.6], ["n2", b, 5.6], ["n3", c, 4.4], ["n4", d, 3.6], ["n5", e, 7.4], ["n6", f, 4.4]].forEach(([n, p, z]) => s.anchor(n, p[0], p[1], z)); s.anchor("timer", 0, 0, 0.6);
  return { scene: s, cam: { look: [0, 0, 2.2], width: 33, az: 225, el: 38 }, env: { ...NIGHT, stars: 0.7 }, ratio: 0.8 };
}
// ------------------------------------------------------------------ 26 attacks on the gate, exact numbers
function attacks(passed) {
  const s = new Scene(); s.box(0, 0, -1, 80, 80, 1, M.slab); s.box(0, 0, -0.985, 9.4, 80, 1, M.road);
  for (const k of [-1, 1]) { s.box(k * 11.4, 0, 0, 13.0, 1.0, 2.4, { c: "#C3B3F0", rough: 0.5 }, { r: 0.1 }); s.box(k * 4.95, 0, 0, 0.9, 1.5, 5.4, M.wall, { r: 0.14 }); s.box(k * 4.44, 0, 0.3, 0.1, 0.8, 4.6, glow(passed ? C.amber : C.violet, 5)); }
  s.box(0, 0, 5.2, 10.8, 1.5, 1.1, M.wall, { r: 0.16 }); s.box(0, 0, 5.08, 8.6, 0.7, 0.14, glow(passed ? C.amber : C.violet, 6)); s.light(0, 0, 4.6, passed ? C.amber : C.violet, 24, { r: 0.6, fog: 0.03 });
  if (!passed) { s.box(0, -0.2, 1.3, 9.0, 0.22, 0.42, { c: C.white, c2: C.red, stripe: 0.8, rough: 0.4 }, { r: 0.1 }); s.box(0, -0.2, 2.7, 9.0, 0.22, 0.42, { c: C.white, c2: C.red, stripe: 0.8, rough: 0.4 }, { r: 0.1 }); }
  let hot = false; const put = (n, from, side) => { for (let i = 0; i < n; i++) { const col = i % 4, row = Math.floor(i / 4), wide = Math.min(4, n - row * 4); s.at((col - (wide - 1) / 2) * 2.15, from + side * row * 2.2, 0, 0, 1, () => code(s, 0, 0, 0.02, 1.55, { bad: true, hot })); } };
  put(26 - passed, 3.0, 1); if (passed) { hot = true; put(passed, -3.2, -1); s.light(0, -8, 3.0, C.red, 16, { r: 0.8 }); }
  s.light(0, 8, 3.4, C.red, 10, { r: 0.8 });
  return { scene: s, cam: { look: [0, 1.2, 1.2], width: 30, az: 225, el: 36 }, env: { ...NIGHT, stars: 0 }, ratio: 0.78 };
}
// ------------------------------------------------------------------ the lab: every door has a lock
function lab() {
  const s = new Scene(); city(s, { door: {} }); const w = { c: "#C3B3F0", rough: 0.5 };
  for (const k of [-1, 1]) { wallLine(s, [k * 5.5, -9.6], [k * 1.9, -9.6], 0.85, w); s.box(k * 1.9, -9.6, 0, 0.62, 0.62, 1.25, M.wall, { r: 0.08 }); s.box(k * 1.9, -9.6, 1.25, 0.34, 0.34, 0.14, glow(C.green, 5)); }
  s.box(0, -9.6, 0.5, 3.3, 0.16, 0.26, { c: C.white, c2: C.red, stripe: 1.1, rough: 0.4 }, { r: 0.06 }); s.box(0, -9.6, 1.0, 3.3, 0.16, 0.26, { c: C.white, c2: C.red, stripe: 1.1, rough: 0.4 }, { r: 0.06 }); car(s, 7.0, -8.0, 90, "#E9DEFF"); person(s, 2.2, -6.6, 150, { scale: 1.3, walk: 1, coat: C.lav });
  s.anchor("web", 5.2, 2.2, 3.5); s.anchor("admin", -3.0, -6.5, 3.5); s.anchor("bucket", -5.2, 5.2, 5.4); s.anchor("role", 5.6, -3.6, 2.3); s.anchor("network", -9.6, -6.2, 0.9); s.anchor("default", 0, -9.7, 0.7);
  return { scene: s, cam: { look: [0.2, 0.2, 2.6], width: 44, az: 225, el: 35.26 }, env: { ...NIGHT, stars: 0.7, bgTop: "#0C0420", bgLow: "#1D0C42" }, ratio: 0.5765 };
}
// ------------------------------------------------------------------ next steps: a bridge to a real cloud, not finished
function bridge() {
  const s = new Scene();
  s.at(-15, 15, 0, 0, 1, () => { island(s, 11, 11); s.box(0, -1.2, -0.985, 2.4, 8.6, 1, M.road); s.at(-2.9, 1.9, 0, 0, 0.5, () => adminHouse(s, 0, 0, {})); s.at(2.6, 2.6, 0, 0, 0.5, () => webHouse(s, 0, 0)); s.at(-3.2, -2.9, 0, 0, 0.55, () => silo(s, 0, 0)); tree(s, 4.4, -1.6, 0.8); lamp(s, 1.9, -4.6, { h: 2.0 }); });
  // the finished part of the bridge, then only pillars and frames
  const deck = (y, done) => { if (done) { s.box(-15, y, -0.5, 3.0, 1.9, 0.5, M.tile, { r: 0.06 }); for (const k of [-1, 1]) s.box(-15 + k * 1.4, y, 0, 0.12, 1.9, 0.45, glow("#B27BFF", 2.2)); } else s.wire(-15, y, -0.5, 3.0, 1.9, 0.5, 0.07, glow("#8E6BE0", 1.3)); };
  for (let i = 0; i < 12; i++) deck(8.4 - i * 2.0, i < 5); for (const y of [4.4, 0.4]) { s.box(-15, y, -7.5, 1.4, 0.9, 7.0, M.side, { r: 0.12 }); }
  s.at(-15, -0.4, 0, 0, 0.8, () => crane(s, { h: 5.8, jib: 9.5, reach: 7.6, down: 4.2, turn: -4, size: 1.9 }));
  person(s, -16.1, 1.6, 60, { helmet: C.violet, scale: 1.5, right: [0.3, -0.5, 1.15] });
  s.at(-15, -24, 0, 0, 1, () => { // a much larger city in the dark
    island(s, 17, 17); const dim = { c: "#6A58A8", rough: 0.6 }; [[-5, 5, 3.4, 9], [0, 5.6, 3.6, 13], [5, 5, 3.4, 10.5], [-5.4, 0, 3.2, 6], [5.4, 0, 3.2, 8], [0.4, 0.6, 3.6, 7.4], [-4.8, -5, 3.4, 4.4], [5, -5, 3.4, 5.2]].forEach(([x, y, w, h], i) => { s.box(x, y, 0, w, w, h, dim, { r: 0.12 }); s.box(x, y, h, w + 0.3, w + 0.3, 0.3, M.deep, { r: 0.08 }); windows(s, x, y - w / 2, 0.8, w - 0.6, h - 1.4, 3, Math.max(2, Math.round(h / 1.7)), "r", (a, b) => (a * 5 + b * 3 + i) % 7 === 0); windows(s, x - w / 2, y, 0.8, w - 0.6, h - 1.4, 3, Math.max(2, Math.round(h / 1.7)), "l", (a, b) => (a * 3 + b * 5 + i) % 6 === 0); });
  });
  s.anchor("now", -15, 15, 6.4); s.anchor("next", -15, -24, 15.4); s.anchor("work", -15, -3.6, 9.6);
  return { scene: s, cam: { look: [-15, -6.6, 3.2], width: 64, az: 204, el: 21 }, env: { ...NIGHT, stars: 0.9, bgTop: "#0C0420", bgLow: "#1D0C42" }, ratio: 0.42 };
}
// ------------------------------------------------------------------ three locks between the lab and a real cloud
function locks() {
  const s = new Scene(); island(s, 9, 34); s.box(0, 0, -0.985, 3.4, 33.6, 1, M.road);
  s.at(0, 13.4, 0, 0, 0.62, () => { webHouse(s, 0, 0, { h: 6.4 }); }); code(s, 0, 9.0, 0.02, 1.4);
  [6.0, 0.4, -5.2].forEach((y, i) => { for (const k of [-1, 1]) s.box(k * 2.7, y, 0, 0.7, 0.8, 4.0, M.wall, { r: 0.12 }); s.box(0, y, 3.8, 6.1, 0.8, 0.6, M.wall, { r: 0.12 }); s.box(0, y + 0.1, 0, 4.8, 0.2, 3.8, M.wall3, { r: 0.05 }); padlock(s, 0, y - 0.5, 1.05); s.light(0, y - 2.0, 2.0, C.green, 2.6, { r: 0.3 }); s.anchor("l" + (i + 1), 0, y, 5.0); });
  s.at(0, -21.5, 1.0, 0, 1, () => { const m = { c: "#6F5D9C", rough: 0.8 }; for (const [x, y, z, r] of [[0, 0, 0, 2.3], [2.4, -0.4, -0.4, 1.7], [-2.3, 0.3, -0.5, 1.6], [1.0, 0.4, 1.2, 1.7], [-1.0, -0.2, 0.9, 1.5], [3.8, 0, -0.9, 1.0], [-3.7, 0, -0.9, 1.0]]) s.ball(x, y, z, r, m); }); s.anchor("real", 0, -21.5, 4.2); s.anchor("lab", 0, 13.4, 5.4);
  return { scene: s, cam: { look: [0, -4.0, 0.6], width: 38, az: 225, el: 31 }, env: { ...NIGHT, stars: 0.7 }, ratio: 0.66 };
}
// ------------------------------------------------------------------ single objects on white paper
const paper = (draw, look, width, o = {}) => () => { const s = new Scene(); s.box(0, 0, -1, 400, 400, 1, { c: "#FFFFFF", rough: 1, spec: 0 }); draw(s); return { scene: s, cam: { look, width, az: o.az ?? 225, el: o.el ?? 30 }, env: { ...DAY, ...(o.env ?? {}) }, ratio: o.ratio ?? 1 }; };
const SCENES = {
  cover, home,
  door_open: frame6(s => { person(s, 0.9, -6.9, 150, { scale: 1.3, left: [-0.36, -0.1, 0.72], right: [0.3, -0.55, 1.15], hair: "#221426" }); }, { open: true, power: 24 }, { sunPower: 1.7, sky: 0.5 }),
  weekend: frame6(s => { bot(s, -3.4, -7.4, 1.0, 145, 1.15); bot(s, -5.6, -8.8, 1.7, 130, 1.0); bot(s, -1.0, -8.9, 1.3, 185, 1.05); bot(s, -7.9, -8.2, 2.7, 125, 0.9); bot(s, 2.2, -8.4, 2.6, 215, 0.85); }, { open: true, power: 24 }, { sunPower: 1.15, sky: 0.4 }),
  monday,
  seen: frame6(s => { bot(s, -3.4, -7.4, 1.0, 145, 1.15); bot(s, -5.8, -9.0, 1.7, 130, 1.0); beam(s, [15.0, -7.5, 14.5], [-1.6, -7.0, 0.2], { power: 9000, angle: 8, fog: 0.045 }); }, { open: true, power: 14 }, { sunPower: 0.95, sky: 0.36 }),
  closed: frame6(s => { s.at(-6.0, -7.6, 0, 0, 1.25, () => approve(s)); bot(s, 4.6, -9.6, 1.9, 300, 0.95); }, {}, {}, { look: [-2.0, -6.6, 2.2] }),
  before: gateLine, after: loop, lab, bridge, attacks_before: () => attacks(13), attacks_after: () => attacks(0), locks,
  i_gate: paper(s => { s.box(0, 0.4, -0.985, 3.0, 9, 1, { c: "#D9CCF7", rough: 0.8 }); s.at(0, 1.4, 0, 0, 1, () => gate(s, { open: true })); code(s, 0, 2.4, 0.02, 1.4); }, [-0.6, 0, 1.6], 13),
  i_crane: paper(s => { crane(s, { h: 7.4, jib: 6.4, reach: 4.6, down: 4.2, turn: -30, size: 1.8 }); blueprint(s, -3.2, -1.6, 0, 1.3); }, [-0.4, -1.0, 4.6], 14.5),
  i_city: paper(s => { webHouse(s, 3.0, 2.6, { h: 7.2 }); adminHouse(s, -3.2, -2.2, {}); silo(s, -3.9, 5.0, { r: 1.8, h: 3.6 }); }, [-0.2, 0.6, 2.9], 17),
  i_tower: paper(s => tower(s), [0, 0, 5.4], 14), i_case: paper(s => caseFile(s, { calm: true }), [0, 0, 1.35], 4.6), i_control: paper(s => control(s), [0, 0, 1.6], 14.6), i_safe: paper(s => safe(s), [0, 0, 1.5], 6), i_archive: paper(s => archive(s), [0, 0.5, 1.6], 7.6), i_button: paper(s => approve(s), [-0.3, 0, 1.15], 5.4), i_severity: paper(s => thermometer(s, 0, 0), [0, 0, 2.25], 6.0), i_padlock: paper(s => padlock(s, 0, 0, 1, { turn: -20 }), [0, 0, 1.5], 5),
  p_devops: paper(s => { person(s, 0, 0, -32, { helmet: C.violet, coat: C.amber, right: [0.32, -0.42, 1.05], left: [-0.3, -0.45, 1.05] }); s.at(0, 0, 0, -32, 1, () => laptop(s, 0, -0.42, 1.06, 180, { scale: 0.62 })); code(s, 1.5, 0.5, 0, 0.95); }, [0.35, 0, 0.92], 3.9, { el: 18 }),
  p_soc: paper(s => { desk(s, 0, 0.2, 0, { screens: 2, kinds: ["map", "alert"], person: { hair: "#4A2A1C", bun: true } }); }, [0, 0, 0.98], 4.6, { el: 22 }),
  p_ciso: paper(s => { person(s, 0, 0.35, -40, { coat: "#3B2470", legs: "#1D1238", hair: "#5B5470", right: [0.3, -0.5, 1.05], left: [-0.36, -0.08, 0.64] }); s.at(0.45, -0.42, 0, -30, 1, () => shield(s, 0, 0, 0.02, 1.45, { front: true, deep: 0.16, m: M.violet, n: 61 })); }, [0.2, 0, 0.92], 3.7, { el: 18 }),
  p_auditor: paper(s => { person(s, -0.75, 0, -38, { coat: C.lav, legs: "#43278F", hair: "#7A3E22", right: [0.34, -0.5, 1.12], left: [-0.36, -0.08, 0.64] }); s.at(-0.75, 0, 0, -38, 1, () => magnifier(s, [0.34, -0.5, 1.12], [0.12, -0.56, 1.56], 0.27)); s.at(1.0, 0.5, 0, 0, 0.72, () => caseFile(s, { calm: true })); }, [0.2, 0.2, 0.95], 4.1, { el: 18 }),
  architecture: () => ({ scene: world(), cam: { look: [-4.0, 10.4, 1], width: 56, az: 225, el: 35.26 }, env: { ...NIGHT, sunPower: 2.2, sky: 0.56, bgTop: "#0C0420", bgLow: "#1D0C42", glowAt: [0.55, 0.5, 0.6, 0.3], glowPower: 0.3, stars: 1.1 }, ratio: 1.4142 }),
  t_tower: alone(s => { tower(s); }, [0, 0, 5.5], 16, 3), t_approve: alone(s => { approve(s); }, [0, 0, 1.2], 7, 2.8), t_control: alone(s => { control(s); }, [0, 0, 1.6], 15, 6.6),
};
