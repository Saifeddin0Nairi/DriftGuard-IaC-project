// A small path tracer for the illustrations of the report. No library: plain WebGL2.
// Scenes are made of rounded boxes, cones and balls. Light, shadows, reflections and haze are calculated, not painted.
"use strict";

// ------------------------------------------------------------------ colours and vectors
const lin = c => (c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
const rgb = hex => [1, 3, 5].map(i => lin(parseInt(hex.slice(i, i + 2), 16) / 255));
const add = (a, b) => [a[0] + b[0], a[1] + b[1], a[2] + b[2]];
const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
const mul = (a, k) => [a[0] * k, a[1] * k, a[2] * k];
const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];
const len = a => Math.hypot(a[0], a[1], a[2]);
const unit = a => mul(a, 1 / len(a));
const RAD = Math.PI / 180;
const qAxis = (axis, deg) => { const s = Math.sin(deg * RAD / 2); return [axis[0] * s, axis[1] * s, axis[2] * s, Math.cos(deg * RAD / 2)]; };
const qMul = (a, b) => [
  a[3] * b[0] + a[0] * b[3] + a[1] * b[2] - a[2] * b[1], a[3] * b[1] - a[0] * b[2] + a[1] * b[3] + a[2] * b[0],
  a[3] * b[2] + a[0] * b[1] - a[1] * b[0] + a[2] * b[3], a[3] * b[3] - a[0] * b[0] - a[1] * b[1] - a[2] * b[2]];
const qRot = (q, v) => { const u = [q[0], q[1], q[2]], t = mul(cross(u, v), 2); return add(add(v, mul(t, q[3])), cross(u, t)); };
const qTo = dir => { // rotation that turns the vertical axis to a direction
  const d = unit(dir), z = [0, 0, 1], c = dot(z, d);
  if (c > 0.99999) return [0, 0, 0, 1];
  if (c < -0.99999) return [1, 0, 0, 0];
  const a = cross(z, d), s = Math.sqrt((1 + c) * 2);
  return [a[0] / s, a[1] / s, a[2] / s, s / 2];
};

// ------------------------------------------------------------------ scene
class Scene {
  constructor() { this.prims = []; this.mats = []; this.names = new Map(); this.lights = []; this.anchors = {}; this.stack = [{ p: [0, 0, 0], q: [0, 0, 0, 1], s: 1 }]; }
  get T() { return this.stack[this.stack.length - 1]; }
  point(x, y, z) { const T = this.T; return add(T.p, qRot(T.q, mul([x, y, z], T.s))); }
  at(x, y, z, turn, scale, draw) {
    const T = this.T;
    this.stack.push({ p: this.point(x, y, z), q: qMul(T.q, qAxis([0, 0, 1], turn)), s: T.s * scale });
    draw(); this.stack.pop();
  }
  // colour, or an object {c, rough, spec, glow, gi, c2, stripe, grid}
  mat(m) {
    const key = JSON.stringify(m);
    if (this.names.has(key)) return this.names.get(key);
    const o = typeof m === "string" ? { c: m } : m, glow = o.glow || 0;
    const e = mul(rgb(o.g || o.c), glow), c2 = rgb(o.c2 || "#000000");
    this.mats.push([...rgb(o.c), o.rough ?? 0.45, ...e, o.spec ?? 0.03, ...c2, o.stripe ? 1 : o.grid ? 2 : 0, o.stripe || o.grid || 1, o.line ?? 0.06, o.gi ?? 0, 0]);
    this.names.set(key, this.mats.length - 1);
    return this.mats.length - 1;
  }
  prim(type, c, half, r, q, m) {
    const T = this.T;
    this.prims.push({ type, c: this.point(...c), h: mul(half, T.s), r: r * T.s, q: qMul(T.q, q), m: this.mat(m) });
  }
  // x and y are the centre, z is the bottom
  box(x, y, z, w, d, h, m, o = {}) {
    let q = [0, 0, 0, 1];
    if (o.rot) q = qMul(q, qAxis([0, 0, 1], o.rot));
    if (o.tx) q = qMul(q, qAxis([1, 0, 0], o.tx));
    if (o.ty) q = qMul(q, qAxis([0, 1, 0], o.ty));
    const r = Math.min(o.r ?? 0, w / 2.01, d / 2.01, h / 2.01);
    this.prim(0, [x, y, z + h / 2], [w / 2, d / 2, h / 2], r, q, m);
  }
  cyl(x, y, z, r, h, m, o = {}) {
    let q = [0, 0, 0, 1];
    if (o.dir) q = qTo(o.dir);
    const c = o.dir ? add([x, y, z], mul(unit(o.dir), h / 2)) : [x, y, z + h / 2];
    this.prim(1, c, [r, o.r2 ?? r, h / 2], 0, q, m);
  }
  ball(x, y, z, r, m, o = {}) { this.prim(2, [x, y, z], [r * (o.sx ?? 1), r * (o.sy ?? 1), r * (o.sz ?? 1)], 0, o.rot ? qAxis([0, 0, 1], o.rot) : [0, 0, 0, 1], m); }
  bar(a, b, r, m, o = {}) { const d = sub(b, a); this.cyl(...a, r, len(d), m, { dir: d, r2: o.r2 }); if (o.round) { this.ball(...a, r, m); this.ball(...b, r, m); } }
  wire(x, y, z, w, d, h, t, m) {
    const X = [x - w / 2, x + w / 2], Y = [y - d / 2, y + d / 2], Z = [z, z + h];
    for (const b of Y) for (const c of Z) this.box(x, b, c - t / 2, w + t, t, t, m);
    for (const a of X) for (const c of Z) this.box(a, y, c - t / 2, t, d, t, m);
    for (const a of X) for (const b of Y) this.box(a, b, z, t, t, h, m);
  }
  // a chain of short rods on a curve, with an arrow head
  arc(a, b, rise, r, m, o = {}) {
    const n = o.n ?? 26, at = t => { const p = add(mul(a, 1 - t), mul(b, t)); p[2] += rise * 4 * t * (1 - t); if (o.bow) { p[0] += o.bow[0] * 4 * t * (1 - t); p[1] += o.bow[1] * 4 * t * (1 - t); } return p; };
    const end = o.head === false ? 1 : 0.955;
    for (let i = 0; i < n; i++) {
      const t0 = i / n * end, t1 = (i + (o.dash ?? 1)) / n * end;
      this.bar(at(t0), at(t1), r, m, { round: true });
    }
    if (o.head !== false) { const p = at(end), d = sub(at(1), at(0.93)); this.cyl(...p, r * 3.1, len(sub(at(1), p)) + r * 2.2, m, { dir: d, r2: 0.001 }); }
    return at;
  }
  light(x, y, z, hex, power, o = {}) {
    const T = this.T, d = o.to ? unit(sub(this.point(...o.to), this.point(x, y, z))) : [0, 0, 0];
    this.lights.push([...this.point(x, y, z), (o.r ?? 0.25) * T.s, ...mul(rgb(hex), power * T.s * T.s), o.fog ?? 0, ...d, o.to ? Math.cos((o.angle ?? 20) * RAD) : -2, o.reach ?? 0, 0, 0, 0]);
  }
  anchor(name, x, y, z) { this.anchors[name] = this.point(x, y, z); }
}

// ------------------------------------------------------------------ bounding boxes
function matrixOf(q) { return [qRot(q, [1, 0, 0]), qRot(q, [0, 1, 0]), qRot(q, [0, 0, 1])]; }
function boundsOf(p) {
  const h = p.type === 1 ? [Math.max(p.h[0], p.h[1]), Math.max(p.h[0], p.h[1]), p.h[2]] : p.h, M = matrixOf(p.q), e = [0, 1, 2].map(i => Math.abs(M[0][i]) * h[0] + Math.abs(M[1][i]) * h[1] + Math.abs(M[2][i]) * h[2] + 1e-4);
  return [sub(p.c, e), add(p.c, e)];
}
function buildTree(prims) {
  const items = prims.map((p, i) => { const [a, b] = boundsOf(p); return { i, a, b, c: mul(add(a, b), 0.5) }; }), nodes = [], order = [];
  const grow = (list) => { const a = [1e9, 1e9, 1e9], b = [-1e9, -1e9, -1e9]; for (const t of list) for (let k = 0; k < 3; k++) { a[k] = Math.min(a[k], t.a[k]); b[k] = Math.max(b[k], t.b[k]); } return [a, b]; };
  const area = (a, b) => { const x = b[0] - a[0], y = b[1] - a[1], z = b[2] - a[2]; return x * y + y * z + z * x; };
  const make = list => {
    const me = nodes.length, [a, b] = grow(list); nodes.push(null);
    let best = null;
    if (list.length > 2) for (let k = 0; k < 3; k++) {
      const s = [...list].sort((p, q) => p.c[k] - q.c[k]), n = s.length, right = new Array(n);
      let A = [1e9, 1e9, 1e9], B = [-1e9, -1e9, -1e9];
      for (let i = n - 1; i > 0; i--) { for (let j = 0; j < 3; j++) { A[j] = Math.min(A[j], s[i].a[j]); B[j] = Math.max(B[j], s[i].b[j]); } right[i] = area(A, B); }
      A = [1e9, 1e9, 1e9]; B = [-1e9, -1e9, -1e9];
      for (let i = 1; i < n; i++) { for (let j = 0; j < 3; j++) { A[j] = Math.min(A[j], s[i - 1].a[j]); B[j] = Math.max(B[j], s[i - 1].b[j]); } const cost = area(A, B) * i + right[i] * (n - i); if (!best || cost < best.cost) best = { cost, k, i, s }; }
    }
    if (!best || (list.length <= 4 && best.cost > area(a, b) * (list.length - 0.5))) {
      const first = order.length; for (const t of list) order.push(t.i);
      nodes[me] = [...a, first, ...b, list.length];
    } else {
      make(best.s.slice(0, best.i)); const right = make(best.s.slice(best.i));
      nodes[me] = [...a, right, ...b, -(best.k + 1)];
    }
    return me;
  };
  make(items);
  // the place to go after a miss: the next branch of the nearest parent
  const link = (i, after) => { const n = nodes[i]; if (n[6 + 1] > 0) { nodes[i] = [n[0], n[1], n[2], after, n[4], n[5], n[6], n[3] * 8 + n[7]]; return; } link(i + 1, n[3]); link(n[3], after); nodes[i] = [n[0], n[1], n[2], after, n[4], n[5], n[6], -1]; };
  link(0, -1);
  return { nodes, order };
}

// ------------------------------------------------------------------ shader
const SHADER = `#version 300 es
precision highp float; precision highp int; precision highp sampler2D;
uniform sampler2D uPrims, uNodes, uMats, uLights, uPrev;
uniform int uLightCount, uPass, uSpp, uBounces, uFogCount;
uniform ivec2 uOffset; uniform vec2 uFull, uHalf;
uniform vec3 uPos, uRight, uUp, uFwd, uSunDir, uSunCol, uSkyTop, uSkyLow, uBgTop, uBgLow, uGlow;
uniform vec4 uGlowAt; uniform float uPersp, uSunRad, uLens, uFocus, uStars;
out vec4 outColor;
const float PI = 3.14159265;
uint seed;
float rnd() { seed = seed * 747796405u + 2891336453u; uint w = ((seed >> ((seed >> 28u) + 4u)) ^ seed) * 277803737u; w = (w >> 22u) ^ w; return float(w) / 4294967296.0; }
vec4 get(sampler2D s, int i) { return texelFetch(s, ivec2(i % 1024, i / 1024), 0); }
vec3 qrot(vec4 q, vec3 v) { vec3 t = 2.0 * cross(q.xyz, v); return v + q.w * t + cross(q.xyz, t); }
vec3 qinv(vec4 q, vec3 v) { return qrot(vec4(-q.xyz, q.w), v); }

float hitBox(vec3 ro, vec3 rd, vec3 h, float rad) {
  vec3 m = 1.0 / rd, n = m * ro, k = abs(m) * h, a = -n - k, b = -n + k;
  float tn = max(max(a.x, a.y), a.z), tf = min(min(b.x, b.y), b.z);
  if (tn > tf || tf < 0.0) return -1.0;
  if (rad <= 0.0) return tn > 0.0 ? tn : tf;
  vec3 size = h - rad, pos = ro + tn * rd, s = sign(pos);
  ro *= s; rd *= s; pos *= s; pos -= size; pos = max(pos.xyz, pos.yzx);
  if (min(min(pos.x, pos.y), pos.z) < 0.0) return tn;
  vec3 oc = ro - size, dd = rd * rd, oo = oc * oc, od = oc * rd; float r2 = rad * rad, t = 1e20;
  { float bb = od.x + od.y + od.z, c = oo.x + oo.y + oo.z - r2, g = bb * bb - c; if (g > 0.0) t = -bb - sqrt(g); }
  { float A = dd.y + dd.z, B = od.y + od.z, C = oo.y + oo.z - r2, g = B * B - A * C; if (g > 0.0) { g = (-B - sqrt(g)) / A; if (g > 0.0 && g < t && abs(ro.x + rd.x * g) < size.x) t = g; } }
  { float A = dd.z + dd.x, B = od.z + od.x, C = oo.z + oo.x - r2, g = B * B - A * C; if (g > 0.0) { g = (-B - sqrt(g)) / A; if (g > 0.0 && g < t && abs(ro.y + rd.y * g) < size.y) t = g; } }
  { float A = dd.x + dd.y, B = od.x + od.y, C = oo.x + oo.y - r2, g = B * B - A * C; if (g > 0.0) { g = (-B - sqrt(g)) / A; if (g > 0.0 && g < t && abs(ro.z + rd.z * g) < size.z) t = g; } }
  return t > 1e19 ? -1.0 : t;
}
float hitCone(vec3 ro, vec3 rd, float ra, float rb, float H) {
  float k = (rb - ra) / (2.0 * H), rm = 0.5 * (ra + rb), w = rm + k * ro.z, best = -1.0;
  float a = rd.x * rd.x + rd.y * rd.y - k * k * rd.z * rd.z, b = ro.x * rd.x + ro.y * rd.y - k * rd.z * w, c = ro.x * ro.x + ro.y * ro.y - w * w, g = b * b - a * c;
  if (g > 0.0 && abs(a) > 1e-9) {
    g = sqrt(g); float t1 = (-b - g) / a, t2 = (-b + g) / a; if (t1 > t2) { float s = t1; t1 = t2; t2 = s; }
    float z1 = ro.z + t1 * rd.z, z2 = ro.z + t2 * rd.z;
    if (t1 > 1e-4 && abs(z1) <= H) best = t1; else if (t2 > 1e-4 && abs(z2) <= H) best = t2;
  }
  float t = (H - ro.z) / rd.z; vec2 p = ro.xy + t * rd.xy; if (t > 1e-4 && dot(p, p) <= rb * rb && (best < 0.0 || t < best)) best = t;
  t = (-H - ro.z) / rd.z; p = ro.xy + t * rd.xy; if (t > 1e-4 && dot(p, p) <= ra * ra && (best < 0.0 || t < best)) best = t;
  return best;
}
float hitBall(vec3 ro, vec3 rd, vec3 r) {
  vec3 o = ro / r, d = rd / r; float a = dot(d, d), b = dot(o, d), c = dot(o, o) - 1.0, g = b * b - a * c;
  if (g < 0.0) return -1.0; g = sqrt(g); float t = (-b - g) / a; return t > 1e-4 ? t : (-b + g) / a;
}
float hitPrim(int i, vec3 ro, vec3 rd) {
  vec4 a = get(uPrims, i * 4), b = get(uPrims, i * 4 + 1), q = get(uPrims, i * 4 + 2);
  float skip = max(0.0, dot(a.xyz - ro, rd) - (b.x + b.y + b.z) * 1.02);
  vec3 o = qinv(q, ro + rd * skip - a.xyz), d = qinv(q, rd); d = mix(d, vec3(1e-7), lessThan(abs(d), vec3(1e-7)));
  float t = a.w < 0.5 ? hitBox(o, d, b.xyz, b.w) : a.w < 1.5 ? hitCone(o, d, b.x, b.y, b.z) : hitBall(o, d, b.xyz);
  return t > 0.0 ? t + skip : -1.0;
}
float trace(vec3 ro, vec3 rd, float best, bool any, out int who) { // each node knows where to go after a miss: no stack
  int node = 0; who = -1;
  rd = mix(rd, vec3(1e-7), lessThan(abs(rd), vec3(1e-7))); vec3 inv = 1.0 / rd;
  for (int it = 0; it < 6000; it++) {
    if (node < 0) break;
    vec4 n0 = get(uNodes, node * 2), n1 = get(uNodes, node * 2 + 1);
    vec3 t0 = (n0.xyz - ro) * inv, t1 = (n1.xyz - ro) * inv, a = min(t0, t1), b = max(t0, t1);
    int next = int(n0.w);
    if (max(max(a.x, a.y), max(a.z, 0.0)) <= min(min(b.x, b.y), min(b.z, best))) {
      int leaf = int(n1.w);
      if (leaf < 0) next = node + 1;
      else {
        int first = leaf / 8, count = leaf - first * 8;
        for (int j = 0; j < 4; j++) { if (j < count) { float t = hitPrim(first + j, ro, rd); if (t > 1e-3 && t < best) { best = t; who = first + j; } } }
        if (any && who >= 0) next = -1;
      }
    }
    node = next;
  }
  return best;
}
bool blocked(vec3 ro, vec3 rd, float far) { int who; trace(ro, rd, far, true, who); return who >= 0; }
void frame(vec3 n, out vec3 a, out vec3 b) { float s = n.z >= 0.0 ? 1.0 : -1.0, c = -1.0 / (s + n.z), d = n.x * n.y * c; a = vec3(1.0 + s * n.x * n.x * c, s * d, -s * n.x); b = vec3(d, s + n.y * n.y * c, -n.y); }
vec3 around(vec3 n) { float r = sqrt(rnd()), p = 2.0 * PI * rnd(); vec3 a, b; frame(n, a, b); float x = r * cos(p), y = r * sin(p); return normalize(a * x + b * y + n * sqrt(max(0.0, 1.0 - x * x - y * y))); }
vec3 inBall() { for (int i = 0; i < 8; i++) { vec3 p = vec3(rnd(), rnd(), rnd()) * 2.0 - 1.0; if (dot(p, p) < 1.0) return p; } return vec3(0.0); }
float spotOf(vec4 l2, vec3 fromLight) { if (l2.w < -1.5) return 1.0; float c = dot(fromLight, l2.xyz); return smoothstep(l2.w, mix(l2.w, 1.0, 0.45), c); }

vec3 direct(vec3 p, vec3 n) { // light that arrives directly at a point
  vec3 sum = vec3(0.0);
  if (uSunCol.x + uSunCol.y + uSunCol.z > 0.0) { vec3 d = normalize(uSunDir + inBall() * uSunRad); float c = dot(n, d); if (c > 0.0 && !blocked(p, d, 1e4)) sum += uSunCol * c; }
  float total = 0.0; int pick = -1; vec3 chosen = vec3(0.0), dirTo = vec3(0.0); float far = 0.0, w = 0.0;
  for (int i = 0; i < 96; i++) {
    if (i >= uLightCount) break;
    vec4 a = get(uLights, i * 4), b = get(uLights, i * 4 + 1), s = get(uLights, i * 4 + 2);
    vec3 d = a.xyz - p; float d2 = max(dot(d, d), 0.02), dd = sqrt(d2); vec3 u = d / dd; float c = max(dot(n, u), 0.0);
    float q = (b.x + b.y + b.z) * c / d2 * spotOf(s, -u); if (q <= 0.0) continue;
    total += q; if (rnd() * total < q) { pick = i; w = q; }
  }
  if (pick >= 0) {
    vec4 a = get(uLights, pick * 4), b = get(uLights, pick * 4 + 1), s = get(uLights, pick * 4 + 2);
    vec3 d = a.xyz + inBall() * a.w - p; float d2 = max(dot(d, d), 0.02), dd = sqrt(d2); vec3 u = d / dd; float c = dot(n, u);
    if (c > 0.0 && !blocked(p, u, dd - 0.02)) sum += b.xyz * c / d2 * spotOf(s, -u) * total / w;
  }
  return sum;
}
vec3 haze(vec3 ro, vec3 rd, float far) { // light that is visible in the air
  if (uFogCount == 0) return vec3(0.0);
  int i = 0; float pick = rnd(); for (int j = 0; j < 64; j++) { if (j >= uFogCount) break; i = j; if (pick < get(uLights, j * 4 + 3).y) break; }
  vec4 a = get(uLights, i * 4), b = get(uLights, i * 4 + 1), s = get(uLights, i * 4 + 2);
  float near = 0.0, reach = get(uLights, i * 4 + 3).x;
  if (s.w > -1.5) { // only the part of the ray that is inside the cone of the lamp
    vec3 v = ro - a.xyz; float da = dot(rd, s.xyz), va = dot(v, s.xyz), k2 = s.w * s.w, qa = da * da - k2, qb = da * va - dot(rd, v) * k2, qc = va * va - dot(v, v) * k2, g = qb * qb - qa * qc;
    if (g <= 0.0) return vec3(0.0); g = sqrt(g); float t1 = (-qb - g) / qa, t2 = (-qb + g) / qa; if (t1 > t2) { float w = t1; t1 = t2; t2 = w; }
    if (qa < 0.0) { near = max(near, t1); far = min(far, t2); } if (near >= far) return vec3(0.0);
  }
  float mid = dot(a.xyz - ro, rd), D = max(length(a.xyz - ro - mid * rd), 0.05), A = atan((near - mid) / D), B = atan((far - mid) / D);
  float x = mix(A, B, rnd()), t = D * tan(x); vec3 p = ro + (mid + t) * rd, d = p - a.xyz; float d2 = dot(d, d), dd = sqrt(d2); vec3 u = d / dd;
  float k = spotOf(s, u); if (k <= 0.0) return vec3(0.0);
  if (blocked(p, -u, dd - a.w - 0.05)) return vec3(0.0);
  if (reach > 0.0) k *= smoothstep(reach, reach * 0.9, dd);
  return b.xyz * b.w * k / d2 * (D * D + t * t) * (B - A) / D / (4.0 * PI) / get(uLights, i * 4 + 3).z;
}
vec3 background(vec2 uv) {
  vec3 c = mix(uBgLow, uBgTop, smoothstep(0.0, 1.0, uv.y));
  vec2 d = (uv - uGlowAt.xy) / uGlowAt.zw; c += uGlow * exp(-dot(d, d));
  if (uStars > 0.0) { vec2 g = uv * vec2(46.0, 46.0 * uFull.y / uFull.x), f = fract(g) - 0.5; ivec2 k = ivec2(floor(g)); uint h = uint(k.x + 900) * 73856093u ^ uint(k.y + 900) * 19349663u; h = h * 747796405u + 2891336453u; h = ((h >> ((h >> 28u) + 4u)) ^ h) * 277803737u; h = (h >> 22u) ^ h;
    float a = float(h & 1023u) / 1023.0, b = float((h >> 10u) & 1023u) / 1023.0, e = float((h >> 20u) & 1023u) / 1023.0; vec2 q = f - (vec2(a, b) - 0.5) * 0.8; if (e > 0.72) c += vec3(0.85, 0.75, 1.0) * uStars * (e - 0.6) * smoothstep(0.045 + 0.05 * (e - 0.72), 0.0, length(q)); }
  return c;
}
vec3 sample1(vec2 uv) {
  vec2 s = (uv * 2.0 - 1.0) * uHalf; vec3 ro = uPos + uRight * s.x + uUp * s.y, rd = uFwd;
  if (uPersp > 0.0) { rd = normalize(uFwd + (uRight * s.x + uUp * s.y) * uPersp); }
  if (uLens > 0.0) { float r = sqrt(rnd()) * uLens, p = 6.2831853 * rnd(); vec3 f = ro + rd * uFocus; ro += (uRight * cos(p) + uUp * sin(p)) * r; rd = normalize(f - ro); }
  vec3 sum = vec3(0.0), pass = vec3(1.0); bool mirror = true;
  for (int bounce = 0; bounce < 8; bounce++) {
    if (bounce >= uBounces) break;
    int who; float t = trace(ro, rd, 1e4, false, who);
    if (bounce == 0) sum += haze(ro, rd, who < 0 ? 400.0 : t);
    if (who < 0) { sum += pass * (bounce == 0 ? background(uv) : mix(uSkyLow, uSkyTop, smoothstep(-0.35, 0.8, rd.z))); break; }
    vec4 a = get(uPrims, who * 4), b = get(uPrims, who * 4 + 1), q = get(uPrims, who * 4 + 2), c = get(uPrims, who * 4 + 3);
    int m = int(c.x + 0.5) * 4; vec4 m0 = get(uMats, m), m1 = get(uMats, m + 1), m2 = get(uMats, m + 2), m3 = get(uMats, m + 3);
    vec3 p = ro + rd * t, l = qinv(q, p - a.xyz), n;
    if (a.w < 0.5) { if (b.w > 0.0) n = sign(l) * normalize(max(abs(l) - (b.xyz - b.w), vec3(1e-6))); else { vec3 e = abs(l) - b.xyz; n = e.x > e.y && e.x > e.z ? vec3(sign(l.x), 0.0, 0.0) : e.y > e.z ? vec3(0.0, sign(l.y), 0.0) : vec3(0.0, 0.0, sign(l.z)); } }
    else if (a.w < 1.5) { if (abs(abs(l.z) - b.z) < 1e-3 * (1.0 + b.z)) n = vec3(0.0, 0.0, sign(l.z)); else n = normalize(vec3(normalize(l.xy), -(b.y - b.x) / (2.0 * b.z))); }
    else n = normalize(l / (b.xyz * b.xyz));
    vec3 col = m0.rgb;
    if (m2.w > 1.5) { vec2 g = abs(fract(l.xy * m3.x + 0.5) - 0.5) / m3.x; if (min(g.x, g.y) < m3.y * 0.5) { col = m2.rgb; m1.rgb = m2.rgb * m1.rgb; } else m1.rgb = vec3(0.0); }
    else if (m2.w > 0.5) { if (fract((l.x + l.z * 0.8 + l.y * 0.8) * m3.x) > 0.5) col = m2.rgb; }
    n = qrot(q, n); if (dot(n, rd) > 0.0) n = -n;
    if (bounce == 0) sum += m1.rgb; else if (mirror || m3.z > 0.0) sum += min(pass * m1.rgb * (mirror ? 0.35 : m3.z), vec3(0.9));
    vec3 o = p + n * 2e-3;
    float F = m1.w + (1.0 - m1.w) * pow(1.0 - max(dot(n, -rd), 0.0), 5.0) * (1.0 - m0.w);
    if (rnd() < F) { rd = normalize(reflect(rd, n) + inBall() * m0.w * m0.w); if (dot(rd, n) <= 0.0) break; mirror = true; }
    else { pass *= col; sum += pass * direct(o, n) / PI; rd = around(n); mirror = false; }
    ro = o;
    if (bounce > 2) { float k = max(pass.x, max(pass.y, pass.z)); if (rnd() > k) break; pass /= max(k, 1e-3); }
  }
  return min(sum, vec3(40.0));
}
void main() {
  ivec2 px = ivec2(gl_FragCoord.xy), at = px + uOffset;
  seed = uint(at.x) * 1973u + uint(at.y) * 9277u + uint(uPass) * 26699u; seed = seed * 747796405u + 2891336453u;
  vec3 sum = vec3(0.0);
  for (int i = 0; i < 16; i++) { if (i >= uSpp) break; vec2 j = vec2(rnd() + rnd(), rnd() + rnd()) - 0.5; vec3 c = sample1((vec2(at) + j) / uFull); if (c.x == c.x && c.y == c.y && c.z == c.z) sum += c; }
  outColor = texelFetch(uPrev, px, 0) + vec4(sum, float(uSpp));
}`;

// ------------------------------------------------------------------ render
function cameraOf(cam, w, h) {
  const az = (cam.az ?? 225) * RAD, el = (cam.el ?? 35.26) * RAD, back = [Math.cos(az) * Math.cos(el), Math.sin(az) * Math.cos(el), Math.sin(el)];
  const fwd = mul(back, -1), right = unit(cross(fwd, [0, 0, 1])), up = cross(right, fwd), half = [cam.width / 2, cam.width / 2 * h / w], dist = cam.dist ?? 200;
  return { fwd, right, up, half, dist, pos: add(cam.look, mul(back, dist)), persp: cam.persp ? 1 / cam.persp : 0, lens: cam.lens ?? 0 };
}
function projector(cam, w, h) { // world -> 0..1, from the top left corner
  const c = cameraOf(cam, w, h);
  return p => {
    const d = sub(p, c.pos), z = dot(d, c.fwd), k = c.persp ? 1 / (1 + z * c.persp) : 1;
    return [(dot(d, c.right) * k / c.half[0] + 1) / 2, 1 - (dot(d, c.up) * k / c.half[1] + 1) / 2];
  };
}
async function render(scene, cam, env, w, h, spp) {
  const canvas = document.createElement("canvas"), gl = canvas.getContext("webgl2", { antialias: false, powerPreference: "high-performance" });
  gl.getExtension("EXT_color_buffer_float");
  const compile = (type, src) => { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(s)); return s; };
  const prog = gl.createProgram();
  gl.attachShader(prog, compile(gl.VERTEX_SHADER, "#version 300 es\nvoid main(){ gl_Position = vec4(vec2((gl_VertexID<<1)&2, gl_VertexID&2)*2.0-1.0, 0, 1); }"));
  gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, SHADER)); gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(prog));
  gl.useProgram(prog); gl.bindVertexArray(gl.createVertexArray());
  const texture = (data) => { const rows = Math.max(1, Math.ceil(data.length / 4096)), full = new Float32Array(rows * 4096); full.set(data); const t = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA32F, 1024, rows, 0, gl.RGBA, gl.FLOAT, full); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST); return t; };
  const tree = buildTree(scene.prims), prims = tree.order.map(i => scene.prims[i]);
  const lights = [...scene.lights].sort((a, b) => (b[7] > 0) - (a[7] > 0)), fog = lights.filter(l => l[7] > 0).length;
  { const w = lights.map((l, i) => (i < fog ? Math.sqrt((l[4] + l[5] + l[6]) * l[7]) : 0)), all = w.reduce((a, b) => a + b, 0) || 1; let sum = 0; lights.forEach((l, i) => { sum += w[i] / all; l[13] = i === fog - 1 ? 1 : sum; l[14] = Math.max(w[i] / all, 1e-6); }); } // strong beams get more samples
  const tex = [texture(prims.flatMap(p => [...p.c, p.type, ...p.h, p.r, ...p.q, p.m, 0, 0, 0])), texture(tree.nodes.flat()), texture(scene.mats.flat()), texture(lights.length ? lights.flat() : [0, 0, 0, 0])];
  const U = n => gl.getUniformLocation(prog, n);
  tex.forEach((t, i) => { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, t); gl.uniform1i(U(["uPrims", "uNodes", "uMats", "uLights"][i]), i); });
  gl.uniform1i(U("uPrev"), 4);
  const c = cameraOf(cam, w, h), hex = (n, v, k = 1) => gl.uniform3fv(U(n), mul(rgb(v), k));
  gl.uniform3fv(U("uPos"), c.pos); gl.uniform3fv(U("uRight"), c.right); gl.uniform3fv(U("uUp"), c.up); gl.uniform3fv(U("uFwd"), c.fwd);
  gl.uniform2fv(U("uHalf"), c.half); gl.uniform2f(U("uFull"), w, h); gl.uniform1f(U("uPersp"), c.persp); gl.uniform1f(U("uLens"), c.lens); gl.uniform1f(U("uFocus"), c.dist);
  gl.uniform3fv(U("uSunDir"), unit(env.sun ?? [-0.35, -0.7, 0.65])); hex("uSunCol", env.sunColor ?? "#ffffff", env.sunPower ?? 1); gl.uniform1f(U("uSunRad"), env.sunRad ?? 0.12);
  hex("uSkyTop", env.skyTop ?? "#ffffff", env.sky ?? 1); hex("uSkyLow", env.skyLow ?? env.skyTop ?? "#ffffff", env.sky ?? 1);
  hex("uBgTop", env.bgTop ?? "#ffffff", env.bg ?? 1); hex("uBgLow", env.bgLow ?? env.bgTop ?? "#ffffff", env.bg ?? 1);
  hex("uGlow", env.glow ?? "#000000", env.glowPower ?? 0); gl.uniform4fv(U("uGlowAt"), env.glowAt ?? [0.5, 0.5, 0.4, 0.4]);
  gl.uniform1f(U("uStars"), env.stars ?? 0); gl.uniform1i(U("uLightCount"), lights.length); gl.uniform1i(U("uFogCount"), fog); gl.uniform1i(U("uBounces"), env.bounces ?? 5);
  const T = 256, per = 4, out = new Float32Array(w * h * 3), pair = [0, 1].map(() => { const t = gl.createTexture(); gl.activeTexture(gl.TEXTURE4); gl.bindTexture(gl.TEXTURE_2D, t); gl.texStorage2D(gl.TEXTURE_2D, 1, gl.RGBA32F, T, T); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST); const f = gl.createFramebuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, t, 0); return { t, f }; });
  gl.viewport(0, 0, T, T); gl.uniform1i(U("uSpp"), per);
  const buf = new Float32Array(T * T * 4), one = new Float32Array(4), loops = Math.max(1, Math.round(spp / per));
  for (let y = 0; y < h; y += T) for (let x = 0; x < w; x += T) {
    let [a, b] = pair; gl.bindFramebuffer(gl.FRAMEBUFFER, a.f); gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT); gl.uniform2i(U("uOffset"), x, y);
    for (let i = 0; i < loops; i++) {
      gl.activeTexture(gl.TEXTURE4); gl.bindTexture(gl.TEXTURE_2D, a.t); gl.bindFramebuffer(gl.FRAMEBUFFER, b.f); gl.uniform1i(U("uPass"), i); gl.drawArrays(gl.TRIANGLES, 0, 3); [a, b] = [b, a];
      if (i % 8 === 7) { gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.FLOAT, one); await new Promise(r => setTimeout(r, 0)); }
    }
    gl.bindFramebuffer(gl.FRAMEBUFFER, a.f); gl.readPixels(0, 0, T, T, gl.RGBA, gl.FLOAT, buf);
    for (let j = 0; j < T && y + j < h; j++) for (let i = 0; i < T && x + i < w; i++) { const s = (j * T + i) * 4, d = ((h - 1 - y - j) * w + x + i) * 3, k = 1 / Math.max(1, buf[s + 3]); out[d] = buf[s] * k; out[d + 1] = buf[s + 1] * k; out[d + 2] = buf[s + 2] * k; }
  }
  gl.getExtension("WEBGL_lose_context")?.loseContext();
  return out;
}

// ------------------------------------------------------------------ after the render: soft glow, tone curve
function blur(src, w, h, sigma) {
  const r = Math.ceil(sigma * 2.6), k = []; let s = 0; for (let i = -r; i <= r; i++) { const v = Math.exp(-i * i / (2 * sigma * sigma)); k.push(v); s += v; }
  const tmp = new Float32Array(src.length), out = new Float32Array(src.length);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) for (let c = 0; c < 3; c++) { let v = 0; for (let i = -r; i <= r; i++) v += src[(y * w + Math.min(w - 1, Math.max(0, x + i))) * 3 + c] * k[i + r]; tmp[(y * w + x) * 3 + c] = v / s; }
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) for (let c = 0; c < 3; c++) { let v = 0; for (let i = -r; i <= r; i++) v += tmp[(Math.min(h - 1, Math.max(0, y + i)) * w + x) * 3 + c] * k[i + r]; out[(y * w + x) * 3 + c] = v / s; }
  return out;
}
function develop(hdr, w, h, env) {
  const f = Math.max(2, Math.round(w / 450)), W = Math.ceil(w / f), H = Math.ceil(h / f), small = new Float32Array(W * H * 3), n = new Float32Array(W * H), start = env.bloomFrom ?? 0.9;
  if (env.bloom ?? 0.5) {
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const d = (Math.floor(y / f) * W + Math.floor(x / f)), i = (y * w + x) * 3, m = Math.max(hdr[i], hdr[i + 1], hdr[i + 2]), k = m > start ? Math.min(m - start, 6) / m : 0; small[d * 3] += hdr[i] * k; small[d * 3 + 1] += hdr[i + 1] * k; small[d * 3 + 2] += hdr[i + 2] * k; n[d]++; }
    for (let i = 0; i < W * H; i++) for (let c = 0; c < 3; c++) small[i * 3 + c] /= Math.max(1, n[i]);
  }
  const layers = (env.bloom ?? 0.5) ? [[2.2, 0.5], [6, 0.32], [16, 0.18]].map(([s, k]) => [blur(small, W, H, s * W / 450), k * (env.bloom ?? 0.5)]) : [];
  const canvas = document.createElement("canvas"); canvas.width = w; canvas.height = h; const ctx = canvas.getContext("2d"), img = ctx.createImageData(w, h), ex = env.exposure ?? 1;
  const enc = v => { v = Math.max(0, Math.min(1, v)); return v <= 0.0031308 ? v * 12.92 : 1.055 * Math.pow(v, 1 / 2.4) - 0.055; };
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const i = (y * w + x) * 3, c = [hdr[i], hdr[i + 1], hdr[i + 2]];
    const gx = Math.min(W - 1.001, Math.max(0, (x + 0.5) / f - 0.5)), gy = Math.min(H - 1.001, Math.max(0, (y + 0.5) / f - 0.5)), x0 = Math.floor(gx), y0 = Math.floor(gy), fx = gx - x0, fy = gy - y0;
    for (const [b, k] of layers) for (let j = 0; j < 3; j++) { const p = (y0 * W + x0) * 3 + j, r = x0 + 1 < W ? 3 : 0, d = y0 + 1 < H ? W * 3 : 0; c[j] += k * ((b[p] * (1 - fx) + b[p + r] * fx) * (1 - fy) + (b[p + d] * (1 - fx) + b[p + d + r] * fx) * fy); }
    let [r, g, b] = mul(c, ex); // tone curve "PBR neutral" of the Khronos group: it keeps the hue of the colours
    const low = Math.min(r, g, b), off = low < 0.08 ? low - 6.25 * low * low : 0.04; r -= off; g -= off; b -= off;
    const peak = Math.max(r, g, b), s = 0.76, d = 1 - s;
    if (peak >= s) { const np = 1 - d * d / (peak + d - s), q = np / peak, m = 1 - 1 / (0.15 * (peak - np) + 1); r = r * q * (1 - m) + np * m; g = g * q * (1 - m) + np * m; b = b * q * (1 - m) + np * m; }
    const o = (y * w + x) * 4, t = (Math.random() - 0.5) * 0.9; img.data[o] = enc(r) * 255 + t + 0.5; img.data[o + 1] = enc(g) * 255 + t + 0.5; img.data[o + 2] = enc(b) * 255 + t + 0.5; img.data[o + 3] = 255;
  }
  if (env.paper) { // single objects: the empty paper becomes exactly white, also near the border
    const m = [0, 0, 0]; let n = 0; for (let y = 4; y < 16; y++) for (const x0 of [4, w - 40]) for (let x = x0; x < x0 + 36; x++) { for (let j = 0; j < 3; j++) m[j] += img.data[(y * w + x) * 4 + j]; n++; }
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const e = Math.min(x, y, w - 1 - x, h - 1 - y) / (w * 0.09), k = Math.min(1, Math.max(0, e)), q = k * k * (3 - 2 * k); for (let j = 0; j < 3; j++) { const i = (y * w + x) * 4 + j, v = Math.min(255, img.data[i] * 257 / (m[j] / n)); img.data[i] = 255 + (v - 255) * q; } }
  }
  ctx.putImageData(img, 0, 0);
  return canvas;
}
async function picture(name, width, spp, type = "image/png", quality = 0.9) {
  const made = SCENES[name](), w = width, h = Math.round(width * made.ratio), t0 = performance.now();
  const hdr = await render(made.scene, made.cam, made.env, w, h, spp), project = projector(made.cam, w, h), t1 = performance.now();
  const canvas = develop(hdr, w, h, made.env), anchors = {};
  for (const [key, p] of Object.entries(made.scene.anchors)) anchors[key] = project(p);
  return { data: canvas.toDataURL(type, quality), w, h, anchors, shapes: made.scene.prims.length, lights: made.scene.lights.length, render: (t1 - t0) / 1000, develop: (performance.now() - t1) / 1000 };
}
