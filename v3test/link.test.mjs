// 在真的 Workers 运行环境里测设备通道。运行：npm i --no-save miniflare ws && node v3test/link.test.mjs
import { Miniflare } from "miniflare";
import WebSocket from "ws";
import crypto from "node:crypto";
import fs from "node:fs";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const dir = new URL(".", import.meta.url).pathname;
const mf = new Miniflare({ modules: ["index.js", "v3.mjs", "link.mjs"].map(n => ({ type: "ESModule", path: dir + n, contents: fs.readFileSync(dir + n, "utf8") })),
  modulesRoot: dir, compatibilityDate: "2025-09-01", durableObjects: { HUB: { className: "PhoneHub", useSQLite: true } }, bindings: { FDS_V3: "1", OPEN_ENTRY: "1" } });
const base = String(await mf.ready).replace(/\/$/, ""), ws0 = base.replace("http", "ws");
const wait = ms => new Promise(r => setTimeout(r, ms));
const b32 = () => crypto.randomBytes(32).toString("base64url");
const hash = t => crypto.createHash("sha256").update("FDS-LINK-TAG-v1\n").update(Buffer.from(t, "base64url")).digest("base64url");

function open(url, headers) { return new Promise(ok => { const w = new WebSocket(url, { headers }); w.got = []; w.bin = []; Object.defineProperty(w, "code", { get: () => w._closeFrameReceived ? w._closeCode : w.readyState === 3 ? 1006 : 0 });
  w.on("message", (d, b) => (b ? w.bin : w.got).push(b ? d : JSON.parse(d)));
  w.on("open", () => ok(w)); w.on("unexpected-response", (_, r) => { r.resume(); ok({ status: r.statusCode }); }); w.on("error", () => {}); }); }
async function until(f, what) { for (let i = 0; i < 100; i++) { const v = f(); if (v) return v; await wait(20); } throw Error("等不到：" + what); }

class Phone {
  constructor() { const k = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }); this.k = k.privateKey; this.spki = k.publicKey.export({ type: "spki", format: "der" });
    this.id = crypto.createHash("sha256").update(this.spki).digest("base64url").slice(0, 32); }
  async up() { const w = this.w = await open(ws0 + "/phone-v3/" + this.id); const c = await until(() => w.got[0], "challenge");
    const sig = crypto.sign("sha256", Buffer.from(["FDS-RELAY-v3", this.id, c.origin, c.nonce].join("\n")), this.k);
    w.send(JSON.stringify({ type: "hello", spki: this.spki.toString("base64url"), sig: sig.toString("base64url") }));
    this.gen = (await until(() => w.got.find(m => m.type === "welcome"), "welcome")).gen; return this; }
  say(m) { this.w.send(JSON.stringify({ gen: this.gen, ...m })); }
  async slot(s) { const n = this.w.got.length; this.say({ type: "link_slot", slot: s }); return (await until(() => this.w.got.slice(n).find(m => m.type === "link_slot"), "slot")).ok; }
  put(type, sid, body = Buffer.alloc(0)) { this.w.send(Buffer.concat([Buffer.from([type]), sid, body])); }
  async sid(i) { const f = await until(() => this.w.bin.filter(b => b[0] === 1)[i], "open"); return [f.subarray(1, 17), f[17]]; }
}
let n = 0; const ok = name => { n++; console.log("通过", name); };
try {
  const b = await new Phone().up(), other = await new Phone().up();
  const tag = b32();
  assert.equal((await open(ws0 + "/link/" + b.id)).status, 401);
  assert.equal((await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + tag })).status, 401);
  b.say({ type: "link_allow", tags: [hash(tag)] }); await wait(100);
  assert.equal((await open(ws0 + "/link/" + other.id, { Authorization: "FDS-Link " + tag })).status, 401);
  assert.equal((await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + b32() })).status, 401);
  ok("没有准入凭据、凭据不对、拿去连别的手机，都进不来");

  const a = await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + tag }); const [s, kind] = await b.sid(0); assert.equal(kind, 2);
  a.send(Buffer.from("hello")); const d = await until(() => b.w.bin.find(x => x[0] === 2), "data"); assert.ok(d.subarray(1, 17).equals(s)); assert.equal(d.subarray(17).toString(), "hello");
  const big = crypto.randomBytes(65536); b.put(2, s, big); assert.ok((await until(() => a.bin[0], "回来")).equals(big));
  for (let i = 0; i < 60; i++) b.put(2, s, Buffer.from([i])); await until(() => a.bin.length === 61, "60 帧"); assert.deepEqual(a.bin.slice(1).map(x => x[0]), [...Array(60).keys()]);
  ok("两边的密文原样、按顺序送到");

  other.put(2, s, Buffer.from("x")); other.put(3, s); await wait(100); assert.equal(a.bin.length, 61); assert.equal(a.code, 0);
  ok("别的手机拿着通道编号也碰不到");

  b.put(3, s); await until(() => a.code, "关闭"); ok("手机关掉一条通道");
  const a2 = await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + tag }); const [s2] = await b.sid(1); a2.close();
  await until(() => b.w.bin.find(x => x[0] === 3 && x.subarray(1, 17).equals(s2)), "close 通知"); ok("控制端断开，手机收到通知");
  const a3 = await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + tag }); await b.sid(2); a3.send("text"); await until(() => a3.code === 4002, "文字帧"); ok("不是二进制就断开");
  const a4 = await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + tag }); await b.sid(3); a4.send(Buffer.alloc(65537)); await until(() => a4.code === 4002, "过大"); ok("一帧过大就断开");

  const many = []; for (let i = 0; i < 4; i++) many.push(await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + tag }));
  assert.equal((await open(ws0 + "/link/" + b.id, { Authorization: "FDS-Link " + tag })).status, 429); ok("同时最多四条");
  const old = b.w; await b.up(); await until(() => old.code === 4000 && many.every(x => x.code === 4000), "换连接"); ok("手机换了连接，旧通道全部作废");

  const c = await new Phone().up(), slot = b32();
  assert.equal((await open(ws0 + "/link-pair/" + slot)).status, 404); assert.ok(await c.slot(slot)); assert.equal(await other.slot(slot), false);
  const p = await open(ws0 + "/link-pair/" + slot); const [s5, k5] = await c.sid(0); assert.equal(k5, 1);
  p.send(Buffer.from("p")); await until(() => c.w.bin.find(x => x[0] === 2 && x.subarray(1, 17).equals(s5)), "配对数据");
  assert.equal((await open(ws0 + "/link-pair/" + slot)).status, 404); ok("配对码的位置只能用一次，别人占不走");
  for (let i = 0; i < 4; i++) assert.ok(await c.slot(b32())); assert.equal(await c.slot(b32()), false); ok("每分钟最多登记五次");
  c.w.close(); await until(() => p.code === 4000, "断开"); ok("手机断开，通道跟着断开");
  const e = await new Phone().up(); e.say({ type: "link_allow", tags: [hash(tag)] }); await wait(100); e.w.close(); await wait(200);
  assert.equal((await open(ws0 + "/link/" + e.id, { Authorization: "FDS-Link " + tag })).status, 503); ok("手机不在线时说不在线");

  const m = await fetch(base + "/mcp-v3/" + other.id, { method: "POST", body: "{}" }); assert.equal(m.status, 401);
  assert.equal((await fetch(base + "/.well-known/oauth-protected-resource/mcp-v3/" + other.id)).status, 200); assert.equal((await fetch(base + "/link/" + other.id)).status, 426); ok("外部 AI 的入口没有变化");
  console.log("共", n, "项通过");
} finally { await mf.dispose(); }
process.exit(0);
