// 两台 FDS 手机之间的通道：只做准入和搬运，内容是它们自己的 TLS 密文，这里看不懂也不解析。
// 协议见 FDS 仓库 docs/DEVICE-LINK.md 第 4 节。A = 发命令的手机，B = 执行的手机。
//   wss://…/link-pair/<slot>      配对。slot 由 B 在自己已验过身份的连接上登记，120 秒，只接一条连接
//   wss://…/link/<B 的 deviceId>  日常。Authorization: FDS-Link <tag>，只挡无关流量，不是身份
// B 一侧复用它的 phone-v3 连接，用二进制帧 [1 字节类型 | 16 字节 sid | 内容]。
import { ID_RE, b64u, unb64u } from "./v3.mjs";

export const OPEN = 1, DATA = 2, CLOSE = 3;
const PAIR = 1, DAILY = 2;
const B32 = /^[A-Za-z0-9_-]{43}$/;
export const LIMITS = { frame: 65536, channels: 4, perDevice: 20, perIp: 10, slots: 5, slotMs: 120000, pairMs: 180000, bytesPerMinute: 48 * 1024 * 1024 };
const ENC = new TextEncoder();

export async function tagHash(tag) {
  const head = ENC.encode("FDS-LINK-TAG-v1\n"), body = unb64u(tag);
  const all = new Uint8Array(head.length + body.length); all.set(head); all.set(body, head.length);
  return b64u(await crypto.subtle.digest("SHA-256", all));
}

/** worker 入口里的路由。返回 null 表示不是这里的路径。 */
export async function routeLink(request, url, parts, hubFor) {
  const [kind, key] = parts;
  if (kind !== "link" && kind !== "link-pair") return null;
  if (parts.length !== 2 || !(kind === "link" ? ID_RE : B32).test(key || "")) return new Response("not found", { status: 404 });
  if (request.headers.get("Upgrade") !== "websocket") return new Response("need websocket", { status: 426 });
  const headers = { Upgrade: "websocket", "x-fds-ip": request.headers.get("CF-Connecting-IP") || "?" };
  if (kind === "link-pair") {
    const r = await (await hubFor("slot:" + key).fetch("https://hub/slot/take", { method: "POST" })).json();
    if (!r.device) return new Response("not found", { status: 404 });
    return hubFor("v3:" + r.device).fetch("https://hub/link/pair", { headers });
  }
  const m = /^FDS-Link ([A-Za-z0-9_-]{43})$/.exec(request.headers.get("Authorization") || "");
  if (!m) return new Response("Unauthorized", { status: 401 });
  return hubFor("v3:" + key).fetch("https://hub/link/daily", { headers: { ...headers, "x-fds-tag": await tagHash(m[1]) } });
}

/** 配对用的 slot 各占一个小房间：里面只有「该找哪台手机」，取一次就没了。 */
export async function slotFetch(storage, request, op) {
  if (op === "put") {
    const b = await request.json(); const old = await storage.get("slot");
    if (old && old.until > Date.now() && old.device !== b.device) return Response.json({ ok: false });
    await storage.put("slot", { device: b.device, until: Date.now() + LIMITS.slotMs });
    return Response.json({ ok: true });
  }
  const s = await storage.get("slot"); await storage.delete("slot");
  return Response.json(s && s.until > Date.now() ? { device: s.device } : {});
}

/** 接在一台手机的房间上。sid 和通道的对应关系放在连接自己的标签里，房间休眠后也不会丢。 */
export class Links {
  constructor(hub) { this.hub = hub; this.ctx = hub.ctx; this.flow = { at: 0, bytes: 0 }; }

  all() { return this.ctx.getWebSockets("link"); }
  find(sid) { return this.ctx.getWebSockets("sid:" + sid)[0] || null; }
  frame(type, sid, body = new Uint8Array(0)) {
    const f = new Uint8Array(17 + body.length); f[0] = type; f.set(unb64u(sid), 1); f.set(body, 17); return f;
  }
  toPhone(type, sid, body) { const ws = this.hub.phoneV3(); if (!ws) return false; try { ws.send(this.frame(type, sid, body)); return true; } catch { return false; } }
  shut(ws, code, why, tell = true) {
    const a = ws.deserializeAttachment() || {};
    if (a.over) return;
    ws.serializeAttachment({ ...a, over: true });
    if (tell && a.sid) this.toPhone(CLOSE, a.sid);
    try { ws.close(code, why); } catch {}
  }
  /** 手机换了连接或断开：所有通道作废，控制端要重新建立加密通道。 */
  reset() { for (const ws of this.all()) this.shut(ws, 4000, "phone gone", false); }

  async fetch(request, op) {
    const st = this.hub.v3State(); const ip = request.headers.get("x-fds-ip") || "?";
    if (!st.counter.hit("d:link", LIMITS.perDevice) || !st.counter.hit("i:" + ip + ":link", LIMITS.perIp)) return new Response("slow down", { status: 429 });
    if (op === "daily") {
      const allow = (await this.ctx.storage.get("link:tags")) || [];
      if (!allow.includes(request.headers.get("x-fds-tag"))) return new Response("Unauthorized", { status: 401 });
    } else if (op !== "pair") return new Response("not found", { status: 404 });
    if (!this.hub.phoneV3()) return new Response("offline", { status: 503 });
    if (this.all().filter(w => !(w.deserializeAttachment() || {}).over).length >= LIMITS.channels) return new Response("busy", { status: 429 });
    const sid = b64u(crypto.getRandomValues(new Uint8Array(16)));
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1], ["link", "sid:" + sid]);
    pair[1].serializeAttachment({ sid, pair: op === "pair", at: Date.now() });
    if (!this.toPhone(OPEN, sid, new Uint8Array([op === "pair" ? PAIR : DAILY]))) { this.shut(pair[1], 4000, "phone gone", false); return new Response("offline", { status: 503 }); }
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  over(n) {
    const now = Date.now(); if (now - this.flow.at > 60000) this.flow = { at: now, bytes: 0 };
    this.flow.bytes += n; return this.flow.bytes > LIMITS.bytesPerMinute;
  }

  /** 控制端发来的：只能是二进制密文。 */
  fromController(ws, message) {
    const a = ws.deserializeAttachment() || {};
    if (a.over) return;
    if (typeof message === "string" || message.byteLength === 0 || message.byteLength > LIMITS.frame) return this.shut(ws, 4002, "bad frame");
    if (a.pair && Date.now() - a.at > LIMITS.pairMs) return this.shut(ws, 4008, "expired");
    if (this.over(message.byteLength)) return this.shut(ws, 4009, "too much");
    if (!this.toPhone(DATA, a.sid, new Uint8Array(message))) this.shut(ws, 4000, "phone gone", false);
  }

  /** 手机发来的二进制帧。sid 只在这台手机自己的房间里找，碰不到别人的通道。 */
  fromPhone(message) {
    const f = new Uint8Array(message);
    if (f.length < 17 || f.length > LIMITS.frame + 17) return;
    const sid = b64u(f.slice(1, 17)); const ws = this.find(sid);
    if (!ws || (ws.deserializeAttachment() || {}).over) { if (f[0] === DATA) this.toPhone(CLOSE, sid); return; }
    if (f[0] === CLOSE) return this.shut(ws, 1000, "closed", false);
    if (f[0] !== DATA || f.length === 17) return;
    if (this.over(f.length)) return this.shut(ws, 4009, "too much");
    try { ws.send(f.slice(17)); } catch { this.shut(ws, 1011, "gone"); }
  }

  /** 手机的文字消息：更新准入名单、登记配对。返回 true 表示已处理。 */
  async note(ws, m, att, env) {
    if (m.type === "link_allow") {
      if (m.gen !== att.gen || !Array.isArray(m.tags) || m.tags.length > 8 || !m.tags.every(t => typeof t === "string" && B32.test(t))) return true;
      await this.ctx.storage.put("link:tags", m.tags); return true;
    }
    if (m.type === "link_slot") {
      const st = this.hub.v3State(); let ok = false;
      if (m.gen === att.gen && typeof m.slot === "string" && B32.test(m.slot) && st.counter.hit("d:slot", LIMITS.slots)) {
        const room = env.HUB.get(env.HUB.idFromName("slot:" + m.slot));
        ok = (await (await room.fetch("https://hub/slot/put", { method: "POST", body: JSON.stringify({ device: att.id }) })).json()).ok === true;
      }
      ws.send(JSON.stringify({ type: "link_slot", slot: String(m.slot || ""), ok, gen: att.gen })); return true;
    }
    return false;
  }
}
