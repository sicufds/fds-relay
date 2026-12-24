import { routeV3, verifyHello, Counter, PER_DEVICE, PER_IP, b64u } from "./v3.mjs";
import { Links, routeLink, slotFetch } from "./link.mjs";

const VERSION = "0.7.0";
const CALL_TIMEOUT_MS = 110000;
const MAX_RPC_BYTES = 256 * 1024;
const MAX_PENDING_CALLS = 8;      // 整台手机同时在途的请求
const MAX_PER_CALLER = 2;         // 同一个外部 AI（同一凭证）同时在途的请求；不同 AI 互不挡路
const MAX_BATCH = 8;

const TOOLS = [
  {
    name: "fds_read",
    description: "在手机上执行只看不改的 fds 命令，写法和命令行一样。文件用手机上的真实路径。常用：fds file ls /sdcard/Download（重复的文件会标出来）、fds file cat <文件>（文字、Word、Excel、PDF 都能读）、fds file find /sdcard 发票、fds app list、fds screen read、fds undo。多条用 && 连接。全部写法：fds help。",
    inputSchema: {
      type: "object",
      properties: { command: { type: "string", description: "一条或几条 fds 命令" } },
      required: ["command"],
      additionalProperties: false,
    },
    annotations: { title: "查看手机", readOnlyHint: true },
  },
  {
    name: "fds",
    description: "在手机上执行会改动的 fds 命令，写法和命令行一样。常用：fds file mv /sdcard/Download/*.apk /sdcard/Download/安装包/、fds file write <文件> <内容>、fds file replace <文件> <原文> <新文>、fds app open 设置、fds screen tap 关于手机、fds undo 12。多条用 && 连接，前一条失败后面就不执行。文件改动能撤回，删除的进回收站，结果会写明做了什么。全部写法：fds help。",
    inputSchema: {
      type: "object",
      properties: { command: { type: "string", description: "一条或几条 fds 命令" } },
      required: ["command"],
      additionalProperties: false,
    },
    annotations: { title: "操作手机", readOnlyHint: false, destructiveHint: false },
  },
  {
    name: "view_image",
    description: "看手机上的一张图，图会直接返回给你。path 填手机上的路径（如 /sdcard/Download/a.png）或 FDS 工作区的 files/…。",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "图片路径" },
        max_side: { type: "number", description: "最长边像素，默认 1024，小图会像素放大到这个尺寸" },
      },
      required: ["path"],
      additionalProperties: false,
    },
    annotations: { title: "看图", readOnlyHint: true },
  },
  {
    name: "fds_tools",
    description: "列出 fds 命令以外的工具（网页、代码、剪贴板、通知、日历、GitHub 等），含工具 id 和参数名。命令做不到时再查。",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { title: "工具清单", readOnlyHint: true },
  },
  {
    name: "fds_call",
    description: "调用 fds_tools 列出的工具。tool 填工具 id，args 填它的参数对象。",
    inputSchema: {
      type: "object",
      properties: {
        tool: { type: "string", description: "FDS 工具 id" },
        args: { type: "object", description: "参数" },
      },
      required: ["tool"],
      additionalProperties: false,
    },
    annotations: { title: "调用 FDS 工具", readOnlyHint: false, destructiveHint: false },
  },
];
// 旧客户端可能还记着以前的清单：不再列出，但照样能用
const OLD_TOOLS = new Set(["screen_read", "screen_tap", "open_app"]);

const INSTRUCTIONS =
  "这是用户自己的安卓手机（通过 FDS）。像用命令行一样操作它：只看用 fds_read，要改动用 fds，不确定写法就执行 fds help。" +
  "文件和应用直接用命令处理，不要到屏幕上去点；只有命令做不到时才用 fds screen read 看屏幕、fds screen tap 去点。" +
  "需要授权时手机会自己弹窗问用户，结果写在输出里；用户拒绝了就停下来问用户，不要换个写法再试。" +
  "设置等受保护的应用可能只能读不能点，银行支付类完全不能碰。不要输入密码，不要付款或发送消息。";

function sameSecret(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// 哪个“房间”：站长自己的密钥 → phone；公用入口开着时，任何 32~64 位字母数字的随机密钥各占一个房间，互相看不到
function hubName(secret, env) {
  if (env.FDS_SECRET && env.FDS_SECRET.length >= 16 && sameSecret(secret, env.FDS_SECRET)) return "phone";
  if (env.OPEN_ENTRY === "1" && /^[A-Za-z0-9]{32,64}$/.test(secret)) return "u:" + secret;
  return null;
}

// V2: public room ID is not a credential. Provision FDS_AUTH_ROOMS as a
// Cloudflare secret JSON object: {roomId:{deviceToken,clientTokens:[...]}}.
// This is an opt-in staging transport, not yet an OAuth authorization server.
function authenticatedRoom(kind, id, header, env) {
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(id || "")) return null;
  if (typeof header !== "string" || !/^Bearer [A-Za-z0-9_-]{43,128}$/.test(header)) return null;
  let rooms;
  try { rooms = JSON.parse(env.FDS_AUTH_ROOMS || "{}"); } catch { return null; }
  if (!rooms || typeof rooms !== "object" || Array.isArray(rooms) ||
      !Object.prototype.hasOwnProperty.call(rooms, id)) return null;
  const entry = rooms[id];
  const valid = (s) => typeof s === "string" && /^[A-Za-z0-9_-]{43,128}$/.test(s);
  if (!entry || !valid(entry.deviceToken) || !Array.isArray(entry.clientTokens) ||
      !entry.clientTokens.length || entry.clientTokens.length > 32 ||
      !entry.clientTokens.every(valid) ||
      entry.clientTokens.some(t => sameSecret(t, entry.deviceToken))) return null;
  // Refuse ambiguous configurations, including credentials reused across rooms.
  const credentials = [entry.deviceToken, ...entry.clientTokens];
  if (new Set(credentials).size !== credentials.length) return null;
  for (const [otherId, other] of Object.entries(rooms)) {
    if (otherId === id || !other || typeof other !== "object") continue;
    const others = [other.deviceToken, ...(Array.isArray(other.clientTokens) ? other.clientTokens : [])];
    if (credentials.some(t => others.some(o => sameSecret(t, o)))) return null;
  }
  const token = header.slice(7);
  const permitted = kind === "phone-v2" ? sameSecret(token, entry.deviceToken) :
    kind === "mcp-v2" ? entry.clientTokens.some(t => sameSecret(token, t)) : false;
  return permitted ? "v2:" + id : null;
}

// OAuth resource-server adapter. An external authorization server must implement
// MCP discovery, authorization-code + PKCE, and RFC 7662 introspection.
// All endpoints are deployment configuration, never supplied by a caller.
function oauthSettings(env) {
  try {
    const issuer = new URL(env.FDS_OAUTH_ISSUER);
    const endpoint = new URL(env.FDS_OAUTH_INTROSPECTION_URL);
    const origin = new URL(env.FDS_PUBLIC_ORIGIN);
    if ([issuer, endpoint, origin].some(u => u.protocol !== "https:" || u.username || u.password || u.hash || u.search) ||
        origin.pathname !== "/" || !env.FDS_OAUTH_INTROSPECTION_ID || !env.FDS_OAUTH_INTROSPECTION_SECRET) return null;
    return { issuer: env.FDS_OAUTH_ISSUER, endpoint: endpoint.href, origin: origin.origin };
  } catch { return null; }
}

function oauthResource(config, id) { return config.origin + "/mcp-v2/" + id; }
function oauthMetadataUrl(config, id) { return config.origin + "/.well-known/oauth-protected-resource/mcp-v2/" + id; }

function oauthClaimsAllowed(claims, config, id, subjects, now) {
  if (!claims || claims.active !== true || claims.iss !== config.issuer ||
      !Number.isFinite(claims.exp) || claims.exp <= now ||
      (claims.nbf !== undefined && (!Number.isFinite(claims.nbf) || claims.nbf > now)) ||
      typeof claims.sub !== "string" || !Array.isArray(subjects) || !subjects.includes(claims.sub)) return false;
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  return aud.length === 1 && aud[0] === oauthResource(config, id) &&
    typeof claims.scope === "string" && claims.scope.split(/\s+/).includes("fds:invoke");
}

async function oauthRoom(request, env, config, id) {
  if (!config || !/^[A-Za-z0-9_-]{16,64}$/.test(id)) return null;
  try {
    const rooms = JSON.parse(env.FDS_AUTH_ROOMS || "{}");
    if (!Object.prototype.hasOwnProperty.call(rooms, id)) return null;
    const entry = rooms[id];
    // Reuse device configuration validation, including role/room separation.
    if (!authenticatedRoom("phone-v2", id, "Bearer " + entry.deviceToken, env)) return null;
    const header = request.headers.get("Authorization") || "";
    if (!/^Bearer [A-Za-z0-9._~+\/-]{20,8192}={0,2}$/.test(header)) return null;
    const token = header.slice(7);
    // Never submit an FDS device or static client secret to the identity provider.
    for (const e of Object.values(rooms)) {
      if (e && [e.deviceToken, ...(Array.isArray(e.clientTokens) ? e.clientTokens : [])].some(t => sameSecret(t, token))) return null;
    }
    const form = new URLSearchParams({ token, token_type_hint: "access_token",
      client_id: env.FDS_OAUTH_INTROSPECTION_ID, client_secret: env.FDS_OAUTH_INTROSPECTION_SECRET });
    const res = await fetch(config.endpoint, { method: "POST", redirect: "error",
      headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form,
      signal: AbortSignal.timeout(5000) });
    if (!res.ok) return null;
    const claims = await res.json();
    return oauthClaimsAllowed(claims, config, id, entry.oauthSubjects, Math.floor(Date.now()/1000)) ? "v2:" + id : null;
  } catch { return null; }
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);
    if (parts.length === 0) return new Response("FDS relay " + VERSION);
    // v3（默认关闭）：手机自证身份 + 手机决策的 OAuth。失败不回退到 v1/v2。
    if (env.FDS_V3 === "1") {
      const l = await routeLink(request, url, parts, (name) => env.HUB.get(env.HUB.idFromName(name)));
      if (l) return l;
      const r = await routeV3(request, env, url, parts, (name) => env.HUB.get(env.HUB.idFromName(name)), handleMcp);
      if (r) return r;
    }
    const [kind, secret] = parts;
    const oauth = env.FDS_OAUTH_ENABLED === "1" ? oauthSettings(env) : null;
    if (env.FDS_OAUTH_ENABLED === "1" && !oauth && kind === "mcp-v2")
      return new Response("OAuth configuration unavailable", { status: 503 });
    if (kind === ".well-known" && secret === "oauth-protected-resource" &&
        parts.length === 4 && parts[2] === "mcp-v2" && request.method === "GET" && oauth &&
        url.origin === oauth.origin && /^[A-Za-z0-9_-]{16,64}$/.test(parts[3])) {
      return json({ resource: oauthResource(oauth, parts[3]),
        authorization_servers: [oauth.issuer], scopes_supported: ["fds:invoke"],
        bearer_methods_supported: ["header"] });
    }
    if (kind === "phone-v2" || kind === "mcp-v2") {
      if (parts.length !== 2) return new Response("not found", { status: 404 });
      if (oauth && kind === "mcp-v2" && url.origin !== oauth.origin)
        return new Response("not found", { status: 404 });
      // With OAuth enabled, static client tokens are no longer accepted for MCP.
      const room = oauth && kind === "mcp-v2" ? await oauthRoom(request, env, oauth, secret) :
        authenticatedRoom(kind, secret, request.headers.get("Authorization"), env);
      if (!room) return new Response("Unauthorized", {
        status: 401, headers: { "WWW-Authenticate": oauth && kind === "mcp-v2" &&
          /^[A-Za-z0-9_-]{16,64}$/.test(secret) ?
          'Bearer resource_metadata="' + oauthMetadataUrl(oauth, secret) + '", scope="fds:invoke"' : "Bearer",
          "Cache-Control": "no-store" },
      });
      // Device rotation selects a fresh hub; an old authenticated socket cannot
      // receive new requests after the device credential changes.
      const deviceToken = JSON.parse(env.FDS_AUTH_ROOMS)[secret].deviceToken;
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(deviceToken));
      const generation = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
      const hub = env.HUB.get(env.HUB.idFromName(room + ":" + generation));
      if (kind === "mcp-v2") return handleMcp(request, hub);
      // Do not forward credentials or public room IDs to the Durable Object.
      return hub.fetch("https://hub/phone", { headers: { Upgrade: request.headers.get("Upgrade") || "" } });
    }
    // Explicit migration switch; production must disable legacy after re-pairing.
    if (env.ALLOW_LEGACY !== "1" || parts.length !== 2) return new Response("not found", { status: 404 });
    const room = hubName(secret || "", env);
    if (!room) return new Response("not found", { status: 404 });
    const hub = env.HUB.get(env.HUB.idFromName(room));
    if (kind === "phone" || kind === "status") return hub.fetch(request);
    if (kind === "mcp") return handleMcp(request, hub);
    return new Response("not found", { status: 404 });
  },
};

async function handleMcp(request, hub, v3 = null) {
  if (request.method === "GET") return new Response("Method Not Allowed", { status: 405, headers: { allow: "POST" } });
  if (request.method === "DELETE") return new Response(null, { status: 204 });
  if (request.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
  let body;
  try {
    if (Number(request.headers.get("content-length")) > MAX_RPC_BYTES)
      return new Response("Payload Too Large", { status: 413 });
    const reader = request.body?.getReader();
    if (!reader) throw new Error("empty body");
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let count = 0, raw = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        count += value.byteLength;
        if (count > MAX_RPC_BYTES) {
          await reader.cancel();
          return new Response("Payload Too Large", { status: 413 });
        }
        raw += decoder.decode(value, { stream: true });
      }
      raw += decoder.decode();
    } finally { reader.releaseLock(); }
    body = JSON.parse(raw);
  } catch {
    return json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const batch = Array.isArray(body);
  if (batch && (!body.length || body.length > MAX_BATCH || body.some(m => m?.method === "tools/call")))
    return json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid or unsupported batch" } }, 400);
  const out = [];
  for (const m of batch ? body : [body]) {
    const r = await handleRpc(m, hub, v3);
    if (r) out.push(r);
  }
  if (out.length === 0) return new Response(null, { status: 202 });
  return json(batch ? out : out[0]);
}

async function handleRpc(m, hub, v3 = null) {
  if (!m || typeof m !== "object" || m.jsonrpc !== "2.0") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
  }
  if (m.id === undefined || m.id === null) return null;
  const ok = (result) => ({ jsonrpc: "2.0", id: m.id, result });
  switch (m.method) {
    case "initialize": {
      const asked = m.params && m.params.protocolVersion;
      const supported = ["2025-06-18", "2025-03-26", "2024-11-05"];
      return ok({
        protocolVersion: supported.includes(asked) ? asked : supported[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "FDS 手机", version: VERSION },
        instructions: INSTRUCTIONS,
      });
    }
    case "ping": return ok({});
    case "tools/list": return ok({ tools: TOOLS });
    case "tools/call": {
      let name = m.params && m.params.name;
      let args = (m.params && m.params.arguments) || {};
      // 老的客户端可能还没刷新工具清单：也允许用 fds_call 调 view_image
      if (name === "fds_call" && args.tool === "view_image") { name = "view_image"; args = args.args || {}; }
      if (!OLD_TOOLS.has(name) && !TOOLS.some((t) => t.name === name)) {
        return { jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "没有这个工具: " + name } };
      }
      // 没验过身份：绝不转发给手机，只说明情况
      if (v3 && v3.offline) return ok({ content: [{ type: "text", text: v3.offline }], isError: true });
      const res = await hub.fetch("https://hub/call", { method: "POST", body: JSON.stringify(v3 ? { tool: name, args, auth: v3.auth, resource: v3.resource } : { tool: name, args }) });
      const r = await res.json();
      const content = [{ type: "text", text: String(r.text || "") }];
      if (r.image && r.mime) content.push({ type: "image", data: String(r.image), mimeType: String(r.mime) });
      return ok({ content, isError: !r.ok });
    }
    case "resources/list": return ok({ resources: [] });
    case "prompts/list": return ok({ prompts: [] });
    default:
      return { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "Method not found: " + m.method } };
  }
}

export class PhoneHub {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.links = new Links(this);
    this.pending = new Map();
    this.seq = 0;
  }

  phone() {
    const list = this.ctx.getWebSockets("phone");
    return list.length ? list[list.length - 1] : null;
  }

  // v3：只算握手通过的手机连接
  phoneV3() {
    const list = this.ctx.getWebSockets("v3").filter(w => (w.deserializeAttachment() || {}).authed);
    return list.length ? list[list.length - 1] : null;
  }

  // 待确认配对存在 Durable Object 存储里：手机连接休眠时对象会被回收，内存里的会丢（之前报 missing 的原因）
  async apGet(k) { if (!/^[A-Za-z0-9_-]{16,64}$/.test(k)) return null; return (await this.ctx.storage.get("ap:" + k)) || null; }
  async apPut(k, v) { await this.ctx.storage.put("ap:" + k, v); }
  async apDel(k) { await this.ctx.storage.delete("ap:" + k); }
  async apClear() { const m = await this.ctx.storage.list({ prefix: "ap:" }); await this.ctx.storage.delete([...m.keys()]); }

  v3State() {
    if (!this.v3) this.v3 = { asks: new Map(), approvals: new Map(), counter: new Counter(), seq: 0 };
    return this.v3;
  }

  async v3Fetch(request, path) {
    const st = this.v3State();
    const id = request.headers.get("x-fds-id") || "";
    const origin = request.headers.get("x-fds-origin") || "";
    if (path === "phone") {
      if (request.headers.get("Upgrade") !== "websocket") return new Response("need websocket", { status: 426 });
      const hip = request.headers.get("x-fds-ip") || "?";
      if (!st.counter.hit("d:hello", PER_DEVICE.hello) || !st.counter.hit("i:" + hip + ":hello", PER_IP.hello))
        return new Response("slow down", { status: 429 });
      const pair = new WebSocketPair();
      this.ctx.acceptWebSocket(pair[1], ["v3"]);
      const nonce = b64u(crypto.getRandomValues(new Uint8Array(32)));
      pair[1].serializeAttachment({ id, origin, nonce, at: Date.now(), authed: false });
      pair[1].send(JSON.stringify({ type: "challenge", nonce, device: id, origin }));
      return new Response(null, { status: 101, webSocket: pair[0] });
    }
    let body = {};
    try { body = await request.json(); } catch {}
    if (path === "bind") {
      const a = await this.apGet(String(body.pending || ""));
      if (a && !a.bind && typeof body.bind === "string") { a.bind = body.bind; await this.apPut(String(body.pending), a); }
      return json({ ok: !!a });
    }
    if (path === "wait") {
      const wip = request.headers.get("x-fds-ip") || "?";
      if (!st.counter.hit("d:wait", PER_DEVICE.wait) || !st.counter.hit("i:" + wip + ":wait", PER_IP.wait)) return json({ state: "slow" });
      const a = await this.apGet(String(body.pending || ""));
      // 只有提交配对码的那个浏览器能拿到结果
      if (!a) return json({ state: "gone", why: "missing" });
      if (!a.bind || a.bind !== body.bind) return json({ state: "gone", why: a.bind ? "bind" : "nobind" });
      if (Date.now() > a.until) { await this.apDel(String(body.pending)); return json({ state: "gone", why: "expired" }); }
      return json({ state: a.state, location: a.location });
    }
    if (path !== "ask") return new Response("not found", { status: 404 });
    const ip = request.headers.get("x-fds-ip") || "?";
    const rate = body.rate;
    if (rate && (!st.counter.hit("d:" + rate, PER_DEVICE[rate]) || !st.counter.hit("i:" + ip + ":" + rate, PER_IP[rate])))
      return json({ ok: false, error: "slow_down", text: "尝试太多次，请稍等一分钟。", status: 429 });
    const ws = this.phoneV3();
    if (!ws) return json({ ok: false, error: "temporarily_unavailable", text: "手机不在线：请打开 FDS 的外部 AI 连接。", status: 503 });
    const att = ws.deserializeAttachment() || {};
    const requestId = "r" + Date.now().toString(36) + "-" + (++st.seq) + "-" + b64u(crypto.getRandomValues(new Uint8Array(6)));
    const reply = await new Promise((resolve) => {
      const timer = setTimeout(() => { st.asks.delete(requestId); resolve({ ok: false, error: "temporarily_unavailable", text: "手机没有回应。", status: 503 }); }, 20000);
      st.asks.set(requestId, { resolve, timer, ws });
      try {
        ws.send(JSON.stringify({ type: "oauth", requestId, gen: att.gen, kind: body.kind, data: body.data, resource: origin + "/mcp-v3/" + id }));
      } catch { clearTimeout(timer); st.asks.delete(requestId); resolve({ ok: false, error: "temporarily_unavailable", status: 503 }); }
    });
    if (body.kind === "submit" && reply.ok && typeof reply.pending === "string")
      await this.apPut(reply.pending, { state: "waiting", until: Date.now() + 120000, gen: att.gen });
    return json(reply);
  }

  async fetch(request) {
    const segs = new URL(request.url).pathname.split("/").filter(Boolean);
    const kind = segs[0];
    if (kind === "v3") return this.v3Fetch(request, segs[1] || "");
    if (kind === "link") return this.links.fetch(request, segs[1] || "");
    if (kind === "slot") return slotFetch(this.ctx.storage, request, segs[1] || "");

    if (kind === "phone") {
      if (request.headers.get("Upgrade") !== "websocket") return new Response("need websocket", { status: 426 });
      for (const old of this.ctx.getWebSockets("phone")) {
        this.failPending(old, "设备连接已更换，旧操作结果未知。");
        try { old.close(4000, "replaced"); } catch {}
      }
      const pair = new WebSocketPair();
      this.ctx.acceptWebSocket(pair[1], ["phone"]);
      pair[1].serializeAttachment({ since: Date.now() });
      return new Response(null, { status: 101, webSocket: pair[0] });
    }

    if (kind === "status") {
      const ws = this.phone();
      const since = ws ? (ws.deserializeAttachment() || {}).since : null;
      return json({
        relay: VERSION,
        phone_connected: !!ws,
        connected_since: since ? new Date(since).toISOString() : null,
        waiting_calls: this.pending.size,
      });
    }

    if (kind === "call") {
      const { tool, args, auth, resource } = await request.json();
      const callerKey = auth ? String(auth).slice(-32) : "legacy";
      let mine = 0;
      for (const p of this.pending.values()) if (p.key === callerKey) mine++;
      if (this.pending.size >= MAX_PENDING_CALLS || mine >= MAX_PER_CALLER) return json({ ok: false, text: "设备忙，请等待当前操作完成。" });
      // v3 调用只发给握手通过的手机，并带上凭证，由手机再验一次
      const ws = auth ? this.phoneV3() : this.phone();
      if (!ws) return json({ ok: false, text: "手机没连上中转站：请在手机上打开 FDS，确认“Claude 连接”开着。" });
      const id = "c" + Date.now().toString(36) + "-" + ++this.seq;
      const result = await new Promise((resolve) => {
        const timer = setTimeout(() => {
          const phase = this.pending.get(id)?.phase;
          this.pending.delete(id);
          const last = phase === "approval" ? "手机最后报告正在等你确认" :
            phase === "running" ? "手机已进入执行阶段，操作可能仍在运行" :
            phase === "queued" ? "手机已收到请求，最后报告正在排队" : "未收到手机进度";
          resolve({ ok: false, text: "中转等待超过 " + CALL_TIMEOUT_MS / 1000 + " 秒。" +
            last + "。操作结果未知，请先核对状态，不要直接重试。" });
        }, CALL_TIMEOUT_MS);
        this.pending.set(id, { resolve, timer, ws, legacy: !auth, key: callerKey });
        try {
          ws.send(JSON.stringify(auth ? { type: "call", id, tool, args, auth, resource, gen: (ws.deserializeAttachment() || {}).gen } : { type: "call", id, tool, args }));
        } catch (e) {
          clearTimeout(timer);
          this.pending.delete(id);
          resolve({ ok: false, text: "发给手机失败：" + e });
        }
      });
      return json(result);
    }

    return new Response("not found", { status: 404 });
  }

  async webSocketMessage(ws, message) {
    const tags = this.ctx.getTags(ws);
    if (tags.includes("link")) return this.links.fromController(ws, message);
    if (typeof message !== "string" && tags.includes("v3")) {
      if ((ws.deserializeAttachment() || {}).authed && ws === this.phoneV3()) this.links.fromPhone(message);
      return;
    }
    let m;
    try { m = JSON.parse(typeof message === "string" ? message : new TextDecoder().decode(message)); } catch { return; }
    if (m.type === "ping") { ws.send(JSON.stringify({ type: "pong", t: Date.now() })); return; }
    if (this.ctx.getTags(ws).includes("v3")) {
      const att = ws.deserializeAttachment() || {};
      if (!att.authed) {
        // 握手：30 秒内、只用这条连接的 nonce；通过后才顶掉旧连接
        if (m.type !== "hello" || Date.now() - att.at > 30000 ||
            !(await verifyHello(att.id, att.origin, att.nonce, m.spki, m.sig))) { try { ws.close(4001, "auth"); } catch {} return; }
        const st = this.v3State();
        // 新连接通过握手：旧连接上的未完成请求和待确认配对全部作废
        for (const [rid, a] of st.asks) { clearTimeout(a.timer); a.resolve({ ok: false, error: "temporarily_unavailable", status: 503 }); st.asks.delete(rid); }
        await this.apClear();
        this.links.reset();
        for (const old of this.ctx.getWebSockets("v3")) {
          if (old === ws) continue;
          this.failPending(old, "设备连接已更换，旧操作结果未知。");
          try { old.close(4000, "replaced"); } catch {}
        }
        const gen = (st.gen = (st.gen || 0) + 1);
        ws.serializeAttachment({ id: att.id, origin: att.origin, authed: true, gen, since: Date.now() });
        ws.send(JSON.stringify({ type: "welcome", gen }));
        return;
      }
      if (await this.links.note(ws, m, att, this.env)) return;
      // 工具结果也要是当前会话代次的
      if (m.type === "result" && m.gen !== att.gen) return;
      if (m.type === "reply" && typeof m.requestId === "string") {
        const st = this.v3State(); const a = st.asks.get(m.requestId);
        if (!a || a.ws !== ws || m.gen !== att.gen) return;
        clearTimeout(a.timer); st.asks.delete(m.requestId);
        const { type, requestId, gen, ...rest } = m;
        a.resolve(rest);
        return;
      }
      if (m.type === "oauth_event" && typeof m.pending === "string") {
        const a = await this.apGet(m.pending);
        if (!a || a.state !== "waiting" || a.gen !== att.gen || m.gen !== att.gen || typeof m.location !== "string" || !/^https:\/\//.test(m.location)) return;
        a.state = m.op === "approved" ? "approved" : "denied";
        a.location = m.location;
        await this.apPut(m.pending, a);
        return;
      }
    }
    // Advisory only. Progress cannot extend the deadline or settle a call.
    if (m.type === "progress" && typeof m.id === "string") {
      const p = this.pending.get(m.id);
      if (!p?.legacy || p.ws !== ws || !this.ctx.getTags(ws).includes("phone")) return;
      const phases = ["queued", "approval", "running"];
      if (phases.indexOf(m.phase) > phases.indexOf(p.phase)) p.phase = m.phase;
      return;
    }
    if (m.type === "result" && m.id) {
      const p = this.pending.get(m.id);
      if (!p || p.ws !== ws) return;
      clearTimeout(p.timer);
      this.pending.delete(m.id);
      const out = { ok: !!m.ok, text: String(m.text ?? "") };
      if (m.image && m.mime) { out.image = String(m.image); out.mime = String(m.mime); }
      p.resolve(out);
    }
  }

  failPending(ws, message) {
    for (const [id, p] of this.pending) {
      if (p.ws !== ws) continue;
      clearTimeout(p.timer);
      this.pending.delete(id);
      p.resolve({ ok: false, text: message });
    }
  }

  async webSocketClose(ws) {
    if (this.ctx.getTags(ws).includes("link")) { this.links.shut(ws, 1000, "closed"); try { ws.close(1000, "closed"); } catch {} return; }
    if ((ws.deserializeAttachment() || {}).authed && !this.ctx.getWebSockets("v3").some(w => w !== ws && (w.deserializeAttachment() || {}).authed)) this.links.reset();
    this.failPending(ws, "手机在操作途中断开了，操作结果未知。");
  }

  async webSocketError(ws) {
    return this.webSocketClose(ws);
  }
}

