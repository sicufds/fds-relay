// FDS Relay v3：手机用 Keystore 公钥证明身份；OAuth 2.1 + PKCE 的所有决定都由手机做。
// 协议见 fds-android/docs/RELAY-PAIRING-PROTOCOL.md（安全主管已审，补了 requestId、会话代次、resource、scope、次数控制）。
// Relay 不保存任何秘密：只转发、限次数、渲染配对页。默认关闭（env.FDS_V3 !== "1" 时所有 v3 路径 404）。

export const ID_RE = /^[A-Za-z0-9_-]{32}$/;
const ENC = new TextEncoder();

export function b64u(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64u(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("b64");
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(b, c => c.charCodeAt(0));
}

export async function deviceIdOf(spki) {
  return b64u(await crypto.subtle.digest("SHA-256", spki)).slice(0, 32);
}

// Android 给的是 ASN.1 DER 签名；WebCrypto 要 r||s 各 32 字节。
export function derToRaw(der) {
  const d = new Uint8Array(der);
  let i = 0;
  if (d[i++] !== 0x30) throw new Error("der");
  let len = d[i++];
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let k = 0; k < n; k++) len = (len << 8) | d[i++]; }
  if (i + len !== d.length) throw new Error("der len");
  const out = new Uint8Array(64);
  for (let part = 0; part < 2; part++) {
    if (d[i++] !== 0x02) throw new Error("der int");
    let l = d[i++];
    let v = d.slice(i, i + l); i += l;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) throw new Error("der big");
    out.set(v, part * 32 + (32 - v.length));
  }
  if (i !== d.length) throw new Error("der tail");
  return out;
}

export function helloInput(deviceId, origin, nonce) {
  return ENC.encode("FDS-RELAY-v3\n" + deviceId + "\n" + origin + "\n" + nonce);
}

/** 验证手机的握手：公钥哈希等于房间号、签名对、nonce 是这条连接刚发的。 */
export async function verifyHello(deviceId, origin, nonce, spkiB64, sigB64) {
  try {
    const spki = unb64u(spkiB64), der = unb64u(sigB64);
    if (spki.length > 200 || der.length > 80) return false;
    if ((await deviceIdOf(spki)) !== deviceId) return false;
    const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(der), helloInput(deviceId, origin, nonce));
  } catch { return false; }
}

// 次数控制（安全主管定）：每设备每分钟 submit 10 / token 30 / register 15；同 IP+设备 5 / 15 / 6。
export const PER_DEVICE = { submit: 10, token: 30, register: 15, hello: 10, wait: 30, verify: 300 };
export const PER_IP = { submit: 5, token: 15, register: 6, hello: 10, wait: 30, verify: 300 };
export class Counter {
  constructor() { this.m = new Map(); }
  hit(key, max, now = Date.now()) {
    const arr = (this.m.get(key) || []).filter(t => now - t < 60000);
    if (arr.length >= max) { this.m.set(key, arr); return false; }
    arr.push(now); this.m.set(key, arr);
    // 超过 5000 个键时只淘汰已过期的，不整体清空（清空会让次数限制失效）
    if (this.m.size > 5000) for (const [k, v] of this.m) if (!v.some(x => now - x < 60000)) this.m.delete(k);
    return true;
  }
}

export function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const PAGE_HEADERS = {
  "content-type": "text/html; charset=utf-8",
  "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  "cache-control": "no-store", "referrer-policy": "same-origin", "x-frame-options": "DENY",
};
// 只接受本站表单：Origin 是自己；或浏览器发了 Origin: null 但 Sec-Fetch-Site 明确是 same-origin
export function sameSite(request, origin) {
  const o = request.headers.get("Origin");
  if (o === origin) return true;
  return (o === null || o === "null") && request.headers.get("Sec-Fetch-Site") === "same-origin";
}
export function backToAi(location) {
  const u = esc(location);
  return new Response('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">' +
    '<meta http-equiv="refresh" content="0;url=' + u + '"><title>已确认</title>' +
    '<body style="font-family:sans-serif;background:#13112a;color:#eee;padding:24px"><h2>已确认</h2>' +
    '<p><a style="color:#b9a8ff" href="' + u + '">回到 AI 完成连接</a></p></body>',
    { status: 200, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" } });
}
export function page(title, body, status = 200, refresh = 0) {
  const meta = refresh ? '<meta http-equiv="refresh" content="' + refresh + '">' : "";
  return new Response('<!doctype html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' + meta +
    '<title>' + esc(title) + '</title><style>body{font-family:sans-serif;max-width:420px;margin:40px auto;padding:0 16px;background:#15122b;color:#e9e5f7}' +
    'input{font-size:24px;letter-spacing:4px;width:100%;padding:10px;box-sizing:border-box;text-transform:uppercase}button{font-size:18px;padding:10px 20px;margin-top:12px}' +
    '.m{color:#beb6de;font-size:14px}</style></head><body><h2>' + esc(title) + '</h2>' + body + '</body></html>', { status, headers: PAGE_HEADERS });
}

/** /authorize 的参数（只检查格式；手机再精确校验）。 */
const TXN_KEYS = ["response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "resource", "scope"];
export function readTxn(p, resource) {
  // 同一个参数出现两次一律拒绝（防参数污染）
  if (typeof p.getAll === "function" && TXN_KEYS.some(k => p.getAll(k).length > 1)) return null;
  const g = k => (typeof p.get === "function" ? p.get(k) : p[k]) || "";
  const t = {
    response_type: g("response_type"), client_id: g("client_id"), redirect_uri: g("redirect_uri"),
    code_challenge: g("code_challenge"), code_challenge_method: g("code_challenge_method"),
    state: g("state"), resource: g("resource"), scope: "fds:invoke",
  };
  const ok = t.response_type === "code" && t.code_challenge_method === "S256" &&
    /^[A-Za-z0-9_-]{43}$/.test(t.code_challenge) && t.client_id.length > 0 && t.client_id.length <= 200 &&
    /^https:\/\//.test(t.redirect_uri) && t.redirect_uri.length <= 2048 && t.state.length <= 512 &&
    t.resource === resource && t.scope.length <= 200;
  return ok ? t : null;
}

export async function sha(s) { return b64u(await crypto.subtle.digest("SHA-256", ENC.encode(s))); }

export function waitPage(id, pending, headers = {}, note = "") {
  const r = page("请在手机上确认", '<p>FDS 正在请你在手机上确认这次连接（需要验证指纹或锁屏密码）。</p>' +
    (note ? '<p class="m">' + esc(note) + '</p>' : "") +
    '<form method="post" action="/oauth/' + esc(id) + '/wait"><input type="hidden" name="p" value="' + esc(pending) + '"><button>我已在手机上确认</button></form>');
  for (const [k, v] of Object.entries(headers)) r.headers.set(k, v);
  return r;
}

export function txnFields(t) {
  return Object.entries(t).map(([k, v]) => '<input type="hidden" name="' + esc(k) + '" value="' + esc(v) + '">').join("");
}

export function oauthError(error, desc, status = 400) {
  return new Response(JSON.stringify({ error, error_description: desc }), {
    status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

/** worker 入口里的 v3 路由。hub = 这个 deviceId 的 PhoneHub。返回 null 表示不是 v3 路径。 */
export async function routeV3(request, env, url, parts, hubFor, handleMcp) {
  const origin = url.origin;
  const wk = parts[0] === ".well-known";
  if (wk && parts[1] === "oauth-protected-resource" && parts[2] === "mcp-v3" && parts.length === 4 && ID_RE.test(parts[3]))
    return Response.json({ resource: origin + "/mcp-v3/" + parts[3], authorization_servers: [origin + "/oauth/" + parts[3]],
      scopes_supported: ["fds:invoke"], bearer_methods_supported: ["header"] });
  if (wk && parts[1] === "oauth-authorization-server" && parts[2] === "oauth" && parts.length === 4 && ID_RE.test(parts[3])) {
    const base = origin + "/oauth/" + parts[3];
    return Response.json({ issuer: base, authorization_endpoint: base + "/authorize", token_endpoint: base + "/token",
      registration_endpoint: base + "/register", response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"], scopes_supported: ["fds:invoke"] });
  }
  const [kind, id, op] = parts;
  if (!["phone-v3", "oauth", "mcp-v3"].includes(kind) || !ID_RE.test(id || "")) return null;
  const hub = hubFor("v3:" + id);
  const ip = request.headers.get("CF-Connecting-IP") || "?";
  const fwd = (path, payload) => hub.fetch("https://hub/v3/" + path, { method: "POST",
    headers: { "x-fds-id": id, "x-fds-ip": ip, "x-fds-origin": origin }, body: JSON.stringify(payload || {}) });

  if (kind === "phone-v3" && parts.length === 2) {
    if (request.headers.get("Upgrade") !== "websocket") return new Response("need websocket", { status: 426 });
    return hub.fetch("https://hub/v3/phone", { headers: { Upgrade: "websocket", "x-fds-id": id, "x-fds-origin": origin, "x-fds-ip": ip } });
  }
  const resource = origin + "/mcp-v3/" + id;
  if (kind === "oauth" && op === "register" && request.method === "POST" && parts.length === 3) {
    let b; try { b = await request.json(); } catch { return oauthError("invalid_client_metadata", "bad json"); }
    const uris = Array.isArray(b.redirect_uris) ? b.redirect_uris.filter(u => typeof u === "string" && /^https:\/\//.test(u) && u.length <= 2048).slice(0, 5) : [];
    if (!uris.length) return oauthError("invalid_redirect_uri", "https redirect_uris required");
    const r = await (await fwd("ask", { kind: "register", rate: "register", data: {
      client_name: String(b.client_name || "").slice(0, 80), redirect_uris: uris } })).json();
    if (!r.ok) return oauthError(r.error || "temporarily_unavailable", r.text || "phone", r.status || 503);
    return Response.json({ client_id: r.client_id, redirect_uris: uris, token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }, { status: 201, headers: { "cache-control": "no-store" } });
  }
  if (kind === "oauth" && op === "authorize" && parts.length === 3) {
    if (request.method === "GET") {
      const t = readTxn(url.searchParams, resource);
      if (!t) return page("连接请求不完整", '<p class="m">这个链接缺少必要信息，请回到 AI 那边重新连接。</p>', 400);
      return page("连接你的 FDS 手机", '<p>打开手机上的 FDS → 我的 → 外部 AI 连接 → 添加，把显示的配对码填在下面。</p>' +
        '<form method="post">' + txnFields(t) + '<input name="pair_code" autocomplete="off" maxlength="16" autocapitalize="characters" required><button>下一步</button></form>' +
        '<p class="m">没有手机上的确认，任何人都连不上。</p>');
    }
    if (request.method === "POST") {
      if (!sameSite(request, origin)) return page("无效", "", 403);
      const f = await request.formData();
      const t = readTxn(f, resource);
      const code = String(f.get("pair_code") || "").replace(/[\s-]/g, "").toUpperCase();
      if (!t || !/^[A-Z0-9]{8}$/.test(code)) return page("配对码不对", '<p class="m">请回到 AI 那边重新连接。</p>', 400);
      const r = await (await fwd("ask", { kind: "submit", rate: "submit", data: { code, txn: t } })).json();
      if (!r.ok) return page("没有通过", '<p class="m">' + esc(r.text || "配对码不对或已过期，请在手机上重新生成。") + '</p>', r.status || 400);
      // 等待页绑定这个浏览器：HttpOnly + SameSite=Strict 的随机会话，Relay 只存它的哈希
      const sess = b64u(crypto.getRandomValues(new Uint8Array(32)));
      await fwd("bind", { pending: r.pending, bind: await sha(sess) });
      return waitPage(id, r.pending, { "set-cookie": "fds_w=" + sess + "; Path=/oauth/" + id + "; HttpOnly; Secure; SameSite=Strict; Max-Age=180" });
    }
  }
  if (kind === "oauth" && op === "wait" && request.method === "POST" && parts.length === 3) {
    // CSRF：只接受本站表单提交（Origin 必须是自己），并且要带着提交配对码时发的会话 cookie
    if (!sameSite(request, origin)) return page("无效", "", 403);
    const f = await request.formData().catch(() => null);
    const p = f ? String(f.get("p") || "") : "";
    const sess = (/(?:^|;\s*)fds_w=([A-Za-z0-9_-]{43})/.exec(request.headers.get("Cookie") || "") || [])[1];
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(p) || !sess) return page("无效", '<p class="m">请回到 AI 那边重新连接。</p>', 400);
    const r = await (await fwd("wait", { pending: p, bind: await sha(sess) })).json();
    if (r.state === "approved" && typeof r.location === "string" && /^https:\/\//.test(r.location))
      return backToAi(r.location);
    if (r.state === "denied" && typeof r.location === "string" && /^https:\/\//.test(r.location))
      return backToAi(r.location);
    if (r.state === "slow") return page("请稍等", '<p class="m">点得太快了，请过一分钟再试。</p>', 429);
    if (r.state === "waiting") return waitPage(id, p, {}, "手机上还没确认，确认后再点一次。");
    return page("已过期或已取消", '<p class="m">请回到 AI 那边重新连接。（代码 ' + esc(String(r.why || r.state || "?")) + '）</p>', 410);
  }
  if (kind === "oauth" && op === "token" && request.method === "POST" && parts.length === 3) {
    const f = await request.formData().catch(() => null);
    if (!f) return oauthError("invalid_request", "form body required");
    const form = {};
    for (const k of ["grant_type", "code", "redirect_uri", "code_verifier", "client_id", "refresh_token", "resource"]) {
      if (f.getAll(k).length > 1) return oauthError("invalid_request", "duplicate " + k);
      const v = f.get(k); if (typeof v === "string" && v.length <= 4096) form[k] = v;
    }
    // resource 必须带，且必须是这台设备的资源
    if (form.resource !== resource) return oauthError("invalid_target", "resource missing or mismatched");
    const r = await (await fwd("ask", { kind: "token", rate: "token", data: form })).json();
    if (!r.ok) return oauthError(r.error || "invalid_grant", r.text || "rejected", r.status || 400);
    return new Response(JSON.stringify(r.token), { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store", pragma: "no-cache" } });
  }
  if (kind === "mcp-v3" && parts.length === 2) {
    const h = request.headers.get("Authorization") || "";
    const unauth = () => new Response("Unauthorized", { status: 401, headers: { "cache-control": "no-store",
      "WWW-Authenticate": 'Bearer resource_metadata="' + origin + '/.well-known/oauth-protected-resource/mcp-v3/' + id + '", scope="fds:invoke"' } });
    if (!/^Bearer [A-Za-z0-9_-]{43,128}$/.test(h)) return unauth();
    const auth = h.slice(7);
    const v = await (await fwd("ask", { kind: "verify", rate: "verify", data: { token: auth, resource } })).json();
    // 只有手机明确说「凭证无效」才回 401。手机不在线 / 没回应时回 401 会让 AI 以为钥匙坏了去换新的，
    // 换不到就卡死，手机回来了也不会自己恢复。
    if (!v.ok && v.error === "invalid_token") return unauth();
    if (!v.ok) return handleMcp(request, hub, { offline: v.error === "slow_down" ? "请求太频繁，请等一分钟再试。"
      : "手机暂时不在线（可能在重启、更新或没网）。通常一两分钟内会自己恢复，请稍后再试；一直不行就在手机上打开 FDS。" });
    return handleMcp(request, hub, { auth, resource });
  }
  return new Response("not found", { status: 404 });
}
